# Architecture

One script, one scheduled task, one small state file. No database, no service
host, and no dependencies outside what ships with Windows.
[Why a script](#why-a-script-and-not-a-service) is at the end.

## The shape of the problem

A scan-management platform owns the naming of the folders. When a user scans for
the first time, it creates `<root>\<sAMAccountName>` and drops the file in.
Nothing sets permissions, so the new folder inherits whatever the root has.

- **Job:** make `<root>\<name>` private to the user account `<DOMAIN>\<name>`.
- **Constraint:** the guardian does not control when folders appear, how they
  are named, or whether the name is an account. It reacts.

## Components

| Function | Responsibility |
| --- | --- |
| `Test-Preflight` | Read-only checks: the root exists, is a real folder and is safe to manage, and the domain and every configured account resolve. Only *warns* about a missing `SeSecurityPrivilege` or a log inside the root. |
| `Test-RootPathSafe` | Refuses a drive root or a system directory unless `-Force`. |
| `Find-Account` | Looks up a name or a SID through the Windows API: the SID, the kind of account, and why a lookup failed. |
| `Get-FolderVerdict` | Decides what one subfolder needs. Writes nothing. Used by the sweep, the dry run and the watcher, so they cannot disagree. |
| `Get-ConflictReason` | Decides whether a folder was somebody else's. |
| `Get-LookupProblem` | Stops a sweep whose account lookups cannot be believed. |
| `Get-DesiredAceSet` | The exact ACEs a folder should have, one per SID. |
| `Test-FolderCompliant` | Compares a folder's ACL and owner with that. Decides whether anything is written. |
| `Set-ManagedAcl` / `Set-DirectoryAcl` | The only place permissions are written. See [ACL writes](#acl-writes). |
| `Read-FolderState` / `Update-FolderState` | The state file: which account each folder was approved for. |
| `Approve-Folder` | `-ApproveFolder`: hands a quarantined folder to the account that has its name now. |
| `Invoke-Sweep` | Decides about every folder, then writes, then reports. |
| `Invoke-WatchCycle` | One turn of the resident loop: events, the sweep timer, and a broken watcher. |
| `Get-ExitCode` / `Write-JsonSummary` | Turn the result into something a monitor can act on. |

## Desired state

**Root**, inheritance disabled:

| Identity | Rights | Inherited by subfolders |
| --- | --- | --- |
| SYSTEM | Full Control | yes |
| Administrators | Full Control | yes |
| service account(s) | Full Control | yes |
| browse group (optional) | list-only | **no** |

List-only lets a user open the share and see the folder list. It is not
inherited, so it never reaches inside a folder.

**User folder**, inheritance disabled: SYSTEM, Administrators and the service
accounts with Full Control, and the user with Modify (`-UserRights` changes
that).

**Shared folder** listed as `name=GROUP`: the same, with the group in place of
the user, always with Modify. Listed as just `name`: no group.

The **owner** of each of these folders must be Administrators, SYSTEM or a
service account, because an owner can always change the permissions. Otherwise
the owner becomes Administrators. This needs an elevated process. Without one
the guardian warns, reports `ownerChecked: false`, and leaves owners out of the
result.

Everything is compared and written by SID. An account that fills two roles gets
one entry, the first in the order above. Names would not do: they are translated
on non-English Windows, and one account can be written in several ways.

Only these folders are checked. What is **inside** a user folder normally
inherits from it, but items with their own entries, and items moved in from the
same volume, keep what they had. See the
[threat model](THREAT-MODEL.md#what-this-tool-does-not-do) and the
[runbook](RUNBOOK.md#step-4-reset-the-contents-once).

## The verdict for one subfolder

| Folder | Verdict |
| --- | --- |
| A junction or symbolic link | `warned`, never written to. Its ACL says nothing about the folder behind it. |
| A name that ends in a space or a dot | `warned`, never written to. Windows drops that character from an ordinary path, which then leads to another folder. |
| Listed with `-SharedFolder` | Set to the group, or to administrators only. Wins over a user account with the same name. |
| The lookup failed | `error`. A failed lookup is not the same as "not an account". |
| A user account, no conflict | Set to that user. `unchanged` if it already is. |
| A user account, but the folder was somebody else's | Quarantined: locked to administrators, `warned` on every sweep until `-ApproveFolder`. |
| Anything else, open to a broad group | Locked to administrators, `warned`. |
| Anything else, with an object entry | The same. .NET does not list these entries, and Windows honours them. |
| Anything else, open only through the old root permissions | `warned`. Locking the root closes it. |
| Anything else, open to other accounts | Left as it is, `warned` on every sweep. |
| Anything else | `skipped`: only administrators can open it. |

Only a user account counts as a folder's owner. A folder called `Finance` is not
opened to a group called Finance, nor to a computer or managed service account.

A *broad group* is Everyone, Authenticated Users, Interactive, Network,
Anonymous, BUILTIN\Users, BUILTIN\Guests, or Domain Users or Domain Guests of
any domain.

Hidden folders are included. `DfsrPrivate`, `System Volume Information` and
`$RECYCLE.BIN` are ignored, but only when they are both hidden and system.

### Whose folder is it

A username is unique only at one moment. So the state file records the SID each
folder was first enforced for, and a folder whose name now belongs to another
SID is quarantined.

Without a record, the folder itself has to tell. It is quarantined when it has
its own entry for another user or for a deleted account while the name's present
owner has none, or when it is already locked to administrators. Inherited
entries say nothing about ownership, and neither does one for the built-in
Administrator. So on the first run, a leaver's folder that only had inherited
access cannot be recognised.

The file is read again on every sweep and event, and replaced in one step under
a lock, because an approval comes from a second process. A sweep adds missing
records and removes those of folders that are gone. It never changes whom a
folder was approved for.

## A sweep decides first and writes last

1. Read the state file, the root and all subfolders, and give each a verdict.
2. Stop if the lookups cannot be trusted: the domain does not resolve, five or
   more unlisted folders exist and none is a user account, or more than half of
   at least five known accounts have vanished or changed their SID since the
   last sweep. Folders already locked because of a reused name do not count.
3. Check that the root can be changed, if it has to be.
4. Save the new records, write the subfolders, then write the root.

A problem in steps 1 to 3, or with saving the records, means that no permissions
are changed. The order matters because locking the root takes the old inherited
entries off every subfolder at once. With the root first, a shared folder would
lose its users without a warning, and everybody would be locked out of their own
folder until its turn came.

A dry run reports the same verdicts. It skips the check in step 3, so an account
that can only read is enough for an audit.

## Three ways a folder gets enforced

1. **Startup sweep.** Everything. The watcher starts just before it, so a folder
   created during the sweep is not missed.
2. **Watcher event.** A folder is created or renamed. After a pause of 3 seconds,
   which lets the creating process finish, all queued folders are handled.
3. **Fallback sweep.** Everything again, 10 minutes after the last sweep. Events
   cannot postpone it.

A new folder inherits from the locked root, so it starts out closed. The watcher
is what gives the user access within seconds.

`FileSystemWatcher` is best-effort: when its buffer overflows, events are lost.
The buffer is raised from 8 to 64 KB, and after any watcher error the guardian
starts a new watcher and sweeps at once. If it cannot start one, the sweeps go
on and it tries again every 30 seconds. If new watchers keep failing, it waits
longer each time, up to one sweep interval.

A sweep checks every folder, not only recent ones, because **changing a
directory's ACL does not update its `LastWriteTime`**. There is no cheap "what
changed" query. Each sweep reports how long it took.

## Idempotence

A folder that is already correct is neither written nor logged. So the log
records events, not heartbeats, and the steady state writes no permissions.

Rights are compared exactly, after adding `Synchronize` to both sides, because
.NET reads `Modify` back as `Modify, Synchronize`. "At least Modify" would not
do: it accepts a user who was raised to Full Control.

## ACL writes

Every write goes through `Set-DirectoryAcl`, which calls
`FileSystemAclExtensions::SetAccessControl` on PowerShell 7 and
`DirectoryInfo.SetAccessControl()` on Windows PowerShell 5.1.

It is deliberately not `Set-Acl`, which writes the whole security descriptor.
That includes the audit section, which needs `SeSecurityPrivilege`. On a folder
whose ACL is already protected, as every folder is that the guardian has
handled, a non-elevated `Set-Acl` fails where the direct call works.

## Failure handling

| Situation | Behaviour |
| --- | --- |
| Preflight fails | Nothing is changed and **no summary is written**. Exit `4`. The resident guardian first retries for about five minutes if unresolved names are the only problem. |
| Root cannot be read, or may not be changed | No subfolder is touched. `rootFailed: true`, exit `4`. |
| The root write itself fails | The subfolders are already done. `rootFailed: true`, exit `4`. |
| State file damaged or not writable, or lookups not to be trusted | Nothing is changed. `aborted: true`, exit `4`. |
| One folder fails | Counted as an error, the sweep goes on. Exit `3`. |
| Unexpected error | Logged. Exit `3`. |
| The watcher fails | An immediate sweep and a new watcher, with a growing delay if it keeps failing. |

The exit codes apply to one-shot runs. The resident guardian ends with `4` when
its startup sweep fails as a whole. Later on it stays up and tries again at the
next sweep.

## Staying alive

The task has two triggers: one minute after boot, and every five minutes without
end. The second one does nothing while the guardian is running, and starts it
again after a crash or an exit. Task Scheduler's "restart on failure" does not
do that: it covers a task that could not be started. A side effect is that *Last
Run Result* normally shows `0x800710E0` while all is well.

## Observability

`-JsonSummaryPath` writes one object after every sweep.
[`examples/sample-summary.json`](../examples/sample-summary.json) is a complete
one.

| Field | Meaning |
| --- | --- |
| `timestampUtc` | When the sweep ended. Alert when it gets old. |
| `rootPath`, `reason`, `durationSeconds` | Which root; `startup`, `fallback` or `watcher recovery`; how long it took |
| `totalFolders` | Sum of the five counts below. Includes the root when it had to be changed. |
| `fixed`, `alreadyCorrect`, `skipped`, `warned`, `errors` | Folders per verdict |
| `dryRun` | `true` proves nothing about enforcement |
| `rootFailed`, `aborted` | The root, or the sweep as a whole, failed |
| `ownerChecked` | Whether folder owners were checked |
| `compliant` | `true` only when nothing was fixed, warned about or failed |

Exit codes: `0` compliant, `1` changes applied, `2` warnings, `3` errors, `4`
the sweep did not happen or the root could not be protected.

## Why a script, and not a service

A C#/.NET Windows service was considered. Task Scheduler already provides start
at boot, a repeating trigger and a run-as account, and a script can be read by
the Windows administrator who has to trust it. A compiled service would need a
build pipeline and a signing certificate first. It would make sense if events in
the Windows event log or a response in under a second became a requirement.

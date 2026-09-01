# Architecture

> One script, one scheduled task, no database, no service host, no dependencies
> outside what ships with Windows. That is a design constraint, not an
> accident - see [Why a script](#why-a-script-and-not-a-service) at the end.

## The shape of the problem

A scan-management platform (MyQ, in the deployment this came from) owns the
naming of the folders. When a user scans for the first time, the platform
creates `<root>\<sAMAccountName>` and drops the file in. Nothing asks NTFS for
permission, and nothing sets any. The new folder simply inherits whatever the
root has.

That gives the guardian exactly one job and one hard constraint:

- **Job:** make `<root>\<name>` readable by `<DOMAIN>\<name>` and nobody else.
- **Constraint:** it does not control when folders appear, how they are named,
  or whether the name is a real account. It reacts.

## Components

| Function | Responsibility |
| --- | --- |
| `Test-Preflight` | Refuse to start if the root is missing, the account lacks `SeSecurityPrivilege`, or telemetry is configured inside the managed root. |
| `Test-RootPathSafe` | Refuse a drive root or a well-known system directory unless `-Force`. |
| `Get-DesiredAceSet` | Build the exact ACE list a folder should have. Pure; no I/O. |
| `Test-AclMatchesDesired` | Compare the live DACL to the desired set. Decides whether anything is written at all. |
| `Set-ManagedAcl` | Strip inheritance, clear explicit ACEs, apply the desired set. |
| `Set-DirectoryAcl` | The single place ACLs are written. See [ACL writes](#acl-writes-the-one-api-that-matters). |
| `Set-RootAcl` / `Set-UserFolderAcl` | The two policies: browse-only root, private user folder. |
| `Invoke-Sweep` | Enumerate and enforce everything; produce a summary object. |
| `Start-FolderWatcher` | Real-time path; also owns the fallback timer and buffer-overflow recovery. |
| `Get-ExitCode` / `Write-JsonSummary` | Turn a summary into something a monitor can act on. |

## Desired state

**Root** (`Set-RootAcl`) - inheritance disabled:

| Identity | Rights | Inheritance |
| --- | --- | --- |
| `NT AUTHORITY\SYSTEM` | FullControl | container + object |
| `BUILTIN\Administrators` | FullControl | container + object |
| service account(s) | FullControl | container + object |
| browse group (optional) | list-only | **none** |

List-only means `ReadAttributes, ReadExtendedAttributes, ListDirectory,
ReadPermissions, Synchronize`. The `InheritanceFlags::None` matters: the browse
ACE must let a user open the share and see the folder list, and must never
reach inside a folder. Pair it with Access-Based Enumeration on the SMB share
so a user sees only their own.

**Per-user folder** (`Set-UserFolderAcl`) - inheritance disabled:

| Identity | Rights |
| --- | --- |
| `NT AUTHORITY\SYSTEM` | FullControl |
| `BUILTIN\Administrators` | FullControl |
| service account(s) | FullControl |
| `<DOMAIN>\<foldername>` | Modify (configurable) |

An identity appears in exactly one of those two sets. This is not a style
preference: .NET merges ACEs that share an identity, type and flag set, so an
account listed as both a service account and a browse principal produces a
merged ACE that never matches the desired set, and the folder is "fixed" on
every single sweep, forever.

## Three ways a folder gets enforced

1. **Startup sweep.** Everything, unconditionally, before the watcher arms.
2. **Watcher event.** `Created` / `Renamed` on a directory, then a 3-second
   settle delay so the scan platform can finish whatever it is doing, then one
   folder is enforced. Median latency in production is about 3 seconds.
3. **Fallback sweep.** Every 10 minutes, everything again.

The fallback exists because a `FileSystemWatcher` is best-effort. Events are
delivered from a kernel buffer that defaults to 8 KB; when it overflows, events
are dropped and an `Error` is raised instead. The guardian raises the buffer to
64 KB **and** subscribes to `Error`, treating an overflow as "sweep now". The
timer is the backstop for everything else: a missed event, a service restart,
someone creating a folder by hand.

The sweep is exhaustive rather than incremental on purpose. **Changing a
directory's ACL does not update its `LastWriteTime`**, so there is no cheap
"what changed since last time" query to build an incremental sweep on.

## Idempotence

`Test-AclMatchesDesired` runs first, and a folder already in the desired state
is neither written nor logged. Two consequences, both load-bearing:

- **The log records events, not heartbeats.** If the log is quiet, nothing
  happened. This is what makes it readable after six months.
- **The steady state is read-only.** A 3,000-folder sweep on a compliant tree
  performs zero ACL writes.

Rights comparison uses a bitwise test, because .NET normalises `Modify` to
`Modify, Synchronize` when reading a descriptor back. A string or equality
comparison against `Modify` never matches, and the folder is rewritten forever.

## ACL writes: the one API that matters

Every write goes through `Set-DirectoryAcl`, which calls
`FileSystemAclExtensions::SetAccessControl` on PowerShell 7 and
`DirectoryInfo.SetAccessControl()` on Windows PowerShell 5.1, chosen by a
reflection probe at load time:

```powershell
$USE_ACL_EXTENSIONS = -not [System.IO.DirectoryInfo].GetMethod(
    'SetAccessControl', [type[]]@([System.Security.AccessControl.DirectorySecurity]))
```

It is deliberately **not** `Set-Acl`. `Set-Acl` asks the provider to write the
whole security descriptor, SACL included, and writing a SACL requires
`SeSecurityPrivilege`. On a folder whose DACL is already protected - which is
every folder the guardian has ever touched - a non-elevated `Set-Acl` throws
`PrivilegeNotHeldException` where the direct call succeeds. Substituting
`Set-Acl` would break re-enforcement in exactly the steady state the guardian
spends its whole life in.

`Get-Acl -Audit` is used as the read-only probe for the same privilege during
preflight: it is available on both editions and throws a typed
`PrivilegeNotHeldException` that can be caught precisely.

## Failure handling

| Situation | Behaviour |
| --- | --- |
| Preflight fails | Nothing is written. Exit `4`. |
| Root ACL write fails | Sweep aborts, JSON summary written with `rootFailed: true`, exit `4`. Enforcing children under an unprotected root is theatre. |
| Root cannot be enumerated | Error logged, `rootFailed: true`, `compliant: false`, non-zero exit. **Never** an empty result reported as success. |
| Folder name does not resolve to an account | Left alone if its ACL is already narrow; locked to administrators and flagged `warned` if it grants a broad group. Never guessed at. |
| One folder throws | Counted as an error, sweep continues, exit `3`. |
| Watcher buffer overflows | `Error` handler fires an immediate full sweep. |

## Observability

Exit codes: `0` compliant, `1` changes applied, `2` warnings, `3` errors,
`4` preflight or root failure.

`-JsonSummaryPath` writes a small object after every sweep:

```json
{
  "timestamp": "2026-09-01T22:40:11.482Z",
  "reason": "fallback",
  "total": 3014,
  "counts": { "fixed": 0, "unchanged": 3014, "skipped": 0, "warned": 0, "error": 0 },
  "durationSeconds": 11.1,
  "dryRun": false,
  "rootFailed": false,
  "compliant": true
}
```

Alert on `compliant == false`, and on the file's age. Both matter: a stale file
means the guardian stopped running, and `compliant:false` means it is running
and unhappy. `rootFailed` exists because a sweep that checked nothing must not
be able to look like a sweep that found nothing wrong.

## Why a script, and not a service

A C#/.NET Windows Service was considered and rejected for v1. The scheduled
task provides restart-on-failure, start-at-boot, run-as-service-account and
logging for free, and the whole thing stays readable by the Windows admin who
has to trust it at 2 a.m. A compiled binary would have needed a build pipeline,
a signing story and a debugger before it could do anything the script could not.

The case for a service is real but narrow: sub-second latency, and an event log
channel instead of a text file. It is recorded as future work, not as something
the current deployment needs.

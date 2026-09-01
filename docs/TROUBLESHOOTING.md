# Troubleshooting

Every entry here is a failure that actually happened, either in production or
while building the test suite.

## Preflight fails with "SeSecurityPrivilege"

```
PREFLIGHT FAILED: the current account cannot read security descriptors on 'D:\Scans'
```

The account running the guardian lacks the privilege needed to read (and
therefore write) a security descriptor's audit portion.

- Running interactively? Start an **elevated** PowerShell. Being a member of
  Administrators is not enough; the privilege is only present in an elevated
  token.
- Running as a scheduled task? Set the task to **Run with highest privileges**,
  or run it as `SYSTEM`, which is the installer default.
- Running as a domain service account against a remote share? That account
  needs local rights on the file server, not just share permissions.

The check is deliberately at startup. Discovering this half-way through 3,000
folders would leave a tree in two different states.

## Every sweep "fixes" the same folders

The sweep reports `fixed` for the same folders forever and the log never goes
quiet. Three causes, in order of likelihood:

**1. The same identity is in two desired-ACE sets.** If an account is passed as
both `-ServiceAccount` and `-BrowseGroup`, .NET merges the two ACEs into one
when the descriptor is read back. The merged ACE matches neither desired entry,
so the folder is rewritten every time. Pick one role per identity.

**2. Something else is rewriting the ACL.** A Group Policy preference, a DFS
replication partner, a backup agent restoring permissions, or a second copy of
the guardian pointed at the same root. Check for a second scheduled task first;
that one is common.

**3. The rights you asked for are not the rights NTFS stores.** `Modify` is
stored as `Modify, Synchronize`. The guardian compares bitwise for exactly this
reason, but a custom `-UserRights` combination that NTFS normalises differently
can still churn. Stick to the values in the `ValidateSet`.

## Folders are skipped: "does not resolve to an account"

The folder name is not a `sAMAccountName` in the configured domain. Common
reasons, all legitimate:

- **The platform names folders differently.** Some configurations use the
  display name (`John Doe`) or the email prefix. Nothing will resolve. Fix it
  at the scan platform, not here.
- **The wrong `-Domain`.** In a multi-domain forest, `$env:USERDOMAIN` on the
  file server may not be the domain the users live in.
- **A genuinely shared folder.** A department drop box. This is the case the
  behaviour exists for: the guardian will not invent an owner for it.
- **A leaver.** The account is gone, the folder remains.

Skipped is safe: the folder can only have inherited the already-restrictive
root ACL. But if such a folder carries its own broad-group ACE, it is locked to
administrators and reported as `warned`, and somebody needs to look at it.

## "Access to the path ... is denied" writing the log

Almost always because the log or the JSON summary was pointed *inside* the
managed root. Once the guardian protects the root, only SYSTEM, Administrators
and the service account can write there, so an operator running the script by
hand loses their own telemetry at the exact moment they need it.

Preflight now warns about this. Put the log somewhere outside the root:
`C:\ProgramData\Guardian\` or the install directory's `Logs\` folder, which is
where it defaults.

## The sweep reports "0 folder(s), 0 error(s)" and everything looks fine

If you are on v1.0.0 or later, it cannot: an unreadable root is reported as an
error with `rootFailed: true`, `compliant: false` and a non-zero exit.

If you see a genuine zero on a tree you know has folders, the root really is
empty (check the path, check for a typo, check you are not looking at a DFS
link whose target moved). The one thing it no longer means is "the guardian
could not read the root and said nothing".

This was a real defect in the pre-release code. `Get-ChildItem -ErrorAction
SilentlyContinue` turned an access-denied into an empty collection, and the
sweep cheerfully reported perfect compliance over a tree where not one folder
was being enforced. There is now a regression test that fails if that behaviour
ever returns.

## New folders are not being locked in real time

Check, in this order:

1. **Is the task running?** `Get-ScheduledTask ScanFolderAclGuardian | Get-ScheduledTaskInfo`.
   `LastTaskResult` of `0` on a *resident* task means it exited, which is not
   what you want.
2. **Is the root a local path?** `FileSystemWatcher` over SMB is unreliable and
   silently so. Run the guardian on the server that owns the volume.
3. **Are events overflowing?** At very high folder-creation rates the kernel
   buffer overflows. The guardian raises it to 64 KB and converts an overflow
   into an immediate full sweep, so you get slower enforcement rather than none.
   The log line to look for mentions the watcher error.
4. **Is the settle delay too long for your test?** Default is 3 seconds. Create
   a folder and wait 5 before concluding anything.

Regardless of the cause, the 10-minute fallback sweep will catch the folder.
Real-time is an optimisation; the sweep is the guarantee.

## Task Scheduler: "The user account does not have permission to run this task"

`RunAsUser` needs **Log on as a batch job** (`SeBatchLogonRight`). The installer
checks for this and prints the fix rather than letting the scheduler fail with
its own less helpful message.

Grant it via Group Policy: *Computer Configuration > Windows Settings >
Security Settings > Local Policies > User Rights Assignment > Log on as a batch
job*. Or use `SYSTEM`, which needs no password and no rights assignment.

## Windows PowerShell 5.1: "The member Access is already present"

```
Get-Acl : The member 'Access' is already present.
```

This is a broken PowerShell type-data cache on the machine, not a fault in this
script. Duplicate `System.Security.AccessControl.ObjectSecurity` type entries
break `Get-Acl`, `Set-Acl` and `Get-Credential` for every script on the box.

Confirm it is environmental: `powershell.exe -NoProfile -Command "Get-Acl C:\"`.
If that fails too, the machine needs fixing. PowerShell 7 uses a separate type
system and is unaffected, which makes `pwsh` a usable workaround while you
investigate. The guardian supports both editions, and CI tests both.

## Getting more detail

```powershell
# Full trace of one folder's decision path
.\src\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -SweepOnly -DryRun -Verbose

# What the ACL actually is right now
(Get-Acl -LiteralPath 'D:\Scans\a.smith').Access |
    Format-Table IdentityReference, FileSystemRights, IsInherited, InheritanceFlags -AutoSize

# Is inheritance actually disabled?
(Get-Acl -LiteralPath 'D:\Scans\a.smith').AreAccessRulesProtected
```

If you open an issue, include the exit code, the JSON summary and the relevant
log lines **with the domain, host name, share path and user names redacted**.

# Troubleshooting

Start with the log. For the installed task it is
`C:\Program Files\ScanFolderAclGuardian\Logs\ScanFolderACL.log`.

## Exit code 4, or the task stops right after it starts

Nothing was changed, unless the log has an error that starts with `setting root
ACL`. In that case the subfolders have already been changed. The `ERROR` lines
in the log say what is wrong:

| Message | What to do |
| --- | --- |
| `Which folder should be protected?` | Pass `-RootPath`. It has no default. |
| `RootPath '...' does not exist` | Correct the path. |
| `RootPath '...' is a link` | Use the real path, which the message shows. |
| `... is a drive root` / `... inside the protected system path` | Use a folder of its own. `-Force` overrides this, at your own risk. |
| `Domain '...' does not resolve`, `Principal '...' does not resolve to a SID` | Check the name, `-Domain` and the server's trust with the domain. At startup the resident guardian keeps trying for about five minutes. |
| `None of N folder names is a user account` | Wrong `-Domain`, or the platform does not name folders after `sAMAccountName`. If they really are shared folders, list them with `-SharedFolder`. |
| `Of N known user accounts, ... stopped resolving and ... have a different SID, all at once` | Usually a wrong `-Domain` or a domain problem. If the people really left, move their folders out of the root. After a migration, see the [runbook](RUNBOOK.md#the-domain-is-migrated). |
| `State file '...' is damaged` | Restore it from a backup, or [delete it](RUNBOOK.md#the-state-file). |
| `cannot enumerate '...'`, `cannot change the permissions of '...'` | Run elevated, or as an account with Full Control of the root. |

## A warning about SeSecurityPrivilege, or "Not running elevated"

These are warnings, and the guardian goes on. Start PowerShell with *Run as
administrator*; being a member of Administrators is not enough. For a scheduled
task, use `SYSTEM` or tick *Run with highest privileges*.

Without elevation folder owners are not checked, and writes can fail on folders
that the account may not change.

## Every sweep fixes the same folders

Something else changes the permissions back. Look for a second copy of the
guardian on the same root first, then for a Group Policy, a replication partner,
or a backup or migration tool that writes permissions.

One account in two roles, for example as `-ServiceAccount` and as
`-BrowseGroup`, does not cause this. It gets one entry, with the higher rights.

## A user cannot open their own folder

- **The folder is new.** Access comes after about 3 seconds.
- **The log says it "is not given to" them.** It is
  [quarantined](RUNBOOK.md#quarantined-folders).
- **The folder opens, but a file in it does not.** The scan platform writes to a
  temp folder first and then moves the file, which keeps the permissions of the
  temp folder. Let the platform write straight into the user folder, or copy
  instead of move. For the files that are there already, see
  [step 4 of the runbook](RUNBOOK.md#step-4-reset-the-contents-once).
- **The guardian is not running.** See below.

## A department lost access to its shared folder

It was not listed. Add it with `-SharedFolder 'name=GROUP'` and
[install again](RUNBOOK.md#change-a-setting). Give the group as `DOMAIN\group`,
or as `BUILTIN\group` for a local one. It must be a group, not a user.

## Folders are skipped

`skipped` means that the folder name is not a user account and that only
administrators can open the folder. That is safe, and it is not logged. If it
should have been a user's folder, check the name and `-Domain`. The default is
the domain you are signed in to, which is this computer when you use a local
account. If the users are in another domain, pass it.

## A file in a locked folder can still be read by others

It has its own permissions, or it was moved in with them. The guardian checks
the user folders, not their contents. See
[step 4 of the runbook](RUNBOOK.md#step-4-reset-the-contents-once).

## New folders are not handled within seconds

1. **Is the task running?** `(Get-ScheduledTask ScanFolderAclGuardian).State`
   should say `Running`. After an install without `-StartNow` it is `Disabled`
   if it was disabled before or did not exist.
2. **Is the root on this server?** `FileSystemWatcher` is not reliable over the
   network. Run the guardian on the server that owns the volume.
3. **Does the log mention a watcher error or `cannot watch`?** Then folders are
   handled by the sweeps until the watcher is back. When errors keep coming,
   the next watcher starts after up to one sweep interval.

The sweep every 10 minutes catches the folder in any case.

## The task shows "Last Run Result" 0x800710E0

Normal. Every five minutes a trigger tries to start the guardian, and Windows
refuses because it is already running. Check `State` and the age of the JSON
summary instead.

## The monitor says UNKNOWN or "last sweep was ... ago"

- A dry run wrote to the same summary file. Give dry runs their own
  `-JsonSummaryPath`.
- The guardian is not running, or its preflight fails. A failed preflight writes
  no summary, so the old one just gets older. The log says why.

## The monitor stays on WARNING

A warning repeats on every sweep until somebody deals with it: a quarantined
folder, an unlisted folder that is open to somebody, a link, or a name that ends
in a space or a dot. The log names the folder.

## "Access to the path is denied" for the log file

The log or the summary is inside the scan root, where only administrators and
the service account can write. The preflight warns about this. Put them outside
the root.

## The installer stops

- **"The dry run failed"**: see [exit code 4](#exit-code-4-or-the-task-stops-right-after-it-starts).
  An existing task is left alone.
- **"InstallPath holds other files"** or **"is a link"**: the installer replaces
  the permissions of that folder, so it wants a real one of its own.

## The task does not start with a custom account

It needs the **Log on as a batch job** right. Grant it through Group Policy:
*Computer Configuration > Windows Settings > Security Settings > Local Policies
> User Rights Assignment*. Or use `SYSTEM`.

## Windows PowerShell 5.1: "The member Access is already present"

The PowerShell type data on the machine is broken. It is not a fault in this
script. Confirm it with `powershell.exe -NoProfile -Command "Get-Acl C:\Windows"`.
If that fails too, repair the machine. PowerShell 7 is not affected.

## Look at one folder

```powershell
$acl = Get-Acl -LiteralPath 'D:\Scans\a.smith'
$acl.Access | Format-Table IdentityReference, FileSystemRights, IsInherited, InheritanceFlags -AutoSize
$acl.AreAccessRulesProtected    # True: inheritance is off
$acl.Owner
```

If you open an issue, include the exit code, the JSON summary and the log lines,
**with the domain, host name, share path and user names redacted**.

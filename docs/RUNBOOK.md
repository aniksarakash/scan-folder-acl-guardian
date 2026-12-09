# Runbook

How to put Scan Folder ACL Guardian on a live share, run it, and take it off
again. Run every command in an **elevated** PowerShell on the server that owns
the volume, unless it says otherwise.

## Before you touch anything

1. **List the shared folders.** Any folder under the root that does not belong
   to one user goes into `-SharedFolder`, as `'name=GROUP'`. Use just `'name'`
   for a folder that only administrators and service accounts need, such as the
   scan platform's temp folder. A shared folder that you do not list can lose
   its users on the first enforcing run.
2. **Check the naming convention.** The guardian matches a folder name to the
   user account `DOMAIN\<foldername>`. If your scan platform names folders after
   display names or email addresses, stop and change that first. With five or
   more unlisted folders and not one user account among them, the guardian
   refuses to run and exits with `4`, even in a dry run.
3. **Deal with leavers.** Move the folders of people who have left out of the
   root. This matters most before the first run. If a leaver's username already
   belongs to somebody new, the guardian can only tell from entries on the
   folder itself. A folder that just inherited its access from the root carries
   no trace of the leaver, and **the new person gets it**.
4. **Check the share permissions.** Users need Change on the SMB share, not Full
   Control. See [Share permissions](#share-permissions).
5. **Take a permissions snapshot.** This is your rollback. It covers the root
   and its subfolders, not the files inside them. The file lists user names, and
   the rollback applies whatever it says, so only administrators may read or
   change it. The commands create a new folder and close it, because every
   signed-in user can write to a plain new folder under `C:\`. If `C:\rollback`
   exists already, use another name.

```powershell
$root = 'D:\Scans'
New-Item -ItemType Directory 'C:\rollback' -ErrorAction Stop | Out-Null
icacls 'C:\rollback' /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'

@(Get-Item -LiteralPath $root -Force) + @(Get-ChildItem -LiteralPath $root -Directory -Force) |
    Where-Object { -not $_.LinkType } |
    ForEach-Object {
        [PSCustomObject]@{
            Path = $_.FullName
            Sddl = (Get-Acl -LiteralPath $_.FullName).GetSecurityDescriptorSddlForm('Access')
        }
    } | Export-Csv 'C:\rollback\scans-acl-before.csv' -NoTypeInformation -Encoding UTF8
```

## Step 1: audit, change nothing

A dry run changes no permissions and no state file. It writes only its log and,
if you ask for one, the JSON summary.

```powershell
New-Item -ItemType Directory 'C:\Temp' -Force | Out-Null

.\src\ScanFolderAclGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SharedFolder 'Team-Inbox=Team Leads', 'tmp' `
    -SweepOnly -DryRun `
    -LogFile 'C:\Temp\guardian-audit.log' `
    -JsonSummaryPath 'C:\Temp\guardian-audit.json'
```

Read the log from start to end. The real run makes the same decisions, as long
as nothing changes in between.

| Line | Meaning |
| --- | --- |
| `would lock '...' to CONTOSO\... (Modify)` | The normal case. The number should be close to your number of users. |
| `would set shared folder '...'` | A folder you listed with `-SharedFolder`. |
| `... is open only through the root. Locking the root takes it away from: ...` | Not a user account. These people lose access. If they need it, list the folder. |
| `would lock '...' to administrators only: it is not a user account, yet its ACL grants a broad group` | The same, for a folder with its own entry for a group such as Everyone. |
| `... is not a user account and is open to: ... Left as it is.` | Not changed, but reported on every sweep until you list it or remove that access. |
| `would lock '...' to administrators only. '...' is not given to ...` | The folder looks like somebody else's. See [Quarantined folders](#quarantined-folders). |
| `would lock '...' to administrators only: ... its ACL has an object entry` | The same, for a kind of entry that Explorer and `Get-Acl` do not show properly. |
| `... ends in a space or a dot` | Windows cannot reach this folder through an ordinary path, so it is not protected. Rename or remove it through a path that starts with `\\?\`. |
| `... is a link to ...` | A junction or symbolic link. The folder behind it is not protected. Replace it with a real folder. |

Folders that are not accounts and that only administrators can open are counted
as `skipped` and get no line.

The exit code is `1` when changes are pending and `2` when there are warnings as
well. Both are normal here. With `4` the sweep did not happen; the last `ERROR`
lines say why. PowerShell itself also exits with `1` when it rejects a
parameter, but then there is no log.

## Step 2: try it on a pilot root

Do not make the whole tree your first write. Create empty folders with the same
names in a pilot root on the same volume:

```powershell
New-Item -ItemType Directory 'D:\Scans-pilot' | Out-Null
Get-ChildItem 'D:\Scans' -Directory | Select-Object -First 20 |
    ForEach-Object { New-Item -ItemType Directory (Join-Path 'D:\Scans-pilot' $_.Name) | Out-Null }

.\src\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans-pilot' -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' -BrowseGroup 'CONTOSO\Domain Users' -SweepOnly
```

Share the pilot root and check it from a **user's** computer, not yours:

```powershell
# Signed in as a.smith: your own folder opens
Get-ChildItem '\\FILE-SRV01\Scans-pilot\a.smith'

# and somebody else's does not
Get-ChildItem '\\FILE-SRV01\Scans-pilot\j.doe'
# Access to the path is denied.
```

## Step 3: install and enforce

```powershell
.\install\Install-ScanFolderGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SharedFolder 'Team-Inbox=Team Leads', 'tmp'
```

The installer first does a dry run of its own. If that fails, it installs
nothing. Then it copies the script to `C:\Program Files\ScanFolderAclGuardian`
and registers the task **disabled**, so nothing is enforced yet. Start it when
you are ready:

```powershell
Enable-ScheduledTask -TaskName 'ScanFolderAclGuardian'
Start-ScheduledTask  -TaskName 'ScanFolderAclGuardian'
```

With `-StartNow` the installer does this itself. The first sweep locks the user
folders one by one and the root last.

Check the result:

```powershell
(Get-ScheduledTask ScanFolderAclGuardian).State     # Running
Get-Content 'C:\Program Files\ScanFolderAclGuardian\Logs\ScanFolderACL.log' -Tail 20
Get-Content 'C:\Program Files\ScanFolderAclGuardian\Logs\last-sweep.json'
```

`State` is what counts. The task's *Last Run Result* is normally `0x800710E0`
(shown by PowerShell as `2147946720`): every five minutes a trigger tries to
start the guardian and is refused because it is already running. Do not alert on
it.

The first sweep reports `"compliant": false`, because it had to change things.
The next one, ten minutes later, should report `true`. If it keeps reporting
fixes, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md#every-sweep-fixes-the-same-folders).

### Which account runs the task

The default is `SYSTEM`. It needs no stored password and has every right it
needs on a local volume. If you pass another account with `-RunAsUser`:

- Make it an administrator, or list it with `-ServiceAccount` as well. Otherwise
  the first sweep takes away its access to the root. If it is not an
  administrator, folder owners are not checked (`"ownerChecked": false`).
- It needs the **Log on as a batch job** right. The installer checks and tells
  you how to grant it.
- A name ending in `$` is a Group Managed Service Account and needs no password.

The automated tests cover these accounts only with a simulated Task Scheduler,
so try yours on a test server first.

## Step 4: reset the contents once

The guardian sets the permissions of the user folders, **not of the files and
folders inside them**. Most contents inherit the new permissions by themselves.
Two kinds do not:

- items that had their own entry, for example for Everyone;
- items **moved** in from another folder on the same volume, which keep the
  permissions they had there.

Windows lets users skip the check on parent folders, so anybody who knows the
path can still open such a file. The guardian does not see it and reports
`compliant: true`.

Reset the contents of each user folder once after the first enforcing sweep, and
again from time to time if your scan platform moves files into place. The
state file lists the user folders. A folder that used to be a user's and is now
shared is still in it, so name your shared folders in the first line. A folder
quarantined because its username was reused is reset too, which does not open it
to anybody:

```powershell
$shared = 'Team-Inbox', 'tmp'     # the folder names in your -SharedFolder
$state = 'C:\Program Files\ScanFolderAclGuardian\State\ApprovedFolders.json'
$folders = (Get-Content -LiteralPath $state -Raw -Encoding UTF8 | ConvertFrom-Json).folders |
    Where-Object { $_.sid -and (Split-Path $_.path -Leaf) -notin $shared } | ForEach-Object { $_.path }

foreach ($folder in $folders) {
    try {
        $links = @(
            Get-Item -LiteralPath $folder -Force -ErrorAction Stop
            Get-ChildItem -LiteralPath $folder -Recurse -Force -Attributes Directory+ReparsePoint -ErrorAction Stop
        ) | Where-Object { $_.LinkType }
    }
    catch { Write-Warning "Skipped '$folder': $($_.Exception.Message)"; continue }
    if ($links) { Write-Warning "Skipped '$folder', there is a link in it: $(@($links)[0].FullName)"; continue }

    icacls "$folder\*" /reset /T /C /L /Q
}
```

- **Keep the `\*`.** Without it, `icacls` resets the user folder itself, and the
  owner is locked out until the next sweep.
- **Keep the link check.** `icacls /T` goes through junctions, even with `/L`. A
  user could put one in their own folder that points at another folder, and your
  elevated command would reset the permissions there. Nothing stops a user from
  adding one between the check and the reset, so do this while users are off the
  share.
- The snapshot does not cover the contents, so this step cannot be undone with
  it. Entries somebody added on purpose inside a user folder are removed too.

## Step 5: monitoring

[`examples/monitor-check.ps1`](../examples/monitor-check.ps1) is a
Nagios/Icinga-style probe. Give it the file the installed task writes:

```powershell
.\examples\monitor-check.ps1 -SummaryPath 'C:\Program Files\ScanFolderAclGuardian\Logs\last-sweep.json'
$LASTEXITCODE     # 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN
```

If you build your own check, alert on two things: `compliant` is not `true`, and
`timestampUtc` is older than 30 minutes. The second one is easy to forget, and
it is the only sign of a guardian that has stopped. A failed preflight writes no
summary at all, so only the age shows it.

`compliant` is `false` for the sweep that made a correction, and stays `false`
as long as a warning repeats. Two warnings do not repeat, because the same sweep
closes the folder: one about a broad group, and one about a folder that was open
only through the root. So read the log after the first sweep.

## Routine operations

### Someone leaves

1. Archive or delete what the retention rules say, and **move the folder out of
   the root**, before the username can be given to somebody else.
2. If you leave the folder, nobody but administrators can open it once the
   account is deleted, and it is counted as `skipped`. If a new person later
   gets the same username, the folder is quarantined instead of handed over.

Do this first when many people leave at once. When more than
half of the known accounts (at least five) stop resolving or get another SID
between two sweeps, the guardian assumes that the lookups are broken and changes
nothing.

### Someone gets a new username

The folder keeps its old name, so the guardian warns that it "is not a user
account and is open to" the new name. Rename the folder to the new username. If
the scan platform has already created one, move the files into it and delete the
old folder.

### The domain is migrated

After a migration the same usernames have new SIDs. The guardian cannot tell
that from reused usernames, so it stops with "have a different SID, all at once"
and changes nothing. The same happens when `-Domain` is wrong, so check that
first.

A folder counts only while it is still open to the old or the new account, to a
broad group such as Everyone or Domain Users, or through the root. If
inheritance is off and only some other group has an entry, the guardian does not
stop but locks the folders to administrators. Approving them, as below, opens
them again.

The stop can also mean that most known folders were quarantined and somebody
turned inheritance on again for them. Do not approve those. Lock each of them
again, and the next sweep goes on:

```powershell
icacls 'D:\Scans\j.doe' /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F'
```

If every username still belongs to the same person, approve the folders in **one
run**. When only some are approved, the rest may be locked by the next sweep. Do
not delete the state file instead: the folders carry the old SIDs, and without
records all of them are locked.

```powershell
Disable-ScheduledTask -TaskName 'ScanFolderAclGuardian'
Stop-ScheduledTask    -TaskName 'ScanFolderAclGuardian'

$app = 'C:\Program Files\ScanFolderAclGuardian'
# Folders that the recorded account can still open, so no quarantined ones
$names = (Get-Content -LiteralPath "$app\State\ApprovedFolders.json" -Raw -Encoding UTF8 | ConvertFrom-Json).folders |
    Where-Object { $_.sid -and -not $_.missing } |
    Where-Object { (Get-Acl -LiteralPath $_.path).GetSecurityDescriptorSddlForm('Access').Contains(";$($_.sid))") } |
    ForEach-Object { Split-Path $_.path -Leaf }
$names.Count     # should be close to your number of users

& "$app\ScanFolderAclGuardian.ps1" -RootPath 'D:\Scans' -Domain 'CONTOSO' -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' -SharedFolder 'Team-Inbox=Team Leads', 'tmp' -ApproveFolder $names
```

Use the new domain here. From then on only the new accounts can open the
folders. The approvals are saved before the first folder is changed, so if the
run is interrupted, the next sweep does the rest. One name that is not an
account in the new domain stops the whole run; leave it out and try again.

If the old SIDs are no longer on the folders, `$names` comes out too short or
empty. That happens when the migration tool has replaced them, when the files
were copied without their permissions, or when the guardian has already locked
the folders. Make the list by hand then, without the folders that were
quarantined before the migration.

The task is still disabled, so nothing is enforced until you start it again. If
`-Domain` has not changed:

```powershell
Enable-ScheduledTask -TaskName 'ScanFolderAclGuardian'
Start-ScheduledTask  -TaskName 'ScanFolderAclGuardian'
```

If it has changed, run the installer instead, with all the settings, the new
`-Domain` and **`-StartNow`**. Without `-StartNow` it leaves a disabled task
disabled.

### Quarantined folders

The log says `'D:\Scans\j.doe' is not given to CONTOSO\j.doe`, with a reason:

- the name belonged to a different account when the folder was approved;
- or there is no record yet, and the folder has an entry for another user or a
  deleted account, and none for the person who has the name now;
- or there is no record yet, and the folder was already locked to
  administrators.

It is locked to administrators and reported on every sweep until you decide.

1. Look at what is in the folder and whose it is.
2. Move out everything that does not belong to the person who has the name now.
   They get whatever is left.
3. Approve it:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File 'C:\Program Files\ScanFolderAclGuardian\ScanFolderAclGuardian.ps1' `
    -RootPath 'D:\Scans' -Domain 'CONTOSO' -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' -SharedFolder 'Team-Inbox=Team Leads|tmp' `
    -ApproveFolder 'j.doe'
```

Use the **same settings as the installed task** and the **installed copy** of
the script. A copy somewhere else has its own state file, which the task never
reads. The installer prints the exact command when it finishes. Several names go
into one string, separated by `|`. The running guardian picks the approval up by
itself.

Do not add entries to a quarantined folder by hand.

### The state file

`State\ApprovedFolders.json` in the install folder records which account each
folder was approved for. Include it in the server's backup.

If it is **lost**, the guardian starts again from the permissions on disk. A
quarantined folder then stays locked only if inheritance is off and nobody but
administrators and service accounts has an entry on it. That is how the guardian
leaves it. If somebody has since turned inheritance back on, or added an entry
for a group, for the built-in Administrator or for the person who has the name,
that person gets the folder, without a warning.

If it is **damaged**, nothing is changed and the sweep ends with `aborted`.
Restore it from a backup, or delete it to start again as above.

### Change a setting

Run the installer again with **all** the settings, not only the new one. It
replaces the task, and starts it if the old one was enabled. A disabled task
stays disabled unless you add `-StartNow`.

`-SweepIntervalSeconds`, `-MaxLogSizeMB`, `-LogRetentionCount`,
`-SettleDelaySeconds` and `-UserRights` are settings of the script, and the
installer does not have them. Add them to the arguments of the task in Task
Scheduler. Installing again removes them. If you make the sweep interval longer,
raise the age limit of your monitor as well.

### Share permissions

NTFS permissions are the guardian's job. The permissions of the SMB share are
yours:

- Give users **Change**, not Full Control. The owner of a file can always change
  its permissions. With Change on the share, Windows refuses that over the
  network.
- Turn on access-based enumeration, so that users see only the folders they can
  open.

```powershell
Get-SmbShareAccess -Name 'Scans'

# Example for a share that gives Everyone Full Control
Grant-SmbShareAccess  -Name 'Scans' -AccountName 'BUILTIN\Administrators' -AccessRight Full
Grant-SmbShareAccess  -Name 'Scans' -AccountName 'CONTOSO\Domain Users' -AccessRight Change
Grant-SmbShareAccess  -Name 'Scans' -AccountName 'CONTOSO\svc_scan_acl' -AccessRight Change
Revoke-SmbShareAccess -Name 'Scans' -AccountName 'Everyone'

Set-SmbShare -Name 'Scans' -FolderEnumerationMode AccessBased
```

## Rollback

**Stop enforcing** and keep the permissions as they are:

```powershell
Disable-ScheduledTask -TaskName 'ScanFolderAclGuardian'
Stop-ScheduledTask    -TaskName 'ScanFolderAclGuardian'
```

Disable first, or the five-minute trigger can start it again. To go on later,
use `Enable-ScheduledTask` and then `Start-ScheduledTask`, or run the installer
with all the settings and `-StartNow`.

**Remove the guardian.** This also changes **no permissions**. The folders stay
locked, and new folders can be opened only by administrators and the service
account:

```powershell
.\install\Uninstall-ScanFolderGuardian.ps1                 # the task
.\install\Uninstall-ScanFolderGuardian.ps1 -RemoveFiles    # and the script, logs and state file
```

> **Save the state file first** if you may install the guardian again. A
> reinstall without it hands quarantined folders to whoever has the name now,
> if inheritance was turned back on or the old permissions were restored in
> between. Copy `State\ApprovedFolders.json` to a place that only administrators
> can open, and put it back before you install. Or move the quarantined folders
> out of the root.

**Turn inheritance back on.** This asks first, or takes `-Force`:

```powershell
.\install\Uninstall-ScanFolderGuardian.ps1 -RestoreInheritance -RootPath 'D:\Scans'
```

The entries the guardian made stay, and whatever the parent folder grants is
added to them. It does not bring back entries that the guardian removed.

**Go back to the exact permissions from before.** Remove or disable the task
first, or the next sweep undoes this. Then replay the snapshot. The root comes
first in the file, so that the subfolders inherit the right entries again. It
works in Windows PowerShell 5.1 and PowerShell 7:

```powershell
Import-Csv 'C:\rollback\scans-acl-before.csv' -Encoding UTF8 | ForEach-Object {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorSddlForm($_.Sddl, 'Access')
    $folder = Get-Item -LiteralPath $_.Path -Force
    if ($PSVersionTable.PSVersion.Major -gt 5) { [System.IO.FileSystemAclExtensions]::SetAccessControl($folder, $acl) }
    else { $folder.SetAccessControl($acl) }
}
```

Only the access entries are restored, not the owners. Folders created after the
snapshot are not in it and stay as they are.

Think before you run either of the last two. They bring back the state in which
users could read each other's scans.

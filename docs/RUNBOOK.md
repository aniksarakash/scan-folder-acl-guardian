# Runbook

Operational procedures for Scan Folder ACL Guardian. Written for the person who
has to do this on a Tuesday afternoon on a live share.

## Before you touch anything

1. **Know what the share is used for.** If any folder under the root is a
   deliberate shared drop box, write its name down now. The guardian will flag
   it as a warning rather than lock it, but you want to recognise the warning
   when it appears rather than investigate it.
2. **Confirm the naming convention.** The guardian matches a folder name to
   `DOMAIN\<foldername>`. If your scan platform creates folders named by
   display name or email prefix rather than `sAMAccountName`, stop: nothing
   will resolve and every folder will be skipped.
3. **Take a permissions snapshot.** This is your rollback.

```powershell
Get-ChildItem 'D:\Scans' -Directory |
    ForEach-Object {
        [PSCustomObject]@{
            Path = $_.FullName
            Sddl = (Get-Acl -LiteralPath $_.FullName).Sddl
        }
    } | Export-Csv 'C:\rollback\scans-acl-before.csv' -NoTypeInformation
```

## Step 1: audit, change nothing

Always the first run. It writes nothing at all.

```powershell
.\src\ScanFolderAclGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SweepOnly -DryRun `
    -LogFile 'C:\Temp\guardian-audit.log' `
    -JsonSummaryPath 'C:\Temp\guardian-audit.json'
```

Read `guardian-audit.log` end to end. You are looking for three things:

- **`would lock ... (Modify)`** lines: the normal case. Count them and sanity
  check the count against your headcount.
- **`does not resolve to an account`** lines: folders whose name is not a user.
  Every one of these needs a decision before you go live.
- **Anything else.** Errors during a dry run mean the account you are running
  as cannot read the tree, and enforcement will not go better.

Exit code `1` here means "changes are pending", which is expected on a first
audit. Exit `4` means preflight failed and you should fix that first.

## Step 2: pilot on a subset

Do not enforce 3,000 folders as your first write. Copy a representative sample
into a scratch root on the same volume, and run the guardian against that:

```powershell
New-Item -ItemType Directory 'D:\Scans-pilot' | Out-Null
Get-ChildItem 'D:\Scans' -Directory | Select-Object -First 40 |
    ForEach-Object { New-Item -ItemType Directory (Join-Path 'D:\Scans-pilot' $_.Name) | Out-Null }

.\src\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans-pilot' -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' -BrowseGroup 'CONTOSO\Domain Users' -SweepOnly
```

Then verify from a **user's** machine, not yours:

```powershell
# As a normal user: your own folder should open
Get-ChildItem '\FILE-SRV01\Scans-pilot\a.smith'

# And someone else's should not
Get-ChildItem '\FILE-SRV01\Scans-pilot\j.doe'
# Access to the path is denied.  <- this is the whole project working
```

This staged pilot is exactly how the production deployment was validated: 40
folders first, checked by hand from a standard user account, then the full
tree.

## Step 3: enforce for real

```powershell
.\src\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' -BrowseGroup 'CONTOSO\Domain Users' -SweepOnly
```

Expect exit `1` (changes applied) on the first run and exit `0` on the second.
If the second run still reports fixes, something is fighting you: see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#every-sweep-fixes-the-same-folders).

## Step 4: install as a resident task

```powershell
# Elevated
.\install\Install-ScanFolderGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -StartNow
```

The installer defaults to running the task as `SYSTEM`, which needs no stored
password and holds every privilege required on a local volume. Use a domain
service account only when the scan folder lives on a remote share; that account
then needs **Log on as a batch job**, and the installer checks for it and tells
you how to grant it.

Verify:

```powershell
Get-ScheduledTask ScanFolderAclGuardian | Get-ScheduledTaskInfo
Get-Content 'C:\Program Files\ScanFolderAclGuardian\Logs\ScanFolderACL.log' -Tail 20
```

## Step 5: wire up monitoring

Point the task at a JSON summary and alert on two conditions.

```powershell
$s = Get-Content 'C:\ProgramData\Guardian\summary.json' -Raw | ConvertFrom-Json

# 1. The guardian is unhappy
if (-not $s.compliant) { Send-Alert "Scan ACL guardian: not compliant" }

# 2. The guardian has stopped running (no sweep in 30 minutes)
$age = (Get-Date) - [datetime]$s.timestamp
if ($age.TotalMinutes -gt 30) { Send-Alert "Scan ACL guardian: stale summary" }
```

Configure both. `compliant:false` catches a guardian that is running and losing;
file age catches one that is not running at all. The second is the one people
forget, and it is the one that matters at 3 a.m.

## Routine operations

**Add a service account** (a second scan platform, a backup agent):
re-run the installer with both accounts in `-ServiceAccount`. It re-registers
the task in place.

**Change the sweep interval:** `-SweepIntervalSeconds`. Below about 60 seconds
on a large tree you are just burning I/O; the watcher already covers the
real-time case.

**Rotate logs:** automatic at `-MaxLogSizeMB` (10 MB default), keeping
`-LogRetentionCount` (5) files.

**Read what happened last night:** the log records events only. A quiet log is
a compliant tree, not a broken guardian; confirm with the JSON summary's
timestamp.

## Rollback

```powershell
# Stop enforcing
Stop-ScheduledTask  ScanFolderAclGuardian
Disable-ScheduledTask ScanFolderAclGuardian

# Remove the task and hand the folders back to inheritance
.\install\Uninstall-ScanFolderGuardian.ps1 -RestoreInheritance -RootPath 'D:\Scans'

# Remove the installed files too
.\install\Uninstall-ScanFolderGuardian.ps1 -RemoveFiles
```

`-RestoreInheritance` re-enables inheritance and converts the explicit ACEs into
inherited ones rather than dropping them, so no folder is left with an empty
DACL part-way through. It restores *inheritance*, not the original ACLs. If you
need the exact previous state, replay the SDDL snapshot from step 0:

```powershell
Import-Csv 'C:\rollback\scans-acl-before.csv' | ForEach-Object {
    $acl = Get-Acl -LiteralPath $_.Path
    $acl.SetSecurityDescriptorSddlForm($_.Sddl)
    [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]::new($_.Path), $acl)
}
```

Think hard before you run that. The state you are restoring is the state where
everybody could read everybody's payslips.

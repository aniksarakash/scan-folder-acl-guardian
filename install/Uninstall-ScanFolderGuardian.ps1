#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes the Scan Folder ACL Guardian scheduled task and, optionally, its files.

.DESCRIPTION
    Stops and unregisters the scheduled task, then optionally deletes the install
    directory.

    It does NOT revert the NTFS permissions the guardian applied. That is
    deliberate: those permissions are the security fix, and silently re-exposing
    every user's scanned documents on uninstall would be the worst possible
    default. If you genuinely want the old inheritance back, -RestoreInheritance
    will re-enable it on the root and each subfolder, and it asks for
    confirmation first because it undoes the protection.

.PARAMETER TaskName
    Scheduled task to remove.

.PARAMETER InstallPath
    Install directory to delete when -RemoveFiles is given.

.PARAMETER RemoveFiles
    Delete the install directory, including its logs.

.PARAMETER RestoreInheritance
    Re-enable ACL inheritance on RootPath and its subfolders, undoing the
    isolation. Requires -RootPath.

.PARAMETER RootPath
    Scan root, required only with -RestoreInheritance.

.EXAMPLE
    .\Uninstall-ScanFolderGuardian.ps1

    Stops and removes the task; leaves permissions and logs in place.

.EXAMPLE
    .\Uninstall-ScanFolderGuardian.ps1 -RemoveFiles

.NOTES
    Author : Anik Sarker Akash
    License: MIT
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()][string]$TaskName = 'ScanFolderAclGuardian',
    [Parameter()][string]$InstallPath = 'C:\Program Files\ScanFolderAclGuardian',
    [Parameter()][switch]$RemoveFiles,
    [Parameter()][switch]$RestoreInheritance,
    [Parameter()][string]$RootPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Information -MessageData "  $Message" -InformationAction Continue
}

Write-Information -MessageData "`nScan Folder ACL Guardian - uninstaller`n" -InformationAction Continue

# DirectoryInfo.SetAccessControl() is a .NET Framework instance method that was
# not carried into .NET Core, so it exists under Windows PowerShell 5.1 and not
# under PowerShell 7, where the same operation is a static on
# System.IO.FileSystemAclExtensions. Probed once rather than per folder.
$UseAclExtensions = -not [System.IO.DirectoryInfo].GetMethod(
    'SetAccessControl', [type[]]@([System.Security.AccessControl.DirectorySecurity]))

function Set-DirectoryAcl {
    <#
    .SYNOPSIS
        Writes a DirectorySecurity to a directory on both PowerShell editions.
    .DESCRIPTION
        Deliberately not Set-Acl. Set-Acl asks the filesystem provider to write
        the whole security descriptor, which includes the SACL, and writing a
        SACL requires SeSecurityPrivilege. Every folder this script touches has
        a protected DACL - the guardian put it there - so Set-Acl fails with
        PrivilegeNotHeldException on any host where Administrators have had
        "Manage auditing and security log" removed by policy. The .NET call
        writes only the sections the object marks as modified: the DACL alone.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl
    )
    if (-not $PSCmdlet.ShouldProcess($Path, 'Write NTFS ACL')) { return }
    $info = [System.IO.DirectoryInfo]::new($Path)
    if ($UseAclExtensions) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $Acl) }
    else { $info.SetAccessControl($Acl) }
}

# ----- 1. the scheduled task -----
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($task) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Stop and unregister scheduled task')) {
        if ($task.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $TaskName
            Write-Step "Stopped task '$TaskName'."
        }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Step "Unregistered task '$TaskName'."
    }
}
else {
    Write-Step "No scheduled task named '$TaskName' found; nothing to unregister."
}

# ----- 2. the files -----
if ($RemoveFiles) {
    if (Test-Path -LiteralPath $InstallPath) {
        if ($PSCmdlet.ShouldProcess($InstallPath, 'Delete install directory and logs')) {
            Remove-Item -LiteralPath $InstallPath -Recurse -Force
            Write-Step "Deleted $InstallPath (including logs)."
        }
    }
    else {
        Write-Step "Install directory '$InstallPath' not found."
    }
}
else {
    Write-Step "Files left in place at $InstallPath. Pass -RemoveFiles to delete them."
}

# ----- 3. optionally undo the protection -----
if ($RestoreInheritance) {
    if (-not $RootPath) {
        throw '-RestoreInheritance requires -RootPath so it knows which tree to re-open.'
    }
    if (-not (Test-Path -LiteralPath $RootPath)) {
        throw "RootPath '$RootPath' does not exist."
    }

    $folders = @(Get-ChildItem -LiteralPath $RootPath -Directory -ErrorAction SilentlyContinue)
    Write-Warning @"
This will re-enable inheritance on '$RootPath' and its $($folders.Count) subfolder(s).

Every per-user scan folder will go back to inheriting from the parent, which is
the exposure this tool was built to close. Users' scanned documents may become
readable by other users again.
"@

    if ($PSCmdlet.ShouldProcess($RootPath, 'Re-enable ACL inheritance on the root and every subfolder')) {
        foreach ($path in @($RootPath) + $folders.FullName) {
            try {
                $acl = Get-Acl -LiteralPath $path
                # ($false, $true): stop protecting the DACL and convert the
                # explicit ACEs to inherited ones rather than dropping them, so
                # no path is left with an empty DACL mid-operation.
                $acl.SetAccessRuleProtection($false, $true)
                Set-DirectoryAcl -Path $path -Acl $acl
                Write-Step "Inheritance restored: $path"
            }
            catch {
                Write-Warning "Could not restore inheritance on '$path': $($_.Exception.Message)"
            }
        }
    }
}

Write-Information -MessageData "`nDone.`n" -InformationAction Continue

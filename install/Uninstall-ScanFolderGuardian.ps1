#Requires -Version 5.1

<#
.SYNOPSIS
    Removes the Scan Folder ACL Guardian scheduled task and, optionally, its files.

.DESCRIPTION
    Run it from an elevated PowerShell. Stops and unregisters the scheduled
    task, then optionally deletes the install directory.

    It does NOT revert the NTFS permissions the guardian applied. That is
    deliberate: those permissions are the security fix, and silently re-exposing
    every user's scanned documents on uninstall would be the worst possible
    default. -RestoreInheritance turns inheritance back on for the root and each
    subfolder. Because that undoes the protection, it asks first, unless you
    pass -Force.

.PARAMETER TaskName
    Scheduled task to remove.

.PARAMETER InstallPath
    Install directory to delete when -RemoveFiles is given.

.PARAMETER RemoveFiles
    Delete the install directory, including its logs and the state file that
    records which account each folder was approved for.

.PARAMETER RestoreInheritance
    Re-enable ACL inheritance on RootPath and its subfolders, undoing the
    isolation. Requires -RootPath. The guardian's own entries stay; what the
    parent folder grants is added to them. This does not bring back entries the
    guardian removed: for that, restore your permission snapshot.

.PARAMETER RootPath
    Scan root, required only with -RestoreInheritance.

.PARAMETER Force
    Do not ask before -RestoreInheritance. For automation.

.PARAMETER DotSourceOnly
    Load the functions without executing. Used by the test suite.

.EXAMPLE
    .\Uninstall-ScanFolderGuardian.ps1

    Stops and removes the task; leaves permissions and logs in place.

.EXAMPLE
    .\Uninstall-ScanFolderGuardian.ps1 -RemoveFiles

.EXAMPLE
    .\Uninstall-ScanFolderGuardian.ps1 -RestoreInheritance -RootPath 'D:\Scans'

    Removes the task, asks, and then turns inheritance back on.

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
    [Parameter()][string]$RootPath,
    [Parameter()][switch]$Force,
    [Parameter()][switch]$DotSourceOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# The ScheduledTasks cmdlets are functions of a module. Started from a prompt,
# this script sets the preference above in its own scope, which they do not see.
# Every call that must succeed therefore needs its own -ErrorAction Stop.

function Write-Step {
    param([string]$Message)
    Write-Information -MessageData "  $Message" -InformationAction Continue
}

function Test-Elevated {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

function Uninstall-GuardianTask {
    <#
    .SYNOPSIS
        Stops the task and removes it.
    .DESCRIPTION
        Removing a task does not end its running copy, so that has to stop
        first. The task is disabled before that, because its five-minute
        trigger could start a new copy in between.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$TaskName,
        [Parameter()][int]$TimeoutSeconds = 30
    )

    $task = @{ TaskName = $TaskName; TaskPath = '\'; ErrorAction = 'Stop' }
    if (-not (Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue)) {
        Write-Step "No scheduled task named '$TaskName' found; nothing to unregister."
        return
    }
    if (-not $PSCmdlet.ShouldProcess($TaskName, 'Stop and unregister scheduled task')) { return }

    Disable-ScheduledTask @task | Out-Null
    Stop-ScheduledTask @task
    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    while ((Get-ScheduledTask @task).State -eq 'Running') {
        if ($waited.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw "Task '$TaskName' did not stop within $TimeoutSeconds seconds. It is disabled, but not removed." }
        Start-Sleep -Milliseconds 500
    }
    Unregister-ScheduledTask @task -Confirm:$false
    Write-Step "Stopped and unregistered task '$TaskName'."
}

function Confirm-Restore {
    <#
    .SYNOPSIS
        Asks, whatever $ConfirmPreference says, unless -Force is given. Throws
        when nobody can answer.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][switch]$Force
    )

    return $Force -or $PSCmdlet.ShouldContinue("Re-enable inheritance on '$Path' and every folder in it?", 'Undo the protection')
}

function Restore-Inheritance {
    <#
    .SYNOPSIS
        Turns inheritance back on for the scan root and its subfolders.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][switch]$Force
    )

    # A link has its own ACL, and the guardian never wrote to one.
    $folders = @(Get-ChildItem -LiteralPath $Path -Directory -Force | Where-Object { -not $_.LinkType } | ForEach-Object { $_.FullName })
    Write-Warning @"
This will re-enable inheritance on '$Path' and its $($folders.Count) subfolder(s).

Every per-user scan folder will go back to inheriting from the parent, which is
the exposure this tool was built to close. Users' scanned documents may become
readable by other users again.
"@

    if (-not $PSCmdlet.ShouldProcess($Path, 'Re-enable ACL inheritance on the root and every subfolder')) { return }
    if (-not (Confirm-Restore -Path $Path -Force:$Force)) {
        Write-Step 'Permissions left as they are.'
        return
    }

    foreach ($folder in @($Path) + $folders) {
        try {
            $acl = Get-Acl -LiteralPath $folder
            # The entries on the folder stay, and the parent's are added to
            # them. The second argument only means something when protection
            # is being turned on.
            $acl.SetAccessRuleProtection($false, $false)
            Set-DirectoryAcl -Path $folder -Acl $acl
            Write-Step "Inheritance restored: $folder"
        }
        catch {
            Write-Warning "Could not restore inheritance on '$folder': $($_.Exception.Message)"
        }
    }
}

function Invoke-Uninstall {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    if (-not (Test-Elevated)) { throw 'Run this uninstaller from an elevated PowerShell (Run as administrator).' }
    Write-Information -MessageData "`nScan Folder ACL Guardian - uninstaller`n" -InformationAction Continue

    # Checked before anything is removed.
    if ($RestoreInheritance) {
        if (-not $RootPath) { throw '-RestoreInheritance requires -RootPath so it knows which tree to re-open.' }
        if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) { throw "RootPath '$RootPath' does not exist." }
    }

    Uninstall-GuardianTask -TaskName $TaskName

    if (-not $RemoveFiles) {
        Write-Step "Files left in place at $InstallPath. Pass -RemoveFiles to delete them."
    }
    elseif (-not (Test-Path -LiteralPath $InstallPath)) {
        Write-Step "Install directory '$InstallPath' not found."
    }
    elseif ($PSCmdlet.ShouldProcess($InstallPath, 'Delete install directory, logs and state file')) {
        Remove-Item -LiteralPath $InstallPath -Recurse -Force
        Write-Step "Deleted $InstallPath (including its logs and state file)."
    }

    if ($RestoreInheritance) {
        Restore-Inheritance -Path ($PSCmdlet.GetUnresolvedProviderPathFromPSPath($RootPath)) -Force:$Force
    }
    Write-Information -MessageData "`nDone.`n" -InformationAction Continue
}

# Dot-source guard: the tests load the functions without removing anything.
if (-not $DotSourceOnly -and $MyInvocation.InvocationName -ne '.') { Invoke-Uninstall }

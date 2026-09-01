#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs Scan Folder ACL Guardian as a resident scheduled task.

.DESCRIPTION
    Copies the guardian script to an install directory, registers a scheduled
    task that starts it at boot and restarts it if it ever stops, then runs a
    one-off dry-run sweep so you can see what it would do before it does it.

    The task is registered with 'Run whether user is logged on or not', which
    requires the account to hold the 'Log on as a batch job' right. The script
    checks for that and tells you how to grant it rather than failing later
    with an opaque scheduler error.

    Nothing is enforced by this installer itself: it stages, validates and
    schedules. Pass -StartNow to begin enforcement immediately.

.PARAMETER RootPath
    The common scan folder to protect.

.PARAMETER Domain
    NetBIOS domain. Defaults to this computer's domain.

.PARAMETER ServiceAccount
    Account(s) needing FullControl everywhere, typically the scan platform's
    service account.

.PARAMETER BrowseGroup
    Optional group granted list-only rights on the root.

.PARAMETER RunAsUser
    Account the scheduled task runs as. Must be able to change permissions on
    RootPath. Defaults to SYSTEM, which needs no stored password.

.PARAMETER RunAsPassword
    Password for RunAsUser. Omit for SYSTEM or for a Group Managed Service
    Account. Prompted for securely if RunAsUser is set and this is not.

.PARAMETER InstallPath
    Where the script and logs are placed.

.PARAMETER TaskName
    Scheduled task name.

.PARAMETER StartNow
    Start the task as soon as it is registered.

.PARAMETER SkipDryRun
    Skip the post-install dry-run preview.

.EXAMPLE
    .\Install-ScanFolderGuardian.ps1 -RootPath 'D:\Scans' -ServiceAccount 'svc_scan_acl' -BrowseGroup 'Domain Users' -StartNow

.NOTES
    Author : Anik Sarker Akash
    License: MIT
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$RootPath,
    [Parameter()][string]$Domain = $env:USERDOMAIN,
    [Parameter()][string[]]$ServiceAccount = @(),
    [Parameter()][string]$BrowseGroup = '',
    [Parameter()][string]$RunAsUser = 'NT AUTHORITY\SYSTEM',
    [Parameter()][securestring]$RunAsPassword,
    [Parameter()][string]$InstallPath = 'C:\Program Files\ScanFolderAclGuardian',
    [Parameter()][string]$TaskName = 'ScanFolderAclGuardian',
    [Parameter()][switch]$StartNow,
    [Parameter()][switch]$SkipDryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message, [ValidateSet('OK', 'INFO', 'WARN', 'FAIL')][string]$Status = 'INFO')
    $prefix = switch ($Status) {
        'OK' { '  [ok]  ' }
        'WARN' { '  [warn]' }
        'FAIL' { '  [FAIL]' }
        default { '  [..]  ' }
    }
    Write-Information -MessageData "$prefix $Message" -InformationAction Continue
}

$WELL_KNOWN_NO_PASSWORD = @(
    'NT AUTHORITY\SYSTEM', 'SYSTEM',
    'NT AUTHORITY\LOCAL SERVICE', 'LOCAL SERVICE',
    'NT AUTHORITY\NETWORK SERVICE', 'NETWORK SERVICE'
)

function Test-BatchLogonRight {
    <#
    .SYNOPSIS
        True when the account holds 'Log on as a batch job' (SeBatchLogonRight).
    .DESCRIPTION
        A task set to 'run whether logged on or not' silently refuses to start
        without this right, and the scheduler's error text does not say so.
        Checking here converts a confusing runtime failure into a clear
        install-time instruction.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Account)

    if ($Account -in $WELL_KNOWN_NO_PASSWORD) { return $true }

    $tmp = Join-Path $env:TEMP "sfag-secpol-$([guid]::NewGuid().ToString('N')).inf"
    try {
        $null = & secedit.exe /export /areas USER_RIGHTS /cfg $tmp 2>&1
        if (-not (Test-Path -LiteralPath $tmp)) { return $false }

        $line = Select-String -Path $tmp -Pattern '^SeBatchLogonRight\s*=' -ErrorAction SilentlyContinue
        if (-not $line) { return $false }

        $sid = try {
            ([System.Security.Principal.NTAccount]$Account).Translate(
                [System.Security.Principal.SecurityIdentifier]).Value
        }
        catch { $null }

        $granted = ($line.Line -split '=', 2)[1] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') }
        foreach ($g in $granted) {
            if ($sid -and $g -eq $sid) { return $true }
            if ($g -eq $Account -or $g -eq ($Account -split '\\')[-1]) { return $true }
        }
        return $false
    }
    catch {
        # An inconclusive probe must not block the install.
        Write-Step "Could not verify 'Log on as a batch job' for $Account ($($_.Exception.Message)). Continuing." 'WARN'
        return $true
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
Write-Information -MessageData "`nScan Folder ACL Guardian - installer`n" -InformationAction Continue

# ----- 1. locate the source script -----
$sourceScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1'
if (-not (Test-Path -LiteralPath $sourceScript)) {
    throw "Cannot find the guardian script at '$sourceScript'. Run this installer from the repository's install\ directory."
}
Write-Step "Source script found: $sourceScript" 'OK'

# ----- 2. validate the target -----
if (-not (Test-Path -LiteralPath $RootPath)) {
    throw "RootPath '$RootPath' does not exist. Create the scan folder first, or correct the path."
}
Write-Step "Scan root exists: $RootPath" 'OK'

foreach ($svc in $ServiceAccount) {
    if ([string]::IsNullOrWhiteSpace($svc)) { continue }
    $qualified = if ($svc -match '[\\@]') { $svc } else { "$Domain\$svc" }
    try {
        $null = ([System.Security.Principal.NTAccount]$qualified).Translate(
            [System.Security.Principal.SecurityIdentifier])
        Write-Step "Service account resolves: $qualified" 'OK'
    }
    catch {
        throw "Service account '$qualified' does not resolve to a SID. Check the name and the domain."
    }
}

# ----- 3. stage the files -----
$logDir = Join-Path $InstallPath 'Logs'
if ($PSCmdlet.ShouldProcess($InstallPath, 'Create install directory and copy script')) {
    New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    Copy-Item -LiteralPath $sourceScript -Destination $InstallPath -Force
    Write-Step "Staged to $InstallPath" 'OK'
}
$installedScript = Join-Path $InstallPath 'ScanFolderAclGuardian.ps1'
$logFile = Join-Path $logDir 'ScanFolderACL.log'
$jsonFile = Join-Path $logDir 'last-sweep.json'

# ----- 4. build the argument list -----
$scriptArgs = @(
    '-NoProfile'
    '-ExecutionPolicy', 'Bypass'
    '-NonInteractive'
    '-File', "`"$installedScript`""
    '-RootPath', "`"$RootPath`""
    '-Domain', "`"$Domain`""
    '-LogFile', "`"$logFile`""
    '-JsonSummaryPath', "`"$jsonFile`""
)
foreach ($svc in $ServiceAccount) {
    if (-not [string]::IsNullOrWhiteSpace($svc)) { $scriptArgs += @('-ServiceAccount', "`"$svc`"") }
}
if ($BrowseGroup) { $scriptArgs += @('-BrowseGroup', "`"$BrowseGroup`"") }
$argString = $scriptArgs -join ' '

# ----- 5. dry-run preview -----
if (-not $SkipDryRun) {
    Write-Information -MessageData "`n  Dry-run preview (nothing will be changed):`n" -InformationAction Continue
    $dryArgs = @($argString, '-SweepOnly', '-DryRun') -join ' '
    $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $dryArgs -Wait -NoNewWindow -PassThru
    if ($proc.ExitCode -eq 4) {
        throw "Dry run failed preflight (exit 4). Fix the problems reported above before installing. Nothing was changed."
    }
    Write-Information -MessageData '' -InformationAction Continue
}

# ----- 6. permissions for the task account -----
if ($RunAsUser -notin $WELL_KNOWN_NO_PASSWORD) {
    if (-not (Test-BatchLogonRight -Account $RunAsUser)) {
        Write-Step "$RunAsUser lacks 'Log on as a batch job'. The task will register but never start." 'WARN'
        Write-Step "Grant it: secpol.msc > Local Policies > User Rights Assignment > Log on as a batch job" 'INFO'
        Write-Step "or via Group Policy for a domain account." 'INFO'
    }
    else {
        Write-Step "$RunAsUser holds 'Log on as a batch job'" 'OK'
    }
    if (-not $RunAsPassword) {
        $RunAsPassword = Read-Host -AsSecureString "  Password for $RunAsUser"
    }
}

# ----- 7. register the scheduled task -----
if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task')) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Write-Step "Task '$TaskName' already exists; replacing it." 'WARN'
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argString
    $trigger = New-ScheduledTaskTrigger -AtStartup

    # ExecutionTimeLimit 0 = never kill it: this is a resident watcher, not a
    # batch job. RestartInterval + RestartCount make the scheduler the
    # supervisor, so a crash self-heals without anyone noticing.
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -DontStopOnIdleEnd `
        -StartWhenAvailable `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -RestartCount 999 `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0)

    $registerArgs = @{
        TaskName    = $TaskName
        Action      = $action
        Trigger     = $trigger
        Settings    = $settings
        Description = 'Keeps each per-user scan subfolder private to its owner. https://github.com/aniksarakash/scan-folder-acl-guardian'
        RunLevel    = 'Highest'
        User        = $RunAsUser
    }
    if ($RunAsUser -in $WELL_KNOWN_NO_PASSWORD) {
        $registerArgs['LogonType'] = 'ServiceAccount'
    }
    else {
        $registerArgs['LogonType'] = 'Password'
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($RunAsPassword))
        $registerArgs['Password'] = $plain
    }

    try {
        Register-ScheduledTask @registerArgs | Out-Null
        Write-Step "Scheduled task '$TaskName' registered (runs at boot as $RunAsUser)" 'OK'
    }
    finally {
        # Do not leave the plaintext password in memory a moment longer than
        # the API call needs it.
        if (Get-Variable -Name plain -Scope Local -ErrorAction SilentlyContinue) {
            Remove-Variable -Name plain -Force -ErrorAction SilentlyContinue
        }
        [System.GC]::Collect()
    }

    if ($StartNow) {
        Start-ScheduledTask -TaskName $TaskName
        Write-Step "Task started. Enforcement is live." 'OK'
    }
}

Write-Information -MessageData @"

Installed.

  Script    $installedScript
  Log       $logFile
  JSON      $jsonFile
  Task      $TaskName

Next:
  Get-ScheduledTask -TaskName '$TaskName'
  Get-Content '$logFile' -Tail 20 -Wait
  Get-Content '$jsonFile' | ConvertFrom-Json

Also recommended: enable Access-Based Enumeration on the SMB share so users
stop seeing folders they cannot open.

  Set-SmbShare -Name '<share>' -FolderEnumerationMode AccessBased

"@ -InformationAction Continue

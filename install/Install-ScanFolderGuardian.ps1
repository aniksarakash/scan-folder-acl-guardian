#Requires -Version 5.1

<#
.SYNOPSIS
    Installs Scan Folder ACL Guardian as a resident scheduled task.

.DESCRIPTION
    Run it from an elevated PowerShell. In this order it:

      1. runs the guardian once as a dry run, so you see what it would do. If
         that fails, nothing is installed and an existing task is left alone.
      2. stops a task that is already there.
      3. creates the install folder, where only administrators can write, and
         copies the script into it.
      4. registers the scheduled task, over the old one if there is one. If
         step 3 or 4 fails, the old one is put back.

    The task starts one minute after boot. A second trigger fires every five
    minutes and starts the guardian only when it is not running.

    The first install leaves the task disabled, so that nothing is enforced
    before you say so. Pass -StartNow to start at once. Installing again over
    an enabled task starts the new version. A disabled task stays disabled
    unless you pass -StartNow.

    An account with a password needs the 'Log on as a batch job' right. The
    script checks for that and tells you how to grant it.

.PARAMETER RootPath
    The shared scan folder to protect. There is no default: without it nothing
    is installed.

.PARAMETER Domain
    Domain the folder names belong to. Defaults to the domain you are signed in
    to, which is this computer when you use a local account.

.PARAMETER ServiceAccount
    Account(s) needing FullControl everywhere, typically the scan platform's
    service account.

.PARAMETER BrowseGroup
    Optional group granted list-only rights on the root.

.PARAMETER SharedFolder
    Folders in the root that do not belong to one user, as 'name=GROUP' or just
    'name'. See the help of ScanFolderAclGuardian.ps1.

.PARAMETER RunAsUser
    Account the scheduled task runs as. Must be able to change permissions on
    RootPath, also after the first sweep, so make it an administrator or list
    it with -ServiceAccount as well. Defaults to SYSTEM, which needs no stored
    password. A name ending in $ is a Group Managed Service Account, which
    needs none either.

.PARAMETER RunAsPassword
    Password for RunAsUser. Prompted for when it is needed and not given.

.PARAMETER InstallPath
    Where the script, its logs and its state file are placed. An existing
    folder may hold nothing else. Choose one below folders that only
    administrators can change: whoever can rename a parent folder can swap the
    script that the task runs.

.PARAMETER TaskName
    Scheduled task name.

.PARAMETER StartNow
    Start enforcing as soon as the task is registered.

.PARAMETER SkipDryRun
    Skip the dry run.

.PARAMETER DotSourceOnly
    Load the functions without executing. Used by the test suite.

.EXAMPLE
    .\Install-ScanFolderGuardian.ps1 -RootPath 'D:\Scans' -ServiceAccount 'svc_scan_acl' -BrowseGroup 'Domain Users' -StartNow

.EXAMPLE
    .\Install-ScanFolderGuardian.ps1 -RootPath 'D:\Scans' -ServiceAccount 'svc_scan_acl' -SharedFolder 'Finance-Inbox=Finance Team', 'tmp'

.NOTES
    Author : Anik Sarker Akash
    License: MIT
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()][string]$RootPath,
    [Parameter()][string]$Domain = $env:USERDOMAIN,
    [Parameter()][string[]]$ServiceAccount = @(),
    [Parameter()][string]$BrowseGroup = '',
    [Parameter()][string[]]$SharedFolder = @(),
    [Parameter()][string]$RunAsUser = 'NT AUTHORITY\SYSTEM',
    [Parameter()][securestring]$RunAsPassword,
    [Parameter()][string]$InstallPath = 'C:\Program Files\ScanFolderAclGuardian',
    [Parameter()][string]$TaskName = 'ScanFolderAclGuardian',
    [Parameter()][switch]$StartNow,
    [Parameter()][switch]$SkipDryRun,
    [Parameter()][switch]$DotSourceOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# The ScheduledTasks cmdlets are functions of a module. Started from a prompt,
# this script sets the preference above in its own scope, which they do not see.
# Every call that must succeed therefore needs its own -ErrorAction Stop.

$SCRIPT_NAME = 'ScanFolderAclGuardian.ps1'
$POWERSHELL = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

# Accounts that exist on every machine and have no password.
$BUILT_IN_ACCOUNTS = @{
    'NT AUTHORITY\SYSTEM'          = 'S-1-5-18'
    'SYSTEM'                       = 'S-1-5-18'
    'NT AUTHORITY\LOCAL SERVICE'   = 'S-1-5-19'
    'LOCAL SERVICE'                = 'S-1-5-19'
    'NT AUTHORITY\NETWORK SERVICE' = 'S-1-5-20'
    'NETWORK SERVICE'              = 'S-1-5-20'
}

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

# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------
function Test-Elevated {
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AccountSid {
    <#
    .SYNOPSIS
        The SID of an account, given by name or as a SID. Throws when the name
        does not resolve.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Principal.SecurityIdentifier])]
    param([Parameter(Mandatory)][string]$Account)

    if ($BUILT_IN_ACCOUNTS.ContainsKey($Account)) { return [System.Security.Principal.SecurityIdentifier]$BUILT_IN_ACCOUNTS[$Account] }
    if ($Account -like 'S-1-*') { return [System.Security.Principal.SecurityIdentifier]$Account }
    $name = $Account -replace '^\.\\', "$env:COMPUTERNAME\"
    try {
        return ([System.Security.Principal.NTAccount]$name).Translate([System.Security.Principal.SecurityIdentifier])
    }
    catch {
        throw "Account '$Account' does not resolve to a SID. Check the name and the domain."
    }
}

function Get-LogonKind {
    <#
    .SYNOPSIS
        How the task logs on: 'ServiceAccount' for SYSTEM and the like,
        'Managed' for a Group Managed Service Account, or 'Password'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Account)

    if ($BUILT_IN_ACCOUNTS.ContainsKey($Account)) { return 'ServiceAccount' }
    if ($Account.EndsWith('$')) { return 'Managed' }
    return 'Password'
}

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

    $tmp = Join-Path $env:TEMP "sfag-secpol-$([guid]::NewGuid().ToString('N')).inf"
    try {
        $null = & secedit.exe /export /areas USER_RIGHTS /cfg $tmp 2>&1
        if (-not (Test-Path -LiteralPath $tmp)) { return $false }

        $line = Select-String -Path $tmp -Pattern '^SeBatchLogonRight\s*=' -ErrorAction SilentlyContinue
        if (-not $line) { return $false }

        $sid = try { (Get-AccountSid -Account $Account).Value } catch { $null }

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
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false
    }
}

# ---------------------------------------------------------------------------
# Running the guardian
# ---------------------------------------------------------------------------
function ConvertTo-QuotedArgument {
    <#
    .SYNOPSIS
        Quotes a value for a Windows command line.
    .DESCRIPTION
        A backslash is an ordinary character, except in front of a quote. In
        "D:\Scans\" the last one escapes the closing quote, and the rest of the
        line becomes part of the path. Backslashes there have to be doubled.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    return '"' + ($Value -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

function Get-GuardianArgument {
    <#
    .SYNOPSIS
        The powershell.exe command line that runs the guardian. Settings
        without a value are left out.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Setting
    )

    $parts = @('-NoProfile -ExecutionPolicy Bypass -NonInteractive -File', (ConvertTo-QuotedArgument $ScriptPath))
    foreach ($name in $Setting.Keys) {
        if ($Setting[$name]) { $parts += "-$name", (ConvertTo-QuotedArgument $Setting[$name]) }
    }
    return $parts -join ' '
}

function Invoke-WindowsPowerShell {
    <#
    .SYNOPSIS
        Runs powershell.exe in this console and returns its exit code.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][string]$Argument)

    $start = New-Object System.Diagnostics.ProcessStartInfo $POWERSHELL, $Argument
    $start.UseShellExecute = $false
    # Started from PowerShell 7, powershell.exe would load the modules of 7.
    $start.EnvironmentVariables.Remove('PSModulePath')
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $process.WaitForExit()
        return $process.ExitCode
    }
    finally { $process.Dispose() }
}

function Assert-GuardianDryRun {
    <#
    .SYNOPSIS
        Runs the guardian as a dry run. Throws unless it really did a sweep.
    .DESCRIPTION
        Exit codes 0 to 2 are results: compliant, would change, has warnings.
        But PowerShell also exits with 1 when it rejects a parameter, before
        the guardian has run at all. Only a sweep writes the JSON summary, so
        that has to be there too. The log and the summary go to a temporary
        folder, because a monitor may be reading the real ones.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Setting
    )

    $temp = Join-Path ([System.IO.Path]::GetTempPath()) "sfag-check-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temp -WhatIf:$false -Confirm:$false | Out-Null
    try {
        $preview = [ordered]@{}
        foreach ($name in $Setting.Keys) { $preview[$name] = $Setting[$name] }
        $preview['LogFile'] = Join-Path $temp 'check.log'
        $preview['JsonSummaryPath'] = Join-Path $temp 'check.json'

        $code = Invoke-WindowsPowerShell -Argument "$(Get-GuardianArgument -ScriptPath $ScriptPath -Setting $preview) -SweepOnly -DryRun"
        if ($code -notin 0, 1, 2 -or -not (Test-Path -LiteralPath $preview['JsonSummaryPath'])) {
            throw "The dry run failed (exit code $code). Fix the problems reported above and run this again. Nothing was installed or changed."
        }
    }
    finally {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false
    }
}

# ---------------------------------------------------------------------------
# The install folder
# ---------------------------------------------------------------------------
function Assert-InstallFolder {
    <#
    .SYNOPSIS
        Throws unless a folder can be used for the guardian alone.
    .DESCRIPTION
        Its permissions are about to be replaced, with everything in it. On
        C:\Tools or a drive root that would break other programs, and through a
        link it would happen somewhere else.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $folder = Get-Item -LiteralPath $Path -Force
    if (-not $folder.PSIsContainer) { throw "InstallPath '$Path' is a file." }
    if ($folder.LinkType) { throw "InstallPath '$Path' is a link. Use a real folder." }

    $children = @(Get-ChildItem -LiteralPath $Path -Force)
    $foreign = @($children | Where-Object { $_.Name -notin $SCRIPT_NAME, 'Logs', 'State' })
    if ($foreign) { throw "InstallPath '$Path' holds other files ('$($foreign[0].Name)'). Use a folder of its own." }

    # One level at a time, so that a link is never followed.
    while ($children) {
        $link = $children | Where-Object { $_.LinkType } | Select-Object -First 1
        if ($link) { throw "'$($link.FullName)' is a link. Remove it first." }
        $children = @($children | Where-Object { $_.PSIsContainer } | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Force })
    }
}

function Invoke-AclTool {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Argument)

    $null = & "$env:SystemRoot\System32\icacls.exe" @Argument
    if ($LASTEXITCODE -ne 0) { throw "icacls $($Argument -join ' ') failed with exit code $LASTEXITCODE." }
}

function Grant-TaskAccount {
    <#
    .SYNOPSIS
        Lets a task account other than SYSTEM write its log and state file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$Sid
    )

    if ($Sid.Value -eq 'S-1-5-18') { return }
    foreach ($name in 'Logs', 'State') { Invoke-AclTool (Join-Path $Path $name), '/grant', "*$($Sid.Value):(OI)(CI)M", '/L', '/Q' }
}

function Protect-InstallFolder {
    <#
    .SYNOPSIS
        Creates the install folder and lets only administrators write to it.
    .DESCRIPTION
        The task runs the script in it, normally as SYSTEM. A new folder
        directly under C:\ can be changed by every signed-in user, who could
        then run anything as SYSTEM. Whoever owns a file can change its
        permissions, so the owners are replaced as well.

        Works from the top down and not with icacls /T, which goes through a
        junction. A folder is closed before anybody looks into it, so nobody
        can still put a junction there.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$RunAsSid
    )

    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    Invoke-AclTool $Path, '/setowner', '*S-1-5-32-544', '/L', '/Q'

    # In one write, so the folder is never open in between.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($entry in @('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    [System.Security.Principal.SecurityIdentifier]$entry[0], $entry[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    $info = [System.IO.DirectoryInfo]$Path
    if ($PSVersionTable.PSVersion.Major -gt 5) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $acl) }
    else { $info.SetAccessControl($acl) }
    if ((Get-Item -LiteralPath $Path -Force).LinkType) { throw "InstallPath '$Path' is a link. Use a real folder." }

    New-Item -ItemType Directory -Path (Join-Path $Path 'Logs'), (Join-Path $Path 'State') -Force | Out-Null

    $level = @(Get-ChildItem -LiteralPath $Path -Force)
    while ($level) {
        $level = @(
            foreach ($item in $level) {
                Invoke-AclTool $item.FullName, '/setowner', '*S-1-5-32-544', '/L', '/Q'
                Invoke-AclTool $item.FullName, '/reset', '/L', '/Q'
                # Read again: until now its owner could turn it into a link.
                $closed = Get-Item -LiteralPath $item.FullName -Force
                if ($closed.LinkType) { throw "'$($closed.FullName)' is a link. Remove it first." }
                if ($closed.PSIsContainer) { Get-ChildItem -LiteralPath $closed.FullName -Force }
            }
        )
    }
    Grant-TaskAccount -Path $Path -Sid $RunAsSid
}

# ---------------------------------------------------------------------------
# The scheduled task
# ---------------------------------------------------------------------------
function Get-TaskDefinition {
    <#
    .SYNOPSIS
        The parameters for Register-ScheduledTask.
    .DESCRIPTION
        Register-ScheduledTask has no -LogonType; that belongs to a principal.
        A password cannot be given together with a principal, so an account
        that has one is passed as -User and -Password instead.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$TaskName,
        [Parameter(Mandatory)][string]$Argument,
        [Parameter(Mandatory)][string]$RunAsUser,
        [Parameter()][AllowNull()][securestring]$RunAsPassword,
        [Parameter()][switch]$Disabled
    )

    # After a reboot, give the network a minute.
    $boot = New-ScheduledTaskTrigger -AtStartup
    $boot.Delay = 'PT1M'
    # "Restart on failure" covers a task that could not be started. A guardian
    # that started and then crashed or exited is not restarted by it. This
    # trigger does that: every five minutes, for ever, and IgnoreNew makes it
    # do nothing while the guardian is running. No -RepetitionDuration means no
    # end.
    $repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5)

    # ExecutionTimeLimit 0 = never kill it: this is a resident watcher, not a
    # batch job.
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -DontStopOnIdleEnd `
        -StartWhenAvailable `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -RestartCount 999 `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -Disable:$Disabled

    $definition = @{
        TaskName    = $TaskName
        TaskPath    = '\'
        Action      = New-ScheduledTaskAction -Execute $POWERSHELL -Argument $Argument
        Trigger     = @($boot, $repeat)
        Settings    = $settings
        Description = 'Keeps each per-user scan subfolder private to its owner. https://github.com/aniksarakash/scan-folder-acl-guardian'
    }
    $kind = Get-LogonKind -Account $RunAsUser
    if ($kind -eq 'Password') {
        $definition['User'] = $RunAsUser
        $definition['Password'] = (New-Object System.Net.NetworkCredential '', $RunAsPassword).Password
        $definition['RunLevel'] = 'Highest'
    }
    else {
        # 'Password' without one is how a managed service account logs on:
        # Windows fetches its password from the domain.
        $logon = if ($kind -eq 'Managed') { 'Password' } else { 'ServiceAccount' }
        $definition['Principal'] = New-ScheduledTaskPrincipal -UserId $RunAsUser -LogonType $logon -RunLevel Highest
    }
    return $definition
}

function Wait-TaskStopped {
    <#
    .SYNOPSIS
        Waits until a stopped task has really ended. Two guardians with
        different settings would keep undoing each other's work.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TaskName,
        [Parameter()][int]$TimeoutSeconds = 30
    )

    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    while ((Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop).State -eq 'Running') {
        if ($waited.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw "Task '$TaskName' did not stop within $TimeoutSeconds seconds." }
        Start-Sleep -Milliseconds 500
    }
}

function Install-GuardianTask {
    <#
    .SYNOPSIS
        Prepares the install folder, copies the script and registers the task,
        replacing an older one.
    .DESCRIPTION
        The old task is disabled first, because its five-minute trigger could
        start it again in between, and it would go on with the old settings. It
        is never deleted. When anything fails, the old script, the access of
        the old task's account and the old task are put back.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SourceScript,
        [Parameter(Mandatory)][string]$InstalledScript,
        [Parameter(Mandatory)][hashtable]$Definition,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$RunAsSid,
        [Parameter()][AllowNull()][object]$Existing
    )

    $task = @{ TaskName = $Definition['TaskName']; TaskPath = '\'; ErrorAction = 'Stop' }
    $folder = Split-Path -Path $InstalledScript -Parent
    # An account that no longer resolves could not run the old task either.
    $oldSid = if ($Existing) { try { Get-AccountSid -Account $Existing.Principal.UserId } catch { $null } }
    [byte[]]$oldScript = if (Test-Path -LiteralPath $InstalledScript) { [System.IO.File]::ReadAllBytes($InstalledScript) }
    $copying = $false
    try {
        if ($Existing) {
            Disable-ScheduledTask @task | Out-Null
            Stop-ScheduledTask @task
            Wait-TaskStopped -TaskName $task['TaskName']
        }
        Protect-InstallFolder -Path $folder -RunAsSid $RunAsSid
        Write-Step "Only administrators can write to $folder" 'OK'
        $copying = $true
        Copy-Item -LiteralPath $SourceScript -Destination $InstalledScript -Force
        Register-ScheduledTask @Definition -Force -ErrorAction Stop | Out-Null
    }
    catch {
        $problem = $_
        try {
            # Enabled first: if a later step fails, its trigger still starts it.
            $wasEnabled = $Existing -and $Existing.State -ne 'Disabled'
            if ($wasEnabled) { Enable-ScheduledTask @task | Out-Null }
            if ($copying -and $oldScript) { [System.IO.File]::WriteAllBytes($InstalledScript, $oldScript) }
            if ($wasEnabled -and $Existing.State -eq 'Running') { Start-ScheduledTask @task }
            if ($oldSid -and (Test-Path -LiteralPath (Join-Path $folder 'State'))) { Grant-TaskAccount -Path $folder -Sid $oldSid }
            if ($wasEnabled) { Write-Step 'The new task could not be installed. The old one is back.' 'WARN' }
        }
        catch {
            Write-Step "The old task could not be put back: $($_.Exception.Message)" 'FAIL'
        }
        throw $problem
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
function Invoke-Install {
    [CmdletBinding(SupportsShouldProcess)]
    param()

    if (-not (Test-Elevated)) { throw 'Run this installer from an elevated PowerShell (Run as administrator).' }
    Write-Information -MessageData "`nScan Folder ACL Guardian - installer`n" -InformationAction Continue

    # ----- 1. check everything, change nothing -----
    $sourceScript = Join-Path (Split-Path $PSScriptRoot -Parent) "src\$SCRIPT_NAME"
    if (-not (Test-Path -LiteralPath $sourceScript)) {
        throw "Cannot find the guardian script at '$sourceScript'. Run this installer from the repository's install\ directory."
    }
    if ([string]::IsNullOrWhiteSpace($RootPath)) { throw 'Which folder should be protected? Pass -RootPath.' }
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        throw "RootPath '$RootPath' does not exist. Create the scan folder first, or correct the path."
    }
    Write-Step "Scan root exists: $RootPath" 'OK'

    # The task starts in another directory, so relative paths must not survive.
    $root = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($RootPath)
    if ($root -ne [System.IO.Path]::GetPathRoot($root)) { $root = $root.TrimEnd('\') }
    $target = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($InstallPath).TrimEnd('\')
    Assert-InstallFolder -Path $target

    $services = @($ServiceAccount -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $serviceSids = @(
        foreach ($svc in $services) {
            $qualified = if ($svc -match '[\\@]') { $svc } else { "$Domain\$svc" }
            Get-AccountSid -Account $qualified
            Write-Step "Service account resolves: $qualified" 'OK'
        }
    )
    $runAsSid = Get-AccountSid -Account $RunAsUser
    $kind = Get-LogonKind -Account $RunAsUser
    if ($runAsSid.Value -ne 'S-1-5-18' -and $runAsSid -notin $serviceSids) {
        Write-Step "$RunAsUser is not listed with -ServiceAccount. Unless it is an administrator, the first sweep takes away its access to the scan root." 'WARN'
    }

    $installedScript = Join-Path $target $SCRIPT_NAME
    # powershell -File cannot pass a list, so each list is one string.
    $setting = [ordered]@{
        RootPath        = $root
        Domain          = $Domain
        ServiceAccount  = $services -join ','
        BrowseGroup     = $BrowseGroup
        SharedFolder    = $SharedFolder -join '|'
        StateFile       = Join-Path $target 'State\ApprovedFolders.json'
        LogFile         = Join-Path $target 'Logs\ScanFolderACL.log'
        JsonSummaryPath = Join-Path $target 'Logs\last-sweep.json'
    }
    if (-not $SkipDryRun) {
        Write-Information -MessageData "`n  Dry run (nothing will be changed):`n" -InformationAction Continue
        Assert-GuardianDryRun -ScriptPath $sourceScript -Setting $setting
        Write-Information -MessageData '' -InformationAction Continue
    }

    if ($kind -ne 'ServiceAccount') {
        if (Test-BatchLogonRight -Account $RunAsUser) {
            Write-Step "$RunAsUser holds 'Log on as a batch job'" 'OK'
        }
        else {
            Write-Step "$RunAsUser lacks 'Log on as a batch job'. The task will register but never start." 'WARN'
            Write-Step "Grant it: secpol.msc > Local Policies > User Rights Assignment > Log on as a batch job" 'INFO'
            Write-Step "or via Group Policy for a domain account." 'INFO'
        }
    }

    # ----- 2. install -----
    if (-not $PSCmdlet.ShouldProcess($target, "Install the guardian and register scheduled task '$TaskName'")) { return }

    $password = $RunAsPassword
    if ($kind -eq 'Password' -and -not $password) { $password = Read-Host -AsSecureString "  Password for $RunAsUser" }

    $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
    if ($existing) { Write-Step "Task '$TaskName' already exists; replacing it." 'WARN' }
    # With its five-minute trigger, an enabled task starts by itself.
    $start = $StartNow -or ($existing -and $existing.State -ne 'Disabled')
    $argument = Get-GuardianArgument -ScriptPath $installedScript -Setting $setting
    $definition = Get-TaskDefinition -TaskName $TaskName -Argument $argument -RunAsUser $RunAsUser -RunAsPassword $password -Disabled:(-not $start)

    Install-GuardianTask -SourceScript $sourceScript -InstalledScript $installedScript -Definition $definition -RunAsSid $runAsSid -Existing $existing
    Write-Step "Scheduled task '$TaskName' registered (runs as $RunAsUser)" 'OK'

    if ($start) {
        Start-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
        Write-Step 'Task started. The log shows its first sweep.' 'OK'
    }
    else {
        Write-Step 'The task is disabled, so nothing is enforced yet. To begin:' 'WARN'
        Write-Step "Enable-ScheduledTask -TaskName '$TaskName'; Start-ScheduledTask -TaskName '$TaskName'" 'INFO'
    }

    Write-Information -MessageData @"

Installed.

  Script    $installedScript
  Log       $($setting['LogFile'])
  JSON      $($setting['JsonSummaryPath'])
  State     $($setting['StateFile'])
  Task      $TaskName

Next:
  Get-ScheduledTask -TaskName '$TaskName'
  Get-Content '$($setting['LogFile'])' -Tail 20 -Wait
  Get-Content '$($setting['JsonSummaryPath'])' | ConvertFrom-Json

To hand a quarantined folder to the person who has its name now (elevated):
  powershell.exe $argument -ApproveFolder "NAME"

Also recommended: enable Access-Based Enumeration on the SMB share so users
stop seeing folders they cannot open.

  Set-SmbShare -Name '<share>' -FolderEnumerationMode AccessBased

"@ -InformationAction Continue
}

# Dot-source guard, as in the guardian itself: the tests load the functions
# without installing anything.
if (-not $DotSourceOnly -and $MyInvocation.InvocationName -ne '.') { Invoke-Install }

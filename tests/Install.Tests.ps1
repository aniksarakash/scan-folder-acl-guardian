#Requires -Version 5.1
<#
    Pester 5 tests for the installer. Only its functions are loaded. Every
    cmdlet of the ScheduledTasks module is mocked, and the install folder is a
    throwaway temp folder.

    A mock keeps the parameters of the real cmdlet, so a call with a parameter
    that does not exist fails here too.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'The main function reads the parameters of its script, which the tests set as variables.')]
param()

BeforeDiscovery {
    $script:installScripts = 'Install-ScanFolderGuardian.ps1', 'Uninstall-ScanFolderGuardian.ps1'
}

BeforeAll {
    $script:repo = Split-Path $PSScriptRoot -Parent
    . (Join-Path $script:repo 'install\Install-ScanFolderGuardian.ps1') -DotSourceOnly
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function Get-TaskPart {
        <# An object in memory that Register-ScheduledTask accepts for one of its parameters. #>
        param([string]$For, [hashtable]$With = @{ Id = 'x' })
        $type = (Get-Command Register-ScheduledTask).Parameters[$For].Attributes |
            Where-Object { $_ -is [System.Management.Automation.PSTypeNameAttribute] }
        New-CimInstance -ClientOnly -Namespace 'root/test' -ClassName ($type.PSTypeName -split '#')[1] -Property $With
    }
}

Describe '<_>' -ForEach $script:installScripts {
    It 'does nothing when it is loaded, except define functions and constants' {
        $file = Join-Path $script:repo "install\$_"
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $other = @($ast.EndBlock.Statements | Where-Object {
                $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $_ -isnot [System.Management.Automation.Language.AssignmentStatementAst]
            } | ForEach-Object { $_.Extent.Text })
        $other.Count | Should -Be 2
        $other[0] | Should -Be 'Set-StrictMode -Version Latest'
        $other[1] | Should -Match '^if \(-not \$DotSourceOnly -and \$MyInvocation\.InvocationName -ne ''\.''\) \{ Invoke-(Uni|I)nstall \}$'
    }
}

Describe 'The command line' {
    BeforeAll {
        $script:work = New-TestRoot
        $script:echo = Join-Path $script:work 'echo args.ps1'
        Set-Content -LiteralPath $script:echo -Value @'
param($RootPath, $Domain, $ServiceAccount, $BrowseGroup, $SharedFolder, $LogFile)
$PSBoundParameters | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'args.json') -Encoding UTF8
exit 7
'@
    }
    AfterAll { Remove-TestRoot $script:work }

    It 'reaches the script exactly as it was meant, through the real powershell.exe' {
        $setting = [ordered]@{
            RootPath       = 'D:\Shared Scans\'
            Domain         = 'CONTOSO'
            ServiceAccount = 'CONTOSO\svc$,svc two'
            BrowseGroup    = ''
            SharedFolder   = 'Finance Inbox=Finance Team|tmp|a=b='
            LogFile        = 'D:\'
        }
        Invoke-WindowsPowerShell -Argument (Get-GuardianArgument -ScriptPath $script:echo -Setting $setting) | Should -Be 7

        $got = Get-Content -LiteralPath (Join-Path $script:work 'args.json') -Raw | ConvertFrom-Json
        foreach ($name in $setting.Keys) {
            if ($setting[$name]) { $got.$name | Should -BeExactly $setting[$name] }
        }
        $got.PSObject.Properties.Name | Should -Not -Contain 'BrowseGroup'
    }

    It 'quotes <value> as <quoted>' -ForEach @(
        @{ value = 'D:\a b'; quoted = '"D:\a b"' }
        @{ value = 'D:\a\\'; quoted = '"D:\a\\\\"' }
        @{ value = 'a\"b'; quoted = '"a\\\"b"' }
    ) {
        ConvertTo-QuotedArgument $value | Should -BeExactly $quoted
    }
}

Describe 'The dry run before an install' {
    BeforeAll { $script:guardian = Join-Path $script:repo 'src\ScanFolderAclGuardian.ps1' }
    BeforeEach {
        $script:root = New-TestRoot
        $f = New-TestFolder $script:MyLeaf
        $script:before = (Get-Acl -LiteralPath $f).Sddl
        # The temp folder is in C:\Users, which the guardian refuses without
        # -Force. The installer never passes that, so it is added here.
        $script:realArgument = ${function:Get-GuardianArgument}
        Mock Get-GuardianArgument { "$(& $script:realArgument -ScriptPath $ScriptPath -Setting $Setting) -Force" }
        $script:setting = [ordered]@{
            RootPath        = "$($script:root)\"
            Domain          = $script:MyDomain
            ServiceAccount  = 'NT AUTHORITY\LOCAL SERVICE,NT AUTHORITY\NETWORK SERVICE'
            StateFile       = "$($script:root)-state\s.json"
            LogFile         = "$($script:root)-state\live.log"
            JsonSummaryPath = "$($script:root)-state\live.json"
        }
    }
    AfterEach {
        (Get-Acl -LiteralPath (Join-Path $script:root $script:MyLeaf)).Sddl | Should -Be $script:before
        Test-Path -LiteralPath "$($script:root)-state" | Should -BeFalse
        Remove-TestRoot $script:root
    }

    It 'accepts a sweep that would change something, and leaves the live files alone' {
        { Assert-GuardianDryRun -ScriptPath $script:guardian -Setting $script:setting } | Should -Not -Throw
    }

    It 'is not fooled by a rejected parameter, which exits with 1 as well' {
        # What the installer used to pass for two service accounts.
        Mock Get-GuardianArgument { "$(& $script:realArgument -ScriptPath $ScriptPath -Setting $Setting) -Force -ServiceAccount ""again""" }
        { Assert-GuardianDryRun -ScriptPath $script:guardian -Setting $script:setting } | Should -Throw '*exit code 1*'
    }

    It 'fails when the guardian does' {
        $script:setting['Domain'] = 'NOSUCHDOMAIN'
        { Assert-GuardianDryRun -ScriptPath $script:guardian -Setting $script:setting } | Should -Throw '*exit code 4*'
    }

    It 'fails with exit code <_>, even with a summary' -ForEach 3, 4, -1 {
        $script:code = $_
        Mock Invoke-WindowsPowerShell {
            if ($Argument -notmatch '-JsonSummaryPath "([^"]+)"') { throw 'No summary path.' }
            Set-Content -LiteralPath $Matches[1] -Value '{}'
            $script:code
        }
        { Assert-GuardianDryRun -ScriptPath $script:guardian -Setting $script:setting } | Should -Throw "*exit code $_*"
    }
}

Describe 'The install folder' {
    BeforeEach { $script:work = New-TestRoot }
    AfterEach { Remove-TestRoot $script:work }

    It 'may be new, empty or an earlier install' {
        { Assert-InstallFolder -Path (Join-Path $script:work 'new') } | Should -Not -Throw
        { Assert-InstallFolder -Path $script:work } | Should -Not -Throw
        New-Item -ItemType Directory -Path "$($script:work)\Logs", "$($script:work)\State" | Out-Null
        Set-Content -LiteralPath "$($script:work)\Logs\a.log", "$($script:work)\ScanFolderAclGuardian.ps1" -Value 'x'
        { Assert-InstallFolder -Path $script:work } | Should -Not -Throw
    }

    It 'may not hold anything else, so not a drive or Program Files either' {
        New-Item -ItemType Directory -Path "$($script:work)\OtherTool" | Out-Null
        { Assert-InstallFolder -Path $script:work } | Should -Throw '*OtherTool*'
        foreach ($path in "$env:SystemDrive\", $env:ProgramFiles) {
            { Assert-InstallFolder -Path $path } | Should -Throw '*a folder of its own*'
        }
    }

    It 'may not be a link or hold one' {
        $target = New-TestRoot
        $link = Join-Path $script:work 'Logs'
        New-Item -ItemType Junction -Path $link -Target $target | Out-Null
        { Assert-InstallFolder -Path $link } | Should -Throw '*is a link*'
        { Assert-InstallFolder -Path $script:work } | Should -Throw '*is a link*'
        Remove-TestRoot $target
    }

    It 'can be written by administrators only, and Logs and State by <label>' -ForEach @(
        @{ label = 'nobody else under SYSTEM'; sid = 'S-1-5-18'; extra = @() }
        @{ label = 'the task account too'; sid = 'S-1-5-19'; extra = @('S-1-5-19') }
    ) {
        # An earlier install, in a folder that everybody could change.
        $folder = Join-Path $script:work 'app'
        $writable = "$folder\Logs", "$folder\State"
        New-Item -ItemType Directory -Path (@($folder) + $writable) | Out-Null
        foreach ($path in @($folder) + $writable) { Set-TestAcl -Path $path -Allow $script:MySid, $script:Everyone }
        # Giving a folder away takes an elevated process. The CI job that
        # installs the task makes the real call.
        $script:owned = @()
        Mock Invoke-AclTool { $script:owned += $Argument[0] } -ParameterFilter { $Argument -contains '/setowner' }
        # 5.1 asks for write access to create a folder that is already there.
        Mock New-Item {}

        try {
            Protect-InstallFolder -Path $folder -RunAsSid $sid

            $script:owned | Should -Be (@($folder) + $writable)
            $acl = Get-Acl -LiteralPath $folder
            $acl.AreAccessRulesProtected | Should -BeTrue
            $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
            @($rules | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" } | Sort-Object) -join '; ' |
                Should -Be 'S-1-5-18=FullControl; S-1-5-32-544=FullControl; S-1-5-32-545=ReadAndExecute, Synchronize'
            foreach ($path in $writable) { Get-AllowSid $path | Should -Be (Join-Sid (@('S-1-5-32-545') + $extra)) }
        }
        finally {
            foreach ($path in @($folder) + $writable) { Set-TestAcl -Path $path -Allow $script:MySid }
        }
    }
}

Describe 'A link in the install folder that appears after the check' {
    It 'is not followed' {
        $script:work = New-TestRoot
        $target = New-TestRoot
        $behind = Join-Path $target 'inner'
        New-Item -ItemType Directory -Path $behind | Out-Null
        Set-TestAcl -Path $behind -Allow $script:MySid, 'S-1-5-19'
        $before = (Get-Acl -LiteralPath $behind).Sddl
        $folder = Join-Path $script:work 'app'
        New-Item -ItemType Directory -Path "$folder\Logs", "$folder\State" | Out-Null
        New-Item -ItemType Junction -Path "$folder\Logs\old" -Target $target | Out-Null
        Mock Invoke-AclTool {} -ParameterFilter { $Argument -contains '/setowner' }
        Mock New-Item {}

        try {
            { Protect-InstallFolder -Path $folder -RunAsSid 'S-1-5-18' } | Should -Throw '*is a link*'
            (Get-Acl -LiteralPath $behind).Sddl | Should -Be $before
        }
        finally {
            foreach ($path in $folder, "$folder\Logs", "$folder\State") { Set-TestAcl -Path $path -Allow $script:MySid }
            [System.IO.Directory]::Delete("$folder\Logs\old")
            Remove-TestRoot $script:work
            Remove-TestRoot $target
        }
    }
}

Describe 'An install folder that becomes a link after the check' {
    It 'is not followed' {
        $script:work = New-TestRoot
        $target = New-TestRoot
        $behind = Join-Path $target 'inner'
        New-Item -ItemType Directory -Path $behind | Out-Null
        Set-TestAcl -Path $behind -Allow $script:MySid, 'S-1-5-19'
        $before = $target, $behind | ForEach-Object { (Get-Acl -LiteralPath $_).Sddl }
        $folder = Join-Path $script:work 'app'
        New-Item -ItemType Junction -Path $folder -Target $target | Out-Null
        Mock Invoke-AclTool {} -ParameterFilter { $Argument -contains '/setowner' }

        try {
            { Protect-InstallFolder -Path $folder -RunAsSid 'S-1-5-18' } | Should -Throw '*is a link*'
            $target, $behind | ForEach-Object { (Get-Acl -LiteralPath $_).Sddl } | Should -Be $before
            (Get-ChildItem -LiteralPath $target -Force).Name | Should -Be 'inner'
        }
        finally {
            Set-TestAcl -Path $folder -Allow $script:MySid
            [System.IO.Directory]::Delete($folder)
            Remove-TestRoot $script:work
            Remove-TestRoot $target
        }
    }
}

Describe 'The scheduled task' {
    BeforeEach {
        # Nothing here may reach the real Task Scheduler.
        foreach ($command in Get-Command -Module (Import-Module ScheduledTasks -PassThru) -CommandType Function) {
            Mock $command.Name { throw 'This test does not expect that ScheduledTasks cmdlet.' }
        }
    }

    Context 'Definition' {
        BeforeEach {
            Mock New-ScheduledTaskTrigger {
                Get-TaskPart Trigger @{ Delay = ''; Given = ($PesterBoundParameters.Keys | Sort-Object) -join ' '; Every = "$RepetitionInterval" }
            }
            Mock New-ScheduledTaskSettingsSet {
                Get-TaskPart Settings @{ Instances = "$MultipleInstances"; Limit = "$ExecutionTimeLimit"; Disabled = [bool]$Disable }
            }
            Mock New-ScheduledTaskAction { Get-TaskPart Action }
            Mock New-ScheduledTaskPrincipal {
                Get-TaskPart Principal @{ UserId = $UserId; LogonType = "$LogonType"; RunLevel = "$RunLevel" }
            }
            Mock Register-ScheduledTask {}
            $script:secret = New-Object System.Security.SecureString
            foreach ($c in 'not-real'.ToCharArray()) { $script:secret.AppendChar($c) }
            $script:common = @{ TaskName = 'sfag-test'; Argument = '-File "x"' }
        }

        It 'starts at boot and again every five minutes, for ever, once at a time' {
            $d = Get-TaskDefinition @script:common -RunAsUser 'SYSTEM'
            $d.Trigger.Count | Should -Be 2
            $d.Trigger[0].Given | Should -Be 'AtStartup'
            $d.Trigger[0].Delay | Should -Be 'PT1M'
            # No RepetitionDuration: that is what makes it endless.
            $d.Trigger[1].Given | Should -Be 'At Once RepetitionInterval'
            $d.Trigger[1].Every | Should -Be '00:05:00'
            $d.Settings.Instances | Should -Be 'IgnoreNew'
            $d.Settings.Limit | Should -Be '00:00:00'
            $d.Settings.Disabled | Should -BeFalse
            (Get-TaskDefinition @script:common -RunAsUser 'SYSTEM' -Disabled).Settings.Disabled | Should -BeTrue
        }

        It 'uses a principal and no password for <user>' -ForEach @(
            @{ user = 'NT AUTHORITY\SYSTEM'; logon = 'ServiceAccount' }
            @{ user = 'CONTOSO\gmsa_scan$'; logon = 'Password' }
        ) {
            $d = Get-TaskDefinition @script:common -RunAsUser $user
            { Register-ScheduledTask @d -Force } | Should -Not -Throw
            $d.Principal.UserId | Should -Be $user
            $d.Principal.LogonType | Should -Be $logon
            $d.Principal.RunLevel | Should -Be 'Highest'
            $d.Keys | Should -Not -Contain 'User'
            $d.Keys | Should -Not -Contain 'Password'
        }

        It 'passes an ordinary account with its password and no principal' {
            $d = Get-TaskDefinition @script:common -RunAsUser 'CONTOSO\svc_acl' -RunAsPassword $script:secret
            { Register-ScheduledTask @d -Force } | Should -Not -Throw
            $d.User | Should -Be 'CONTOSO\svc_acl'
            $d.Password | Should -BeExactly 'not-real'
            $d.RunLevel | Should -Be 'Highest'
            $d.Keys | Should -Not -Contain 'Principal'
        }

        It 'would notice -LogonType, which Register-ScheduledTask does not have' {
            $old = @{ TaskName = 'sfag-test'; User = 'SYSTEM'; RunLevel = 'Highest'; LogonType = 'ServiceAccount' }
            { Register-ScheduledTask @old } | Should -Throw '*LogonType*'
        }
    }

    Context 'Replacing one' {
        BeforeEach {
            $script:work = New-TestRoot
            $script:calls = @()
            $script:taskState = 'Running'
            Mock Get-ScheduledTask { [PSCustomObject]@{ State = $script:taskState } }
            Mock Disable-ScheduledTask { $script:calls += 'disable' }
            Mock Enable-ScheduledTask { $script:calls += 'enable' }
            Mock Protect-InstallFolder { $script:calls += 'folder' }
            Mock Grant-TaskAccount { $script:calls += "grant $Sid" }
            Mock Stop-ScheduledTask { $script:calls += 'stop'; $script:taskState = 'Disabled' }
            Mock Start-ScheduledTask { $script:calls += 'start' }
            Mock Register-ScheduledTask { $script:calls += "register force=$Force" }
            Set-Content -LiteralPath "$($script:work)\new.ps1" -Value 'new'
            Set-Content -LiteralPath "$($script:work)\app.ps1" -Value 'old'
            New-Item -ItemType Directory -Path (Join-Path $script:work 'State') | Out-Null
            $script:install = @{
                SourceScript = "$($script:work)\new.ps1"; InstalledScript = "$($script:work)\app.ps1"; Definition = @{ TaskName = 'sfag-test'; Action = Get-TaskPart Action }
                RunAsSid = 'S-1-5-18'
            }
            function Get-OldTask {
                param([string]$State, [string]$UserId = 'SYSTEM')
                [PSCustomObject]@{ State = $State; Principal = [PSCustomObject]@{ UserId = $UserId } }
            }
        }
        AfterEach { Remove-TestRoot $script:work }

        It 'stops an old one that is <_>, keeps its triggers from starting it, and never deletes it' -ForEach 'Running', 'Ready' {
            # One that was Ready can have been started since.
            Install-GuardianTask @script:install -Existing (Get-OldTask $_)
            $script:calls -join ', ' | Should -Be 'disable, stop, folder, register force=True'
            Get-Content -LiteralPath "$($script:work)\app.ps1" | Should -Be 'new'
        }

        It 'puts back an old task that was <state> and ran as <user> when registering fails' -ForEach @(
            @{ state = 'Running'; user = 'SYSTEM'; undo = 'enable, start, grant S-1-5-18' }
            @{ state = 'Running'; user = 'NT AUTHORITY\LOCAL SERVICE'; undo = 'enable, start, grant S-1-5-19' }
            @{ state = 'Running'; user = 'S-1-5-20'; undo = 'enable, start, grant S-1-5-20' }
            @{ state = 'Running'; user = 'NOSUCH\ghost'; undo = 'enable, start' }
            @{ state = 'Ready'; user = 'SYSTEM'; undo = 'enable, grant S-1-5-18' }
            @{ state = 'Disabled'; user = 'SYSTEM'; undo = 'grant S-1-5-18' }
        ) {
            Mock Register-ScheduledTask { throw 'wrong password' }
            { Install-GuardianTask @script:install -Existing (Get-OldTask $state $user) } | Should -Throw 'wrong password'
            $script:calls -join ', ' | Should -Be "disable, stop, folder, $undo"
            Get-Content -LiteralPath "$($script:work)\app.ps1" | Should -Be 'old'
        }

        It 'starts the old task again when the install folder cannot be closed' {
            Mock Protect-InstallFolder { throw 'is a link' }
            { Install-GuardianTask @script:install -Existing (Get-OldTask 'Running') } | Should -Throw 'is a link'
            $script:calls -join ', ' | Should -Be 'disable, stop, enable, start, grant S-1-5-18'
        }

        It 'starts nothing after a failed first install' {
            Mock Register-ScheduledTask { throw 'wrong password' }
            { Install-GuardianTask @script:install -Existing $null } | Should -Throw 'wrong password'
            $script:calls -join ', ' | Should -Be 'folder'
        }

        It 'does the same from a prompt, where an error of <failing> does not stop the script by itself' -ForEach @(
            @{ failing = 'Disable-ScheduledTask'; calls = 'Disable, Enable, Start' }
            @{ failing = 'Stop-ScheduledTask'; calls = 'Disable, Stop, Enable, Start' }
            @{ failing = 'Get-ScheduledTask'; calls = 'Disable, Stop, Enable, Start' }
            @{ failing = 'Register-ScheduledTask'; calls = 'Disable, Stop, Register, Enable, Start' }
            @{ failing = 'Register-ScheduledTask', 'Enable-ScheduledTask'; calls = 'Disable, Stop, Register, Enable' }
            @{ failing = 'Register-ScheduledTask', 'Start-ScheduledTask'; calls = 'Disable, Stop, Register, Enable, Start' }
        ) {
            $output = Invoke-FromPrompt -Failing $failing -Script @"
. '$($script:repo)\install\Install-ScanFolderGuardian.ps1' -DotSourceOnly
function Protect-InstallFolder {}
function Grant-TaskAccount {}
`$old = [PSCustomObject]@{ State = 'Running'; Principal = [PSCustomObject]@{ UserId = 'SYSTEM' } }
try {
    Install-GuardianTask -SourceScript '$($script:work)\new.ps1' -InstalledScript '$($script:work)\app.ps1' -Definition @{ TaskName = 'sfag-test' } -RunAsSid 'S-1-5-18' -Existing `$old
    'went on'
}
catch { "stopped: `$_" }
"calls: `$(`$global:calls -join ', ')."
"@
            $output | Should -Match "stopped: $(@($failing)[0]) failed"
            $output | Should -Match "calls: $calls\."
            $output | Should -Match $(if (@($failing).Count -gt 1) { "could not be put back: $($failing[1]) failed" } else { 'The old one is back' })
            if ($failing -notcontains 'Enable-ScheduledTask') { Get-Content -LiteralPath "$($script:work)\app.ps1" | Should -Be 'old' }
        }

        It 'gives up on a task that does not stop' {
            { Wait-TaskStopped -TaskName 'sfag-test' -TimeoutSeconds 0 } | Should -Throw '*did not stop*'
        }
    }

    Context 'The whole install, with every step mocked' {
        BeforeEach {
            $script:work = New-TestRoot
            $script:calls = @()
            $script:existingTask = $null
            Mock Test-Elevated { $true }
            Mock Read-Host { throw 'asked for a password' }
            Mock Test-BatchLogonRight { $true }
            Mock Assert-GuardianDryRun { $script:calls += 'check'; $script:checked = $Setting }
            Mock Get-ScheduledTask { $script:existingTask }
            Mock Get-TaskDefinition { $script:disabled = [bool]$Disabled; $script:argument = $Argument; @{ TaskName = $TaskName } }
            Mock Protect-InstallFolder { throw 'called outside Install-GuardianTask' }
            Mock Install-GuardianTask { $script:calls += 'task' }
            # Without -ErrorAction Stop, a failed start would be reported as a started task.
            Mock Start-ScheduledTask { $script:calls += "start -ErrorAction $($PesterBoundParameters['ErrorAction'])" }

            # The script's own parameters, which Invoke-Install reads.
            $RootPath = "$($script:work)\"
            $InstallPath = Join-Path $script:work 'app'
            $TaskName = 'sfag-test'
            $Domain = 'BUILTIN'
            $ServiceAccount = 'NT AUTHORITY\LOCAL SERVICE', 'NT AUTHORITY\NETWORK SERVICE'
            $SharedFolder = 'inbox=Users', 'tmp'
            $RunAsUser = 'NT AUTHORITY\SYSTEM'
            $RunAsPassword = $null
            $BrowseGroup = ''
            $StartNow = $false
            $SkipDryRun = $false
        }
        AfterEach {
            Test-Path -LiteralPath (Join-Path $script:work 'app') | Should -BeFalse
            Remove-TestRoot $script:work
        }

        It 'leaves a first install disabled, and passes each list as one string' {
            Invoke-Install
            $script:calls -join ', ' | Should -Be 'check, task'
            $script:disabled | Should -BeTrue
            $script:argument | Should -Match ([regex]::Escape('-ServiceAccount "NT AUTHORITY\LOCAL SERVICE,NT AUTHORITY\NETWORK SERVICE" -SharedFolder "inbox=Users|tmp"'))
            $script:argument | Should -Match ([regex]::Escape("-RootPath ""$($script:work)"" "))
            $script:checked['StateFile'] | Should -Be (Join-Path $script:work 'app\State\ApprovedFolders.json')
        }

        It 'starts the task when it replaces an enabled one, or with -StartNow' {
            $script:existingTask = [PSCustomObject]@{ State = 'Ready' }
            Invoke-Install
            $script:existingTask = [PSCustomObject]@{ State = 'Disabled' }
            $StartNow = $true
            Invoke-Install
            $script:calls -join ', ' | Should -Be 'check, task, start -ErrorAction Stop, check, task, start -ErrorAction Stop'
            $script:disabled | Should -BeFalse
        }

        It 'touches nothing when <label>' -ForEach @(
            @{ label = 'the dry run fails'; message = 'dry run failed' }
            @{ label = 'it is not elevated'; message = '*elevated*' }
            @{ label = 'there is no -RootPath'; message = '*Pass -RootPath.' }
        ) {
            switch ($label) {
                'the dry run fails' { Mock Assert-GuardianDryRun { throw 'dry run failed' } }
                'it is not elevated' { Mock Test-Elevated { $false } }
                'there is no -RootPath' { $RootPath = '' }
            }
            { Invoke-Install } | Should -Throw $message
            $script:calls.Count | Should -Be 0
            Should -Invoke Get-ScheduledTask -Times 0 -Exactly
        }

        It 'only does the dry run with -WhatIf' {
            Invoke-Install -WhatIf
            $script:calls -join ', ' | Should -Be 'check'
        }

        It 'asks for a password only when the account has one' {
            Mock Get-AccountSid { [System.Security.Principal.SecurityIdentifier]'S-1-5-19' }
            $RunAsUser = 'CONTOSO\gmsa_scan$'
            { Invoke-Install } | Should -Not -Throw
            $RunAsUser = 'CONTOSO\svc_acl'
            { Invoke-Install } | Should -Throw 'asked for a password'
        }
    }
}

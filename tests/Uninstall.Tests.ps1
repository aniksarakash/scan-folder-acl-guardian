#Requires -Version 5.1
<#
    Pester 5 tests for the uninstaller. Only its functions are loaded, every
    cmdlet of the ScheduledTasks module is mocked, and the folders are
    throwaway temp folders.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'The main function reads the parameters of its script, which the tests set as variables.')]
param()

BeforeAll {
    $script:uninstaller = Join-Path (Split-Path $PSScriptRoot -Parent) 'install\Uninstall-ScanFolderGuardian.ps1'
    . $script:uninstaller -DotSourceOnly
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function Test-Protected {
        param([string]$Path)
        (Get-Acl -LiteralPath $Path).AreAccessRulesProtected
    }
}

Describe 'Uninstalling' {
    BeforeEach {
        # Nothing here may reach the real Task Scheduler.
        foreach ($command in Get-Command -Module (Import-Module ScheduledTasks -PassThru) -CommandType Function) {
            Mock $command.Name { throw 'This test does not expect that ScheduledTasks cmdlet.' }
        }
        $script:calls = @()
        $script:taskState = 'Running'
        Mock Get-ScheduledTask { [PSCustomObject]@{ State = $script:taskState } }
        Mock Disable-ScheduledTask { $script:calls += 'disable' }
        Mock Stop-ScheduledTask { $script:calls += 'stop'; $script:taskState = 'Disabled' }
        Mock Unregister-ScheduledTask { $script:calls += 'remove' }
        Mock Test-Elevated { $true }

        $script:root = New-TestRoot
        $script:folder = New-TestFolder 'j.doe' -Allow $script:MySid -Protected
        Set-TestAcl -Path $script:root -Allow $script:MySid -Protected

        # The script's own parameters, which Invoke-Uninstall reads.
        $TaskName = 'sfag-test'
        $InstallPath = Join-Path $script:root 'never-installed'
        $RootPath = $script:root
        $RemoveFiles = $false
        $RestoreInheritance = $true
        $Force = $false
        $WarningPreference = 'SilentlyContinue'
    }
    AfterEach { Remove-TestRoot $script:root }

    It 'stops the task before removing it, and leaves the permissions alone' {
        $RestoreInheritance = $false
        Invoke-Uninstall
        $script:calls -join ', ' | Should -Be 'disable, stop, remove'
        Test-Protected $script:root | Should -BeTrue
        Test-Protected $script:folder | Should -BeTrue
    }

    It 'does not remove a task that keeps running' {
        Mock Stop-ScheduledTask {}
        { Uninstall-GuardianTask -TaskName 'sfag-test' -TimeoutSeconds 0 } | Should -Throw '*did not stop*'
        $script:calls -join ', ' | Should -Be 'disable'
    }

    It 'deletes no files after <failing> fails, also from a prompt' -ForEach @(
        @{ failing = 'Disable-ScheduledTask'; calls = 'Disable' }
        @{ failing = 'Stop-ScheduledTask'; calls = 'Disable, Stop' }
        @{ failing = 'Get-ScheduledTask'; calls = 'Disable, Stop' }
        @{ failing = 'Unregister-ScheduledTask'; calls = 'Disable, Stop, Unregister' }
    ) {
        $output = Invoke-FromPrompt -Failing $failing -Script @"
. '$($script:uninstaller)' -DotSourceOnly -TaskName 'sfag-test' -InstallPath '$($script:folder)' -RemoveFiles
function Test-Elevated { `$true }
try { Invoke-Uninstall; 'went on' } catch { "stopped: `$_" }
"calls: `$(`$global:calls -join ', ')."
"@
        $output | Should -Match "stopped: $failing failed"
        $output | Should -Match "calls: $calls\."
        $output | Should -Not -Match 'Stopped and unregistered'
        Test-Path -LiteralPath $script:folder | Should -BeTrue
    }

    It 'restores inheritance only after a yes' {
        Mock Confirm-Restore { $false }
        Invoke-Uninstall
        Test-Protected $script:root | Should -BeTrue
        Test-Protected $script:folder | Should -BeTrue

        Mock Confirm-Restore { $true }
        Invoke-Uninstall
        Test-Protected $script:root | Should -BeFalse
        Test-Protected $script:folder | Should -BeFalse
    }

    It 'restores it without asking with -Force, also when there are no subfolders' {
        Remove-Item -LiteralPath $script:folder
        $Force = $true
        Invoke-Uninstall
        Test-Protected $script:root | Should -BeFalse
    }

    It 'really asks: with nobody there to answer, it fails' {
        $command = ". '$($script:uninstaller)' -DotSourceOnly; try { Confirm-Restore -Path 'x' } catch { exit 5 }; exit 0"
        & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $command | Out-Null
        $LASTEXITCODE | Should -Be 5
    }

    It 'changes nothing with -WhatIf' {
        Invoke-Uninstall -WhatIf
        $script:calls.Count | Should -Be 0
        Test-Protected $script:root | Should -BeTrue
    }

    It 'changes nothing when <label>' -ForEach @(
        @{ label = 'the root to restore is missing'; message = '*does not exist*' }
        @{ label = 'it is not elevated'; message = '*elevated*' }
    ) {
        if ($label -eq 'it is not elevated') { Mock Test-Elevated { $false } } else { $RootPath = Join-Path $script:root 'nope' }
        { Invoke-Uninstall } | Should -Throw $message
        $script:calls.Count | Should -Be 0
    }
}

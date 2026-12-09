#Requires -Version 5.1
<#
    Pester 5 tests for the resident loop. They drive single turns of it with a
    real FileSystemWatcher. Never call Start-FolderWatcher here: it never
    returns.
#>

BeforeAll {
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1') -DotSourceOnly
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'Resident loop' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
        $script:loop = @{
            Path = $script:root; IntervalSeconds = 600; SettleSeconds = 1
            Watcher = $null; WatchFailed = $false; WatchErrors = 0; RetrySeconds = 0; SinceWatch = [System.Diagnostics.Stopwatch]::StartNew()
            SweepReason = ''; SinceSweep = [System.Diagnostics.Stopwatch]::StartNew()
        }
        Mock Invoke-Sweep { [PSCustomObject]@{ RootFailed = $false; Aborted = $false } }
        Mock Set-UserFolderAcl { 'fixed' }
    }
    AfterEach {
        if ($script:loop.Watcher) { Remove-FolderWatcher -Watcher $script:loop.Watcher }
        Remove-TestRoot $script:root
    }

    It 'still sweeps on time while events keep coming' {
        Connect-FolderWatcher -Loop $script:loop
        $script:loop.IntervalSeconds = 3
        $script:loop.SettleSeconds = 0
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $n = 0
        while ($clock.Elapsed.TotalSeconds -lt 5) {
            New-TestFolder "job$n" | Out-Null
            $n++
            Invoke-WatchCycle -Loop $script:loop
            Start-Sleep -Milliseconds 200
        }
        Should -Invoke Set-UserFolderAcl
        Should -Invoke Invoke-Sweep -ParameterFilter { $Reason -eq 'fallback' }
    }

    It 'pauses once for a batch and handles each folder once' {
        Connect-FolderWatcher -Loop $script:loop
        1..5 | ForEach-Object { New-TestFolder "new$_" | Out-Null }
        Rename-Item -LiteralPath (Join-Path $script:root 'new5') -NewName 'new6'
        Rename-Item -LiteralPath (Join-Path $script:root 'new6') -NewName 'new5'
        Start-Sleep -Milliseconds 500
        Mock Start-Sleep { }

        Invoke-WatchCycle -Loop $script:loop

        Should -Invoke Start-Sleep -Times 1 -Exactly
        Should -Invoke Set-UserFolderAcl -Times 5 -Exactly
        Get-Event | Should -BeNullOrEmpty
    }

    It 'leaves the rest of a long batch to a sweep that has come due' {
        Connect-FolderWatcher -Loop $script:loop
        1..5 | ForEach-Object { New-TestFolder "new$_" | Out-Null }
        Start-Sleep -Milliseconds 500
        $script:loop.SettleSeconds = 0
        Mock Set-UserFolderAcl { $script:loop.IntervalSeconds = 0; 'fixed' }

        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Set-UserFolderAcl -Times 1 -Exactly
        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Invoke-Sweep -Times 1 -Exactly
    }

    It 'replaces the watcher after an error, sweeps, and sees new folders again' {
        Connect-FolderWatcher -Loop $script:loop
        $first = $script:loop.Watcher
        $script:loop.SettleSeconds = 0
        New-Event -SourceIdentifier 'SFAG.Error' | Out-Null

        Invoke-WatchCycle -Loop $script:loop
        Invoke-WatchCycle -Loop $script:loop

        Should -Invoke Invoke-Sweep -Times 1 -Exactly -ParameterFilter { $Reason -eq 'watcher recovery' }
        $script:loop.Watcher | Should -Not -BeNullOrEmpty
        [object]::ReferenceEquals($script:loop.Watcher, $first) | Should -BeFalse

        New-TestFolder 'later' | Out-Null
        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Set-UserFolderAcl -Times 1 -Exactly
    }

    It 'does not sweep non-stop when every new watcher fails at once' {
        $script:loop.SettleSeconds = 0
        $script:connect = ${function:New-FolderWatcher}
        Mock New-FolderWatcher {
            & $script:connect -Path $Path
            New-Event -SourceIdentifier 'SFAG.Error' | Out-Null
        }
        Mock Wait-Event { $true }

        1..40 | ForEach-Object { Invoke-WatchCycle -Loop $script:loop }

        # The first error gets a new watcher at once, the second has to wait.
        Should -Invoke New-FolderWatcher -Times 2 -Exactly
        Should -Invoke Invoke-Sweep -Times 3 -Exactly
        $script:loop.RetrySeconds | Should -Be 30
    }

    It 'keeps sweeping while the watcher cannot be rebuilt, and sweeps again once it is' {
        $script:loop.SweepReason = 'watcher recovery'
        Mock New-FolderWatcher { throw 'The network path was not found.' }
        Mock Wait-Event { }

        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Invoke-Sweep -Times 1 -Exactly
        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Wait-Event -Times 1 -Exactly -ParameterFilter { $Timeout -eq 30 }

        Mock New-FolderWatcher { New-Object System.IO.FileSystemWatcher $script:root }
        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Invoke-Sweep -Times 2 -Exactly
    }

    It 'is already watching when the startup sweep runs' {
        Mock Invoke-Sweep {
            New-TestFolder 'during-the-sweep' | Out-Null
            [PSCustomObject]@{ RootFailed = $false; Aborted = $false }
        }
        $script:loop = Initialize-WatchLoop -Path $script:root -IntervalSeconds 600 -SettleSeconds 0
        Invoke-WatchCycle -Loop $script:loop
        Should -Invoke Set-UserFolderAcl -Times 1 -Exactly -ParameterFilter { $FolderPath -like '*during-the-sweep' }
    }

    It 'does not start the loop when the startup sweep fails' {
        Mock Invoke-Sweep { [PSCustomObject]@{ RootFailed = $false; Aborted = $true } }
        Initialize-WatchLoop -Path $script:root -IntervalSeconds 600 -SettleSeconds 0 | Should -BeNullOrEmpty
        Get-EventSubscriber | Where-Object SourceIdentifier -Like 'SFAG.*' | Should -BeNullOrEmpty
    }
}

#Requires -Version 5.1
<# Pester 5 tests for the state file: who each folder was approved for. #>

BeforeAll {
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1') -DotSourceOnly
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'State file' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
        $script:record = New-FolderRecord -Path 'D:\Scans\j.doe' -Sid $script:DeadSid
    }
    AfterEach { Remove-TestRoot $script:root }

    It 'has no records when there is no file' {
        (Read-FolderState).Count | Should -Be 0
    }

    It 'reads back what it wrote, whatever the case of the path' {
        Update-FolderState {
            param($state)
            $state[$script:record.path] = $script:record
            $state['D:\Scans\x'] = New-FolderRecord -Path 'D:\Scans\x' -Missing
        }
        $state = Read-FolderState
        $state.Count | Should -Be 2
        $state['d:\scans\J.DOE'].sid | Should -Be $script:DeadSid.Value
        $state['d:\scans\J.DOE'].quarantined | Should -BeFalse
        $state['D:\Scans\x'].quarantined | Should -BeTrue
        $state['D:\Scans\x'].missing | Should -BeTrue
    }

    It 'keeps a non-English folder name intact' {
        $name = "D:\Scans\m$([char]0xFC)ller"
        Update-FolderState { param($state) $state[$name] = New-FolderRecord -Path $name }
        (Read-FolderState).ContainsKey($name) | Should -BeTrue
    }

    It 'can hold no records, or thousands' {
        Update-FolderState { param($state) $state.Clear() }
        (Read-FolderState).Count | Should -Be 0
        Update-FolderState {
            param($state)
            1..20000 | ForEach-Object { $state["D:\Scans\user$_"] = New-FolderRecord -Path "D:\Scans\user$_" -Sid 'S-1-5-18' }
        }
        (Read-FolderState).Count | Should -Be 20000
    }

    It 'throws for <label> instead of starting from nothing' -ForEach @(
        @{ label = 'an empty file'; text = '' }
        @{ label = 'half a file'; text = '{ "folders": [ { "path": "D:\\Sc' }
        @{ label = 'some other JSON'; text = '{ "a": 1 }' }
        @{ label = 'a bad SID'; text = '{ "folders": [ { "path": "D:\\a", "sid": "j.doe", "quarantined": false, "missing": false } ] }' }
        @{ label = 'an empty record'; text = '{ "folders": [ { "path": "D:\\a", "sid": "", "quarantined": false, "missing": false } ] }' }
    ) {
        New-Item -ItemType Directory -Path (Split-Path $script:StatePath) | Out-Null
        [System.IO.File]::WriteAllText($script:StatePath, $text)
        { Read-FolderState } | Should -Throw '*is damaged*'
        { Update-FolderState { } } | Should -Throw '*is damaged*'
        [System.IO.File]::ReadAllText($script:StatePath) | Should -Be $text
    }

    It 'waits for another process that holds the lock' {
        New-Item -ItemType Directory -Path (Split-Path $script:StatePath) | Out-Null
        $script:other = [System.IO.File]::Open("$($script:StatePath).lock", 'OpenOrCreate', 'ReadWrite', 'None')
        Mock Start-Sleep { $script:other.Dispose() }
        Update-FolderState { param($state) $state[$script:record.path] = $script:record }
        Should -Invoke Start-Sleep -Times 1
        (Read-FolderState).Count | Should -Be 1
    }

    It 'is not written by a dry run' {
        $script:IsDryRun = $true
        Update-FolderState { param($state) $state[$script:record.path] = $script:record }
        Test-Path -LiteralPath $script:StatePath | Should -BeFalse
    }
}

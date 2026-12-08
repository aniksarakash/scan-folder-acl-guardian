#Requires -Version 5.1
<#
    Pester 5 tests for the task definition that is imported as XML. They only
    read the file.
#>

Describe 'The task XML' {
    BeforeAll {
        $script:repo = Split-Path $PSScriptRoot -Parent
        $script:xmlFile = Join-Path $script:repo 'install\ScanFolderAclGuardian.xml'
    }

    It 'is the UTF-16 that it says it is' {
        { (New-Object System.Xml.XmlDocument).Load($script:xmlFile) } | Should -Not -Throw
        [System.IO.File]::ReadAllBytes($script:xmlFile)[0..1] -join ' ' | Should -Be '255 254'
    }

    It 'has the same triggers as the installer, and passes parameters that exist' {
        $xml = New-Object System.Xml.XmlDocument
        $xml.Load($script:xmlFile)
        $task = $xml.Task
        $task.Triggers.BootTrigger.Delay | Should -Be 'PT1M'
        $task.Triggers.TimeTrigger.Repetition.Interval | Should -Be 'PT5M'
        $task.Triggers.TimeTrigger.Repetition.SelectSingleNode('*[local-name()="Duration"]') | Should -BeNullOrEmpty
        $task.Settings.MultipleInstancesPolicy | Should -Be 'IgnoreNew'

        $known = (Get-Command (Join-Path $script:repo 'src\ScanFolderAclGuardian.ps1')).Parameters.Keys
        $used = [regex]::Matches(($task.Actions.Exec.Arguments -split '-File ')[1], '(?<= )-(\w+)(?= ")') | ForEach-Object { $_.Groups[1].Value }
        $used | Should -Contain 'StateFile'
        $used | Where-Object { $_ -notin $known } | Should -BeNullOrEmpty
    }
}

#Requires -Version 5.1
<# Pester 5 tests for the help of the scripts and for the test runner itself. #>

BeforeAll {
    $script:repo = Split-Path $PSScriptRoot -Parent
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
}

Describe 'Get-Help' {
    It 'shows the written help of <_>' -ForEach @(
        'src\ScanFolderAclGuardian.ps1', 'install\Install-ScanFolderGuardian.ps1', 'install\Uninstall-ScanFolderGuardian.ps1'
        'tools\Invoke-Tests.ps1', 'examples\monitor-check.ps1'
    ) {
        # Without it, Get-Help makes up a synopsis: the syntax of the script.
        $file = Join-Path $script:repo $_
        $synopsis = (Get-Help $file).Synopsis.Trim()
        $synopsis | Should -Not -BeNullOrEmpty
        $synopsis | Should -Not -Match '\.ps1'
        $written = (Get-Content -LiteralPath $file -Raw) -replace '\s+', ' '
        $written.Contains(".SYNOPSIS $($synopsis -replace '\s+', ' ')") | Should -BeTrue
    }
}

Describe '-RootPath' {
    It 'has no default and is never asked for in <_>' -ForEach @(
        'src\ScanFolderAclGuardian.ps1', 'install\Install-ScanFolderGuardian.ps1', 'install\Uninstall-ScanFolderGuardian.ps1'
    ) {
        # A default folder can really exist, and a run without settings would lock it.
        $file = Join-Path $script:repo $_
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        ($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'RootPath' }).DefaultValue | Should -BeNullOrEmpty
        (Get-Command $file).Parameters['RootPath'].ParameterSets.Values.IsMandatory | Should -Not -Contain $true
    }
}

Describe 'Invoke-Tests.ps1' {
    It 'exits with <code> when <label>' -ForEach @(
        @{ label = 'everything passes'; code = 0; second = "Describe 'b' { It 'b' { } }" }
        @{ label = 'a test file cannot be loaded'; code = 1; second = "BeforeDiscovery { throw 'broken' }; Describe 'b' { It 'b' { } }" }
    ) {
        $work = New-TestRoot
        try {
            New-Item -ItemType Directory -Path "$work\tools", "$work\tests" | Out-Null
            Copy-Item -LiteralPath (Join-Path $script:repo 'tools\Invoke-Tests.ps1') -Destination "$work\tools"
            Set-Content -LiteralPath "$work\tests\A.Tests.ps1" -Value "Describe 'a' { It 'a' { } }"
            Set-Content -LiteralPath "$work\tests\B.Tests.ps1" -Value $second
            & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File "$work\tools\Invoke-Tests.ps1" | Out-Null
            $LASTEXITCODE | Should -Be $code
        }
        finally { Remove-TestRoot $work }
    }
}

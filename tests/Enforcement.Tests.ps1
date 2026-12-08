#Requires -Version 5.1
<#
    Pester 5 scenario tests: a folder tree goes in, one or more sweeps run, and
    the assertions are about the ACLs on disk and the reported counts.

    Real directories and real ACLs, like Guardian.Tests.ps1. Only lookups and
    listings are ever mocked, to force failures a test machine cannot stage.
#>

BeforeAll {
    . (Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1') -DotSourceOnly
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')

    function Initialize-Scenario {
        <# A new root and a folder beside it for the log, summary and state. #>
        $script:root = New-TestRoot
        $script:out = New-TestRoot
        $script:jsonFile = Join-Path $script:out 'summary.json'
        $script:logFile = Join-Path $script:out 'guardian.log'
        Use-Scenario
    }

    function Use-Scenario {
        <# The current user gets list-only on the root, or the harness locks itself out. #>
        param([hashtable]$With = @{})
        Set-GuardianContext -Root $script:root -BrowseSid $script:MySid `
            -JsonPath $script:jsonFile -LogPath $script:logFile @With
    }

    function Get-Summary { Get-Content -LiteralPath $script:jsonFile -Raw | ConvertFrom-Json }
}

Describe 'Who a folder is opened to' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'does not open a folder named after a group to that group' {
        $f = New-TestFolder 'Users'
        Use-Scenario @{ DomainName = 'BUILTIN' }

        Invoke-Sweep -Reason 'startup' | Out-Null

        Get-AllowSid $f | Should -Not -Match 'S-1-5-32-545'
    }

    It 'settles on a folder named after the service account' {
        $f = New-TestFolder $script:MyLeaf
        Use-Scenario @{ ServiceSid = $script:MySid }
        Invoke-Sweep -Reason 'startup' | Out-Null

        $second = Invoke-Sweep -Reason 'fallback'

        $second.Counts['fixed'] | Should -Be 0
        $second.Counts['unchanged'] | Should -Be 1
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
    }

    It 'takes excess rights back: Full Control is not Modify' {
        $f = New-TestFolder $script:MyLeaf
        Invoke-Sweep -Reason 'startup' | Out-Null
        Set-TestAcl -Path $f -Allow 'S-1-5-18', 'S-1-5-32-544', $script:MySid -Protected

        (Invoke-Sweep -Reason 'fallback').Counts['fixed'] | Should -Be 1

        $mine = (Get-Acl -LiteralPath $f).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object IdentityReference -EQ $script:MySid
        $mine.FileSystemRights.ToString() | Should -Be 'Modify, Synchronize'
    }

    It 'counts a failed lookup as an error, not as "not an account"' {
        New-TestFolder $script:MyLeaf | Out-Null
        Invoke-Sweep -Reason 'startup' | Out-Null
        Mock Find-Account { New-Object ScanFolderGuardian.Account -Property @{ Error = 1722 } } `
            -ParameterFilter { $Name -like "*\$($script:MyLeaf)" }

        $s = Invoke-Sweep -Reason 'fallback'

        $s.Counts['error'] | Should -Be 1
        $s.Counts['skipped'] | Should -Be 0
        (Get-Summary).compliant | Should -BeFalse
    }
}

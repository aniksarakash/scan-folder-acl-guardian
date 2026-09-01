#Requires -Version 5.1
<#
    Pester 5 tests for Scan Folder ACL Guardian.

    These are integration tests, not mocks. They create real directories under
    the temp folder and apply real NTFS ACLs using principals that resolve on
    every Windows machine (SYSTEM, BUILTIN\Administrators, the current user), so
    they run on a CI runner with no domain, elevated or not.

    Mocking the ACL APIs would test that the code calls them, not
    that the resulting ACL is correct. Given the whole point of this tool is
    "the resulting ACL is correct", mocks would test the wrong thing.

    Run:
        Invoke-Pester -Path .\tests -Output Detailed

    Skip the slow scale benchmark:
        Invoke-Pester -Path .\tests -ExcludeTagFilter Benchmark
#>

BeforeAll {
    $script:ScriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1'
    if (-not (Test-Path -LiteralPath $script:ScriptPath)) {
        throw "Cannot find the script under test at '$($script:ScriptPath)'."
    }

    # Dot-sourcing loads the functions without running Invoke-Main, because the
    # script's tail guard checks $MyInvocation.InvocationName.
    . $script:ScriptPath -DotSourceOnly

    $script:Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $script:SystemPrincipals = @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators')

    function New-TestRoot {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Test fixture. Creates a throwaway temp directory; a -WhatIf path would only complicate the harness.')]
        param()
        $p = Join-Path ([System.IO.Path]::GetTempPath()) "sfag-test-$([guid]::NewGuid().ToString('N').Substring(0,12))"
        New-Item -ItemType Directory -Path $p -Force | Out-Null
        return $p
    }

    function Remove-TestRoot {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Test fixture teardown. Deletes only the temp directory it was handed.')]
        param([string]$Path)
        if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
        # Folders under test have inheritance stripped and may not grant the
        # current user delete rights, so restore inheritance before removing.
        Get-ChildItem -LiteralPath $Path -Directory -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object {
                $dir = $_.FullName
                try {
                    $a = Get-Acl -Path $dir
                    $a.SetAccessRuleProtection($false, $true)
                    $a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                                $script:Me, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                    Set-DirectoryAcl -Path $dir -Acl $a
                }
                catch {
                    # Best-effort. A folder we cannot re-open is one the test has
                    # already proved is locked down; the Remove-Item below reports
                    # anything that genuinely refuses to go away.
                    Write-Debug "Cleanup could not restore inheritance on '$dir'."
                }
            }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }

    function Set-GuardianContext {
        <# Populates the script-scope state that the enforcement functions read. #>
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
            Justification = 'Test fixture. Sets in-memory script-scope variables only; touches nothing outside the process.')]
        param(
            [string]$Root,
            [string]$DomainName = $env:COMPUTERNAME,
            [switch]$DryRun,
            [string]$LogPath = '',
            [string]$JsonPath = '',
            [string[]]$FullControlPrincipals = @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators'),
            [string]$BrowsePrincipal = ''
        )
        $script:Root = $Root
        $script:DomainName = $DomainName
        $script:IsDryRun = [bool]$DryRun
        $script:UserRights = 'Modify'
        $script:UserRightsValue = [System.Security.AccessControl.FileSystemRights]'Modify'
        $script:LogPath = $LogPath
        $script:JsonPath = $JsonPath
        $script:MaxLogSize = 10
        $script:LogRetention = 5
        $script:FullControlPrincipals = $FullControlPrincipals
        $script:BrowsePrincipal = $BrowsePrincipal
    }
}

Describe 'Test-RootPathSafe' {
    It 'refuses a drive root, because stripping its ACL would take out a whole volume' {
        $r = Test-RootPathSafe -Path 'C:\'
        $r.Safe | Should -BeFalse
        $r.Reason | Should -Match 'drive root'
    }

    It 'refuses <_>' -ForEach @('C:\Windows', 'C:\Windows\System32', 'C:\Users', 'C:\ProgramData') {
        (Test-RootPathSafe -Path $_).Safe | Should -BeFalse
    }

    It 'refuses an empty path' {
        (Test-RootPathSafe -Path '').Safe | Should -BeFalse
    }

    It 'accepts an ordinary data folder' {
        (Test-RootPathSafe -Path 'D:\Scans').Safe | Should -BeTrue
    }

    It 'accepts a nested folder on the system drive that is not a protected path' {
        (Test-RootPathSafe -Path (Join-Path $env:SystemDrive 'Common-Scan-Folder')).Safe | Should -BeTrue
    }

    It 'is not fooled by a trailing backslash on a drive root' {
        (Test-RootPathSafe -Path 'C:').Safe | Should -BeFalse
    }
}

Describe 'Resolve-PrincipalName' {
    It 'qualifies a bare name with the domain' {
        Resolve-PrincipalName -Name 'a.smith' -DomainName 'CONTOSO' | Should -Be 'CONTOSO\a.smith'
    }

    It 'leaves an already-qualified name alone' {
        Resolve-PrincipalName -Name 'CONTOSO\a.smith' -DomainName 'OTHER' | Should -Be 'CONTOSO\a.smith'
    }

    It 'leaves a UPN alone' {
        Resolve-PrincipalName -Name 'a.smith@contoso.com' -DomainName 'CONTOSO' | Should -Be 'a.smith@contoso.com'
    }

    It 'returns the bare name when no domain is supplied' {
        Resolve-PrincipalName -Name 'a.smith' -DomainName '' | Should -Be 'a.smith'
    }
}

Describe 'Resolve-Sid' {
    It 'resolves a well-known principal' {
        Resolve-Sid -AccountName 'NT AUTHORITY\SYSTEM' | Should -Not -BeNullOrEmpty
    }

    It 'returns null rather than throwing for a name that is not an account' {
        # A scan folder named after a department, not a person, is routine.
        # Returning null keeps that a normal branch instead of an exception.
        Resolve-Sid -AccountName "NOSUCHDOMAIN\nosuchuser-$([guid]::NewGuid().ToString('N'))" | Should -BeNullOrEmpty
    }

    It 'returns null for an empty name' {
        Resolve-Sid -AccountName '' | Should -BeNullOrEmpty
    }
}

Describe 'Get-DesiredAceSet' {
    It 'includes the system principals and the owning user' {
        $aces = Get-DesiredAceSet -UserIdentity 'CONTOSO\a.smith' `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'Modify') `
            -FullControlPrincipals $script:SystemPrincipals
        $aces.Count | Should -Be 3
        $aces.Identity | Should -Contain 'CONTOSO\a.smith'
        ($aces | Where-Object Identity -EQ 'CONTOSO\a.smith').Rights | Should -Be ([System.Security.AccessControl.FileSystemRights]'Modify')
    }

    It 'omits the user ACE when no user is supplied' {
        $aces = Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals
        $aces.Count | Should -Be 2
    }

    It 'makes the browse ACE non-inheriting, so it can never reach a user folder' {
        $aces = Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals -ListOnlyPrincipal 'CONTOSO\Domain Users'
        $browse = $aces | Where-Object Identity -EQ 'CONTOSO\Domain Users'
        $browse.Inheritance | Should -Be ([System.Security.AccessControl.InheritanceFlags]::None)
        $browse.Rights | Should -Not -Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
    }
}

Describe 'Test-AclMatchesDesired' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'rejects a folder that still inherits' {
        $acl = Get-Acl -Path $script:root
        $desired = Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals
        Test-AclMatchesDesired -Acl $acl -DesiredAces $desired | Should -BeFalse
    }

    It 'accepts an ACL it has just written' {
        $desired = Get-DesiredAceSet -UserIdentity $script:Me `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'Modify') `
            -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $desired | Should -BeTrue
        Test-AclMatchesDesired -Acl (Get-Acl -Path $script:root) -DesiredAces $desired | Should -BeTrue
    }

    It 'still matches after .NET normalises Modify to "Modify, Synchronize" (regression)' {
        # This is the bug that makes naive versions of this tool rewrite every
        # folder on every sweep, forever: you write Modify, .NET reads it back
        # as "Modify, Synchronize", and a string comparison never matches. The
        # comparison must be bitwise. Assert the normalisation really happens,
        # then assert the comparer survives it.
        $desired = Get-DesiredAceSet -UserIdentity $script:Me `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'Modify') `
            -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $desired | Should -BeTrue

        $readBack = (Get-Acl -Path $script:root).Access |
            Where-Object { $_.IdentityReference.Value -eq $script:Me }
        $readBack.FileSystemRights.ToString() | Should -Not -Be 'Modify'
        $readBack.FileSystemRights.ToString() | Should -Match 'Synchronize'

        Test-AclMatchesDesired -Acl (Get-Acl -Path $script:root) -DesiredAces $desired | Should -BeTrue
    }

    It 'rejects an ACL carrying an extra identity' {
        $desired = Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $desired | Should -BeTrue

        $acl = Get-Acl -Path $script:root
        $acl.AddAccessRule((New-AccessRule -Identity 'Everyone' -Rights ([System.Security.AccessControl.FileSystemRights]'Read')))
        Set-DirectoryAcl -Path $script:root -Acl $acl

        Test-AclMatchesDesired -Acl (Get-Acl -Path $script:root) -DesiredAces $desired | Should -BeFalse
    }

    It 'rejects an ACL carrying a Deny ACE' {
        $desired = Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $desired | Should -BeTrue

        $acl = Get-Acl -Path $script:root
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    'Everyone', 'Write', 'ContainerInherit, ObjectInherit', 'None', 'Deny')))
        Set-DirectoryAcl -Path $script:root -Acl $acl

        Test-AclMatchesDesired -Acl (Get-Acl -Path $script:root) -DesiredAces $desired | Should -BeFalse
    }

    It 'rejects an ACL whose ACE grants less than intended' {
        $desired = Get-DesiredAceSet -UserIdentity $script:Me `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'Modify') `
            -FullControlPrincipals $script:SystemPrincipals
        $weaker = Get-DesiredAceSet -UserIdentity $script:Me `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'ReadAndExecute') `
            -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $weaker | Should -BeTrue

        Test-AclMatchesDesired -Acl (Get-Acl -Path $script:root) -DesiredAces $desired | Should -BeFalse
    }
}

Describe 'Set-ManagedAcl' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'disables inheritance and leaves exactly the desired ACEs' {
        $desired = Get-DesiredAceSet -UserIdentity $script:Me `
            -UserRightsValue ([System.Security.AccessControl.FileSystemRights]'Modify') `
            -FullControlPrincipals $script:SystemPrincipals
        Set-ManagedAcl -Path $script:root -DesiredAces $desired | Should -BeTrue

        $acl = Get-Acl -Path $script:root
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.Access).Count | Should -Be 3
        @($acl.Access | Where-Object { $_.IsInherited }).Count | Should -Be 0
    }

    It 'removes a pre-existing Everyone grant: the exposure this tool closes' {
        $acl = Get-Acl -Path $script:root
        $acl.AddAccessRule((New-AccessRule -Identity 'Everyone' -Rights ([System.Security.AccessControl.FileSystemRights]'FullControl')))
        Set-DirectoryAcl -Path $script:root -Acl $acl
        Test-HasBroadAccess -Acl (Get-Acl -Path $script:root) | Should -BeTrue

        Set-ManagedAcl -Path $script:root -DesiredAces (Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals) | Should -BeTrue

        Test-HasBroadAccess -Acl (Get-Acl -Path $script:root) | Should -BeFalse
    }

    It 'writes nothing under -WhatIf' {
        $before = (Get-Acl -Path $script:root).AreAccessRulesProtected
        Set-ManagedAcl -Path $script:root -DesiredAces (Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals) -WhatIf | Should -BeFalse
        (Get-Acl -Path $script:root).AreAccessRulesProtected | Should -Be $before
    }
}

Describe 'Test-HasBroadAccess' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'detects <_>' -ForEach @('Everyone', 'BUILTIN\Users', 'NT AUTHORITY\Authenticated Users') {
        Set-ManagedAcl -Path $script:root -DesiredAces (Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals) | Out-Null
        $acl = Get-Acl -Path $script:root
        $acl.AddAccessRule((New-AccessRule -Identity $_ -Rights ([System.Security.AccessControl.FileSystemRights]'Read')))
        Set-DirectoryAcl -Path $script:root -Acl $acl

        Test-HasBroadAccess -Acl (Get-Acl -Path $script:root) | Should -BeTrue
    }

    It 'does not flag an administrators-only ACL' {
        Set-ManagedAcl -Path $script:root -DesiredAces (Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals) | Out-Null
        Test-HasBroadAccess -Acl (Get-Acl -Path $script:root) | Should -BeFalse
    }
}

Describe 'Set-UserFolderAcl' {
    BeforeEach {
        $script:root = New-TestRoot
        # The current user's own machine/domain, so a folder named after the
        # current account resolves without needing a domain controller.
        $parts = $script:Me -split '\\'
        Set-GuardianContext -Root $script:root -DomainName $parts[0]
        $script:MyLeaf = $parts[-1]
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'locks a folder named after a real account to that account' {
        $f = Join-Path $script:root $script:MyLeaf
        New-Item -ItemType Directory -Path $f -Force | Out-Null

        Set-UserFolderAcl -FolderPath $f | Should -Be 'fixed'

        $acl = Get-Acl -Path $f
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.Access).Count | Should -Be 3
        $acl.Access.IdentityReference.Value | Should -Contain $script:Me
        Test-HasBroadAccess -Acl $acl | Should -BeFalse
    }

    It 'reports unchanged on the second pass, so sweeps are idempotent' {
        $f = Join-Path $script:root $script:MyLeaf
        New-Item -ItemType Directory -Path $f -Force | Out-Null

        Set-UserFolderAcl -FolderPath $f | Should -Be 'fixed'
        Set-UserFolderAcl -FolderPath $f | Should -Be 'unchanged'
        Set-UserFolderAcl -FolderPath $f | Should -Be 'unchanged'
    }

    It 'leaves a folder whose name is not an account alone when it is not exposed' {
        $f = Join-Path $script:root 'shared-department-folder'
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        Set-ManagedAcl -Path $f -DesiredAces (Get-DesiredAceSet -FullControlPrincipals $script:SystemPrincipals) | Out-Null

        Set-UserFolderAcl -FolderPath $f | Should -Be 'skipped'
    }

    It 'locks down and warns on a non-account folder that IS exposed' {
        $f = Join-Path $script:root 'shared-and-exposed'
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        $acl = Get-Acl -Path $f
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.Access)) { $acl.RemoveAccessRule($r) | Out-Null }
        foreach ($p in $script:SystemPrincipals) {
            $acl.AddAccessRule((New-AccessRule -Identity $p -Rights ([System.Security.AccessControl.FileSystemRights]'FullControl')))
        }
        $acl.AddAccessRule((New-AccessRule -Identity 'Everyone' -Rights ([System.Security.AccessControl.FileSystemRights]'FullControl')))
        Set-DirectoryAcl -Path $f -Acl $acl

        Set-UserFolderAcl -FolderPath $f | Should -Be 'warned'
        Test-HasBroadAccess -Acl (Get-Acl -Path $f) | Should -BeFalse
    }

    It 'changes nothing in dry-run mode but still reports what it would do' {
        $f = Join-Path $script:root $script:MyLeaf
        New-Item -ItemType Directory -Path $f -Force | Out-Null
        $before = (Get-Acl -Path $f).AreAccessRulesProtected

        $parts = $script:Me -split '\\'
        Set-GuardianContext -Root $script:root -DomainName $parts[0] -DryRun

        Set-UserFolderAcl -FolderPath $f | Should -Be 'fixed'
        (Get-Acl -Path $f).AreAccessRulesProtected | Should -Be $before
    }
}

Describe 'Invoke-Sweep' {
    BeforeEach {
        $script:root = New-TestRoot
        $parts = $script:Me -split '\\'
        # Telemetry lives OUTSIDE the managed root, deliberately. Invoke-Sweep
        # calls Set-RootAcl, which replaces the root's DACL with SYSTEM +
        # Administrators + the service account; a log file inside that tree is
        # unwritable to anyone else from that moment on. Production defaults to
        # <script>\Logs\, and Test-Preflight warns when an operator overrides it
        # to a path inside the root.
        $script:outDir = "$($script:root)-out"
        New-Item -ItemType Directory -Path $script:outDir -Force | Out-Null
        $script:logFile = Join-Path $script:outDir 'sweep.log'
        $script:jsonFile = Join-Path $script:outDir 'sweep.json'
        # The current user stands in for the production browse group: a
        # list-only ACE on the root and nothing inside it. Without it the
        # harness locks itself out of the very tree it is asserting on. It is
        # deliberately NOT added to FullControlPrincipals - the root and the
        # per-user folder would then both carry an ACE for the same identity,
        # .NET would merge them, and the folder would never settle.
        Set-GuardianContext -Root $script:root -DomainName $parts[0] `
            -LogPath $script:logFile -JsonPath $script:jsonFile `
            -BrowsePrincipal $script:Me
        $script:MyLeaf = $parts[-1]
    }
    AfterEach {
        Remove-TestRoot -Path $script:root
        Remove-Item -LiteralPath $script:outDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'counts every folder and classifies each one' {
        New-Item -ItemType Directory -Path (Join-Path $script:root $script:MyLeaf) -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $script:root 'not-an-account-xyz') -Force | Out-Null

        $s = Invoke-Sweep -Reason 'startup'

        $s.RootFailed | Should -BeFalse
        $s.Total | Should -BeGreaterOrEqual 2
        $s.Counts['fixed'] | Should -BeGreaterOrEqual 1
        $s.DurationSeconds | Should -BeGreaterOrEqual 0
    }


    It 'reports an error instead of a clean bill of health when the root cannot be enumerated' {
        # The regression that matters most: with -ErrorAction SilentlyContinue
        # this reported "0 folder(s), 0 error(s)" and compliant:true while every
        # folder underneath went unmanaged - a monitoring dashboard that stays
        # green is worse than no dashboard at all.
        #
        # The access-denied is forced with a mock rather than staged with a real
        # ACL, because a real one cannot be made to hold for every caller: the
        # root is always written to grant BUILTIN\Administrators Full Control,
        # so an elevated session - a CI runner, or an admin running the suite
        # the way the tool itself is meant to be run - can still enumerate it.
        # The test would then pass without ever entering the branch it exists to
        # protect, which is the same class of lie the branch was written to stop.
        # Get-ChildItem is not an ACL API; mocking it forces the catch and
        # nothing else.
        New-Item -ItemType Directory -Path (Join-Path $script:root $script:MyLeaf) -Force | Out-Null
        # -not $Recurse keeps this off the harness's own cleanup pass, which
        # enumerates the same root recursively after the test and would
        # otherwise take the throw as well.
        Mock Get-ChildItem { throw (New-Object System.UnauthorizedAccessException(
                    "Access to the path '$($script:root)' is denied.")) } `
            -ParameterFilter { $LiteralPath -eq $script:root -and -not $Recurse }

        $s = Invoke-Sweep -Reason 'startup'

        Should -Invoke Get-ChildItem -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:root -and -not $Recurse }

        $s.RootFailed | Should -BeTrue
        $s.Counts['error'] | Should -BeGreaterOrEqual 1
        Get-ExitCode -Summary $s | Should -Not -Be 0
        (Get-Content -LiteralPath $script:jsonFile -Raw | ConvertFrom-Json).compliant | Should -BeFalse
    }

    It 'settles to fully compliant, so a second sweep changes nothing' {
        New-Item -ItemType Directory -Path (Join-Path $script:root $script:MyLeaf) -Force | Out-Null
        Invoke-Sweep -Reason 'startup' | Out-Null

        $second = Invoke-Sweep -Reason 'fallback'

        $second.Counts['fixed'] | Should -Be 0
        $second.Counts['error'] | Should -Be 0
        Get-ExitCode -Summary $second | Should -Be 0
    }

    It 'writes a JSON summary a monitoring system can alert on' {
        New-Item -ItemType Directory -Path (Join-Path $script:root $script:MyLeaf) -Force | Out-Null
        Invoke-Sweep -Reason 'startup' | Out-Null
        Invoke-Sweep -Reason 'fallback' | Out-Null

        Test-Path -LiteralPath $script:jsonFile | Should -BeTrue
        $j = Get-Content -LiteralPath $script:jsonFile -Raw | ConvertFrom-Json
        $j.compliant | Should -BeTrue
        $j.rootPath | Should -Be $script:root
        $j.timestampUtc | Should -Not -BeNullOrEmpty
    }

    It 'stays silent in the log when a fallback sweep finds nothing to do' {
        New-Item -ItemType Directory -Path (Join-Path $script:root $script:MyLeaf) -Force | Out-Null
        Invoke-Sweep -Reason 'startup' | Out-Null
        $linesAfterStartup = @(Get-Content -LiteralPath $script:logFile).Count

        Invoke-Sweep -Reason 'fallback' | Out-Null

        # A watcher runs for months. If every quiet sweep logged a line, the
        # real events would be buried.
        @(Get-Content -LiteralPath $script:logFile).Count | Should -Be $linesAfterStartup
    }
}

Describe 'Get-ExitCode' {
    It 'maps <label> to <expected>' -ForEach @(
        @{ label = 'clean'; expected = 0; counts = @{ fixed = 0; warned = 0; error = 0 }; rootFailed = $false }
        @{ label = 'changed'; expected = 1; counts = @{ fixed = 3; warned = 0; error = 0 }; rootFailed = $false }
        @{ label = 'warned'; expected = 2; counts = @{ fixed = 0; warned = 1; error = 0 }; rootFailed = $false }
        @{ label = 'errored'; expected = 3; counts = @{ fixed = 0; warned = 0; error = 2 }; rootFailed = $false }
        @{ label = 'root failure'; expected = 4; counts = @{ fixed = 0; warned = 0; error = 0 }; rootFailed = $true }
    ) {
        $summary = [PSCustomObject]@{ Counts = $counts; RootFailed = $rootFailed }
        Get-ExitCode -Summary $summary | Should -Be $expected
    }

    It 'ranks errors above changes, so a partly-failed run never reports success' {
        $summary = [PSCustomObject]@{ Counts = @{ fixed = 5; warned = 1; error = 1 }; RootFailed = $false }
        Get-ExitCode -Summary $summary | Should -Be 3
    }
}

Describe 'Invoke-LogRotation' {
    BeforeEach {
        $script:root = New-TestRoot
        $script:logFile = Join-Path $script:root 'rotate.log'
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'does nothing while the log is under the limit' {
        Set-Content -LiteralPath $script:logFile -Value 'small'
        Invoke-LogRotation -Path $script:logFile -MaxSizeMB 10 -RetentionCount 5 | Should -BeFalse
        Test-Path -LiteralPath "$($script:logFile).1" | Should -BeFalse
    }

    It 'rolls the log once it exceeds the limit' {
        Set-Content -LiteralPath $script:logFile -Value ('x' * 1200000)  # ~1.2 MB
        Invoke-LogRotation -Path $script:logFile -MaxSizeMB 1 -RetentionCount 3 | Should -BeTrue

        Test-Path -LiteralPath "$($script:logFile).1" | Should -BeTrue
        Test-Path -LiteralPath $script:logFile | Should -BeFalse
    }

    It 'keeps no more than RetentionCount rolled files' {
        1..4 | ForEach-Object { Set-Content -LiteralPath "$($script:logFile).$_" -Value "gen$_" }
        Set-Content -LiteralPath $script:logFile -Value ('x' * 1200000)

        Invoke-LogRotation -Path $script:logFile -MaxSizeMB 1 -RetentionCount 3 | Should -BeTrue

        Test-Path -LiteralPath "$($script:logFile).4" | Should -BeFalse
        @(Get-ChildItem -LiteralPath $script:root -Filter 'rotate.log.*').Count | Should -BeLessOrEqual 3
    }

    It 'is disabled by MaxSizeMB 0' {
        Set-Content -LiteralPath $script:logFile -Value ('x' * 1200000)
        Invoke-LogRotation -Path $script:logFile -MaxSizeMB 0 -RetentionCount 5 | Should -BeFalse
    }
}

Describe 'Test-Preflight' {
    BeforeEach {
        $script:root = New-TestRoot
        Set-GuardianContext -Root $script:root
    }
    AfterEach { Remove-TestRoot -Path $script:root }

    It 'passes for a normal folder and resolvable principals' {
        # -SkipSafetyGuard because the test root lives under the temp directory,
        # which on Windows sits inside %SystemDrive%\Users - a tree the safety
        # guard is right to refuse for a real deployment. The guard's own
        # behaviour is asserted by the next test rather than disabled silently.
        (Test-Preflight -Path $script:root -Principals $script:SystemPrincipals -SkipSafetyGuard).Passed |
            Should -BeTrue
    }

    It 'refuses a root inside the protected user-profile tree' {
        # The temp root is genuinely under C:\Users, so this proves the guard
        # fires on a real path and not just on a hardcoded system directory.
        $r = Test-Preflight -Path $script:root -Principals $script:SystemPrincipals
        $r.Passed | Should -BeFalse
        ($r.Problems -join ' ') | Should -Match 'protected system path'
    }

    It 'fails when the root does not exist' {
        $r = Test-Preflight -Path (Join-Path $script:root 'nope')
        $r.Passed | Should -BeFalse
        $r.Problems -join ' ' | Should -Match 'does not exist'
    }

    It 'fails when the root is a file, not a directory' {
        $f = Join-Path $script:root 'afile.txt'
        Set-Content -LiteralPath $f -Value 'x'
        $r = Test-Preflight -Path $f
        $r.Passed | Should -BeFalse
        $r.Problems -join ' ' | Should -Match 'is a file'
    }

    It 'fails on an unresolvable principal before anything is written' {
        $r = Test-Preflight -Path $script:root -Principals @("NOSUCH\ghost-$([guid]::NewGuid().ToString('N'))")
        $r.Passed | Should -BeFalse
        $r.Problems -join ' ' | Should -Match 'does not resolve'
    }

    It 'refuses a dangerous root, and accepts it when the guard is skipped' {
        (Test-Preflight -Path 'C:\Windows').Passed | Should -BeFalse
        # -Force still requires the path to be real and readable, so this only
        # asserts the safety guard itself is what was bypassed.
        (Test-Preflight -Path 'C:\Windows' -SkipSafetyGuard).Problems |
            Where-Object { $_ -match 'protected system path' } | Should -BeNullOrEmpty
    }
}

Describe 'Scale' -Tag 'Benchmark' {
    # Excluded from the default CI run. This measures the real cost of a sweep
    # at production scale, so the README can quote a measured number instead of
    # a guess.
    BeforeAll {
        $script:benchRoot = New-TestRoot
        $parts = $script:Me -split '\\'
        Set-GuardianContext -Root $script:benchRoot -DomainName $parts[0] -BrowsePrincipal $script:Me
        1..3000 | ForEach-Object {
            New-Item -ItemType Directory -Path (Join-Path $script:benchRoot "user$_") -Force | Out-Null
        }
    }
    AfterAll { Remove-TestRoot -Path $script:benchRoot }

    It 'sweeps 3,000 folders and reports the elapsed time' {
        $first = Invoke-Sweep -Reason 'startup'
        $second = Invoke-Sweep -Reason 'fallback'

        # Report the composition, not just the clock. Every folder here is named
        # userN, which resolves to no directory account, so the number is
        # dominated by failed SID lookups and includes no ACL writes. A real
        # root of resolvable users pays a directory lookup the LSA cache serves
        # warm, plus one ACL read per folder. Quote this figure with its shape.
        Write-Information -MessageData ("  cold sweep : {0}s over {1} folder(s)" -f $first.DurationSeconds, $first.Total) -InformationAction Continue
        Write-Information -MessageData ("  warm sweep : {0}s over {1} folder(s)" -f $second.DurationSeconds, $second.Total) -InformationAction Continue
        Write-Information -MessageData ("  warm counts: fixed={0} unchanged={1} skipped={2} warned={3} error={4}" -f `
                $second.Counts['fixed'], $second.Counts['unchanged'], $second.Counts['skipped'], `
                $second.Counts['warned'], $second.Counts['error']) -InformationAction Continue

        $first.Total | Should -BeGreaterOrEqual 3000
        $first.RootFailed | Should -BeFalse
        $second.Counts['fixed'] | Should -Be 0
        $second.Counts['error'] | Should -Be 0
    }
}

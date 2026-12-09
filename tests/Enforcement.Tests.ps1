#Requires -Version 5.1
<#
    Pester 5 scenario tests: a folder tree goes in, one or more sweeps run, and
    the assertions are about the ACLs on disk and the reported counts.

    Real directories and real ACLs, like Guardian.Tests.ps1. Only lookups and
    listings are ever mocked, to force failures a test machine cannot stage.
#>

BeforeDiscovery {
    $script:elevated = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

    It 'removes an object entry, which .NET does not list, from a folder and from the root' {
        $f = New-TestFolder $script:MyLeaf
        Invoke-Sweep -Reason 'startup' | Out-Null
        Add-ObjectAce -Path $f -Sid $script:Everyone
        Add-ObjectAce -Path $script:root -Sid $script:Everyone
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        (Get-Acl -LiteralPath $f).Sddl | Should -Match '\(OA;'

        (Invoke-Sweep -Reason 'fallback').Counts['fixed'] | Should -Be 2

        (Get-Acl -LiteralPath $f).Sddl | Should -Not -Match '\(OA;'
        (Get-Acl -LiteralPath $script:root).Sddl | Should -Not -Match '\(OA;'
        Invoke-Sweep -Reason 'fallback' | Out-Null
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'takes a folder back from an owner who is not an administrator' -Skip:(-not $script:elevated) {
        $f = New-TestFolder $script:MyLeaf
        Invoke-Sweep -Reason 'startup' | Out-Null
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetOwner($script:MySid)
        Set-DirectoryAcl -Path $f -Acl $acl
        $script:CanSetOwner = $true

        Invoke-Sweep -Reason 'fallback' | Out-Null

        (Get-Acl -LiteralPath $f).GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        (Invoke-Sweep -Reason 'fallback').Counts['fixed'] | Should -Be 0
        (Get-Summary).compliant | Should -BeTrue
        (Get-Summary).ownerChecked | Should -BeTrue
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

Describe 'A folder that was somebody else''s' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'stays locked when it has an entry for <label>, even after the state file is lost' -ForEach @(
        @{ label = 'a deleted account'; who = 'DeadSid' }
        @{ label = 'another user'; who = 'GuestSid' }
    ) {
        # The username has been given to somebody new. The folder still carries
        # the previous person's SID, and the first lock removes it.
        $f = New-TestFolder $script:MyLeaf -Allow 'S-1-5-18', 'S-1-5-32-544', (Get-Variable $who -Scope Script -ValueOnly) -Protected

        foreach ($reason in 'startup', 'fallback', 'fallback') {
            (Invoke-Sweep -Reason $reason).Counts['warned'] | Should -Be 1
            Get-AllowSid $f | Should -Be (Join-Sid)
        }
        (Get-Summary).compliant | Should -BeFalse

        if (Test-Path -LiteralPath $script:StatePath) { Remove-Item -LiteralPath $script:StatePath }
        (Invoke-Sweep -Reason 'fallback').Counts['warned'] | Should -Be 1
        Get-AllowSid $f | Should -Be (Join-Sid)
        Get-Content -LiteralPath $script:logFile -Raw | Should -Match '-ApproveFolder'
    }

    It 'is locked when the name now belongs to a different SID than the recorded one' {
        $f = New-TestFolder $script:MyLeaf
        Invoke-Sweep -Reason 'startup' | Out-Null
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        Update-FolderState { param($state) $state[$f].sid = $script:DeadSid.Value }

        (Invoke-Sweep -Reason 'fallback').Counts['warned'] | Should -Be 1

        Get-AllowSid $f | Should -Be (Join-Sid)
        (Read-FolderState)[$f].sid | Should -Be $script:DeadSid.Value
    }

    It 'is not assumed because a colleague was added by hand' {
        $f = New-TestFolder $script:MyLeaf -Allow 'S-1-5-32-544', $script:MySid, $script:GuestSid -Protected

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 0
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        Invoke-Sweep -Reason 'fallback' | Out-Null
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'is not assumed because the built-in Administrator has an entry' {
        $f = New-TestFolder $script:MyLeaf -Allow 'S-1-5-32-544', "$($script:GuestSid.AccountDomainSid)-500" -Protected

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 0
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        Invoke-Sweep -Reason 'fallback' | Out-Null
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'is not assumed because the root hands down a personal entry' {
        $f = New-TestFolder $script:MyLeaf
        # The folder inherits the others, and not the owner of the name.
        Set-ManagedAcl -Path $script:root -DesiredAces (Get-DesiredAceSet -ListOnlySid $script:MySid `
                -FullControlSids 'S-1-5-32-544', $script:GuestSid, $script:DeadSid)
        Get-AllowSid $f | Should -Not -Match $script:MySid

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 0
        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
    }
}

Describe 'A folder that is not a user account' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'gets its own warning when locking the root is what closes it' {
        Set-TestAcl -Path $script:root -Allow 'S-1-5-18', 'S-1-5-32-544', $script:MySid, $script:Everyone -Protected
        $f = New-TestFolder 'dept-inbox'

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 1

        Get-Content -LiteralPath $script:logFile -Raw | Should -Match "WARN: '[^']+dept-inbox'.+Everyone.+-SharedFolder 'dept-inbox=GROUP'"
        Get-AllowSid $f | Should -Be (Join-Sid)
        (Invoke-Sweep -Reason 'fallback').Counts['skipped'] | Should -Be 1
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'is locked and warned about once when a broad group is on its own list' {
        $f = New-TestFolder 'old-transfers' -Allow 'S-1-5-32-544', $script:Everyone -Protected

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 1
        Get-AllowSid $f | Should -Be (Join-Sid)
        (Invoke-Sweep -Reason 'fallback').Counts['skipped'] | Should -Be 1
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'is locked and warned about once when it has an object entry' {
        $f = New-TestFolder 'old-transfers' -Allow 'S-1-5-18', 'S-1-5-32-544', $script:MySid -Protected
        Set-ManagedAcl -Path $f -DesiredAces (Get-DesiredAceSet -FullControlSids $script:AdminSids)
        Add-ObjectAce -Path $f -Sid $script:Everyone

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 1
        (Get-Acl -LiteralPath $f).Sddl | Should -Not -Match '\(OA;'
        Get-AllowSid $f | Should -Be (Join-Sid)
        (Invoke-Sweep -Reason 'fallback').Counts['skipped'] | Should -Be 1
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'is left as it is, with a warning every sweep, when a smaller group has access' {
        $f = New-TestFolder 'finance' -Allow 'S-1-5-32-544', 'S-1-5-32-551' -Protected
        $before = Get-AllowSid $f

        foreach ($reason in 'startup', 'fallback') {
            (Invoke-Sweep -Reason $reason).Counts['warned'] | Should -Be 1
            Get-AllowSid $f | Should -Be $before
        }
        (Get-Summary).compliant | Should -BeFalse
    }

    It 'is skipped when it belonged to a leaver' {
        $f = New-TestFolder 'somebody-who-left' -Allow 'S-1-5-18', 'S-1-5-32-544', $script:DeadSid -Protected
        $before = Get-AllowSid $f
        Invoke-Sweep -Reason 'startup' | Out-Null

        (Invoke-Sweep -Reason 'fallback').Counts['skipped'] | Should -Be 1

        Get-AllowSid $f | Should -Be $before
        (Get-Summary).compliant | Should -BeTrue
    }
}

Describe '-SharedFolder' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'gives <label> and then settles' -ForEach @(
        @{ label = 'the group Modify'; group = 'S-1-5-32-545' }
        @{ label = 'nobody but administrators access when there is no group'; group = $null }
    ) {
        $sid = [System.Security.Principal.SecurityIdentifier[]]@($group | Where-Object { $_ })
        # Named after a real account, to prove the list wins.
        $f = New-TestFolder $script:MyLeaf
        Use-Scenario @{ SharedFolders = @{ $script:MyLeaf = $sid | Select-Object -First 1 } }

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 0
        Get-AllowSid $f | Should -Be (Join-Sid $sid)

        (Invoke-Sweep -Reason 'fallback').Counts['unchanged'] | Should -Be 1
        (Get-Summary).compliant | Should -BeTrue
    }
}

Describe 'Links and hidden folders' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'warns about a junction and writes neither to it nor behind it' {
        $target = Join-Path $script:out 'moved'
        New-Item -ItemType Directory -Path $target | Out-Null
        Set-TestAcl -Path $target -Allow $script:MySid, $script:Everyone -Protected
        $link = Join-Path $script:root $script:MyLeaf
        New-Item -ItemType Junction -Path $link -Target $target | Out-Null
        $before = (Get-Acl -LiteralPath $link).AreAccessRulesProtected

        foreach ($reason in 'startup', 'fallback') {
            (Invoke-Sweep -Reason $reason).Counts['warned'] | Should -Be 1
        }

        (Get-Acl -LiteralPath $link).AreAccessRulesProtected | Should -Be $before
        Get-AllowSid $target | Should -Match 'S-1-1-0'
        (Get-Summary).compliant | Should -BeFalse
    }

    It 'warns about a name ending in "<_>", and leaves the folder without it alone' -ForEach ' ', '.' {
        # An ordinary path to the odd one leads to its twin.
        $f = New-TestFolder $script:MyLeaf -Allow $script:MySid, $script:Everyone
        New-OddFolder "$($script:MyLeaf)$_"

        foreach ($reason in 'startup', 'fallback') {
            (Invoke-Sweep -Reason $reason).Counts['warned'] | Should -Be 1
            Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        }
        (Get-Summary).errors | Should -Be 0
        (Get-Summary).compliant | Should -BeFalse
        (Read-FolderState).Count | Should -Be 1
        Approve-Folder -Name "$($script:MyLeaf)$_" | Should -Be 4
    }

    It 'enforces a hidden folder' {
        $f = New-TestFolder 'hidden-drop' -Allow $script:MySid, $script:Everyone -Protected
        (Get-Item -LiteralPath $f).Attributes = 'Directory, Hidden'

        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 1
        Get-AllowSid $f | Should -Be (Join-Sid)
    }

    It 'ignores a Windows folder only when it is hidden and system too' {
        $f = New-TestFolder 'DfsrPrivate' -Allow $script:MySid, $script:Everyone -Protected
        (Get-Item -LiteralPath $f).Attributes = 'Directory, Hidden, System'
        (Invoke-Sweep -Reason 'startup').Counts['warned'] | Should -Be 0
        Get-AllowSid $f | Should -Match 'S-1-1-0'

        (Get-Item -LiteralPath $f -Force).Attributes = 'Directory'
        (Invoke-Sweep -Reason 'fallback').Counts['warned'] | Should -Be 1
        Get-AllowSid $f | Should -Be (Join-Sid)
    }
}

Describe 'How a sweep runs' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'gives every folder the same verdict in a dry run and in the real run' {
        Set-TestAcl -Path $script:root -Allow 'S-1-5-18', 'S-1-5-32-544', $script:MySid, $script:Everyone -Protected
        New-TestFolder $script:MyLeaf | Out-Null
        New-TestFolder 'dept-inbox' | Out-Null
        New-TestFolder 'exposed' -Allow $script:Everyone | Out-Null
        New-TestFolder 'finance' -Allow 'S-1-5-32-551' -Protected | Out-Null
        New-TestFolder 'left' -Allow $script:DeadSid -Protected | Out-Null
        New-TestFolder 'listed' | Out-Null
        $shared = @{ SharedFolders = @{ listed = $null } }
        $before = Get-ChildItem -LiteralPath $script:root | ForEach-Object { (Get-Acl -LiteralPath $_.FullName).Sddl }

        $script:carryOut = ${function:Invoke-FolderPlan}
        Mock Invoke-FolderPlan {
            $status = & $script:carryOut -Plan $Plan
            $script:seen += "$(Split-Path $Plan.Path -Leaf)=$status"
            $status
        }
        $script:seen = @()
        Use-Scenario ($shared + @{ DryRun = $true })
        $dry = Invoke-Sweep -Reason 'startup'
        $dryRunSaw = $script:seen -join ' '
        Get-ChildItem -LiteralPath $script:root | ForEach-Object { (Get-Acl -LiteralPath $_.FullName).Sddl } | Should -Be $before
        Test-Path -LiteralPath $script:StatePath | Should -BeFalse

        $script:seen = @()
        Use-Scenario $shared
        $real = Invoke-Sweep -Reason 'startup'

        $script:seen.Count | Should -Be 6
        $script:seen -join ' ' | Should -Be $dryRunSaw
        ($real.Counts.Values -join ' ') | Should -Be ($dry.Counts.Values -join ' ')
        $real.Counts['error'] | Should -Be 0
    }

    It 'locks the user folders before it touches the root' {
        $f = New-TestFolder $script:MyLeaf
        Mock Set-RootAcl { $script:userFolderAtRootTime = Get-AllowSid $f; 'fixed' }
        Invoke-Sweep -Reason 'startup' | Out-Null
        $script:userFolderAtRootTime | Should -Be (Join-Sid $script:MySid)
    }

    It 'touches no subfolder when it may not change the root' {
        # Mocked, because an elevated run may change any root.
        $f = New-TestFolder $script:MyLeaf
        Mock Test-CanChangeAcl { throw 'Access is denied' }

        $s = Invoke-Sweep -Reason 'startup'

        Get-ExitCode -Summary $s | Should -Be 4
        $s.RootFailed | Should -BeTrue
        (Get-Acl -LiteralPath $f).AreAccessRulesProtected | Should -BeFalse
        (Get-Summary).compliant | Should -BeFalse
        Test-Path -LiteralPath $script:StatePath | Should -BeFalse
    }

    It 'still reports a root failure when the root write itself fails' {
        New-TestFolder $script:MyLeaf | Out-Null
        Mock Set-ManagedAcl { throw 'Access is denied' } -ParameterFilter { $Path -eq $script:root }

        $s = Invoke-Sweep -Reason 'startup'

        $s.Counts['fixed'] | Should -Be 1
        Get-ExitCode -Summary $s | Should -Be 4
        (Get-Summary).rootFailed | Should -BeTrue
    }

    It 'can tell whether it may change a folder, without changing it' {
        $before = (Get-Acl -LiteralPath $script:root).Sddl
        { Test-CanChangeAcl -Path $script:root } | Should -Not -Throw
        (Get-Acl -LiteralPath $script:root).Sddl | Should -Be $before
        { Test-CanChangeAcl -Path (Join-Path $script:root 'nope') } | Should -Throw
    }

    It 'writes nothing while the state file is damaged' {
        $f = New-TestFolder 'exposed' -Allow $script:MySid, $script:Everyone -Protected
        New-Item -ItemType Directory -Path (Split-Path $script:StatePath) | Out-Null
        Set-Content -LiteralPath $script:StatePath -Value '{ "folders": ['

        $s = Invoke-Sweep -Reason 'fallback'

        Get-ExitCode -Summary $s | Should -Be 4
        Get-AllowSid $f | Should -Match 'S-1-1-0'
        (Get-Acl -LiteralPath $script:root).AreAccessRulesProtected | Should -BeFalse
        (Get-Summary).compliant | Should -BeFalse
        (Get-Summary).aborted | Should -BeTrue
    }

    It 'never replaces a record, and forgets a folder that is gone' {
        $f = New-TestFolder $script:MyLeaf
        $goneFolder = Join-Path $script:root 'gone'
        $elsewhere = 'D:\Other\a.smith'
        $stale = Read-FolderState
        Update-FolderState {
            param($state)
            $state[$f] = New-FolderRecord -Path $f -Sid $script:GuestSid
            $state[$goneFolder] = New-FolderRecord -Path $goneFolder
            $state[$elsewhere] = New-FolderRecord -Path $elsewhere
        }
        # A sweep that started before the approval above was made.
        Save-SweepState -State $stale -Children (Get-Item -LiteralPath $f) -Plans (Get-FolderPlan -Folder $f -State $stale)
        (Read-FolderState)[$f].sid | Should -Be $script:GuestSid.Value

        Invoke-Sweep -Reason 'fallback' | Out-Null
        $state = Read-FolderState
        $state.ContainsKey($goneFolder) | Should -BeFalse
        $state.ContainsKey($elsewhere) | Should -BeTrue
    }
}

Describe 'ConvertTo-SharedFolderMap' {
    It 'reads one string or several, and cuts at the last equals sign' {
        foreach ($value in @(, @('inbox=Finance Team|tmp|a=b=CONTOSO\hr|c=d=')), @(, @('inbox=Finance Team', 'tmp', 'a=b=CONTOSO\hr', 'c=d='))) {
            $map = ConvertTo-SharedFolderMap -Value $value[0] -DomainName 'CONTOSO'
            $map.Count | Should -Be 4
            $map['INBOX'] | Should -Be 'CONTOSO\Finance Team'
            $map['tmp'] | Should -Be ''
            $map['a=b'] | Should -Be 'CONTOSO\hr'
            $map['c=d'] | Should -Be ''
        }
    }

    It 'refuses <_>' -ForEach @('a=X|A=Y', '=X', 'a\b=X') {
        { ConvertTo-SharedFolderMap -Value $_ } | Should -Throw
    }
}

Describe 'When account lookups cannot be trusted' {
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'changes nothing with a wrong -Domain, and does not call that compliant' {
        $f = New-TestFolder $script:MyLeaf
        Invoke-Sweep -Reason 'startup' | Out-Null
        $before = Get-AllowSid $f
        Use-Scenario @{ DomainName = 'NOSUCHDOMAIN' }

        $s = Invoke-Sweep -Reason 'fallback'

        Get-ExitCode -Summary $s | Should -Be 4
        (Get-Summary).compliant | Should -BeFalse
        Get-AllowSid $f | Should -Be $before
    }

    It 'changes nothing when not one of five folders is an account' {
        $f = New-TestFolder 'shared0' -Allow $script:MySid, $script:Everyone -Protected
        1..4 | ForEach-Object { New-TestFolder "shared$_" | Out-Null }

        $s = Invoke-Sweep -Reason 'startup'

        Get-ExitCode -Summary $s | Should -Be 4
        Get-AllowSid $f | Should -Match 'S-1-1-0'
        (Get-Acl -LiteralPath $script:root).AreAccessRulesProtected | Should -BeFalse

        # Listed folders are not evidence either way.
        Use-Scenario @{ SharedFolders = @{ shared1 = $null } }
        Get-ExitCode -Summary (Invoke-Sweep -Reason 'startup') | Should -Be 2
    }

    It 'stops when most known accounts vanish at once, but not for leavers who went one by one' {
        New-TestFolder $script:MyLeaf | Out-Null
        $names = 1..5 | ForEach-Object { "user$_" }
        foreach ($n in $names) { New-TestFolder $n -Allow 'S-1-5-32-544', $script:DeadSid -Protected | Out-Null }
        Invoke-Sweep -Reason 'startup' | Out-Null
        $setMissing = {
            param([bool]$Missing)
            Update-FolderState {
                param($state)
                foreach ($n in $names) {
                    $p = Join-Path $script:root $n
                    $state[$p] = New-FolderRecord -Path $p -Sid $script:DeadSid -Missing:$Missing
                }
            }
        }

        & $setMissing $false
        Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 4
        Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 4

        & $setMissing $true
        Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 0

        # One more leaver is noted, and no longer counts at the next sweep.
        Update-FolderState { param($state) $state[(Join-Path $script:root 'user1')].missing = $false }
        Invoke-Sweep -Reason 'fallback' | Out-Null
        (Read-FolderState)[(Join-Path $script:root 'user1')].missing | Should -BeTrue
    }

    Context 'Names that now belong to other SIDs' {
        BeforeEach {
            # Six users, whose SIDs come from $script:rids.
            $script:names = 1..6 | ForEach-Object { "user$_" }
            $script:rids = @{}
            foreach ($n in $script:names) { $script:rids[$n] = 987600 + [int]$n.Substring(4) }
            Mock Find-Account {
                $leaf = ($Name -split '\\')[-1]
                New-Object ScanFolderGuardian.Account -Property @{ Name = $leaf; Use = 1; Sid = "$($script:GuestSid.AccountDomainSid)-$($script:rids[$leaf])" }
            } -ParameterFilter { $Name -like '*\user?' }
            $script:folders = foreach ($n in $script:names) { New-TestFolder $n }
            Invoke-Sweep -Reason 'startup' | Out-Null
            Invoke-Sweep -Reason 'fallback' | Out-Null
            (Get-Summary).compliant | Should -BeTrue
        }

        It 'stops when most of them change at once, as after a switch to another domain' {
            $before = $script:folders | ForEach-Object { Get-AllowSid $_ }
            foreach ($n in $script:names[0..3]) { $script:rids[$n] += 100 }

            foreach ($i in 1, 2) { Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 4 }

            $script:folders | ForEach-Object { Get-AllowSid $_ } | Should -Be $before
            (Get-Summary).aborted | Should -BeTrue

            # Approving them works while the sweep is stopped.
            Approve-Folder -Name $script:names[0..3] | Should -Be 1
            Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 0
        }

        It 'stops as well when only <_> keeps the folders open' -ForEach 'the root', 'a broad group' {
            # As after a copy to a new server without the permissions.
            Set-TestAcl -Path $script:root -Allow $script:Everyone
            foreach ($f in $script:folders) {
                if ($_ -eq 'the root') { Set-TestAcl -Path $f }
                else { Set-TestAcl -Path $f -Allow $script:Everyone -Protected }
            }
            $before = $script:folders | ForEach-Object { Get-AllowSid $_ }
            $before | Should -Match 'S-1-1-0'
            foreach ($n in $script:names) { $script:rids[$n] += 100 }

            foreach ($i in 1, 2) { Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 4 }

            $script:folders | ForEach-Object { Get-AllowSid $_ } | Should -Be $before
            (Get-Summary).aborted | Should -BeTrue
        }

        It 'approves many folders without reading the state file for each' {
            foreach ($n in $script:names[0..3]) { $script:rids[$n] += 100 }
            $script:readState = ${function:Read-FolderState}
            Mock Read-FolderState { & $script:readState }

            Approve-Folder -Name ($script:names[0..2] + 'USER4') | Should -Be 1

            # Once to change it, and once for all the folders.
            Should -Invoke Read-FolderState -Times 2 -Exactly
            foreach ($i in 0..3) { Get-AllowSid $script:folders[$i] | Should -Be (Join-Sid "$($script:GuestSid.AccountDomainSid)-$($script:rids[$script:names[$i]])") }
            (Invoke-Sweep -Reason 'fallback').Counts['unchanged'] | Should -Be 6
        }

        It 'approves nothing when two folders differ only in case' {
            Mock Get-ChildItem { [System.IO.DirectoryInfo[]]@("$($script:root)\user1", "$($script:root)\USER1", "$($script:root)\user2") }
            Mock Update-FolderState { }
            Approve-Folder -Name 'user2', 'user1' | Should -Be 4
            Should -Invoke Update-FolderState -Times 0 -Exactly
        }

        It 'adds names that changed and names that vanished together' {
            foreach ($n in $script:names[0..1]) { $script:rids[$n] += 100 }
            Mock Find-Account { New-Object ScanFolderGuardian.Account -Property @{ Error = 1332 } } -ParameterFilter { $Name -match '\\user[34]$' }
            Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 4
        }

        It 'goes on locking reused names that turn up one by one' {
            foreach ($i in 0..5) {
                $script:rids[$script:names[$i]] += 100
                (Invoke-Sweep -Reason 'fallback').Counts['warned'] | Should -Be ($i + 1)
                Get-AllowSid $script:folders[$i] | Should -Be (Join-Sid)
            }
        }

        It 'does not count folders that are already locked when the service accounts change' {
            # Listed as shared, the sixth is not a known user. That leaves five.
            $listed = @{ SharedFolders = @{ user6 = $null } }
            Use-Scenario $listed
            foreach ($n in $script:names[0..2]) {
                $script:rids[$n] += 100
                Get-ExitCode -Summary (Invoke-Sweep -Reason 'fallback') | Should -Be 2
            }

            foreach ($service in @('S-1-5-19'), @()) {
                Use-Scenario ($listed + @{ ServiceSid = $service })
                $s = Invoke-Sweep -Reason 'startup'
                $s.Aborted | Should -BeFalse
                $s.Counts['warned'] | Should -Be 3
                foreach ($f in $script:folders[0..2]) { Get-AllowSid $f | Should -Be (Join-Sid $service) }
                foreach ($i in 3, 4) {
                    $user = "$($script:GuestSid.AccountDomainSid)-$($script:rids[$script:names[$i]])"
                    Get-AllowSid $script:folders[$i] | Should -Be (Join-Sid ($service + $user))
                }
                (Invoke-Sweep -Reason 'fallback').Counts['unchanged'] | Should -Be 3
            }
        }
    }

    It 'finds no problem with <_>, and one with an empty domain' -ForEach @($env:COMPUTERNAME, 'BUILTIN') {
        Get-DomainProblem -DomainName $_ | Should -Be ''
        Get-DomainProblem -DomainName '' | Should -Not -Be ''
    }

    It 'accepts a domain that only its users prove, such as one given by its DNS name' {
        $domainSid = $script:GuestSid.AccountDomainSid
        Mock Find-Account { New-Object ScanFolderGuardian.Account -Property @{ Error = 1332 } } -ParameterFilter { $Name -eq 'contoso.com\' }
        Mock Find-Account { New-Object ScanFolderGuardian.Account -Property @{ Name = 'krbtgt'; Use = 1; Sid = "$domainSid-502" } } `
            -ParameterFilter { $Name -eq 'contoso.com\krbtgt' }
        Get-DomainProblem -DomainName 'contoso.com' | Should -Be ''
    }
}

Describe 'The script as a process' {
    BeforeAll {
        function Invoke-Guardian {
            <#
                Runs the real script once, in this PowerShell edition. Always a
                temp root, -SweepOnly, and its own state file and log.
            #>
            param([string[]]$With = @())
            $fixed = '-RootPath', $script:root, '-SweepOnly', '-StateFile', $script:StatePath, '-LogFile', $script:logFile,
            '-JsonSummaryPath', $script:jsonFile, '-Domain', $script:MyDomain, '-BrowseGroup', $script:Me, '-Force'
            & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $script:ScriptPath @fixed @With | Out-Null
            return $LASTEXITCODE
        }
        $script:ScriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'src\ScanFolderAclGuardian.ps1'
    }
    BeforeEach { Initialize-Scenario }
    AfterEach {
        Remove-TestRoot $script:root
        Remove-TestRoot $script:out
    }

    It 'approves a quarantined folder from another process' {
        $f = New-TestFolder $script:MyLeaf -Allow 'S-1-5-32-544', $script:DeadSid -Protected
        Invoke-Sweep -Reason 'startup' | Out-Null
        Get-AllowSid $f | Should -Be (Join-Sid)

        Invoke-Guardian '-ApproveFolder', $script:MyLeaf | Should -Be 1

        Get-AllowSid $f | Should -Be (Join-Sid $script:MySid)
        (Invoke-Sweep -Reason 'fallback').Counts['unchanged'] | Should -Be 1
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'approves nothing when one of the names is wrong' {
        $f = New-TestFolder $script:MyLeaf -Allow 'S-1-5-32-544', $script:DeadSid -Protected
        New-TestFolder 'dept' | Out-Null
        Invoke-Sweep -Reason 'startup' | Out-Null

        foreach ($bad in 'dept', 'nope', '..') {
            Invoke-Guardian '-ApproveFolder', "$($script:MyLeaf)|$bad" | Should -Be 4
        }
        Get-AllowSid $f | Should -Be (Join-Sid)
        (Read-FolderState)[$f].quarantined | Should -BeTrue
    }

    It 'takes lists as one string, then settles' {
        New-TestFolder $script:MyLeaf | Out-Null
        $inbox = New-TestFolder 'dept inbox'
        $temp = New-TestFolder 'tmp'
        $lists = '-SharedFolder', 'dept inbox=BUILTIN\Users|tmp', '-ServiceAccount', 'NT AUTHORITY\LOCAL SERVICE,NT AUTHORITY\NETWORK SERVICE'
        $services = 'S-1-5-19', 'S-1-5-20'

        Invoke-Guardian $lists | Should -Be 1
        Get-AllowSid $inbox | Should -Be (Join-Sid ($services + 'S-1-5-32-545'))
        Get-AllowSid $temp | Should -Be (Join-Sid $services)
        Invoke-Guardian $lists | Should -Be 0
        (Get-Summary).compliant | Should -BeTrue
    }

    It 'exits with 4 and says why when there is <label>' -ForEach @(
        @{ label = 'no -RootPath'; with = @() }
        @{ label = 'a blank -RootPath'; with = '-RootPath', ' ' }
    ) {
        # -DryRun, so that this stays harmless if a default ever comes back.
        $fixed = '-SweepOnly', '-DryRun', '-StateFile', $script:StatePath, '-LogFile', $script:logFile
        $null | & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script:ScriptPath @fixed @with | Out-Null
        $LASTEXITCODE | Should -Be 4
        Get-Content -LiteralPath $script:logFile | Should -Match 'ERROR: Which folder should be protected\? Pass -RootPath\.'
        Test-Path -LiteralPath (Split-Path $script:StatePath) | Should -BeFalse
    }

    It 'exits with 4 when the list for -ApproveFolder is <list>' -ForEach @(
        @{ list = '$null' }
        @{ list = '@()' }
    ) {
        # -Command, because -File can pass neither. -DryRun, so that an ignored
        # list stays harmless.
        $line = "& '$($script:ScriptPath)' -RootPath '$($script:root)' -SweepOnly -DryRun -Force " +
            "-StateFile '$($script:StatePath)' -LogFile '$($script:logFile)' -ApproveFolder $list; exit `$LASTEXITCODE"
        & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command $line | Out-Null
        $LASTEXITCODE | Should -Be 4
        Get-Content -LiteralPath $script:logFile | Should -Match 'ERROR: -ApproveFolder needs a folder name'
    }

    It 'exits with 4 and changes nothing for <label>' -ForEach @(
        @{ label = 'a wrong domain'; with = '-Domain', 'NOSUCHDOMAIN' }
        @{ label = 'an unknown shared folder group'; with = '-SharedFolder', 'dept=NOSUCH\ghosts' }
        @{ label = 'a folder listed twice'; with = '-SharedFolder', 'a|a' }
        @{ label = 'an approval without a name'; with = '-ApproveFolder', '|' }
    ) {
        $f = New-TestFolder $script:MyLeaf
        $fixed = '-RootPath', $script:root, '-SweepOnly', '-StateFile', $script:StatePath, '-LogFile', $script:logFile, '-Force'
        & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $script:ScriptPath @fixed @with | Out-Null
        $LASTEXITCODE | Should -Be 4
        (Get-Acl -LiteralPath $f).AreAccessRulesProtected | Should -BeFalse
    }
}

#Requires -Version 5.1
<#
    Shared fixtures. Dot-sourced by the test files after the script under test.

    The identities exist on every Windows machine: the current user, the
    built-in Guest account as "some other user", and an unused RID of this
    machine as "an account that has been deleted". The SIDs are put together
    here because tools/check-sanitised.sh rejects a literal one.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Justification = 'Test fixtures. They touch only throwaway temp directories and in-memory variables.')]
param()

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$script:Me = $identity.Name
$script:MySid = $identity.User
$script:MyDomain, $script:MyLeaf = $script:Me -split '\\'
$script:GuestSid = [System.Security.Principal.SecurityIdentifier](
    Get-CimInstance Win32_UserAccount -Filter "LocalAccount = TRUE AND SID LIKE '%-501'").SID
$script:DeadSid = [System.Security.Principal.SecurityIdentifier]"$($script:GuestSid.AccountDomainSid)-987654"
$script:Everyone = [System.Security.Principal.SecurityIdentifier]'S-1-1-0'

function New-TestRoot {
    $p = Join-Path ([System.IO.Path]::GetTempPath()) "sfag-test-$([guid]::NewGuid().ToString('N').Substring(0,12))"
    New-Item -ItemType Directory -Path $p | Out-Null
    return $p
}

function Set-TestAcl {
    <# Replaces a folder's explicit entries with one inheritable Allow entry per SID. #>
    param(
        [string]$Path,
        [System.Security.Principal.SecurityIdentifier[]]$Allow = @(),
        [System.Security.AccessControl.FileSystemRights]$Rights = 'FullControl',
        [switch]$Protected
    )
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection([bool]$Protected, $false)
    foreach ($sid in $Allow) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
                    $sid, $Rights, 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    $info = [System.IO.DirectoryInfo]$Path
    if ($PSVersionTable.PSVersion.Major -gt 5) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $acl) }
    else { $info.SetAccessControl($acl) }
}

function New-TestFolder {
    param([string]$Name, [System.Security.Principal.SecurityIdentifier[]]$Allow = @(), [switch]$Protected)
    $p = Join-Path $script:root $Name
    New-Item -ItemType Directory -Path $p | Out-Null
    if ($Allow -or $Protected) { Set-TestAcl -Path $p -Allow $Allow -Protected:$Protected }
    return $p
}

function Get-AllowSid {
    <# The SIDs a folder grants anything to, sorted, as one string. #>
    param([string]$Path)
    $rules = (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    return (@($rules | Where-Object AccessControlType -EQ 'Allow' | ForEach-Object { $_.IdentityReference.Value }) |
            Sort-Object -Unique) -join ' '
}

function Join-Sid {
    <# The expected value for Get-AllowSid: SYSTEM and Administrators, plus the given SIDs. #>
    param([System.Security.Principal.SecurityIdentifier[]]$Sid = @())
    return (@('S-1-5-18', 'S-1-5-32-544') + @($Sid | ForEach-Object { $_.Value }) | Sort-Object -Unique) -join ' '
}

function Remove-TestRoot {
    param([string]$Path)
    if (-not $Path -or (Split-Path $Path -Leaf) -notlike 'sfag-*' -or -not (Test-Path -LiteralPath $Path)) { return }
    # Folders under test may not grant the current user anything, but the
    # current user owns them, or is an administrator. Links go first, and only
    # the link: a recursive delete in 5.1 walks through a junction.
    Set-TestAcl -Path $Path -Allow $script:MySid
    foreach ($child in ([System.IO.DirectoryInfo]$Path).GetDirectories()) {
        if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { [System.IO.Directory]::Delete($child.FullName); continue }
        Set-TestAcl -Path $child.FullName -Allow $script:MySid
    }
    Remove-Item -LiteralPath $Path -Recurse -Force
    Remove-Item -LiteralPath "$Path-state" -Recurse -Force -ErrorAction SilentlyContinue
}

function Set-GuardianContext {
    <# Populates the script-scope state that the enforcement functions read. #>
    param(
        [string]$Root,
        [string]$DomainName = $script:MyDomain,
        [switch]$DryRun,
        [string]$LogPath = '',
        [string]$JsonPath = '',
        [System.Security.Principal.SecurityIdentifier[]]$ServiceSid = @(),
        [System.Security.Principal.SecurityIdentifier]$BrowseSid,
        [hashtable]$SharedFolders = @{}
    )
    $script:Root = $Root
    $script:DomainName = $DomainName
    $script:IsDryRun = [bool]$DryRun
    $script:UserRights = 'Modify'
    $script:UserRightsValue = [System.Security.AccessControl.FileSystemRights]'Modify'
    $script:StatePath = "$Root-state\ApprovedFolders.json"
    $script:LogPath = $LogPath
    $script:JsonPath = $JsonPath
    $script:MaxLogSize = 10
    $script:LogRetention = 5
    $script:ServicePrincipals = @()
    $script:BrowsePrincipal = ''
    $script:AdminSids = [System.Security.Principal.SecurityIdentifier[]]@('S-1-5-18', 'S-1-5-32-544') + $ServiceSid
    $script:BrowseSid = $BrowseSid
    $script:SharedFolders = $SharedFolders
    $script:CanSetOwner = $false
}

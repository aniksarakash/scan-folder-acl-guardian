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

if (-not ('ScanFolderGuardian.OddFolder' -as [type])) {
    Add-Type -Namespace ScanFolderGuardian -Name OddFolder -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern bool CreateDirectory(string path, IntPtr security);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern bool RemoveDirectory(string path);
'@
}

function New-OddFolder {
    <# A folder whose name ends in a space or a dot, which an ordinary path cannot reach. #>
    param([string]$Name)
    if (-not [ScanFolderGuardian.OddFolder]::CreateDirectory("\\?\$($script:root)\$Name", [IntPtr]::Zero)) { throw "Cannot create '$Name'." }
}

function Add-ObjectAce {
    <#
        Adds an object entry (Full Control, inheritable) to a folder. Windows
        honours it like any other Allow entry. GetAccessRules leaves it out.
    #>
    param([string]$Path, [System.Security.Principal.SecurityIdentifier]$Sid)
    $acl = Get-Acl -LiteralPath $Path
    $old = (New-Object System.Security.AccessControl.RawSecurityDescriptor $acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl
    $new = New-Object System.Security.AccessControl.RawAcl 4, ($old.Count + 1)
    foreach ($ace in $old) { $new.InsertAce($new.Count, $ace) }
    $new.InsertAce($new.Count, (New-Object System.Security.AccessControl.ObjectAce(
                'ContainerInherit, ObjectInherit', 'AccessAllowed', 0x1F01FF, $Sid, 'None', [guid]::Empty, [guid]::Empty, $false, $null)))
    $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor(
        'DiscretionaryAclPresent, DiscretionaryAclProtected, SelfRelative', $null, $null, $null, $new)
    $bytes = New-Object byte[] $descriptor.BinaryLength
    $descriptor.GetBinaryForm($bytes, 0)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($bytes, 'Access')
    Set-DirectoryAcl -Path $Path -Acl $acl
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
    foreach ($name in ([System.IO.DirectoryInfo]$Path).GetDirectories() | ForEach-Object { $_.Name } | Where-Object { $_ -match '[ .]$' }) {
        [ScanFolderGuardian.OddFolder]::RemoveDirectory("\\?\$Path\$name") | Out-Null
    }
    foreach ($child in ([System.IO.DirectoryInfo]$Path).GetDirectories()) {
        if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { [System.IO.Directory]::Delete($child.FullName); continue }
        Set-TestAcl -Path $child.FullName -Allow $script:MySid
    }
    Remove-Item -LiteralPath $Path -Recurse -Force
    Remove-Item -LiteralPath "$Path-state" -Recurse -Force -ErrorAction SilentlyContinue
}

function Invoke-FromPrompt {
    <#
        Runs a piece of script the way somebody at a PowerShell prompt runs a
        .ps1 file, and returns its output. $ErrorActionPreference is then set in
        the script's own scope only, which the functions of a module do not see.

        No ScheduledTasks cmdlet in it is real. They all come from a module that
        notes the call in $calls and, for the names in -Failing, reports an
        error the way the real ones do: without throwing.
    #>
    param([string]$Script, [string[]]$Failing = @())

    $folder = New-TestRoot
    try {
        $names = @((Get-Command -Module (Import-Module ScheduledTasks -PassThru) -CommandType Function).Name)
        $stubs = foreach ($name in $names) {
            "function $name { [CmdletBinding()] param([Parameter(ValueFromRemainingArguments)]`$Rest) Invoke-Stub '$name' `$ErrorActionPreference }"
        }
        Set-Content -LiteralPath "$folder\FakeTasks.psm1" -Value @"
`$global:calls = @()
function Invoke-Stub {
    param([string]`$Name, [string]`$Preference)
    # The uninstaller looks for the task first. Only the look after that fails.
    `$first = `$Name -eq 'Get-ScheduledTask' -and 'Stop' -notin `$global:calls
    if (`$Name -ne 'Get-ScheduledTask') { `$global:calls += `$Name -replace '-.*' }
    if (`$Name -in '$($Failing -join "','")' -and -not `$first) { Write-Error "`$Name failed" -ErrorAction `$Preference; return }
    if (`$Name -eq 'Get-ScheduledTask') { [PSCustomObject]@{ State = 'Disabled' } }
}
$($stubs -join "`n")
Export-ModuleMember -Function *-*ScheduledTask*
"@
        Set-Content -LiteralPath "$folder\run.ps1" -Value @"
Import-Module '$folder\FakeTasks.psm1'
foreach (`$name in '$($names -join "','")') {
    if ((Get-Command `$name).ModuleName -ne 'FakeTasks') { throw "`$name is the real one." }
}
$Script
"@
        $output = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '$folder\run.ps1' 2>&1 6>&1 | Out-String -Width 500"
        return $output -join "`n"
    }
    finally { Remove-TestRoot $folder }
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

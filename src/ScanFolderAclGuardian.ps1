#Requires -Version 5.1
<#
.SYNOPSIS
    Enforces per-user NTFS isolation on a shared scan-destination folder.

.DESCRIPTION
    Multi-function printers driven by a scan-management platform (MyQ, PaperCut,
    uniFLOW, or a plain scan-to-folder job) typically write into a single common
    folder and auto-create one subfolder per user, named after the user's
    sAMAccountName. Those subfolders inherit the root folder's ACL, so unless the
    root is locked down every subfolder is readable by whoever can read the root,
    frequently 'Everyone' or 'Domain Users'.

    This script makes each subfolder private to the one Active Directory account
    whose name matches the folder, and keeps it that way:

      * Full sweep at startup, then real-time enforcement via FileSystemWatcher.
      * Periodic fallback sweep, so a dropped filesystem event self-heals.
      * Idempotent: a folder already in the desired state is neither rewritten
        nor logged, so the log records real events only.
      * Fail-safe: a folder whose name does not resolve to an AD account is
        never guessed at. It is left alone (it can only have inherited the
        already-restrictive root ACL) unless its own ACL grants a broad group,
        in which case it is locked to administrators and flagged for review.

    Desired state per user subfolder (inheritance disabled, no inherited ACEs):
        SYSTEM                  FullControl
        BUILTIN\Administrators  FullControl
        <service account(s)>    FullControl   (optional)
        <DOMAIN>\<foldername>   Modify        (only when it resolves in AD)

.PARAMETER RootPath
    The common scan folder whose immediate subfolders are enforced.

.PARAMETER Domain
    NetBIOS domain used to build DOMAIN\<foldername> when resolving folder names
    to accounts. Defaults to the current computer's domain.

.PARAMETER ServiceAccount
    Zero or more accounts granted FullControl everywhere, typically the scan
    platform's service account, which must be able to write into every folder.
    Accepts 'DOMAIN\name' or bare 'name' (prefixed with -Domain automatically).
    Several accounts can also be given as one comma-separated string, which is
    the only form 'powershell -File' can pass.

.PARAMETER BrowseGroup
    Optional group granted list-only rights on the root (not inherited) so users
    can open the share at all. Pair with Access-Based Enumeration on the SMB
    share so subfolders a user cannot access are hidden from them.

.PARAMETER UserRights
    Rights granted to the folder's owning user. Modify (default) lets the user
    read, add and delete their own scans without changing permissions.

.PARAMETER LogFile
    Append-only activity log. Rotated by size. Defaults to
    <script directory>\Logs\ScanFolderACL.log.

.PARAMETER SweepOnly
    Run one sweep and exit, instead of staying resident. Use for scheduled
    compliance checks. Combine with -DryRun for a read-only audit.

.PARAMETER DryRun
    Report every change that would be made and write nothing.

.PARAMETER SweepIntervalSeconds
    Fallback sweep interval while resident. Default 600 (10 minutes).

.PARAMETER MaxLogSizeMB
    Rotate the log once it exceeds this size. 0 disables rotation.

.PARAMETER LogRetentionCount
    Number of rotated logs to keep.

.PARAMETER JsonSummaryPath
    Optional path to write a machine-readable summary of the last sweep, for
    monitoring systems to alert on.

.PARAMETER SettleDelaySeconds
    Pause after a folder-created event before applying the ACL, letting the
    creating process finish. Default 3.

.PARAMETER Force
    Permit a RootPath that the built-in safety guard would otherwise refuse
    (drive roots and well-known system directories).

.PARAMETER DotSourceOnly
    Load the functions without executing. Used by the test suite.

.EXAMPLE
    .\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -SweepOnly -DryRun

    Read-only audit: reports what would change and touches nothing.

.EXAMPLE
    .\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -Domain 'CONTOSO' -ServiceAccount 'svc_scan_acl' -BrowseGroup 'CONTOSO\Domain Users'

    Resident enforcement, the shape used in production.

.OUTPUTS
    Exit codes:
        0  already compliant, nothing changed
        1  changes applied
        2  warnings raised, review needed
        3  errors during enforcement
        4  preflight failed, nothing was changed

.NOTES
    Author : Anik Sarker Akash
    License: MIT
    Project: https://github.com/aniksarakash/scan-folder-acl-guardian
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()][string]$RootPath = 'C:\Common-Scan-Folder',
    [Parameter()][string]$Domain = $env:USERDOMAIN,
    [Parameter()][string[]]$ServiceAccount = @(),
    [Parameter()][string]$BrowseGroup = '',
    [Parameter()][ValidateSet('Modify', 'FullControl', 'ReadAndExecute')]
    [string]$UserRights = 'Modify',
    [Parameter()][string]$LogFile,
    [Parameter()][switch]$SweepOnly,
    [Parameter()][switch]$DryRun,
    [Parameter()][ValidateRange(30, 86400)][int]$SweepIntervalSeconds = 600,
    [Parameter()][ValidateRange(0, 10240)][int]$MaxLogSizeMB = 10,
    [Parameter()][ValidateRange(0, 100)][int]$LogRetentionCount = 5,
    [Parameter()][string]$JsonSummaryPath,
    [Parameter()][ValidateRange(0, 300)][int]$SettleDelaySeconds = 3,
    [Parameter()][switch]$Force,
    [Parameter()][switch]$DotSourceOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
$CI_OI = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$NOINH = [System.Security.AccessControl.InheritanceFlags]::None
$PROP = [System.Security.AccessControl.PropagationFlags]::None
$FULL = [System.Security.AccessControl.FileSystemRights]::FullControl
$ALLOW = [System.Security.AccessControl.AccessControlType]::Allow

# Enough to open the root and list it, nothing more. Not inherited, so it never
# reaches a user subfolder.
$LIST_ONLY = [System.Security.AccessControl.FileSystemRights]'ReadAttributes, ReadExtendedAttributes, ListDirectory, ReadPermissions, Synchronize'

$SYNC = [System.Security.AccessControl.FileSystemRights]::Synchronize

# Identities that must never hold an Allow ACE on a per-user scan folder, by
# SID because the names are translated on non-English Windows: Everyone,
# Authenticated Users, Interactive, Network, Anonymous, BUILTIN\Users,
# BUILTIN\Guests, and Domain Users / Domain Guests of any domain.
$BROAD_SID_PATTERN = '^(S-1-1-0|S-1-5-(11|4|2|7)|S-1-5-32-54[56]|S-1-5-21-.+-51[34])$'

# SYSTEM and BUILTIN\Administrators.
$SYSTEM_SIDS = [System.Security.Principal.SecurityIdentifier[]]@('S-1-5-18', 'S-1-5-32-544')

$EXIT_CLEAN = 0
$EXIT_CHANGED = 1
$EXIT_WARNED = 2
$EXIT_ERROR = 3
$EXIT_PREFLIGHT = 4

# DirectoryInfo.SetAccessControl() is a .NET Framework instance method that was
# not carried into .NET Core: it exists under Windows PowerShell 5.1 and not
# under PowerShell 7, where the same operation lives as a static on
# System.IO.FileSystemAclExtensions. Probed once here rather than per call.
$USE_ACL_EXTENSIONS = -not [System.IO.DirectoryInfo].GetMethod(
    'SetAccessControl', [type[]]@([System.Security.AccessControl.DirectorySecurity]))

# ---------------------------------------------------------------------------
# Windows API
# ---------------------------------------------------------------------------
# NTAccount.Translate says neither what kind of account a name is nor why a
# lookup failed. Without the first, a folder called Finance is opened to the
# whole Finance group; without the second, an unreachable domain controller
# looks like "not an account". A type can be loaded only once per process.
if (-not ('ScanFolderGuardian.Native' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace ScanFolderGuardian
{
    public class Account
    {
        public string Name = "";
        public SecurityIdentifier Sid;
        public int Use;    // SID_NAME_USE
        public int Error;  // Win32 error, 0 when the lookup worked

        // ERROR_NONE_MAPPED, or a deleted, invalid or unknown SID.
        public bool NotFound { get { return Error == 1332 || (Error == 0 && Use >= 6 && Use <= 8); } }
        // A person: SidTypeUser, and not a computer or managed service account.
        public bool IsUser { get { return Error == 0 && Use == 1 && !Name.EndsWith("$"); } }
        // SidTypeGroup, SidTypeAlias or SidTypeWellKnownGroup.
        public bool IsGroup { get { return Error == 0 && (Use == 2 || Use == 4 || Use == 5); } }
        public bool IsDomain { get { return Error == 0 && Use == 3; } }
    }

    public static class Native
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool LookupAccountName(string system, string name, byte[] sid, ref int sidSize,
            StringBuilder domain, ref int domainSize, out int use);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool LookupAccountSid(string system, byte[] sid, StringBuilder name, ref int nameSize,
            StringBuilder domain, ref int domainSize, out int use);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool MoveFileEx(string from, string to, int flags);

        // An atomic rename over an existing file. File.Replace is not one: for
        // a moment there is no file, and no file means no records.
        public static void ReplaceFile(string from, string to)
        {
            if (!MoveFileEx(from, to, 1 | 8))  // replace existing, write through
                throw new IOException("Cannot replace '" + to + "': " + new Win32Exception(Marshal.GetLastWin32Error()).Message);
        }

        public static Account FindName(string name)
        {
            Account found = new Account();
            found.Name = name.Substring(name.LastIndexOf('\\') + 1);
            byte[] sid = new byte[SecurityIdentifier.MaxBinaryLength];
            int sidSize = sid.Length, domainSize = 1024;
            if (LookupAccountName(null, name, sid, ref sidSize, new StringBuilder(domainSize), ref domainSize, out found.Use))
                found.Sid = new SecurityIdentifier(sid, 0);
            else
                found.Error = Marshal.GetLastWin32Error();
            return found;
        }

        public static Account FindSid(SecurityIdentifier sid)
        {
            Account found = new Account();
            found.Sid = sid;
            byte[] bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            int nameSize = 1024, domainSize = 1024;
            StringBuilder name = new StringBuilder(nameSize);
            if (LookupAccountSid(null, bytes, name, ref nameSize, new StringBuilder(domainSize), ref domainSize, out found.Use))
                found.Name = name.ToString();
            else
                found.Error = Marshal.GetLastWin32Error();
            return found;
        }
    }
}
'@
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
function Invoke-LogRotation {
    <#
    .SYNOPSIS
        Rolls the log once it exceeds MaxSizeMB.
    .DESCRIPTION
        A watcher started at boot runs for months. An unrotated log on a file
        server is a slow-motion outage, so rotation is part of the tool rather
        than something an administrator has to remember to add.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int]$MaxSizeMB,
        [Parameter(Mandatory)][int]$RetentionCount
    )

    if ($MaxSizeMB -le 0) { return $false }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }

    $sizeMB = (Get-Item -LiteralPath $Path).Length / 1MB
    if ($sizeMB -lt $MaxSizeMB) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Path, 'Rotate log')) { return $false }

    # A previous run may have used a higher retention, leaving rolled files
    # above the current ceiling. The shift loop below never touches them, so
    # without this they would survive every future rotation.
    $dir = Split-Path -Parent $Path
    $leaf = Split-Path -Leaf $Path
    Get-ChildItem -LiteralPath $dir -Filter "$leaf.*" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '\.(\d+)$' -and [int]$Matches[1] -gt $RetentionCount } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

    # Walk from oldest to newest so no roll overwrites one still needed.
    for ($i = $RetentionCount; $i -ge 1; $i--) {
        $older = "$Path.$i"
        if (Test-Path -LiteralPath $older) {
            if ($i -ge $RetentionCount) {
                Remove-Item -LiteralPath $older -Force
            }
            else {
                Move-Item -LiteralPath $older -Destination "$Path.$($i + 1)" -Force
            }
        }
    }
    if ($RetentionCount -ge 1) {
        Move-Item -LiteralPath $Path -Destination "$Path.1" -Force
    }
    else {
        Remove-Item -LiteralPath $Path -Force
    }
    return $true
}

function Write-GuardianLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [Parameter()][ValidateSet('INFO', 'WARN', 'ERROR', 'DRY-RUN')][string]$Level = 'INFO'
    )

    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    if ($Level -eq 'INFO') {
        $line = "[$stamp] $Message"
    }
    else {
        $line = "[$stamp] ${Level}: $Message"
    }

    if ($script:LogPath) {
        try {
            Invoke-LogRotation -Path $script:LogPath -MaxSizeMB $script:MaxLogSize `
                -RetentionCount $script:LogRetention -WhatIf:$false -Confirm:$false | Out-Null
            Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
        }
        catch {
            Write-Warning "Could not write to log '$($script:LogPath)': $($_.Exception.Message)"
        }
    }
    Write-Information -MessageData $line -InformationAction Continue
}

# ---------------------------------------------------------------------------
# Safety and identity
# ---------------------------------------------------------------------------
function Test-RootPathSafe {
    <#
    .SYNOPSIS
        Refuses a RootPath where stripping inheritance would be destructive.
    .DESCRIPTION
        This script disables inheritance and removes every existing ACE on the
        paths it manages. Pointed at 'C:\' or 'C:\Users' that is an outage, not
        a hardening, so drive roots and well-known system directories are
        refused unless -Force is passed. Returns a result object instead of
        throwing, which keeps it directly testable.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)

    $result = [PSCustomObject]@{ Safe = $false; Reason = '' }

    if ([string]::IsNullOrWhiteSpace($Path)) {
        $result.Reason = 'RootPath is empty.'
        return $result
    }

    try {
        $full = [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        $result.Reason = "RootPath is not a valid filesystem path: $($_.Exception.Message)"
        return $result
    }

    $trimmed = $full.TrimEnd('\')
    $pathRoot = [System.IO.Path]::GetPathRoot($full)
    if ($pathRoot -and $trimmed -eq $pathRoot.TrimEnd('\')) {
        $result.Reason = "RootPath '$full' is a drive root. Refusing: this would strip the ACL of an entire volume."
        return $result
    }

    $protected = @(
        $env:WinDir
        $env:ProgramFiles
        (Get-Item -LiteralPath 'Env:ProgramFiles(x86)' -ErrorAction SilentlyContinue).Value
        $env:ProgramData
        (Join-Path $env:SystemDrive 'Users')
        (Join-Path $env:SystemDrive 'PerfLogs')
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.TrimEnd('\') }

    foreach ($p in $protected) {
        if ($trimmed -eq $p -or $trimmed.StartsWith("$p\", [System.StringComparison]::OrdinalIgnoreCase)) {
            $result.Reason = "RootPath '$full' is inside the protected system path '$p'. Refusing."
            return $result
        }
    }

    $result.Safe = $true
    return $result
}

function Find-Account {
    <#
    .SYNOPSIS
        Looks up an account name or a SID: the SID, the kind of account, and
        the error code when the lookup failed.
    .DESCRIPTION
        Does not throw: a folder name that is not an account is a routine
        condition on a scan share (shared department folders, stale folders,
        typos). NotFound says exactly that. Any other Error means the question
        was never answered, and the caller must not treat it as "no".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Name')][string]$Name,
        [Parameter(Mandatory, ParameterSetName = 'Sid')][System.Security.Principal.SecurityIdentifier]$Sid
    )

    if ($Sid) { return [ScanFolderGuardian.Native]::FindSid($Sid) }
    return [ScanFolderGuardian.Native]::FindName($Name)
}

function Resolve-Sid {
    <#
    .SYNOPSIS
        Translates a configured principal to a SID, or $null when it does not
        resolve.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$AccountName)

    if ([string]::IsNullOrWhiteSpace($AccountName)) { return $null }
    $account = Find-Account -Name $AccountName
    if ($account.Error -ne 0 -or $account.IsDomain) { return $null }
    return $account.Sid
}

function Get-RequiredSid {
    <#
    .SYNOPSIS
        The SID of a configured principal. Throws when it does not resolve, so
        a half-known configuration can never reach an ACL.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$AccountName)

    $sid = Resolve-Sid -AccountName $AccountName
    if (-not $sid) { throw "Principal '$AccountName' does not resolve to a SID." }
    return $sid
}

function Resolve-PrincipalName {
    <#
    .SYNOPSIS
        Qualifies a bare account name with the domain, leaving already-qualified
        names and well-known principals untouched.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter()][AllowEmptyString()][string]$DomainName = ''
    )

    if ($Name -match '[\\@]') { return $Name }
    if ([string]::IsNullOrWhiteSpace($DomainName)) { return $Name }
    return "$DomainName\$Name"
}

# ---------------------------------------------------------------------------
# State: which account each folder was approved for
# ---------------------------------------------------------------------------
function Invoke-WithRetry {
    <#
    .SYNOPSIS
        Runs an action again while another process has the file open.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][scriptblock]$Action,
        [Parameter()][int]$TimeoutSeconds = 10
    )

    $waited = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { return & $Action }
        catch [System.IO.IOException] {
            if ($waited.Elapsed.TotalSeconds -ge $TimeoutSeconds) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
}

function Read-FolderState {
    <#
    .SYNOPSIS
        Reads the state file into a table of folder path to record.
    .DESCRIPTION
        A username is unique only at one moment. When a leaver's name is given
        to somebody new, the name alone says the old folder is theirs, so the
        SID each folder was first enforced for is kept here. A record holds:

          sid          the approved account
          quarantined  locked until an administrator approves the folder
          missing      the name had already stopped resolving at the last sweep

        No file means no records. A file that cannot be read or understood
        throws: guessing would undo every quarantine in it.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $state = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $text = Invoke-WithRetry {
        try {
            $file = [System.IO.File]::Open($script:StatePath, 'Open', 'Read', 'ReadWrite, Delete')
        }
        catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return $null }
        $reader = New-Object System.IO.StreamReader $file
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    if ($null -eq $text) { return $state }

    try {
        foreach ($r in ($text | ConvertFrom-Json).folders) {
            $sid = if ($r.sid) { ([System.Security.Principal.SecurityIdentifier]$r.sid).Value } else { $null }
            if (-not $r.path -or -not ($sid -or $r.quarantined)) { throw 'a record is incomplete.' }
            $state[$r.path] = New-FolderRecord -Path $r.path -Sid $sid -Missing:$r.missing
        }
    }
    catch {
        throw "State file '$($script:StatePath)' is damaged: $($_.Exception.Message) Restore it from a backup, or delete it to start again from the permissions on disk."
    }
    return $state
}

function New-FolderRecord {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs an in-memory object.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][AllowNull()][AllowEmptyString()][string]$Sid,
        [Parameter()][switch]$Missing
    )
    return [PSCustomObject]@{ path = $Path; sid = $Sid; quarantined = (-not $Sid); missing = [bool]$Missing }
}

function Update-FolderState {
    <#
    .SYNOPSIS
        Changes the state file. The script block gets the current table and
        edits it in place. A dry run writes nothing.
    .DESCRIPTION
        An approval is made by a second process while the resident one keeps
        sweeping. So the file is read again under an exclusive lock, and then
        replaced in one step.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][scriptblock]$Change)

    if ($script:IsDryRun) { return }
    if (-not $PSCmdlet.ShouldProcess($script:StatePath, 'Update state file')) { return }

    [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($script:StatePath)) | Out-Null
    $lock = Invoke-WithRetry { [System.IO.File]::Open("$($script:StatePath).lock", 'OpenOrCreate', 'ReadWrite', 'None') }
    try {
        $state = Read-FolderState
        & $Change $state
        $json = [ordered]@{ folders = @($state.Values | Sort-Object -Property path) } | ConvertTo-Json -Depth 3
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)

        $temp = "$($script:StatePath).tmp"
        $file = [System.IO.File]::Create($temp)
        try {
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        }
        finally { $file.Dispose() }
        Invoke-WithRetry { [ScanFolderGuardian.Native]::ReplaceFile($temp, $script:StatePath) }
    }
    finally { $lock.Dispose() }
}

# ---------------------------------------------------------------------------
# ACL construction and comparison
# ---------------------------------------------------------------------------
function New-AccessRule {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs an in-memory ACE object. Changes no system state; the write happens in Set-ManagedAcl, which does support ShouldProcess.')]
    [CmdletBinding()]
    [OutputType([System.Security.AccessControl.FileSystemAccessRule])]
    param(
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$Sid,
        [Parameter(Mandatory)][System.Security.AccessControl.FileSystemRights]$Rights,
        [Parameter()][System.Security.AccessControl.InheritanceFlags]$Inheritance = $CI_OI
    )
    return New-Object System.Security.AccessControl.FileSystemAccessRule(
        $Sid, $Rights, $Inheritance, $PROP, $ALLOW)
}

function Get-DesiredAceSet {
    <#
    .SYNOPSIS
        The single source of truth for what a managed folder's ACL should be.
    .DESCRIPTION
        Both the writer and the comparer read from this function, so "what we
        write" and "what we accept as already correct" cannot drift apart. That
        drift is what makes naive versions of this script rewrite every folder
        on every sweep.

        One ACE per SID, and the first one wins. Windows merges two entries for
        the same identity, so a folder named after the service account would
        otherwise never match what was written to it.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter()][AllowNull()][System.Security.Principal.SecurityIdentifier]$UserSid,
        [Parameter()][System.Security.AccessControl.FileSystemRights]$UserRightsValue = $FULL,
        [Parameter()][AllowEmptyCollection()][System.Security.Principal.SecurityIdentifier[]]$FullControlSids = @(),
        [Parameter()][AllowNull()][System.Security.Principal.SecurityIdentifier]$ListOnlySid
    )

    $aces = @(
        foreach ($s in $FullControlSids) { [PSCustomObject]@{ Sid = $s; Rights = $FULL; Inheritance = $CI_OI } }
        if ($UserSid) { [PSCustomObject]@{ Sid = $UserSid; Rights = $UserRightsValue; Inheritance = $CI_OI } }
        if ($ListOnlySid) { [PSCustomObject]@{ Sid = $ListOnlySid; Rights = $LIST_ONLY; Inheritance = $NOINH } }
    )
    $unique = @()
    foreach ($ace in $aces) {
        if (-not ($unique | Where-Object { $_.Sid -eq $ace.Sid })) { $unique += $ace }
    }
    return , $unique
}

function Test-AclMatchesDesired {
    <#
    .SYNOPSIS
        True when the folder's ACL already equals the desired state.
    .DESCRIPTION
        Rights are compared as values with Synchronize added to both sides,
        because .NET reads rights back in normalised form: 'Modify' comes back
        as 'Modify, Synchronize'. A string comparison would mark every folder
        permanently non-compliant and rewrite it on every sweep, forever.

        A folder passes only when inheritance is disabled, there are no Deny
        ACEs, the SIDs match exactly with no extras, and every ACE carries
        exactly the intended rights and flags. "At least the intended rights"
        is not enough: it accepts a user raised from Modify to Full Control.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$DesiredAces
    )

    if (-not $Acl.AreAccessRulesProtected) { return $false }

    $actual = @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($actual | Where-Object { $_.AccessControlType -eq 'Deny' }) { return $false }
    if ($actual.Count -ne $DesiredAces.Count) { return $false }

    foreach ($want in $DesiredAces) {
        $matched = @($actual | Where-Object { $_.IdentityReference -eq $want.Sid })
        if ($matched.Count -ne 1) { return $false }
        $have = $matched[0]
        if (($have.FileSystemRights -bor $SYNC) -ne ($want.Rights -bor $SYNC)) { return $false }
        if ($have.InheritanceFlags -ne $want.Inheritance) { return $false }
        if ($have.PropagationFlags -ne $PROP) { return $false }
    }
    return $true
}

function Test-HasBroadAccess {
    <#
    .SYNOPSIS
        True when an ACL grants a wide audience: the exact condition this script
        exists to eliminate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl)

    $broad = $Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -match $BROAD_SID_PATTERN
    }
    return [bool]$broad
}

function Set-DirectoryAcl {
    <#
    .SYNOPSIS
        Writes a DirectorySecurity to a directory on both PowerShell editions.
    .DESCRIPTION
        Deliberately not Set-Acl. Set-Acl asks the filesystem provider to write
        the whole security descriptor, which includes the SACL, and writing a
        SACL requires SeSecurityPrivilege. On a folder this script has already
        protected, a non-elevated Set-Acl therefore fails with
        PrivilegeNotHeldException - meaning re-enforcement would break in the
        exact steady state the guardian spends its life in.

        The .NET call writes only the sections the object marks as modified,
        which for our objects is the DACL alone.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl
    )

    if (-not $PSCmdlet.ShouldProcess($Path, 'Write NTFS ACL')) { return }

    $info = [System.IO.DirectoryInfo]::new($Path)
    if ($USE_ACL_EXTENSIONS) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $Acl)
    }
    else {
        $info.SetAccessControl($Acl)
    }
}

function Set-ManagedAcl {
    <#
    .SYNOPSIS
        Writes the desired ACL: inheritance off, existing ACEs removed, desired
        ACEs applied. Honours -WhatIf.
    .DESCRIPTION
        Starts from an empty descriptor instead of editing the current one,
        because .NET refuses to edit an ACL whose entries are out of order.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$DesiredAces
    )

    if (-not $PSCmdlet.ShouldProcess($Path, 'Replace NTFS ACL')) { return $false }

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($want in $DesiredAces) {
        $acl.AddAccessRule((New-AccessRule -Sid $want.Sid -Rights $want.Rights -Inheritance $want.Inheritance))
    }
    # Set-DirectoryAcl, not Set-Acl: see that function for why writing the
    # whole descriptor breaks re-enforcement on folders we already protected.
    Set-DirectoryAcl -Path $Path -Acl $acl
    return $true
}

# ---------------------------------------------------------------------------
# Enforcement
# ---------------------------------------------------------------------------
function Set-RootAcl {
    <#
    .SYNOPSIS
        Enforces the root folder's ACL. Returns 'unchanged', 'fixed' or 'error'.
    .DESCRIPTION
        The root is the origin of the exposure: every auto-created subfolder
        inherits from it. It gets administrators plus the service account at
        FullControl, and optionally one browse group with non-inherited
        list-only rights so users can open the share at all.

        A failure here is fatal to the caller by design. In the incident that
        produced this script, an under-privileged run failed on the root and
        then continued into the subfolders, leaving them half-rewritten.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    try {
        $desired = Get-DesiredAceSet -FullControlSids $script:AdminSids -ListOnlySid $script:BrowseSid
        $current = Get-Acl -LiteralPath $Path

        if (Test-AclMatchesDesired -Acl $current -DesiredAces $desired) { return 'unchanged' }

        if ($script:IsDryRun) {
            $who = @('SYSTEM', 'Administrators') + $script:ServicePrincipals
            Write-GuardianLog -Level 'DRY-RUN' -Message "would reset root ACL on '$Path' to $($who -join ', ')$(if ($script:BrowsePrincipal) { " + $($script:BrowsePrincipal) (list-only)" })."
            return 'fixed'
        }

        Set-ManagedAcl -Path $Path -DesiredAces $desired | Out-Null
        Write-GuardianLog "Root ACL reset on '$Path'."
        return 'fixed'
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "setting root ACL on '$Path': $($_.Exception.Message)"
        return 'error'
    }
}

function Set-UserFolderAcl {
    <#
    .SYNOPSIS
        Enforces one per-user subfolder.
    .OUTPUTS
        'unchanged' already correct, nothing written or logged
        'fixed'     ACL replaced
        'skipped'   name is not an AD account and the folder is not exposed
        'warned'    name is not an AD account but the ACL granted a broad group,
                    so it was locked to administrators for manual review
        'error'     enforcement failed
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$FolderPath)

    $folderName = Split-Path -Path $FolderPath -Leaf
    # Always prefixed, unlike a configured principal: an '@' in a folder name
    # must not turn it into a logon name from some other domain.
    $identity = "$($script:DomainName)\$folderName"

    try {
        $account = Find-Account -Name $identity
        if ($account.Error -ne 0 -and -not $account.NotFound) {
            throw "looking up '$identity' failed with Windows error $($account.Error), so it is not known whether this is an account."
        }
        $sid = if ($account.IsUser) { $account.Sid } else { $null }
        $current = Get-Acl -LiteralPath $FolderPath

        # Not an AD account: a shared department folder, a stale folder, a typo.
        # Never guess. Leave it as it is, because a subfolder can only have
        # inherited the already-restrictive root ACL. The one exception is a
        # folder whose own ACL grants a broad group: that is a live exposure and
        # gets locked down, with a warning, rather than silently left readable.
        if (-not $sid) {
            if (-not (Test-HasBroadAccess -Acl $current)) { return 'skipped' }

            $desired = Get-DesiredAceSet -FullControlSids $script:AdminSids
            if ($script:IsDryRun) {
                Write-GuardianLog -Level 'DRY-RUN' -Message "would lock '$FolderPath' to administrators only: name does not resolve to an account, yet its ACL grants a broad group."
                return 'warned'
            }
            Set-ManagedAcl -Path $FolderPath -DesiredAces $desired | Out-Null
            Write-GuardianLog -Level 'WARN' -Message "'$FolderPath' does not resolve to an account AND was exposed to a broad group. Locked to administrators only. Review manually."
            return 'warned'
        }

        $desired = Get-DesiredAceSet -UserSid $sid -UserRightsValue $script:UserRightsValue `
            -FullControlSids $script:AdminSids

        # The idempotence gate: skip silently when already correct. Without it
        # the log fills with thousands of no-op lines every sweep and real
        # events become invisible.
        if (Test-AclMatchesDesired -Acl $current -DesiredAces $desired) { return 'unchanged' }

        if ($script:IsDryRun) {
            Write-GuardianLog -Level 'DRY-RUN' -Message "would lock '$FolderPath' to $identity ($($script:UserRights))."
            return 'fixed'
        }

        Set-ManagedAcl -Path $FolderPath -DesiredAces $desired | Out-Null
        Write-GuardianLog "Locked '$FolderPath' to $identity ($($script:UserRights)) + administrators."
        return 'fixed'
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "setting ACL on '$FolderPath': $($_.Exception.Message)"
        return 'error'
    }
}

function Invoke-Sweep {
    <#
    .SYNOPSIS
        Enforces the root and every immediate subfolder, and reports counts.
    .DESCRIPTION
        The sweep is exhaustive on purpose. Restricting it to recently-modified
        folders looks tempting at several thousand folders, but changing a
        directory's ACL does not update its LastWriteTime, so a tampered folder
        would be invisible to that optimisation. Duration is measured and
        logged instead, so growth is observable rather than assumed.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param([Parameter(Mandatory)][string]$Reason)

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $counts = [ordered]@{ unchanged = 0; fixed = 0; skipped = 0; warned = 0; error = 0 }

    $rootResult = Set-RootAcl -Path $script:Root
    if ($rootResult -eq 'error') {
        $sw.Stop()
        $counts['error']++
        $failed = [PSCustomObject]@{
            Reason = $Reason; Total = 1; Counts = $counts
            DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 2); RootFailed = $true
        }
        # Write the summary even on the failure path. A monitor that alerts on a
        # stale file is a monitor nobody configured; one that reads
        # compliant:false alerts today.
        Write-JsonSummary -Summary $failed
        return $failed
    }
    if ($rootResult -eq 'fixed') { $counts['fixed']++ }

    # -ErrorAction Stop, not SilentlyContinue. Swallowing an access-denied here
    # returned an empty collection and the sweep went on to report "0 folder(s),
    # 0 error(s)" with compliant:true - a green dashboard over a tree where not
    # one folder was being enforced. An unreadable root is the loudest thing
    # this script can find, not the quietest.
    $rootUnreadable = $false
    try {
        $children = @(Get-ChildItem -LiteralPath $script:Root -Directory -ErrorAction Stop)
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "cannot enumerate '$($script:Root)': $($_.Exception.Message). No subfolder was checked this sweep."
        $children = @()
        $counts['error']++
        $rootUnreadable = $true
    }

    foreach ($child in $children) {
        $counts[(Set-UserFolderAcl -FolderPath $child.FullName)]++
    }

    $sw.Stop()
    $total = 0
    foreach ($v in $counts.Values) { $total += $v }

    $summary = [PSCustomObject]@{
        Reason          = $Reason
        Total           = $total
        Counts          = $counts
        DurationSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
        RootFailed      = $rootUnreadable
    }

    # Stay quiet when nothing happened, so the log is a record of events rather
    # than a heartbeat. Startup and dry runs always report.
    $noteworthy = $counts['fixed'] -gt 0 -or $counts['warned'] -gt 0 -or $counts['error'] -gt 0
    if ($noteworthy -or $Reason -eq 'startup' -or $script:IsDryRun) {
        Write-GuardianLog ("{0} sweep: {1} folder(s) in {2}s - {3} fixed, {4} already correct, {5} skipped (not an account), {6} warned, {7} error(s)." -f `
                $Reason, $total, $summary.DurationSeconds, $counts['fixed'], $counts['unchanged'], `
                $counts['skipped'], $counts['warned'], $counts['error'])
    }

    Write-JsonSummary -Summary $summary
    return $summary
}

function Write-JsonSummary {
    <#
    .SYNOPSIS
        Writes the last sweep's result as JSON for a monitoring system to read.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][PSCustomObject]$Summary)

    if ([string]::IsNullOrWhiteSpace($script:JsonPath)) { return }
    if (-not $PSCmdlet.ShouldProcess($script:JsonPath, 'Write JSON summary')) { return }

    try {
        $payload = [ordered]@{
            timestampUtc    = (Get-Date).ToUniversalTime().ToString('o')
            rootPath        = $script:Root
            reason          = $Summary.Reason
            totalFolders    = $Summary.Total
            durationSeconds = $Summary.DurationSeconds
            fixed           = $Summary.Counts['fixed']
            alreadyCorrect  = $Summary.Counts['unchanged']
            skipped         = $Summary.Counts['skipped']
            warned          = $Summary.Counts['warned']
            errors          = $Summary.Counts['error']
            dryRun          = [bool]$script:IsDryRun
            rootFailed      = [bool]$Summary.RootFailed
            compliant       = (-not $Summary.RootFailed -and $Summary.Counts['fixed'] -eq 0 -and $Summary.Counts['warned'] -eq 0 -and $Summary.Counts['error'] -eq 0)
        }
        $payload | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $script:JsonPath -Encoding UTF8
    }
    catch {
        Write-GuardianLog -Level 'WARN' -Message "could not write JSON summary to '$($script:JsonPath)': $($_.Exception.Message)"
    }
}

function Get-ExitCode {
    <#
    .SYNOPSIS
        Maps a sweep summary onto a process exit code so a scheduled compliance
        run can be alerted on without parsing the log.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][PSCustomObject]$Summary)

    if ($Summary.RootFailed) { return $EXIT_PREFLIGHT }
    if ($Summary.Counts['error'] -gt 0) { return $EXIT_ERROR }
    if ($Summary.Counts['warned'] -gt 0) { return $EXIT_WARNED }
    if ($Summary.Counts['fixed'] -gt 0) { return $EXIT_CHANGED }
    return $EXIT_CLEAN
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
function Test-Preflight {
    <#
    .SYNOPSIS
        Read-only checks before anything is written.
    .DESCRIPTION
        Validates the root path is present, safe to manage and readable, that
        every configured principal resolves, and hints when the process looks
        under-privileged for ACL writes. Returns a result object; the caller
        aborts with exit code 4 rather than half-applying a policy.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter()][AllowEmptyCollection()][string[]]$Principals = @(),
        [Parameter()][switch]$SkipSafetyGuard
    )

    $problems = @()
    $warnings = @()

    if (-not (Test-Path -LiteralPath $Path)) {
        $problems += "RootPath '$Path' does not exist."
    }
    elseif (-not (Get-Item -LiteralPath $Path).PSIsContainer) {
        $problems += "RootPath '$Path' is a file, not a directory."
    }

    if (-not $SkipSafetyGuard) {
        $safety = Test-RootPathSafe -Path $Path
        if (-not $safety.Safe) { $problems += "$($safety.Reason) Pass -Force to override." }
    }

    foreach ($p in $Principals) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if (-not (Resolve-Sid -AccountName $p)) {
            $problems += "Principal '$p' does not resolve to a SID. Check the name, the domain, and this machine's trust with the domain."
        }
    }

    # A log or JSON summary written inside the managed root inherits the root's
    # new DACL, so only SYSTEM, Administrators and the service account can write
    # it from that moment on. Under the scheduled task that is fine - the task
    # runs as the service account - but anyone running the script by hand to
    # diagnose a problem silently loses their own telemetry, which is the worst
    # possible moment to lose it. Warn rather than fail: the configuration is
    # legal, just easy to regret.
    foreach ($t in @(
            @{ Name = 'Log file';     Value = (Get-Variable -Scope Script -Name LogPath  -ValueOnly -ErrorAction SilentlyContinue) }
            @{ Name = 'JSON summary'; Value = (Get-Variable -Scope Script -Name JsonPath -ValueOnly -ErrorAction SilentlyContinue) }
        )) {
        if ([string]::IsNullOrWhiteSpace($t.Value)) { continue }
        $full = [System.IO.Path]::GetFullPath($t.Value)
        $rootFull = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
        if ($full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $warnings += "$($t.Name) '$($t.Value)' is inside the managed root. It will inherit the locked-down root ACL, so only the service account will be able to write it. Put it outside '$Path'."
        }
    }

    if ($problems.Count -eq 0) {
        try {
            Get-Acl -LiteralPath $Path | Out-Null
        }
        catch {
            $problems += "Cannot read the ACL of '$Path': $($_.Exception.Message)"
        }

        # Reading the audit section (SACL) needs SeSecurityPrivilege, the same
        # privilege whose absence produced a partially-applied policy in the
        # original incident. Probing it read-only turns a mid-run failure into a
        # warning issued before any write happens.
        #
        # Get-Acl -Audit rather than [System.IO.Directory]::GetAccessControl:
        # that static is .NET Framework only, so on PowerShell 7 it threw
        # "no such method" and the catch-all below reported a privilege problem
        # to operators whose account held the privilege perfectly well.
        try {
            Get-Acl -LiteralPath $Path -Audit -ErrorAction Stop | Out-Null
        }
        catch [System.Security.Principal.IdentityNotMappedException] {
            # An unresolvable SID in the audit section says nothing about our
            # privileges, which is all this probe is testing for.
            Write-Debug "Audit-section probe hit an unmapped identity; not a privilege problem: $($_.Exception.Message)"
        }
        catch [System.Security.AccessControl.PrivilegeNotHeldException] {
            $warnings += "This process does not hold SeSecurityPrivilege. ACL writes can fail part-way through, which is how the original incident left folders half-protected. Run elevated, or as an account granted 'Manage auditing and security log'."
        }
        catch {
            $warnings += "Could not probe SeSecurityPrivilege ($($_.Exception.GetType().Name)): $($_.Exception.Message). If ACL writes fail, run elevated."
        }
    }

    return [PSCustomObject]@{
        Passed   = ($problems.Count -eq 0)
        Problems = $problems
        Warnings = $warnings
    }
}

# ---------------------------------------------------------------------------
# Watcher
# ---------------------------------------------------------------------------
function Start-FolderWatcher {
    <#
    .SYNOPSIS
        Resident mode: real-time enforcement plus a fallback sweep.
    .DESCRIPTION
        FileSystemWatcher's internal buffer defaults to 8 KB. On a share serving
        thousands of users, a burst of directory activity overflows it and
        events are dropped silently, which is exactly the failure the fallback
        sweep exists to cover. So the buffer is raised to 64 KB and the Error
        event is subscribed: an overflow triggers an immediate sweep instead of
        waiting out the interval.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'A blocking event loop, not a discrete state change. Every write it performs goes through Set-UserFolderAcl, which honours ShouldProcess and -DryRun.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int]$IntervalSeconds,
        [Parameter(Mandatory)][int]$SettleSeconds
    )

    $watcher = New-Object System.IO.FileSystemWatcher
    $watcher.Path = $Path
    $watcher.NotifyFilter = [System.IO.NotifyFilters]::DirectoryName
    $watcher.IncludeSubdirectories = $false
    $watcher.InternalBufferSize = 64KB
    $watcher.EnableRaisingEvents = $true

    $subscriptions = @()
    try {
        # Renamed matters as much as Created: renaming a folder to a username
        # must produce the same lockdown as creating one.
        $subscriptions += Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier 'SFAG.Created'
        $subscriptions += Register-ObjectEvent -InputObject $watcher -EventName Renamed -SourceIdentifier 'SFAG.Renamed'
        $subscriptions += Register-ObjectEvent -InputObject $watcher -EventName Error -SourceIdentifier 'SFAG.Error'

        Write-GuardianLog ("Watcher active on '{0}'. Real-time enforcement on; fallback sweep every {1}s (silent unless something changes)." -f $Path, $IntervalSeconds)

        while ($true) {
            $evt = Wait-Event -Timeout $IntervalSeconds
            if (-not $evt) {
                Invoke-Sweep -Reason 'fallback' | Out-Null
                continue
            }

            $sourceId = $evt.SourceIdentifier
            $evtArgs = $evt.SourceEventArgs
            Remove-Event -EventIdentifier $evt.EventIdentifier

            if ($sourceId -eq 'SFAG.Error') {
                Write-GuardianLog -Level 'WARN' -Message 'FileSystemWatcher reported an error (likely internal buffer overflow). Events may have been dropped; running an immediate sweep.'
                Invoke-Sweep -Reason 'buffer-overflow recovery' | Out-Null
                continue
            }

            if ($sourceId -notin @('SFAG.Created', 'SFAG.Renamed')) { continue }

            $newPath = $evtArgs.FullPath
            # Let the creating process finish before reading its ACL.
            if ($SettleSeconds -gt 0) { Start-Sleep -Seconds $SettleSeconds }
            if (-not (Test-Path -LiteralPath $newPath -PathType Container)) { continue }

            $result = Set-UserFolderAcl -FolderPath $newPath
            if ($result -eq 'skipped') {
                Write-GuardianLog ("New folder '{0}' does not resolve to an account. Left as is; it can only inherit the restrictive root ACL." -f $newPath)
            }
        }
    }
    finally {
        foreach ($s in $subscriptions) {
            Unregister-Event -SubscriptionId $s.Id -ErrorAction SilentlyContinue
        }
        $watcher.EnableRaisingEvents = $false
        $watcher.Dispose()
        Write-GuardianLog 'Watcher stopped.'
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
function Invoke-Main {
    [CmdletBinding()]
    param()

    # ----- resolve configuration into script scope -----
    $script:Root = $RootPath
    $script:DomainName = $Domain
    $script:IsDryRun = [bool]$DryRun
    $script:UserRights = $UserRights
    $script:UserRightsValue = [System.Security.AccessControl.FileSystemRights]$UserRights
    $script:MaxLogSize = $MaxLogSizeMB
    $script:LogRetention = $LogRetentionCount
    $script:JsonPath = $JsonSummaryPath

    if ($LogFile) {
        $script:LogPath = $LogFile
    }
    else {
        $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
        $script:LogPath = Join-Path (Join-Path $base 'Logs') 'ScanFolderACL.log'
    }
    $logDir = Split-Path -Path $script:LogPath -Parent
    if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }

    # powershell -File hands over a list as one string, so split it here.
    $script:ServicePrincipals = @(
        foreach ($svc in ($ServiceAccount -split ',')) {
            if ($svc.Trim()) { Resolve-PrincipalName -Name $svc.Trim() -DomainName $Domain }
        }
    )
    $script:BrowsePrincipal = if ($BrowseGroup) { Resolve-PrincipalName -Name $BrowseGroup -DomainName $Domain } else { '' }

    $mode = if ($script:IsDryRun) { 'DRY-RUN' } elseif ($SweepOnly) { 'sweep-only' } else { 'resident' }
    Write-GuardianLog "=== Scan Folder ACL Guardian starting: mode=$mode root='$($script:Root)' domain='$Domain' ==="

    # ----- preflight -----
    $checkPrincipals = $script:ServicePrincipals + @($script:BrowsePrincipal)
    $pre = Test-Preflight -Path $script:Root -Principals $checkPrincipals -SkipSafetyGuard:$Force
    foreach ($w in $pre.Warnings) { Write-GuardianLog -Level 'WARN' -Message $w }
    if (-not $pre.Passed) {
        foreach ($p in $pre.Problems) { Write-GuardianLog -Level 'ERROR' -Message $p }
        Write-GuardianLog -Level 'ERROR' -Message 'Preflight failed. Nothing was changed.'
        return $EXIT_PREFLIGHT
    }
    $script:AdminSids = $SYSTEM_SIDS + @($script:ServicePrincipals | ForEach-Object { Get-RequiredSid $_ })
    $script:BrowseSid = if ($script:BrowsePrincipal) { Get-RequiredSid $script:BrowsePrincipal } else { $null }

    # ----- startup sweep -----
    $summary = Invoke-Sweep -Reason 'startup'
    if ($summary.RootFailed) {
        Write-GuardianLog -Level 'ERROR' -Message "Could not enforce the root ACL, so no subfolder was touched. This is deliberate: continuing would leave the tree half-applied. Verify this account can change permissions on '$($script:Root)'."
        return $EXIT_PREFLIGHT
    }

    if ($SweepOnly -or $script:IsDryRun) {
        Write-GuardianLog "=== $mode run complete ==="
        return (Get-ExitCode -Summary $summary)
    }

    Start-FolderWatcher -Path $script:Root -IntervalSeconds $SweepIntervalSeconds -SettleSeconds $SettleDelaySeconds
    return $EXIT_CLEAN
}

# Dot-source guard: the test suite loads this file for its functions without
# running it. '.' is the invocation name when dot-sourced.
if (-not $DotSourceOnly -and $MyInvocation.InvocationName -ne '.') {
    $code = Invoke-Main
    exit $code
}

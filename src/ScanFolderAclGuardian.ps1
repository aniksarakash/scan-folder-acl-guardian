#Requires -Version 5.1

<#
.SYNOPSIS
    Enforces per-user NTFS isolation on a shared scan-destination folder.

.DESCRIPTION
    Multi-function printers driven by a scan-management platform (MyQ, PaperCut,
    uniFLOW, or a plain scan-to-folder job) typically write into a single shared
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
      * Fail-safe: a folder whose name is not a user account is never guessed
        at. If a broad group can read it, it is locked to administrators and
        flagged for review. If anybody else can, it is flagged and left alone.
        Shared folders are listed with -SharedFolder.
      * A reused username does not inherit a leaver's scans: the SID a folder
        was first enforced for is remembered, and a folder that was somebody
        else's is locked to administrators until a person approves it.

    Desired state per user subfolder (inheritance disabled, no inherited ACEs):
        SYSTEM                  FullControl
        BUILTIN\Administrators  FullControl
        <service account(s)>    FullControl   (optional)
        <DOMAIN>\<foldername>   Modify        (only when it is a user account)
    The owner is Administrators, SYSTEM or a service account, when the process
    runs elevated and so can change it.

.PARAMETER RootPath
    The shared scan folder whose immediate subfolders are enforced. There is no
    default: without it the script changes nothing and exits with 4.

.PARAMETER Domain
    Domain used to build DOMAIN\<foldername> when resolving folder names to
    accounts. Defaults to the domain you are signed in to, which is this
    computer when you use a local account. Nothing is written while accounts in
    it cannot be looked up.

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

.PARAMETER SharedFolder
    Folders in the root that do not belong to one user. 'name=GROUP' gives the
    group Modify. Just 'name' keeps the folder to administrators and service
    accounts, for a scan platform's own temp folders. A listed folder wins over
    a user account with the same name. Several entries can also be given as one
    string separated by '|', which is the only form 'powershell -File' can pass.

.PARAMETER StateFile
    Where the guardian remembers which account each folder was approved for.
    Must be outside RootPath. Defaults to
    <script directory>\State\ApprovedFolders.json.

.PARAMETER ApproveFolder
    Names of folders to hand to the account that has the name now, after the
    guardian locked them because they used to be somebody else's. Check the
    contents first: the account gets everything in the folder. Runs once and
    exits; a resident guardian picks the approval up by itself. Use the same
    RootPath, Domain, ServiceAccount and StateFile as the resident one. Several
    names can also be given as one string separated by '|'.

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

    Resident enforcement, the way the installed task runs it.

.EXAMPLE
    .\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -Domain 'CONTOSO' -ServiceAccount 'svc_scan_acl' -ApproveFolder 'j.doe'

    Gives a locked folder to the person who is j.doe today.

.OUTPUTS
    Exit codes:
        0  already compliant, nothing changed
        1  changes applied
        2  warnings raised, review needed
        3  errors during enforcement
        4  preflight failed, accounts could not be looked up, or the state file
           is damaged: nothing was changed. Also when the root itself could
           not be read or protected

.NOTES
    Author : Anik Sarker Akash
    License: MIT
    Project: https://github.com/aniksarakash/scan-folder-acl-guardian
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()][string]$RootPath,
    [Parameter()][string]$Domain = $env:USERDOMAIN,
    [Parameter()][string[]]$ServiceAccount = @(),
    [Parameter()][string]$BrowseGroup = '',
    [Parameter()][string[]]$SharedFolder = @(),
    [Parameter()][string]$StateFile,
    [Parameter()][string[]]$ApproveFolder = @(),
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

# Asked here, because an empty list still means that somebody wanted to approve,
# and inside a function $PSBoundParameters is the function's own.
$script:ApproveAsked = $PSBoundParameters.ContainsKey('ApproveFolder')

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

# The built-in Administrator of this machine or of any domain.
$ADMINISTRATOR_SID_PATTERN = '^S-1-5-21-.+-500$'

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
using Microsoft.Win32.SafeHandles;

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

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string path, uint access, int share, IntPtr security,
            int disposition, int flags, IntPtr template);

        // Opens a folder for changing its permissions and closes it again.
        public static void TestWriteDac(string path)
        {
            // WRITE_DAC | READ_CONTROL, share all, OPEN_EXISTING, BACKUP_SEMANTICS (needed for a folder)
            using (SafeFileHandle handle = CreateFile(path, 0x60000, 7, IntPtr.Zero, 3, 0x2000000, IntPtr.Zero))
            {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        struct FindData
        {
            public uint Attributes;
            public long Created, Accessed, Written;
            public uint SizeHigh, SizeLow, ReparseTag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFile(string path, out FindData data);

        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr handle);

        // Reads the tag from the parent's listing, so it also works on a link
        // whose own ACL shuts this process out.
        public static bool HasLinkTag(string path)
        {
            FindData data;
            IntPtr handle = FindFirstFile(path, out data);
            if (handle == new IntPtr(-1)) return false;
            FindClose(handle);
            return (data.Attributes & 0x400) != 0 &&
                (data.ReparseTag == 0xA0000003 || data.ReparseTag == 0xA000000C);  // junction, symbolic link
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

function Get-DomainProblem {
    <#
    .SYNOPSIS
        Why accounts in -Domain cannot be looked up, or an empty string.
    .DESCRIPTION
        With a wrong domain or a broken trust every folder name is "not an
        account", and a sweep that checked nobody's folder would look clean.
        The domain itself has to resolve, and so does a group that exists in
        every domain: Domain Users (513), or Administrators (544) in BUILTIN.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$DomainName)

    # Without a domain, Windows would search everywhere for each folder name.
    if ([string]::IsNullOrWhiteSpace($DomainName)) { return '-Domain is empty.' }

    $found = Find-Account -Name "$DomainName\"
    $domainSid = if ($found.IsDomain) { $found.Sid }
    else {
        # krbtgt is in every Active Directory domain and cannot be renamed.
        $found = Find-Account -Name "$DomainName\krbtgt"
        if ($found.IsUser) { $found.Sid.AccountDomainSid }
    }
    if (-not $domainSid) { return "Domain '$DomainName' does not resolve (Windows error $($found.Error))." }

    $rid = if ($domainSid.Value -eq 'S-1-5-32') { 544 } else { 513 }
    $group = Find-Account -Sid "$domainSid-$rid"
    if (-not $group.IsGroup) { return "Accounts in domain '$DomainName' do not resolve (Windows error $($group.Error))." }
    return ''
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

function ConvertTo-SharedFolderMap {
    <#
    .SYNOPSIS
        Parses -SharedFolder into a table of folder name to group name, which
        is empty for a folder only administrators use.
    .DESCRIPTION
        One string can hold several entries separated by '|', because
        powershell -File cannot pass a list, and '|' is illegal in a folder
        name. An '=' is legal, so the last one counts: 'a=b=' is the folder
        'a=b' without a group.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Value,
        [Parameter()][AllowEmptyString()][string]$DomainName = ''
    )

    $map = @{}
    foreach ($entry in ($Value -split '\|')) {
        if (-not $entry.Trim()) { continue }
        $cut = $entry.LastIndexOf('=')
        $name = if ($cut -ge 0) { $entry.Substring(0, $cut).Trim() } else { $entry.Trim() }
        $group = if ($cut -ge 0) { $entry.Substring($cut + 1).Trim() } else { '' }
        if (-not $name -or $name -match '[\\/:]') { throw "-SharedFolder '$entry' does not start with a folder name." }
        if ($map.ContainsKey($name)) { throw "-SharedFolder lists '$name' twice." }
        $map[$name] = if ($group) { Resolve-PrincipalName -Name $group -DomainName $DomainName } else { '' }
    }
    return $map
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

function Get-RawAce {
    <#
    .SYNOPSIS
        Every ACE of a folder as Windows stores it.
    .DESCRIPTION
        GetAccessRules leaves out object ACEs. They are meant for Active
        Directory, but on a folder Windows honours one like any other entry.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl)

    $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor $Acl.GetSecurityDescriptorBinaryForm(), 0
    foreach ($ace in $descriptor.DiscretionaryAcl) { $ace }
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

        A folder passes only when inheritance is disabled, there is nothing
        but plain Allow ACEs, the SIDs match exactly with no extras, and every ACE carries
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
    if (Get-RawAce -Acl $Acl | Where-Object { $_.AceType -ne 'AccessAllowed' }) { return $false }

    $actual = @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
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

function Test-OwnerTrusted {
    <#
    .SYNOPSIS
        True when a folder's owner is an administrator or a service account.
    .DESCRIPTION
        An owner can always change the permissions, whatever the ACEs say.
        Somebody who created j.doe's folder while the root was still open could
        keep adding themselves back.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][AllowNull()][System.Security.Principal.SecurityIdentifier]$Owner,
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier[]]$TrustedSids
    )
    return $null -ne $Owner -and $Owner -in $TrustedSids
}

function Test-FolderCompliant {
    <#
    .SYNOPSIS
        True when nothing has to be written: the ACL is as desired and so is
        the owner. The owner only counts when this process could change it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl,
        [Parameter(Mandatory)][object[]]$DesiredAces
    )
    if (-not (Test-AclMatchesDesired -Acl $Acl -DesiredAces $DesiredAces)) { return $false }
    return -not $script:CanSetOwner -or
        (Test-OwnerTrusted -Owner $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]) -TrustedSids $script:AdminSids)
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
        which for our objects is the DACL or the owner, never the SACL.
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
        ACEs applied. Gives the folder to Administrators when its owner is not
        trusted and this process can. Honours -WhatIf.
    .DESCRIPTION
        Starts from an empty descriptor instead of editing the current one,
        because .NET refuses to edit an ACL whose entries are out of order.
        The owner comes second: the new ACL is what allows changing it.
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

    if ($script:CanSetOwner) {
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier])
        if (-not (Test-OwnerTrusted -Owner $owner -TrustedSids $script:AdminSids)) {
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetOwner([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
            Set-DirectoryAcl -Path $Path -Acl $acl
            Write-GuardianLog "Owner of '$Path' changed from $owner to Administrators."
        }
    }
    return $true
}

# ---------------------------------------------------------------------------
# Enforcement: deciding
# ---------------------------------------------------------------------------
function New-FolderVerdict {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Constructs an in-memory object.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('unchanged', 'fixed', 'skipped', 'warned', 'error')][string]$Status,
        [Parameter()][string]$Message = '',
        # What a dry run says when there is something to write.
        [Parameter()][string]$DryMessage = '',
        # The ACEs to write, or nothing when the folder is left as it is.
        [Parameter()][AllowNull()][object[]]$DesiredAces
    )
    return [PSCustomObject]@{
        Path = $Path; Status = $Status; Message = $Message; DryMessage = $DryMessage; DesiredAces = $DesiredAces
        # A state record to add, and whether the name is a user account and
        # which. $null when that was not asked: a link, or a listed shared
        # folder.
        Record = $null; Resolved = $null; Sid = $null
        # The name belongs to another SID than the recorded one, and the folder
        # is still open: to one of the two, to a broad group, or through the
        # root.
        Reassigned = $false
    }
}

function Get-ConflictReason {
    <#
    .SYNOPSIS
        Why a folder must not simply be given to the account with its name, or
        an empty string when there is no reason.
    .DESCRIPTION
        With a record, the SID in it decides. Without one, the folder's own
        entries do: somebody else's account, or a deleted one, on a folder the
        name's owner has no entry on. A folder already locked to administrators
        counts as well, because that is what a quarantine looks like after the
        state file is lost. Inherited entries say nothing about ownership, and
        neither does the built-in Administrator, who often has an entry on a
        folder made or repaired by hand.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][System.Security.Principal.SecurityIdentifier]$Sid,
        [Parameter(Mandatory)][bool]$Protected,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Grants,
        [Parameter()][AllowNull()][PSCustomObject]$Record
    )

    if ($Record) {
        if ($Record.quarantined) { return 'it is quarantined' }
        if ($Record.sid -ne $Sid.Value) { return "it was approved for $($Record.sid), and the name now belongs to $($Sid.Value)" }
        return ''
    }
    if ($Sid -in $script:AdminSids) { return '' }
    if ($Protected -and $Grants.Count -eq 0) { return 'it is locked to administrators and there is no record of who it belongs to' }

    $own = @($Grants | Where-Object { -not $_.IsInherited } | ForEach-Object { $_.IdentityReference })
    if ($Sid -in $own) { return '' }
    foreach ($other in $own) {
        if ($other.Value -match $ADMINISTRATOR_SID_PATTERN) { continue }
        $account = Find-Account -Sid $other
        if ($account.NotFound) { return "it has an entry for a deleted account, $other" }
        if ($account.Error -ne 0) { throw "looking up $other failed with Windows error $($account.Error)." }
        if ($account.IsUser) { return "it has an entry for another user, $($account.Name)" }
    }
    return ''
}

function Get-LiveName {
    <#
    .SYNOPSIS
        Names the accounts in a list of ACEs, leaving out deleted ones.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Grants)

    $names = foreach ($sid in ($Grants | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)) {
        $account = Find-Account -Sid $sid
        if (-not $account.NotFound) { if ($account.Name) { $account.Name } else { $sid } }
    }
    return $names -join ', '
}

function Get-FolderVerdict {
    <#
    .SYNOPSIS
        Decides what one subfolder needs. Looks accounts up, writes nothing.
    .DESCRIPTION
        The sweep, the dry run and the watcher all decide here, so a preview
        cannot differ from the real run.

          listed with -SharedFolder   administrators, and the group if any
          a user account              administrators and that user
          a user account, but the     locked to administrators, and warned
          folder was somebody else's  about until -ApproveFolder
          anything else               never guessed at: locked if a broad group
                                      can read it, warned about if anybody else
                                      can, otherwise left alone
    .PARAMETER RootWillChange
        The root is about to be rewritten, which takes its old inherited
        entries off every subfolder that still inherits.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl,
        [Parameter(Mandatory)][ScanFolderGuardian.Account]$Account,
        [Parameter()][AllowNull()][PSCustomObject]$Record,
        [Parameter()][switch]$RootWillChange
    )

    $name = [System.IO.Path]::GetFileName($Path)
    $identity = "$($script:DomainName)\$name"

    if ($script:SharedFolders.ContainsKey($name)) {
        $group = $script:SharedFolders[$name]
        $desired = Get-DesiredAceSet -UserSid $group -UserRightsValue 'Modify' -FullControlSids $script:AdminSids
        if (Test-FolderCompliant -Acl $Acl -DesiredAces $desired) { return New-FolderVerdict -Path $Path -Status 'unchanged' }
        $who = if ($group) { "$((Find-Account -Sid $group).Name) (Modify) + administrators" } else { 'administrators only' }
        return New-FolderVerdict -Path $Path -Status 'fixed' -DesiredAces $desired `
            -Message "Set shared folder '$Path' to $who." -DryMessage "would set shared folder '$Path' to $who."
    }

    if ($Account.Error -ne 0 -and -not $Account.NotFound) {
        throw "looking up '$identity' failed with Windows error $($Account.Error), so it is not known whether this is an account."
    }

    $protected = $Acl.AreAccessRulesProtected
    $adminOnly = Get-DesiredAceSet -FullControlSids $script:AdminSids
    # Everybody but the administrators. CREATOR OWNER and CREATOR GROUP are
    # templates for new items, not somebody with access.
    $grants = @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -notin $script:AdminSids -and
            $_.IdentityReference.Value -notin 'S-1-3-0', 'S-1-3-1'
        })

    if ($Account.IsUser) {
        $conflict = Get-ConflictReason -Sid $Account.Sid -Protected $protected -Grants $grants -Record $Record
        if ($conflict) {
            $why = "'$Path' is not given to ${identity}: $conflict."
            $verdict = New-FolderVerdict -Path $Path -Status 'warned' `
                -Message "$why Locked to administrators until somebody runs -ApproveFolder '$name'." `
                -DryMessage "would lock '$Path' to administrators only. $why"
            if (-not (Test-FolderCompliant -Acl $Acl -DesiredAces $adminOnly)) { $verdict.DesiredAces = $adminOnly }
            if ($Record) {
                # Not any entry: a former service account still has one on a
                # folder that is already locked.
                $verdict.Reassigned = [bool]($grants | Where-Object {
                        $_.IsInherited -or $_.IdentityReference.Value -in $Record.sid, $Account.Sid.Value -or
                        $_.IdentityReference.Value -match $BROAD_SID_PATTERN
                    })
            }
            else { $verdict.Record = New-FolderRecord -Path $Path }
            return $verdict
        }

        $desired = Get-DesiredAceSet -UserSid $Account.Sid -UserRightsValue $script:UserRightsValue -FullControlSids $script:AdminSids
        # The idempotence gate: skip silently when already correct. Without it
        # the log fills with thousands of no-op lines every sweep and real
        # events become invisible.
        if (Test-FolderCompliant -Acl $Acl -DesiredAces $desired) {
            $verdict = New-FolderVerdict -Path $Path -Status 'unchanged'
        }
        else {
            $verdict = New-FolderVerdict -Path $Path -Status 'fixed' -DesiredAces $desired `
                -Message "Locked '$Path' to $identity ($($script:UserRights)) + administrators." `
                -DryMessage "would lock '$Path' to $identity ($($script:UserRights))."
        }
        if (-not $Record) { $verdict.Record = New-FolderRecord -Path $Path -Sid $Account.Sid }
        return $verdict
    }

    # Not a user account: a shared department folder, a leaver's, a typo.
    $inheritedGoes = $RootWillChange -and -not $protected
    $leaving = @($grants | Where-Object { $inheritedGoes -and $_.IsInherited })
    $staying = @($grants | Where-Object { -not ($inheritedGoes -and $_.IsInherited) })

    if ($staying | Where-Object { $_.IdentityReference.Value -match $BROAD_SID_PATTERN }) {
        return New-FolderVerdict -Path $Path -Status 'warned' -DesiredAces $adminOnly `
            -Message "'$Path' is not a user account AND was exposed to a broad group. Locked to administrators only. Review manually; list a shared folder with -SharedFolder '$name=GROUP'." `
            -DryMessage "would lock '$Path' to administrators only: it is not a user account, yet its ACL grants a broad group."
    }
    # What GetAccessRules leaves out is not in $grants.
    if (Get-RawAce -Acl $Acl | Where-Object { $_ -isnot [System.Security.AccessControl.CommonAce] -and -not ($inheritedGoes -and $_.IsInherited) }) {
        return New-FolderVerdict -Path $Path -Status 'warned' -DesiredAces $adminOnly `
            -Message "'$Path' is not a user account AND had an object entry, which the usual tools do not show. Locked to administrators only. Review manually; list a shared folder with -SharedFolder '$name=GROUP'." `
            -DryMessage "would lock '$Path' to administrators only: it is not a user account, yet its ACL has an object entry, which the usual tools do not show."
    }
    $losing = Get-LiveName -Grants $leaving
    if ($losing) {
        return New-FolderVerdict -Path $Path -Status 'warned' `
            -Message "'$Path' is not a user account and is open only through the root. Locking the root takes it away from: $losing. List a shared folder with -SharedFolder '$name=GROUP'."
    }
    $others = Get-LiveName -Grants $staying
    if ($others) {
        return New-FolderVerdict -Path $Path -Status 'warned' `
            -Message "'$Path' is not a user account and is open to: $others. Left as it is. List it with -SharedFolder '$name=GROUP', or remove that access."
    }
    return New-FolderVerdict -Path $Path -Status 'skipped'
}

function Test-IsLink {
    <#
    .SYNOPSIS
        True for a junction or a symbolic link. Not for every reparse point:
        deduplication and cloud storage use those on ordinary folders.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][System.IO.DirectoryInfo]$Folder)

    return [bool]$Folder.LinkType -or [ScanFolderGuardian.Native]::HasLinkTag($Folder.FullName.TrimEnd('\'))
}

function Test-NameReachable {
    <#
    .SYNOPSIS
        False when an ordinary path does not lead to this folder.
    .DESCRIPTION
        Windows drops a space or a dot from the end of a path. 'j.doe.' can
        exist, made through a \\?\ path or by another system, but its path
        leads to 'j.doe', whose permissions would be read and replaced instead.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][System.IO.DirectoryInfo]$Folder)

    $path = [System.IO.Path]::Combine($script:Root, $Folder.Name)
    return [System.IO.Path]::GetFileName([System.IO.Path]::GetFullPath($path)) -eq $Folder.Name
}

function Get-FolderPlan {
    <#
    .SYNOPSIS
        Reads one subfolder and returns its verdict, which is 'error' when
        something about it could not be read.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][System.IO.DirectoryInfo]$Folder,
        [Parameter(Mandatory)][hashtable]$State,
        [Parameter()][switch]$RootWillChange
    )

    $path = [System.IO.Path]::Combine($script:Root, $Folder.Name)
    $account = $null
    try {
        if (-not (Test-NameReachable -Folder $Folder)) {
            return New-FolderVerdict -Path $path -Status 'warned' `
                -Message "'$path' ends in a space or a dot, so it cannot be checked or protected. Rename or remove it through a path that starts with \\?\."
        }
        # The ACL of a link is not the ACL of the folder behind it.
        if (Test-IsLink -Folder $Folder) {
            return New-FolderVerdict -Path $path -Status 'warned' `
                -Message "'$path' is a link to '$($Folder.Target -join ', ')'. The folder behind it is not protected. Replace the link with a real folder."
        }
        # Always prefixed, unlike a configured principal: an '@' in a folder
        # name must not turn it into a logon name from some other domain.
        $account = Find-Account -Name "$($script:DomainName)\$($Folder.Name)"
        $verdict = Get-FolderVerdict -Path $path -Acl (Get-Acl -LiteralPath $path) -Account $account `
            -Record $State[$path] -RootWillChange:$RootWillChange
    }
    catch {
        $verdict = New-FolderVerdict -Path $path -Status 'error' -Message "checking '$path': $($_.Exception.Message)"
    }
    if ($account -and -not $script:SharedFolders.ContainsKey($Folder.Name)) {
        $verdict.Resolved = $account.IsUser
        if ($account.IsUser) { $verdict.Sid = $account.Sid.Value }
    }
    return $verdict
}

function Test-IgnoredFolder {
    <#
    .SYNOPSIS
        True for the folders Windows itself keeps in a shared root. They must be
        hidden and system as well, or anybody could hide behind the name.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][System.IO.DirectoryInfo]$Folder)

    $hiddenSystem = [System.IO.FileAttributes]'Hidden, System'
    return $Folder.Name -in 'DfsrPrivate', 'System Volume Information', '$RECYCLE.BIN' -and
        ($Folder.Attributes -band $hiddenSystem) -eq $hiddenSystem
}

# ---------------------------------------------------------------------------
# Enforcement: writing
# ---------------------------------------------------------------------------
function Invoke-FolderPlan {
    <#
    .SYNOPSIS
        Carries out a verdict, or only reports it in a dry run, and returns
        the status to count.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param([Parameter(Mandatory)][PSCustomObject]$Plan)

    if ($Plan.DesiredAces -and $script:IsDryRun) {
        Write-GuardianLog -Level 'DRY-RUN' -Message $Plan.DryMessage
        return $Plan.Status
    }
    try {
        if ($Plan.DesiredAces) { Set-ManagedAcl -Path $Plan.Path -DesiredAces $Plan.DesiredAces | Out-Null }
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "setting ACL on '$($Plan.Path)': $($_.Exception.Message)"
        return 'error'
    }
    if ($Plan.Message) {
        $level = switch ($Plan.Status) { 'warned' { 'WARN' } 'error' { 'ERROR' } default { 'INFO' } }
        Write-GuardianLog -Level $level -Message $Plan.Message
    }
    return $Plan.Status
}

function Set-UserFolderAcl {
    <#
    .SYNOPSIS
        Enforces one subfolder: the watcher's path, outside a sweep.
    .OUTPUTS
        'unchanged' already correct, nothing written or logged
        'fixed'     ACL replaced
        'skipped'   not a user account, and only administrators have access
        'warned'    needs a person to look at it: see Get-FolderVerdict
        'error'     enforcement failed
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$FolderPath,
        # What Read-FolderState returned a moment ago. Read here when not given.
        [Parameter()][AllowNull()][hashtable]$State
    )

    try {
        $folder = Get-Item -LiteralPath $FolderPath -Force
        if (Test-IgnoredFolder -Folder $folder) { return 'skipped' }
        if ($null -eq $State) { $State = Read-FolderState }
        $plan = Get-FolderPlan -Folder $folder -State $State
        if ($plan.Record) {
            Update-FolderState { param($state) if (-not $state.ContainsKey($plan.Path)) { $state[$plan.Path] = $plan.Record } }
        }
        return Invoke-FolderPlan -Plan $plan
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "checking '$FolderPath': $($_.Exception.Message)"
        return 'error'
    }
}

function Approve-Folder {
    <#
    .SYNOPSIS
        Records that a folder belongs to the account that has its name now, and
        enforces it. Returns the exit code.
    .DESCRIPTION
        All or nothing: one wrong name and no folder is approved. The approvals
        are saved before the first folder is changed, so if this is interrupted,
        the next sweep does the rest.

        After a domain migration there can be thousands of names. So the folders
        are looked up in a table, and the state file is read once for all.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([int])]
    param([Parameter(Mandatory)][string[]]$Name)

    $counts = @{ unchanged = 0; fixed = 0; skipped = 0; warned = 0; error = 0 }
    try {
        # $null for names that differ only in case, which some volumes allow.
        $children = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($child in Get-ChildItem -LiteralPath $script:Root -Directory -Force -ErrorAction Stop) {
            $children[$child.Name] = if ($children.ContainsKey($child.Name)) { $null } else { $child }
        }
        $records = @(
            foreach ($n in $Name) {
                if (-not $children.ContainsKey($n)) { throw "there is no folder '$n' in '$($script:Root)'." }
                $folder = $children[$n]
                if (-not $folder) { throw "there is more than one folder '$n' in '$($script:Root)'." }
                if (-not (Test-NameReachable -Folder $folder)) { throw "'$n' ends in a space or a dot." }
                if (Test-IsLink -Folder $folder) { throw "'$n' is a link." }
                if ($script:SharedFolders.ContainsKey($n)) { throw "'$n' is listed with -SharedFolder." }
                $account = Find-Account -Name "$($script:DomainName)\$($folder.Name)"
                if (-not $account.IsUser) { throw "'$($script:DomainName)\$n' is not a user account (Windows error $($account.Error))." }
                New-FolderRecord -Path ([System.IO.Path]::Combine($script:Root, $folder.Name)) -Sid $account.Sid
            }
        )
        Update-FolderState { param($state) foreach ($r in $records) { $state[$r.path] = $r } }
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "-ApproveFolder: $($_.Exception.Message) Nothing was approved."
        return $EXIT_PREFLIGHT
    }

    foreach ($r in $records) {
        $what = "'$($r.path)' for $($script:DomainName)\$([System.IO.Path]::GetFileName($r.path)) ($($r.sid))."
        if ($script:IsDryRun) { Write-GuardianLog -Level 'DRY-RUN' -Message "would approve $what" }
        else { Write-GuardianLog "Approved $what" }
    }
    if (-not $script:IsDryRun) {
        $state = Read-FolderState
        foreach ($r in $records) { $counts[(Set-UserFolderAcl -FolderPath $r.path -State $state)]++ }
    }
    return Get-ExitCode -Summary ([PSCustomObject]@{ Counts = $counts; RootFailed = $false; Aborted = $false })
}

function Set-RootAcl {
    <#
    .SYNOPSIS
        Writes the root folder's ACL. Returns 'fixed' or 'error'.
    .DESCRIPTION
        The root is the origin of the exposure: every auto-created subfolder
        inherits from it. It gets administrators plus the service account at
        FullControl, and optionally one browse group with non-inherited
        list-only rights so users can open the share at all.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][object[]]$DesiredAces
    )

    if ($script:IsDryRun) {
        $who = @('SYSTEM', 'Administrators') + $script:ServicePrincipals
        Write-GuardianLog -Level 'DRY-RUN' -Message "would reset root ACL on '$Path' to $($who -join ', ')$(if ($script:BrowsePrincipal) { " + $($script:BrowsePrincipal) (list-only)" })."
        return 'fixed'
    }
    try {
        Set-ManagedAcl -Path $Path -DesiredAces $DesiredAces | Out-Null
        Write-GuardianLog "Root ACL reset on '$Path'."
        return 'fixed'
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "setting root ACL on '$Path': $($_.Exception.Message)"
        return 'error'
    }
}

function Get-LookupProblem {
    <#
    .SYNOPSIS
        Why the lookups behind a plan are not to be believed, or an empty
        string.
    .DESCRIPTION
        A domain can answer for itself and still not find its users, or find
        others with the same names: the wrong one of two domains, a migration,
        or a cache that outlived the connection.

        Leavers and reused names pile up over the years. So a name that had
        already stopped resolving at the last sweep does not count, and neither
        does a folder that is already locked because its name was reused. Such
        a folder may still need a write, for example for a new service account,
        so what counts is whether it is still open: to one of the two accounts,
        to a broad group, or through entries inherited from the root. The last
        two are what is left when a tree is copied without its permissions.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plans
    )

    $problem = Get-DomainProblem -DomainName $script:DomainName
    if ($problem) { return $problem }

    $ordinary = @($Plans | Where-Object { $null -ne $_.Resolved })
    if ($ordinary.Count -ge 5 -and -not ($ordinary | Where-Object { $_.Resolved })) {
        return "None of $($ordinary.Count) folder names is a user account in '$($script:DomainName)'. Check -Domain; list shared folders with -SharedFolder."
    }
    $same = 0
    $changed = 0
    $lost = 0
    foreach ($plan in $ordinary) {
        $record = $State[$plan.Path]
        if (-not $record -or -not $record.sid -or $record.missing) { continue }
        if (-not $plan.Resolved) { $lost++ }
        elseif ($plan.Sid -eq $record.sid) { $same++ }
        elseif ($plan.Reassigned) { $changed++ }
    }
    $known = $same + $changed + $lost
    if ($known -ge 5 -and ($changed + $lost) * 2 -gt $known) {
        return "Of $known known user accounts, $lost stopped resolving and $changed have a different SID, all at once. Check -Domain. If people really left, move their folders out of the root. After a domain migration, see the runbook."
    }
    return ''
}

function Test-CanChangeAcl {
    <#
    .SYNOPSIS
        Throws when this process may not change a folder's permissions. Writes
        nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    [ScanFolderGuardian.Native]::TestWriteDac($Path)
}

function Save-SweepState {
    <#
    .SYNOPSIS
        Records what a sweep learned: new folders, folders that are gone, and
        names that stopped or started resolving.
    .DESCRIPTION
        Never replaces a record, so it cannot undo an approval made while the
        sweep was running.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.IO.DirectoryInfo[]]$Children,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plans
    )

    $present = @{}
    foreach ($child in $Children) { $present[[System.IO.Path]::Combine($script:Root, $child.Name)] = $true }
    $gone = @($State.Keys | Where-Object { [System.IO.Path]::GetDirectoryName($_) -eq $script:Root -and -not $present[$_] })
    $new = @($Plans | Where-Object { $_.Record })
    $turned = @($Plans | Where-Object {
            $null -ne $_.Resolved -and $State[$_.Path] -and $State[$_.Path].sid -and $State[$_.Path].missing -eq $_.Resolved
        })
    if (-not ($gone -or $new -or $turned)) { return }

    Update-FolderState {
        param($state)
        foreach ($path in $gone) { $state.Remove($path) }
        foreach ($plan in $new) { if (-not $state.ContainsKey($plan.Path)) { $state[$plan.Path] = $plan.Record } }
        foreach ($plan in $turned) { if ($state[$plan.Path]) { $state[$plan.Path].missing = -not $plan.Resolved } }
    }
}

function Complete-Sweep {
    <#
    .SYNOPSIS
        Builds the summary of a sweep, writes it as JSON and returns it.
    .DESCRIPTION
        Every way out of a sweep ends here, failures included. A monitor that
        alerts on a stale file is a monitor nobody configured; one that reads
        compliant:false alerts today.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][string]$Reason,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Counts,
        [Parameter(Mandatory)][System.Diagnostics.Stopwatch]$Timer,
        # What stopped the sweep. Logged, and counted as an error.
        [Parameter()][string]$Problem = '',
        [Parameter()][switch]$RootFailed,
        # Stopped before the first write for a reason other than the root.
        [Parameter()][switch]$Aborted
    )

    if ($Problem) {
        Write-GuardianLog -Level 'ERROR' -Message $Problem
        $Counts['error']++
    }
    $total = 0
    foreach ($v in $Counts.Values) { $total += $v }
    $summary = [PSCustomObject]@{
        Reason          = $Reason
        Total           = $total
        Counts          = $Counts
        DurationSeconds = [math]::Round($Timer.Elapsed.TotalSeconds, 2)
        RootFailed      = [bool]$RootFailed
        Aborted         = [bool]$Aborted
    }
    Write-JsonSummary -Summary $summary
    return $summary
}

function Invoke-Sweep {
    <#
    .SYNOPSIS
        Enforces every immediate subfolder and the root, and reports counts.
    .DESCRIPTION
        Decides about every folder first and only then writes, because locking
        the root changes what its subfolders inherit: a shared folder that was
        open through the root would look as if it had always been closed. The
        subfolders are written first and the root last, so nobody is shut out
        of their own folder while the others are being done.

        The sweep is exhaustive on purpose. Restricting it to recently-modified
        folders looks tempting at several thousand folders, but changing a
        directory's ACL does not update its LastWriteTime, so a tampered folder
        would be invisible to that optimisation. Duration is measured and
        logged instead, so growth is observable rather than assumed.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([PSCustomObject])]
    param([Parameter(Mandatory)][string]$Reason)

    $counts = [ordered]@{ unchanged = 0; fixed = 0; skipped = 0; warned = 0; error = 0 }
    $sweep = @{ Reason = $Reason; Counts = $counts; Timer = [System.Diagnostics.Stopwatch]::StartNew() }

    # ----- decide -----
    try {
        $state = Read-FolderState
    }
    catch {
        return Complete-Sweep @sweep -Aborted -Problem "$($_.Exception.Message) Nothing was changed this sweep."
    }

    # -ErrorAction Stop, not SilentlyContinue. Swallowing an access-denied here
    # returned an empty collection and the sweep went on to report "0 folder(s),
    # 0 error(s)" with compliant:true - a green dashboard over a tree where not
    # one folder was being enforced. An unreadable root is the loudest thing
    # this script can find, not the quietest. -Force includes hidden folders.
    try {
        $rootAces = Get-DesiredAceSet -FullControlSids $script:AdminSids -ListOnlySid $script:BrowseSid
        $rootWillChange = -not (Test-FolderCompliant -Acl (Get-Acl -LiteralPath $script:Root) -DesiredAces $rootAces)
        $children = @(Get-ChildItem -LiteralPath $script:Root -Directory -Force -ErrorAction Stop)
    }
    catch {
        return Complete-Sweep @sweep -RootFailed -Problem "cannot enumerate '$($script:Root)': $($_.Exception.Message). No subfolder was checked this sweep."
    }
    $plans = @(
        foreach ($child in $children) {
            if (-not (Test-IgnoredFolder -Folder $child)) {
                Get-FolderPlan -Folder $child -State $state -RootWillChange:$rootWillChange
            }
        }
    )

    $problem = Get-LookupProblem -State $state -Plans $plans
    if ($problem) {
        return Complete-Sweep @sweep -Aborted -Problem "$problem Nothing was changed this sweep."
    }

    # ----- write -----
    # The root is written last, so find out first whether it can be. An
    # under-privileged run must fail here, not after half the subfolders.
    if ($rootWillChange -and -not $script:IsDryRun) {
        try { Test-CanChangeAcl -Path $script:Root }
        catch {
            return Complete-Sweep @sweep -RootFailed -Problem "cannot change the permissions of '$($script:Root)': $($_.Exception.Message). No subfolder was touched. Run elevated, or as an account with Full Control of the root."
        }
    }
    try {
        Save-SweepState -State $state -Children $children -Plans $plans
    }
    catch {
        return Complete-Sweep @sweep -Aborted -Problem "cannot update the state file: $($_.Exception.Message) Nothing was changed this sweep."
    }
    foreach ($plan in $plans) { $counts[(Invoke-FolderPlan -Plan $plan)]++ }

    $rootFailed = $false
    if ($rootWillChange) {
        $rootResult = Set-RootAcl -Path $script:Root -DesiredAces $rootAces
        $counts[$rootResult]++
        $rootFailed = $rootResult -eq 'error'
    }

    $summary = Complete-Sweep @sweep -RootFailed:$rootFailed

    # Stay quiet when nothing happened, so the log is a record of events rather
    # than a heartbeat. Startup and dry runs always report.
    $noteworthy = $counts['fixed'] -gt 0 -or $counts['warned'] -gt 0 -or $counts['error'] -gt 0
    if ($noteworthy -or $Reason -eq 'startup' -or $script:IsDryRun) {
        Write-GuardianLog ("{0} sweep: {1} folder(s) in {2}s - {3} fixed, {4} already correct, {5} skipped (not an account), {6} warned, {7} error(s)." -f `
                $Reason, $summary.Total, $summary.DurationSeconds, $counts['fixed'], $counts['unchanged'], `
                $counts['skipped'], $counts['warned'], $counts['error'])
    }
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
            aborted         = [bool]$Summary.Aborted
            ownerChecked    = [bool]$script:CanSetOwner
            compliant       = (-not $Summary.RootFailed -and -not $Summary.Aborted -and $Summary.Counts['fixed'] -eq 0 -and $Summary.Counts['warned'] -eq 0 -and $Summary.Counts['error'] -eq 0)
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

    if ($Summary.RootFailed -or $Summary.Aborted) { return $EXIT_PREFLIGHT }
    if ($Summary.Counts['error'] -gt 0) { return $EXIT_ERROR }
    if ($Summary.Counts['warned'] -gt 0) { return $EXIT_WARNED }
    if ($Summary.Counts['fixed'] -gt 0) { return $EXIT_CHANGED }
    return $EXIT_CLEAN
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
function Test-PathInside {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Folder
    )
    $folderFull = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\') + '\'
    return [System.IO.Path]::GetFullPath($Path).StartsWith($folderFull, [StringComparison]::OrdinalIgnoreCase)
}

function Get-FullPath {
    <#
    .SYNOPSIS
        An absolute path without a trailing backslash, whatever was typed. The
        state file is keyed by path, so one folder must have one spelling.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'An empty path was given.' }
    $here = (Get-Location -PSProvider FileSystem).ProviderPath
    $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($here, $Path))
    if ($full -eq [System.IO.Path]::GetPathRoot($full)) { return $full }
    return $full.TrimEnd('\')
}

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
        [Parameter()][AllowEmptyCollection()][string[]]$SharedGroups = @(),
        [Parameter()][AllowEmptyString()][string]$DomainName = $env:COMPUTERNAME,
        [Parameter()][switch]$SkipSafetyGuard
    )

    $problems = @()
    $nameProblems = @()
    $warnings = @()

    if (-not (Test-Path -LiteralPath $Path)) {
        $problems += "RootPath '$Path' does not exist."
    }
    elseif (-not (Get-Item -LiteralPath $Path -Force).PSIsContainer) {
        $problems += "RootPath '$Path' is a file, not a directory."
    }
    elseif (Test-IsLink -Folder (Get-Item -LiteralPath $Path -Force)) {
        # Reading and writing the ACL of a link leaves the real folder open.
        $problems += "RootPath '$Path' is a link. Use the real path: '$((Get-Item -LiteralPath $Path -Force).Target -join ', ')'."
    }

    if (-not $SkipSafetyGuard) {
        $safety = Test-RootPathSafe -Path $Path
        if (-not $safety.Safe) { $problems += "$($safety.Reason) Pass -Force to override." }
    }

    $domainProblem = Get-DomainProblem -DomainName $DomainName
    if ($domainProblem) { $nameProblems += "$domainProblem Check -Domain and this machine's trust with the domain." }

    foreach ($p in $Principals) {
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if (-not (Resolve-Sid -AccountName $p)) {
            $nameProblems += "Principal '$p' does not resolve to a SID. Check the name, the domain, and this machine's trust with the domain."
        }
    }

    foreach ($g in $SharedGroups) {
        if ([string]::IsNullOrWhiteSpace($g)) { continue }
        $account = Find-Account -Name $g
        if ($account.Error -ne 0) {
            $nameProblems += "-SharedFolder group '$g' does not resolve to a SID. Check the name, the domain, and this machine's trust with the domain."
        }
        elseif (-not $account.IsGroup) {
            $problems += "-SharedFolder group '$g' is not a group."
        }
    }

    # Whoever can write the state file decides who a folder belongs to, so it
    # has no place in a tree that other people write to.
    $statePath = Get-Variable -Scope Script -Name StatePath -ValueOnly -ErrorAction SilentlyContinue
    if ($statePath -and (Test-PathInside -Path $statePath -Folder $Path)) {
        $problems += "State file '$statePath' is inside the managed root. Put it outside '$Path'."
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
        if (Test-PathInside -Path $t.Value -Folder $Path) {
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

        # Reading the audit section (SACL) needs SeSecurityPrivilege, which an
        # elevated administrator and SYSTEM normally hold. Without it the
        # process is probably under-privileged for ACL writes as well. Probing
        # it read-only gives a warning before any write happens.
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
            $warnings += "This process does not hold SeSecurityPrivilege. ACL writes can fail part-way through and leave some folders unprotected. Run elevated, or as an account granted 'Manage auditing and security log'."
        }
        catch {
            $warnings += "Could not probe SeSecurityPrivilege ($($_.Exception.GetType().Name)): $($_.Exception.Message). If ACL writes fail, run elevated."
        }
    }

    return [PSCustomObject]@{
        Passed    = ($problems.Count -eq 0 -and $nameProblems.Count -eq 0)
        Problems  = $problems + $nameProblems
        # Nothing wrong but names that do not resolve, which may pass by itself.
        OnlyNames = ($problems.Count -eq 0 -and $nameProblems.Count -gt 0)
        Warnings  = $warnings
    }
}

function Wait-Preflight {
    <#
    .SYNOPSIS
        Runs the preflight, and again while names do not resolve.
    .DESCRIPTION
        After a reboot the file server can be up before a domain controller
        answers. Any other problem needs a person, so it is returned at once.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory)][hashtable]$Check,
        [Parameter(Mandatory)][int]$Attempts
    )

    for ($i = 1; ; $i++) {
        $result = Test-Preflight @Check
        if (-not $result.OnlyNames -or $i -ge $Attempts) { return $result }
        Write-GuardianLog -Level 'WARN' -Message "$($result.Problems[0]) Trying again in 30s ($i of $Attempts)."
        Start-Sleep -Seconds 30
    }
}

# ---------------------------------------------------------------------------
# Watcher
# ---------------------------------------------------------------------------
function New-FolderWatcher {
    <#
    .SYNOPSIS
        Starts watching a folder for new and renamed subfolders.
    .DESCRIPTION
        FileSystemWatcher's internal buffer defaults to 8 KB. On a share serving
        thousands of users, a burst of directory activity overflows it and
        events are dropped silently. So the buffer is raised to 64 KB and the
        Error event is subscribed as well.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Subscribes to events in this process. Changes no system state.')]
    [CmdletBinding()]
    [OutputType([System.IO.FileSystemWatcher])]
    param([Parameter(Mandatory)][string]$Path)

    $watcher = New-Object System.IO.FileSystemWatcher $Path
    try {
        $watcher.NotifyFilter = [System.IO.NotifyFilters]::DirectoryName
        $watcher.IncludeSubdirectories = $false
        $watcher.InternalBufferSize = 64KB
        # Renamed matters as much as Created: renaming a folder to a username
        # must produce the same lockdown as creating one.
        foreach ($name in 'Created', 'Renamed', 'Error') {
            Register-ObjectEvent -InputObject $watcher -EventName $name -SourceIdentifier "SFAG.$name" | Out-Null
        }
        $watcher.EnableRaisingEvents = $true
    }
    catch {
        Remove-FolderWatcher -Watcher $watcher
        throw
    }
    return $watcher
}

function Remove-FolderWatcher {
    <#
    .SYNOPSIS
        Stops a watcher and drops its queued events.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Unsubscribes from events in this process. Changes no system state.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.IO.FileSystemWatcher]$Watcher)

    $Watcher.Dispose()
    Get-EventSubscriber | Where-Object { $_.SourceIdentifier -like 'SFAG.*' } | Unregister-Event
    Get-Event | Where-Object { $_.SourceIdentifier -like 'SFAG.*' } | Remove-Event
}

function Connect-FolderWatcher {
    <#
    .SYNOPSIS
        Gives the loop a watcher. On failure the loop runs on sweeps alone and
        tries again later.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Loop)

    try {
        $Loop.Watcher = New-FolderWatcher -Path $Loop.Path
        $Loop.WatchFailed = $false
        $Loop.SinceWatch.Restart()
        Write-GuardianLog ("Watcher active on '{0}'. Real-time enforcement on; fallback sweep every {1}s (silent unless something changes)." -f $Loop.Path, $Loop.IntervalSeconds)
    }
    catch {
        # Said once, not on every attempt.
        if (-not $Loop.WatchFailed) {
            Write-GuardianLog -Level 'WARN' -Message "cannot watch '$($Loop.Path)': $($_.Exception.Message) Sweeps go on; trying again every 30s."
        }
        $Loop.WatchFailed = $true
    }
}

function Receive-FolderEvent {
    <#
    .SYNOPSIS
        Empties the event queue: the paths that changed, each one once, and
        whether the watcher reported an error.
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param()

    $events = @(Get-Event)
    $events | Remove-Event
    return [PSCustomObject]@{
        Failed = [bool]($events | Where-Object { $_.SourceIdentifier -eq 'SFAG.Error' })
        Paths  = @($events | Where-Object { $_.SourceIdentifier -in 'SFAG.Created', 'SFAG.Renamed' } |
                ForEach-Object { $_.SourceEventArgs.FullPath } | Sort-Object -Unique)
    }
}

function Get-SecondsUntilSweep {
    <#
    .SYNOPSIS
        Whole seconds until the next sweep is due, 0 when it is.
    .DESCRIPTION
        Counted from the last sweep, not from the last event. Waiting a full
        interval after every event let a busy scan platform put the sweep off
        all day.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable]$Loop)

    return [int][math]::Max(0, [math]::Ceiling($Loop.IntervalSeconds - $Loop.SinceSweep.Elapsed.TotalSeconds))
}

function Invoke-WatchCycle {
    <#
    .SYNOPSIS
        One turn of the resident loop: a sweep when one is due, otherwise wait
        for events and handle everything that is queued.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Loop)

    if (-not $Loop.Watcher -and $Loop.SinceWatch.Elapsed.TotalSeconds -ge $Loop.RetrySeconds) {
        Connect-FolderWatcher -Loop $Loop
        # Folders may have appeared while nobody was watching.
        if ($Loop.Watcher) { $Loop.SweepReason = 'watcher recovery' }
    }

    $wait = Get-SecondsUntilSweep -Loop $Loop
    if ($Loop.SweepReason -or $wait -eq 0) {
        $reason = if ($Loop.SweepReason) { $Loop.SweepReason } else { 'fallback' }
        $Loop.SweepReason = ''
        Invoke-Sweep -Reason $reason | Out-Null
        $Loop.SinceSweep.Restart()
        return
    }

    if (-not $Loop.Watcher) { $wait = [math]::Min($wait, 30) }
    if (-not (Wait-Event -Timeout $wait)) { return }
    # One pause for the whole batch, to let the creating process finish.
    if ($Loop.SettleSeconds -gt 0) { Start-Sleep -Seconds $Loop.SettleSeconds }
    $batch = Receive-FolderEvent

    if ($batch.Failed) {
        # Some network file systems accept a watcher and then fail it at once.
        # Every new watcher means a sweep, so the first error gets one right
        # away, and errors that keep coming wait longer and longer. A watcher
        # that lasted a whole interval starts the count again.
        if ($Loop.SinceWatch.Elapsed.TotalSeconds -ge $Loop.IntervalSeconds) { $Loop.WatchErrors = 0 }
        $Loop.RetrySeconds = if ($Loop.WatchErrors -eq 0) { 0 } else { [math]::Min($Loop.IntervalSeconds, 30 * [math]::Pow(2, $Loop.WatchErrors - 1)) }
        $Loop.WatchErrors++
        $next = if ($Loop.RetrySeconds) { "running an immediate sweep, and starting a new watcher in $($Loop.RetrySeconds)s" } else { 'starting a new watcher and running an immediate sweep' }
        Write-GuardianLog -Level 'WARN' -Message "FileSystemWatcher reported an error (likely internal buffer overflow). Events may have been dropped; $next."
        Remove-FolderWatcher -Watcher $Loop.Watcher
        $Loop.Watcher = $null
        $Loop.SinceWatch.Restart()
        $Loop.SweepReason = 'watcher recovery'
        return
    }

    foreach ($path in $batch.Paths) {
        # The sweep covers whatever is left of a long batch.
        if ((Get-SecondsUntilSweep -Loop $Loop) -eq 0) { return }
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
        if ((Set-UserFolderAcl -FolderPath $path) -eq 'skipped') {
            Write-GuardianLog ("New folder '{0}' is not a user account. Left as is; only administrators have access." -f $path)
        }
    }
}

function Initialize-WatchLoop {
    <#
    .SYNOPSIS
        Starts watching, then runs the startup sweep. Returns the loop's state,
        or nothing when the sweep failed.
    .DESCRIPTION
        In that order, so a folder created during the sweep is queued instead
        of missed.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int]$IntervalSeconds,
        [Parameter(Mandatory)][int]$SettleSeconds
    )

    $loop = @{
        Path = $Path; IntervalSeconds = $IntervalSeconds; SettleSeconds = $SettleSeconds
        Watcher = $null; WatchFailed = $false; SweepReason = ''; SinceSweep = $null
        # Errors since a watcher last kept working, how long to wait before the
        # next one, and the time since the last one was started or failed.
        WatchErrors = 0; RetrySeconds = 0; SinceWatch = [System.Diagnostics.Stopwatch]::StartNew()
    }
    Connect-FolderWatcher -Loop $loop
    $summary = Invoke-Sweep -Reason 'startup'
    if ($summary.RootFailed -or $summary.Aborted) {
        if ($loop.Watcher) { Remove-FolderWatcher -Watcher $loop.Watcher }
        return
    }
    $loop.SinceSweep = [System.Diagnostics.Stopwatch]::StartNew()
    return $loop
}

function Start-FolderWatcher {
    <#
    .SYNOPSIS
        Resident mode: real-time enforcement plus a fallback sweep. Never
        returns.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'A blocking event loop, not a discrete state change. Every write it performs goes through Set-UserFolderAcl or Invoke-Sweep, which honour ShouldProcess and -DryRun.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Loop)

    try {
        while ($true) { Invoke-WatchCycle -Loop $Loop }
    }
    finally {
        if ($Loop.Watcher) { Remove-FolderWatcher -Watcher $Loop.Watcher }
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
    $script:DomainName = $Domain
    $script:IsDryRun = [bool]$DryRun
    $script:UserRights = $UserRights
    $script:UserRightsValue = [System.Security.AccessControl.FileSystemRights]$UserRights
    $script:MaxLogSize = $MaxLogSizeMB
    $script:LogRetention = $LogRetentionCount
    $script:JsonPath = $JsonSummaryPath
    $script:CanSetOwner = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)

    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $script:LogPath = if ($LogFile) { $LogFile } else { Join-Path (Join-Path $base 'Logs') 'ScanFolderACL.log' }
    $logDir = Split-Path -Path $script:LogPath -Parent
    if ($logDir -and -not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }

    # Not a mandatory parameter: that would prompt, or exit with 1, which here
    # means "changes applied". Not a default either: the folder might exist.
    if ([string]::IsNullOrWhiteSpace($RootPath)) {
        Write-GuardianLog -Level 'ERROR' -Message 'Which folder should be protected? Pass -RootPath. Nothing was changed.'
        return $EXIT_PREFLIGHT
    }

    # powershell -File hands over a list as one string, so split it here.
    $script:ServicePrincipals = @(
        foreach ($svc in ($ServiceAccount -split ',')) {
            if ($svc.Trim()) { Resolve-PrincipalName -Name $svc.Trim() -DomainName $Domain }
        }
    )
    $script:BrowsePrincipal = if ($BrowseGroup) { Resolve-PrincipalName -Name $BrowseGroup -DomainName $Domain } else { '' }
    try {
        $script:Root = Get-FullPath $RootPath
        $script:StatePath = Get-FullPath $(if ($StateFile) { $StateFile } else { Join-Path $base 'State\ApprovedFolders.json' })
        $sharedGroups = ConvertTo-SharedFolderMap -Value $SharedFolder -DomainName $Domain
    }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "$($_.Exception.Message) Nothing was changed."
        return $EXIT_PREFLIGHT
    }

    $approve = @($ApproveFolder -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($script:ApproveAsked -and -not $approve) {
        Write-GuardianLog -Level 'ERROR' -Message '-ApproveFolder needs a folder name. Nothing was changed.'
        return $EXIT_PREFLIGHT
    }
    $mode = if ($script:IsDryRun) { 'DRY-RUN' } elseif ($approve) { 'approve' } elseif ($SweepOnly) { 'sweep-only' } else { 'resident' }
    Write-GuardianLog "=== Scan Folder ACL Guardian starting: mode=$mode root='$($script:Root)' domain='$Domain' ==="

    # ----- preflight -----
    $checkPrincipals = $script:ServicePrincipals + @($script:BrowsePrincipal)
    $check = @{
        Path = $script:Root; Principals = $checkPrincipals; SharedGroups = @($sharedGroups.Values)
        DomainName = $Domain; SkipSafetyGuard = $Force
    }
    # Only the resident guardian waits. Five minutes, then Task Scheduler's turn.
    $pre = Wait-Preflight -Check $check -Attempts $(if ($mode -eq 'resident') { 10 } else { 1 })
    foreach ($w in $pre.Warnings) { Write-GuardianLog -Level 'WARN' -Message $w }
    if (-not $pre.Passed) {
        foreach ($p in $pre.Problems) { Write-GuardianLog -Level 'ERROR' -Message $p }
        Write-GuardianLog -Level 'ERROR' -Message 'Preflight failed. Nothing was changed.'
        return $EXIT_PREFLIGHT
    }
    if (-not $script:CanSetOwner) {
        Write-GuardianLog -Level 'WARN' -Message 'Not running elevated, so folder owners are neither checked nor changed. An owner can always change the permissions of a folder.'
    }
    $script:AdminSids = $SYSTEM_SIDS + @($script:ServicePrincipals | ForEach-Object { Get-RequiredSid $_ })
    $script:BrowseSid = if ($script:BrowsePrincipal) { Get-RequiredSid $script:BrowsePrincipal } else { $null }

    $script:SharedFolders = @{}
    foreach ($name in $sharedGroups.Keys) {
        $script:SharedFolders[$name] = if ($sharedGroups[$name]) { Get-RequiredSid $sharedGroups[$name] } else { $null }
    }

    if ($approve) { return Approve-Folder -Name $approve }

    if ($SweepOnly -or $script:IsDryRun) {
        $summary = Invoke-Sweep -Reason 'startup'
        Write-GuardianLog "=== $mode run complete ==="
        return (Get-ExitCode -Summary $summary)
    }

    $loop = Initialize-WatchLoop -Path $script:Root -IntervalSeconds $SweepIntervalSeconds -SettleSeconds $SettleDelaySeconds
    if (-not $loop) {
        Write-GuardianLog -Level 'ERROR' -Message 'The startup sweep failed; the error above says why. Stopping.'
        return $EXIT_PREFLIGHT
    }
    Start-FolderWatcher -Loop $loop
    return $EXIT_CLEAN
}

# Dot-source guard: the test suite loads this file for its functions without
# running it. '.' is the invocation name when dot-sourced.
if (-not $DotSourceOnly -and $MyInvocation.InvocationName -ne '.') {
    # PowerShell exits with 1 after an unhandled error, and here 1 means
    # "changes applied".
    try { $code = Invoke-Main }
    catch {
        Write-GuardianLog -Level 'ERROR' -Message "stopped by an unexpected error: $($_.Exception.Message)"
        $code = $EXIT_ERROR
    }
    exit $code
}

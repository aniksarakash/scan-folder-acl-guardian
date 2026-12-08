<#
.SYNOPSIS
    Example monitoring probe for Scan Folder ACL Guardian.

.DESCRIPTION
    Reads the JSON summary the guardian writes after every sweep and returns a
    Nagios/Icinga-style exit code: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.

    Two conditions are checked, and both matter:

      compliant == false   the guardian is running and is not happy
      stale summary        the guardian is not running at all

    The second is the one people forget to configure, and it is the one that
    fails silently. A tool that stopped three weeks ago leaves a perfectly
    green summary file behind it.

    Anything this probe cannot read or understand is UNKNOWN, never OK. So is
    a summary written by a dry run, which enforces nothing.

.EXAMPLE
    .\monitor-check.ps1 -SummaryPath 'C:\Program Files\ScanFolderAclGuardian\Logs\last-sweep.json'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SummaryPath,
    [Parameter()][int]$MaxAgeMinutes = 30
)

# Strict mode turns a missing field into an error, and Stop sends every error
# to the catch below. Without both, a missing timestamp gave an empty age,
# "empty is greater than 30" was false, and the probe said OK.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$OK = 0; $WARNING = 1; $CRITICAL = 2; $UNKNOWN = 3

try {
    if (-not (Test-Path -LiteralPath $SummaryPath)) {
        Write-Output "UNKNOWN - no summary at '$SummaryPath'. Has the guardian ever run?"
        exit $UNKNOWN
    }
    $s = Get-Content -LiteralPath $SummaryPath -Raw | ConvertFrom-Json

    # Windows PowerShell 5.1 leaves the timestamp as text; PowerShell 7 turns it
    # into a DateTime. Go through text on both, and read it as UTC.
    $stamp = $s.timestampUtc
    if ($stamp -is [datetime]) { $stamp = $stamp.ToString('o') }
    $sweptAt = [DateTimeOffset]::Parse($stamp, [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal)
    $ageMinutes = [math]::Round(([DateTimeOffset]::UtcNow - $sweptAt).TotalMinutes, 1)

    if ($ageMinutes -gt $MaxAgeMinutes) {
        Write-Output "CRITICAL - last sweep was $ageMinutes minute(s) ago (limit $MaxAgeMinutes). The guardian has stopped running."
        exit $CRITICAL
    }
    if ($ageMinutes -lt -5) {
        Write-Output "UNKNOWN - the summary is dated $(-$ageMinutes) minute(s) in the future. Check the clocks."
        exit $UNKNOWN
    }
    if ($s.dryRun) {
        Write-Output 'UNKNOWN - the last summary came from a dry run, which enforces nothing. Give dry runs their own -JsonSummaryPath.'
        exit $UNKNOWN
    }
    if ($s.rootFailed) {
        Write-Output 'CRITICAL - the guardian could not read or protect the root.'
        exit $CRITICAL
    }
    if ($s.aborted) {
        Write-Output 'CRITICAL - the guardian stopped before changing anything. Its log says why.'
        exit $CRITICAL
    }
    if ($s.compliant -isnot [bool]) { throw "'compliant' is not true or false." }
    if (-not $s.compliant) {
        Write-Output ("WARNING - not compliant: {0} fixed, {1} warned, {2} error(s) over {3} folder(s)." -f $s.fixed, $s.warned, $s.errors, $s.totalFolders)
        exit $WARNING
    }

    Write-Output ("OK - {0} folder(s) compliant, swept in {1}s, {2} minute(s) ago." -f $s.totalFolders, $s.durationSeconds, $ageMinutes)
    exit $OK
}
catch {
    Write-Output "UNKNOWN - cannot read the summary at '$SummaryPath': $($_.Exception.Message)"
    exit $UNKNOWN
}

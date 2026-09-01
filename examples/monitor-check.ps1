<#
.SYNOPSIS
    Example monitoring probe for Scan Folder ACL Guardian.

.DESCRIPTION
    Reads the JSON summary the guardian writes after every sweep and returns a
    Nagios/Icinga-style exit code. Adapt the Send-Alert calls to whatever your
    monitoring system speaks.

    Two conditions are checked, and both matter:

      compliant == false   the guardian is running and is not happy
      stale summary        the guardian is not running at all

    The second is the one people forget to configure, and it is the one that
    fails silently. A tool that stopped three weeks ago leaves a perfectly
    green summary file behind it.

.EXAMPLE
    .\monitor-check.ps1 -SummaryPath 'C:\ProgramData\Guardian\summary.json'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SummaryPath,
    [Parameter()][int]$MaxAgeMinutes = 30
)

$OK = 0; $WARNING = 1; $CRITICAL = 2; $UNKNOWN = 3

if (-not (Test-Path -LiteralPath $SummaryPath)) {
    Write-Output "UNKNOWN - no summary at '$SummaryPath'. Has the guardian ever run?"
    exit $UNKNOWN
}

try {
    $s = Get-Content -LiteralPath $SummaryPath -Raw | ConvertFrom-Json
}
catch {
    Write-Output "UNKNOWN - summary at '$SummaryPath' is not valid JSON: $($_.Exception.Message)"
    exit $UNKNOWN
}

$ageMinutes = [math]::Round(((Get-Date) - [datetime]$s.timestamp).TotalMinutes, 1)

if ($ageMinutes -gt $MaxAgeMinutes) {
    Write-Output "CRITICAL - last sweep was $ageMinutes minute(s) ago (limit $MaxAgeMinutes). The guardian has stopped running."
    exit $CRITICAL
}

if ($s.rootFailed) {
    Write-Output "CRITICAL - the guardian could not read or protect the root. No folder was checked."
    exit $CRITICAL
}

if (-not $s.compliant) {
    $c = $s.counts
    Write-Output ("WARNING - not compliant: {0} fixed, {1} warned, {2} error(s) over {3} folder(s)." -f $c.fixed, $c.warned, $c.error, $s.total)
    exit $WARNING
}

Write-Output ("OK - {0} folder(s) compliant, swept in {1}s, {2} minute(s) ago." -f $s.total, $s.durationSeconds, $ageMinutes)
exit $OK

#Requires -Version 5.1

<#
.SYNOPSIS
    Runs the Pester suite exactly the way CI runs it.

.DESCRIPTION
    CI cannot select a PowerShell edition with 'shell: ${{ matrix.<key> }}':
    the matrix context is not available on a step's shell key, and a workflow
    that tries fails to parse. Each matrix leg therefore invokes its own
    interpreter against this file instead. Keeping the invocation here rather
    than inline in the workflow means a contributor runs byte-for-byte what
    the build runs.

    Exits 0 when everything passed and 1 otherwise.

.PARAMETER ResultsPath
    Optional NUnit XML result file, for CI to upload as an artefact.

.PARAMETER IncludeBenchmark
    Also run the scale benchmark. Excluded by default: it creates and deletes
    1,000 directories.

.PARAMETER BenchmarkOnly
    Run only the benchmark.

.PARAMETER Verbosity
    Pester output verbosity.

.EXAMPLE
    .\tools\Invoke-Tests.ps1

.EXAMPLE
    powershell -NoProfile -File .\tools\Invoke-Tests.ps1 -ResultsPath results.xml

    How CI runs the Windows PowerShell 5.1 leg.

.NOTES
    Author : Anik Sarker Akash
    License: MIT
#>
[CmdletBinding()]
param(
    [Parameter()][string]$ResultsPath,
    [Parameter()][switch]$IncludeBenchmark,
    [Parameter()][switch]$BenchmarkOnly,
    [Parameter()][ValidateSet('None', 'Normal', 'Detailed', 'Diagnostic')]
    [string]$Verbosity = 'Detailed'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$testPath = Join-Path $repoRoot 'tests'

# Windows PowerShell 5.1 defaults to TLS 1.0, which PSGallery refuses. Harmless
# on PowerShell 7, and needed before any Install-Module the caller may attempt.
[Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.99.99 -ErrorAction Stop
$pesterVersion = (Get-Module Pester).Version
Write-Output "Pester $pesterVersion on $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"

$config = New-PesterConfiguration
$config.Run.Path         = $testPath
$config.Run.PassThru     = $true
$config.Output.Verbosity = $Verbosity

if ($BenchmarkOnly) {
    $config.Filter.Tag = 'Benchmark'
}
elseif (-not $IncludeBenchmark) {
    $config.Filter.ExcludeTag = 'Benchmark'
}

if ($ResultsPath) {
    $config.TestResult.Enabled    = $true
    $config.TestResult.OutputPath = $ResultsPath
}

$result = Invoke-Pester -Configuration $config

Write-Output ("{0} passed, {1} failed, {2} skipped in {3:n2}s" -f
    $result.PassedCount, $result.FailedCount, $result.SkippedCount,
    $result.Duration.TotalSeconds)

# Not FailedCount: a test file that cannot be loaded has no failed tests.
if ($result.Result -ne 'Passed') { exit 1 }
exit 0

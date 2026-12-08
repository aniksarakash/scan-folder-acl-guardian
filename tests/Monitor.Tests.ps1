#Requires -Version 5.1
<#
    Pester 5 tests for examples/monitor-check.ps1.

    The probe is fed what Write-JsonSummary really writes, so the two cannot
    drift apart again: the first version read field names the guardian never
    wrote, and reported OK for a guardian that had been dead for weeks.
#>

BeforeAll {
    $repo = Split-Path $PSScriptRoot -Parent
    . (Join-Path $repo 'src\ScanFolderAclGuardian.ps1') -DotSourceOnly
    $script:Monitor = Join-Path $repo 'examples\monitor-check.ps1'
    $script:Sample = Join-Path $repo 'examples\sample-summary.json'
    $script:Shell = (Get-Process -Id $PID).Path

    function Invoke-Monitor {
        param([string]$Path)
        $out = & $script:Shell -NoProfile -ExecutionPolicy Bypass -File $script:Monitor -SummaryPath $Path 2>&1
        return [PSCustomObject]@{ Code = $LASTEXITCODE; Text = ($out -join ' ') }
    }

    function Edit-Summary {
        param([scriptblock]$Change)
        $j = Get-Content -LiteralPath $script:JsonPath -Raw | ConvertFrom-Json
        & $Change $j
        $j | ConvertTo-Json | Set-Content -LiteralPath $script:JsonPath -Encoding UTF8
    }
}

Describe 'monitor-check.ps1' {
    BeforeEach {
        $script:dir = Join-Path ([System.IO.Path]::GetTempPath()) "sfag-mon-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $script:dir | Out-Null
        $script:Root = 'D:\Scans'
        $script:LogPath = ''
        $script:IsDryRun = $false
        $script:CanSetOwner = $false
        $script:JsonPath = Join-Path $script:dir 'summary.json'
        $script:summary = [PSCustomObject]@{
            Reason = 'fallback'; Total = 7; DurationSeconds = 0.1; RootFailed = $false; Aborted = $false
            Counts = [ordered]@{ unchanged = 7; fixed = 0; skipped = 0; warned = 0; error = 0 }
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:dir -Recurse -Force }

    It 'says OK for a fresh compliant summary' {
        Write-JsonSummary -Summary $script:summary
        $r = Invoke-Monitor $script:JsonPath
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match '^OK - 7 folder'
    }

    It 'says CRITICAL for a compliant summary from a guardian that has stopped' {
        $old = (Get-Date).AddDays(-21)
        Mock Get-Date { $old }
        Write-JsonSummary -Summary $script:summary
        $r = Invoke-Monitor $script:JsonPath
        $r.Code | Should -Be 2 -Because $r.Text
    }

    It 'reads the timestamp as UTC, so 40 minutes is stale in every time zone' {
        $old = (Get-Date).AddMinutes(-40)
        Mock Get-Date { $old }
        Write-JsonSummary -Summary $script:summary
        $r = Invoke-Monitor $script:JsonPath
        $r.Code | Should -Be 2 -Because $r.Text
        $r.Text | Should -Match 'was (39\.9|40(\.\d)?) minute'
    }

    It 'says WARNING when the sweep was not compliant' {
        $script:summary.Counts['warned'] = 1
        Write-JsonSummary -Summary $script:summary
        (Invoke-Monitor $script:JsonPath).Code | Should -Be 1
    }

    It 'says CRITICAL when <_>' -ForEach 'RootFailed', 'Aborted' {
        $script:summary.$_ = $true
        Write-JsonSummary -Summary $script:summary
        (Invoke-Monitor $script:JsonPath).Code | Should -Be 2
    }

    It 'does not accept a dry run as proof of enforcement' {
        $script:IsDryRun = $true
        Write-JsonSummary -Summary $script:summary
        (Invoke-Monitor $script:JsonPath).Code | Should -Be 3
    }

    It 'says UNKNOWN for <label>' -ForEach @(
        @{ label = 'a missing timestamp'; change = { param($j) $j.PSObject.Properties.Remove('timestampUtc') } }
        @{ label = 'an unreadable timestamp'; change = { param($j) $j.timestampUtc = 'yesterday-ish' } }
        @{ label = 'an empty timestamp'; change = { param($j) $j.timestampUtc = $null } }
        @{ label = 'a missing compliant field'; change = { param($j) $j.PSObject.Properties.Remove('compliant') } }
    ) {
        Write-JsonSummary -Summary $script:summary
        Edit-Summary $change
        $r = Invoke-Monitor $script:JsonPath
        $r.Code | Should -Be 3 -Because $r.Text
    }

    It 'says UNKNOWN for a missing file, an empty file and broken JSON' {
        (Invoke-Monitor (Join-Path $script:dir 'nope.json')).Code | Should -Be 3
        Set-Content -LiteralPath $script:JsonPath -Value ''
        (Invoke-Monitor $script:JsonPath).Code | Should -Be 3
        Set-Content -LiteralPath $script:JsonPath -Value '{ "timestampUtc": '
        (Invoke-Monitor $script:JsonPath).Code | Should -Be 3
    }

    It 'ships a sample with exactly the fields the guardian writes' {
        Write-JsonSummary -Summary $script:summary
        $real = (Get-Content -LiteralPath $script:JsonPath -Raw | ConvertFrom-Json).PSObject.Properties.Name
        $sample = (Get-Content -LiteralPath $script:Sample -Raw | ConvertFrom-Json).PSObject.Properties.Name
        ($sample -join ',') | Should -Be ($real -join ',')
    }
}

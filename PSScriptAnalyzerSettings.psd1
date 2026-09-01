# PSScriptAnalyzer configuration for Scan Folder ACL Guardian.
#
# Run locally with:
#   Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
#
# CI runs exactly this configuration, so a clean local run means a clean build.
@{
    Severity     = @('Error', 'Warning')

    ExcludeRules = @(
        # The script's own param() block is consumed inside Invoke-Main, which
        # copies each value into script scope for the enforcement functions to
        # read. PSScriptAnalyzer's usage analysis does not follow that hop and
        # reports all fourteen parameters as unused. Every one is used; see
        # Invoke-Main. Excluded here rather than sprinkling fourteen
        # suppression attributes through the parameter block.
        'PSReviewUnusedParameter'
    )

    Rules        = @{
        PSUseCompatibleSyntax = @{
            # Windows Server ships Windows PowerShell 5.1 and nothing newer.
            # A server operator should never have to install PowerShell 7 to
            # run this, so 5.1 syntax is a hard constraint: no ternary
            # operator, no null-coalescing, no clean/parallel blocks.
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}

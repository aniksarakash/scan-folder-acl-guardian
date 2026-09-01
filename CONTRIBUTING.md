# Contributing

Thanks for looking. This project came out of a real incident on a production
network, and the bar for changes is the same bar the original fix had to clear:
it has to be right on a share that ~3,000 people write into every day.

## Scope

The guardian does one thing — keeps per-user scan folders private to their
owner — and it is meant to stay that way. Changes that make it a general
permissions framework, a reporting product, or a scheduler will most likely be
declined. Changes that make the one job more reliable, more observable, or
harder to misconfigure are very welcome.

If you are unsure whether an idea fits, open an issue before writing code.

## Ground rules

**Never commit real data.** No production log lines, no screenshots of a real
console, no account names, no host names, no SIDs, no share paths. `git ls-files`
is scanned on every push by [`tools/check-sanitised.sh`](tools/check-sanitised.sh);
run it locally before you open a pull request.

**Windows PowerShell 5.1 is a target, not a legacy.** Plenty of file servers
still ship it and nothing else. No ternaries, no null-coalescing, no
`Get-ChildItem -Depth` assumptions. `PSUseCompatibleSyntax` enforces this in CI.

**Tests use real ACLs.** There are no mocks around `Get-Acl` / `SetAccessControl`
in this suite, deliberately: mocking them would only prove the code calls the
API, and every bug worth catching here lives in what Windows does with the
descriptor afterwards. Tests create a temp directory, write real permissions and
read them back.

## Local development

```powershell
# Tests (excluding the 3,000-folder scale benchmark)
$config = New-PesterConfiguration
$config.Run.Path          = './tests'
$config.Filter.ExcludeTag = 'Benchmark'
$config.Output.Verbosity  = 'Detailed'
Invoke-Pester -Configuration $config

# The benchmark on its own (takes ~30s, creates and deletes 3,000 folders)
$config.Filter.ExcludeTag = @()
$config.Filter.Tag        = 'Benchmark'
Invoke-Pester -Configuration $config

# Static analysis
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

```bash
# Secrets / sanitisation gate
bash tools/check-sanitised.sh
```

All three must be clean before a pull request is reviewed.

## Pull requests

- One behavioural change per pull request.
- Any behavioural change needs a test that fails without it. The
  root-unreadable regression test in `tests/Guardian.Tests.ps1` is the model:
  it reproduces the exact wrong output the old code produced.
- Update `CHANGELOG.md` under an `## [Unreleased]` heading.
- Explain *why* in the commit message. The code says what.

## Commit style

Present tense, imperative, no trailing period on the subject line:

```
Report an error when the managed root cannot be enumerated

Get-ChildItem -ErrorAction SilentlyContinue turned an access-denied
into an empty collection, so a sweep over an unreadable root reported
"0 folder(s), 0 error(s)" and compliant:true.
```

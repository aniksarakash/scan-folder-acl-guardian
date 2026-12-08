# Contributing

Thanks for looking. A mistake in this tool either exposes people's documents or
locks them out of their own folder, so a change has to be right on a share that
a whole organisation uses.

## Scope

The guardian does one thing - keeps per-user scan folders private to their
owner - and it is meant to stay that way. Changes that make it a general
permissions framework, a reporting product, or a scheduler will most likely be
declined. Changes that make the one job more reliable, more observable, or
harder to misconfigure are very welcome.

If you are unsure whether an idea fits, open an issue before writing code.

## Ground rules

**Never commit real data.** No real log lines, no screenshots of a real
console, no account names, no host names, no SIDs, no share paths. `git ls-files`
is scanned on every push by [`tools/check-sanitised.sh`](tools/check-sanitised.sh);
run it locally before you open a pull request.

**Windows PowerShell 5.1 is a target, not a legacy.** Many file servers have
nothing else. No ternaries and no null-coalescing. `PSUseCompatibleSyntax`
enforces this in CI.

**Tests use real ACLs.** `Get-Acl` and `SetAccessControl` are not mocked, because
the interesting bugs are in what Windows does with the permissions. Tests create
a temp directory, write real permissions and read them back. Mocks are for what
cannot be staged there, such as a failing account lookup.

**Never register a real task in a test.** The installer and uninstaller tests
load the functions only and mock every ScheduledTasks cmdlet. The CI job
*Install and uninstall the task* uses the real ones, on a throwaway runner.

## Local development

```powershell
# The suite, exactly as CI runs it (without the benchmark)
.\tools\Invoke-Tests.ps1

# The benchmark on its own (creates and deletes 1,000 folders)
.\tools\Invoke-Tests.ps1 -BenchmarkOnly

# Static analysis
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

Run the suite under **both** editions before opening a pull request. CI does,
and the two do not always agree - `DirectoryInfo.SetAccessControl` exists on
.NET Framework and not on .NET Core, which is the reason the edition probe in
`Set-DirectoryAcl` exists at all.

```powershell
powershell -NoProfile -File .\tools\Invoke-Tests.ps1   # Windows PowerShell 5.1
pwsh       -NoProfile -File .\tools\Invoke-Tests.ps1   # PowerShell 7
```

The suite has to pass whether or not the session is elevated. A test that
stages an access-denied with a real ACL will quietly stop testing anything the
moment it runs as an administrator, because the root always grants
`BUILTIN\Administrators` Full Control.

```bash
# No real data in the tree
bash tools/check-sanitised.sh
```

All three must be clean before a pull request is reviewed.

## Pull requests

- One behavioural change per pull request.
- Any behavioural change needs a test that fails without it. The
  test for an unreadable root in `tests/Guardian.Tests.ps1` is a good model.
- Update the docs. Every statement in them should match the code.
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

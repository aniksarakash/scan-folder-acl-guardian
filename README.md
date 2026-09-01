<p align="center">
  <img src="docs/assets/hero.svg" alt="Scan Folder ACL Guardian: per-user scan folders locked to their owner" width="100%">
</p>

<h1 align="center">Scan Folder ACL Guardian</h1>

<p align="center">
  Keeps every per-user folder under a shared scan destination readable by its
  owner and by nobody else — including the folders that do not exist yet.
</p>

<p align="center">
  <a href="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml"><img src="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE" alt="Windows PowerShell 5.1 and PowerShell 7">
  <img src="https://img.shields.io/badge/tests-58%20Pester-3fb950" alt="58 Pester tests">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT licence"></a>
</p>

---

## The problem

Multi-function printers driven by a scan-management platform — MyQ, PaperCut,
uniFLOW, or a plain scan-to-folder job — write into one common folder and
auto-create a subfolder per user, named after the user's `sAMAccountName`.

Nothing sets permissions on those subfolders. They inherit the root's ACL. If
the root grants `Everyone` or `Domain Users` read access — and it usually does,
because that is how the share was made to work in the first place — then every
scan every employee has ever made is readable by every other employee.

This is what that looked like on the network this tool was written for: a
~3,000-user manufacturing group whose scan root carried an inherited
`Everyone: Full Control`. The folders held payslips, national ID cards,
contracts and medical certificates. No exploit was involved. The permissions
were doing exactly what they had been configured to do, and nobody had looked.

## What this does

Makes `<root>\<name>` private to `<DOMAIN>\<name>`, and keeps it that way
without a human in the loop:

- **Sweeps everything at startup**, then arms a `FileSystemWatcher` so a folder
  created by the scan platform is locked within seconds.
- **Sweeps again on a timer** (10 minutes by default), because a
  `FileSystemWatcher` is best-effort and changing a directory's ACL does not
  update its `LastWriteTime` — there is no cheap "what changed" query to build
  an incremental check on.
- **Writes nothing when nothing is wrong.** A folder already in the desired
  state is neither rewritten nor logged, so a quiet log means a quiet share.
- **Never guesses.** A folder whose name does not resolve to an account is left
  alone if its ACL is already narrow, and locked to administrators *and flagged
  for review* if it grants a broad group. A human decides what a
  `qc-shared-inbox` is for.
- **Cannot report success over a share it never checked.** An unreadable root
  is a hard error with its own `rootFailed` flag, a non-zero exit code and
  `compliant: false` — not an empty result that looks like a clean bill.

Desired state on each user folder, with inheritance disabled:

| Identity | Rights |
| --- | --- |
| `NT AUTHORITY\SYSTEM` | FullControl |
| `BUILTIN\Administrators` | FullControl |
| scan platform service account(s) | FullControl |
| `<DOMAIN>\<foldername>` | Modify (configurable) |

## Quick start

Requires Windows PowerShell 5.1 or PowerShell 7, and an account that can change
permissions on the share. No modules, no dependencies, no reboot.

**1. Audit first. This writes nothing at all.**

```powershell
.\src\ScanFolderAclGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SweepOnly -DryRun `
    -LogFile 'C:\Temp\guardian-audit.log'
```

Read the log end to end. Every `does not resolve to an account` line needs a
decision before you enforce anything.

**2. Enforce once, on a pilot subset, then on the tree.**

```powershell
.\src\ScanFolderAclGuardian.ps1 -RootPath 'D:\Scans' -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' -BrowseGroup 'CONTOSO\Domain Users' -SweepOnly
```

**3. Install it as a resident scheduled task.**

```powershell
.\install\Install-ScanFolderGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'Domain Users' `
    -StartNow
```

The full staged procedure — snapshot, audit, pilot, verify from a standard
user's account, enforce — is in the [runbook](docs/RUNBOOK.md). Rollback is
`.\install\Uninstall-ScanFolderGuardian.ps1`, which can revert the folders it
protected back to inheritance.

> Pair the `-BrowseGroup` list-only ACE with Access-Based Enumeration on the SMB
> share, so a user sees only their own folder in the listing.

## Monitoring

`-JsonSummaryPath` writes a summary after every sweep:

```json
{
  "timestamp": "2026-08-04T09:22:14.318Z",
  "reason": "fallback",
  "total": 3014,
  "counts": { "fixed": 0, "unchanged": 3013, "skipped": 1, "warned": 0, "error": 0 },
  "durationSeconds": 11.08,
  "dryRun": false,
  "rootFailed": false,
  "compliant": true
}
```

Alert on **both** `compliant == false` and the file's age. The first means the
guardian is running and unhappy; the second means it is not running at all, and
that is the failure that otherwise leaves a permanently green dashboard behind
it. [`examples/monitor-check.ps1`](examples/monitor-check.ps1) is a working
Nagios/Icinga-style probe that checks both.

Exit codes, for a scheduled compliance check:

| Code | Meaning |
| --- | --- |
| `0` | Already compliant, nothing changed |
| `1` | Changes applied |
| `2` | Warnings raised, review needed |
| `3` | Errors during enforcement |
| `4` | Preflight or root failure — nothing was changed |

A [sample sweep log](examples/sample-sweep-log.txt) shows the whole arc: a first
enforcing run, quiet steady state, a folder created by the scan platform, and
someone re-adding `Domain Users` by hand with the guardian taking it straight
back off.

## Notes from building it

Three things that were not obvious, all documented at length in
[ARCHITECTURE.md](docs/ARCHITECTURE.md):

- **`Set-Acl` is the wrong API here.** It writes the whole security descriptor
  including the SACL, which needs `SeSecurityPrivilege`. On a folder whose DACL
  is already protected — every folder this tool has touched — a non-elevated
  `Set-Acl` throws where `FileSystemAclExtensions::SetAccessControl` succeeds.
  Using it would have broken re-enforcement in exactly the steady state the
  guardian lives in.
- **Rights must be compared bitwise.** .NET normalises `Modify` to
  `Modify, Synchronize` when reading a descriptor back, so an equality check
  against `Modify` never matches and the folder is "fixed" on every sweep,
  forever.
- **An identity may appear in exactly one ACE set.** .NET merges ACEs sharing an
  identity, type and flags, so an account listed as both a service account and a
  browse principal produces a merged ACE that can never match the desired state.

## Testing

58 Pester tests against real directories with real ACLs. There are deliberately
no mocks around `Get-Acl` / `SetAccessControl`: mocking them would prove the code
calls the API, while every bug worth catching lives in what Windows does with the
descriptor afterwards. A `Benchmark`-tagged test builds 3,000 folders and sweeps
them twice — about 11 seconds per sweep, which is what makes an exhaustive sweep
affordable.

```powershell
$config = New-PesterConfiguration
$config.Run.Path          = './tests'
$config.Filter.ExcludeTag = 'Benchmark'
Invoke-Pester -Configuration $config

Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

CI runs the analyzer (including `PSUseCompatibleSyntax` for 5.1), the full suite
on **both** PowerShell editions, and a sanitisation gate over every tracked file.

## Documentation

| Document | What it covers |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, desired state, the three enforcement paths, failure handling |
| [RUNBOOK.md](docs/RUNBOOK.md) | Snapshot, audit, pilot, enforce, verify, roll back |
| [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Every failure mode seen in production, with the fix |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is protected, what is not, and which design decisions are deliberate |
| [Design record](docs/design/2026-09-01-scan-folder-acl-guardian-design.md) | Options considered, why a script rather than a service |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ground rules, local development, commit style |

## A note on the contents of this repository

Everything published here is a **sanitised reconstruction**. The domain, the
server, the service account, the share path and every user name are
placeholders; no production log, screenshot or SID is included.
[`tools/check-sanitised.sh`](tools/check-sanitised.sh) enforces that on every
push, and it greps for *classes* of secret rather than for the specific values
it protects — a checker that hard-codes the real domain name has itself leaked
the real domain name.

## Licence

[MIT](LICENSE). Author: Anik Sarker Akash.

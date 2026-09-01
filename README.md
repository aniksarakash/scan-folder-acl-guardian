<p align="center">
  <img src="docs/assets/hero.svg" alt="Scan Folder ACL Guardian: per-user scan folders locked to their owner" width="100%">
</p>

<h1 align="center">Scan Folder ACL Guardian</h1>

<p align="center">
  Keeps every per-user folder under a shared scan destination readable by its
  owner and by nobody else - including the folders that do not exist yet.
</p>

<p align="center">
  <a href="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml"><img src="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE" alt="Windows PowerShell 5.1 and PowerShell 7">
  <img src="https://img.shields.io/badge/tests-58%20Pester-3fb950" alt="58 Pester tests">
  <img src="https://img.shields.io/badge/dependencies-none-64748b" alt="No dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT licence"></a>
</p>

---

## The problem

Multi-function printers driven by a scan-management platform - MyQ, PaperCut,
uniFLOW, or a plain scan-to-folder job - write into one common folder and
auto-create a subfolder per user, named after the user's `sAMAccountName`.

Nothing sets permissions on those subfolders. They inherit the root's ACL. If
the root grants `Everyone` or `Domain Users` read access - and it usually does,
because that is how the share was made to work in the first place - then every
scan every employee has ever made is readable by every other employee.

That was the situation on the network this came from: a ~3,000-user
manufacturing group whose scan root carried an inherited `Everyone: Full
Control`. The folders held payslips, national ID cards, contracts and medical
certificates. No exploit was involved. The permissions were doing exactly what
they had been configured to do, and nobody had looked.

<p align="center">
  <img src="docs/assets/acl-before-after.svg" alt="One user's scan folder before and after: an inherited Everyone Full Control entry replaced by SYSTEM, Administrators, the service account and the folder's own owner" width="100%">
</p>

## What it does

Makes each subfolder private to the one account whose name matches it, and
keeps it that way without a human in the loop.

```mermaid
flowchart LR
    A["<b>Startup sweep</b><br/>every folder, unconditionally"]:::trigger
    B["<b>FileSystemWatcher</b><br/>folder created or renamed<br/>+ 3s settle delay"]:::trigger
    C["<b>Fallback timer</b><br/>every 10 minutes,<br/>everything again"]:::trigger

    A --> D
    B --> D
    C --> D

    D{"Compare the live DACL<br/>to the desired set"}:::decide
    D -->|already correct| E["Do nothing.<br/>No write. No log line."]:::quiet
    D -->|differs| F["Disable inheritance,<br/>drop explicit ACEs,<br/>apply the desired set"]:::act
    F --> G["Log the change"]:::act

    classDef trigger fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
    classDef decide  fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef quiet   fill:#334155,stroke:#94a3b8,color:#ffffff
    classDef act     fill:#15803d,stroke:#86efac,color:#ffffff
```

The three paths exist because none of them is sufficient alone. The watcher is
best-effort: its events come from a kernel buffer that drops events when it
overflows, so the guardian raises that buffer to 64 KB *and* treats an overflow
error as "sweep now". The timer catches everything else - a missed event, a
service restart, a folder created by hand. And the sweep is exhaustive rather
than incremental because **changing a directory's ACL does not update its
`LastWriteTime`**: there is no cheap "what changed since last time" query to
build an incremental check on. Measured cost of being exhaustive: about 11
seconds for 3,000 folders.

Comparing before writing is what makes the log worth reading. A folder already
in the desired state is neither rewritten nor logged, so a quiet log means a
quiet share, and the steady state performs zero ACL writes.

### What happens to one folder

The interesting decisions are the ones where the tool refuses to act.

```mermaid
flowchart TD
    S(["A subfolder of the scan root"]):::start --> R{"Does its name resolve<br/>to a domain account?"}:::decide

    R -->|yes| M{"Does its ACL already<br/>match the desired set?"}:::decide
    M -->|yes| U["<b>unchanged</b><br/>silent, no write"]:::quiet
    M -->|no| K["Grant the owner Modify.<br/>SYSTEM, Administrators and the<br/>service account keep Full control.<br/>Everything else is removed."]:::act
    K --> FX["<b>fixed</b>"]:::act

    R -->|no| B{"Does its own ACL<br/>grant a broad group?"}:::decide
    B -->|no| SK["<b>skipped</b> - left alone.<br/>It can only have inherited the<br/>root ACL, which is already narrow."]:::quiet
    B -->|yes| W["Lock to administrators only.<br/>Do not guess an owner."]:::warn
    W --> WN["<b>warned</b> - a human decides<br/>what this folder is for"]:::warn

    classDef start  fill:#0f172a,stroke:#64748b,color:#ffffff
    classDef decide fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef quiet  fill:#334155,stroke:#94a3b8,color:#ffffff
    classDef act    fill:#15803d,stroke:#86efac,color:#ffffff
    classDef warn   fill:#b45309,stroke:#fcd34d,color:#ffffff
```

A folder called `qc-shared-inbox` might be a legitimate department drop box.
Breaking a business process to fix a hypothetical is a bad trade, so the tool
never invents an owner - it either leaves the folder alone or narrows it to
administrators and says so.

The other refusal that matters: **an unreadable root is an error, not an empty
result.** A sweep that cannot enumerate the tree sets `rootFailed`, reports
`compliant: false` and exits non-zero. The most dangerous failure mode for a
compliance tool is a green light over a system it never checked.

## Desired state

Applied to each user subfolder, with inheritance disabled:

| Identity | Rights |
| --- | --- |
| `NT AUTHORITY\SYSTEM` | FullControl |
| `BUILTIN\Administrators` | FullControl |
| scan platform service account(s) | FullControl |
| `<DOMAIN>\<foldername>` | Modify (configurable) |

And to the root itself: the same three, plus an optional browse group with
**list-only** rights and no inheritance, so a user can open the share and see
the folder list but never reach inside a folder. Pair it with Access-Based
Enumeration on the SMB share so each user sees only their own.

## Quick start

Windows PowerShell 5.1 or PowerShell 7. No modules, no dependencies, no reboot.

**1. Audit first - this writes nothing at all.**

```powershell
.\src\ScanFolderAclGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SweepOnly -DryRun `
    -LogFile 'C:\Temp\guardian-audit.log'
```

<p align="center">
  <img src="docs/assets/audit-terminal.svg" alt="Terminal output of the read-only audit: the guardian reports the root ACL and each folder it would lock, flags a folder whose name is not an account, and exits 1 without writing anything" width="100%">
</p>

Read the log end to end. Every `does not resolve to an account` line needs a
decision before you enforce anything.

**2. Enforce - on a pilot subset first, then the tree.**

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

## Rolling it out

This is the order the production deployment actually went in, and the reason
each step exists is in the [runbook](docs/RUNBOOK.md).

```mermaid
flowchart LR
    S["<b>1. Snapshot</b><br/>export every SDDL<br/>to CSV - your rollback"]:::plain
    A["<b>2. Audit</b><br/>-SweepOnly -DryRun<br/>writes nothing"]:::plain
    P["<b>3. Pilot</b><br/>40 folders on a<br/>scratch root"]:::plain
    V["<b>4. Verify as a user</b><br/>own folder opens,<br/>someone else's is denied"]:::check
    E["<b>5. Enforce</b><br/>the full tree"]:::act
    I["<b>6. Install</b><br/>resident scheduled task<br/>+ JSON summary"]:::act
    M["<b>7. Monitor</b><br/>alert on compliant:false<br/><i>and</i> on summary age"]:::check

    S --> A --> P --> V --> E --> I --> M

    classDef plain fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
    classDef check fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef act   fill:#15803d,stroke:#86efac,color:#ffffff
```

Rollback at any point is `.\install\Uninstall-ScanFolderGuardian.ps1`, which can
revert the folders it protected back to inheritance.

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
guardian is running and unhappy. The second means it is not running at all -
and that is the failure that otherwise leaves a permanently green dashboard
behind it. [`examples/monitor-check.ps1`](examples/monitor-check.ps1) is a
working Nagios/Icinga-style probe that checks both.

Exit codes, for a scheduled compliance check:

| Code | Meaning |
| --- | --- |
| `0` | Already compliant, nothing changed |
| `1` | Changes applied |
| `2` | Warnings raised, review needed |
| `3` | Errors during enforcement |
| `4` | Preflight or root failure - nothing was changed |

A [sample sweep log](examples/sample-sweep-log.txt) shows the whole arc: a first
enforcing run, quiet steady state, a folder created by the scan platform, and
someone re-adding `Domain Users` by hand with the guardian taking it straight
back off.

## Notes from building it

Three things that were not obvious. All three are in
[ARCHITECTURE.md](docs/ARCHITECTURE.md) at length.

- **`Set-Acl` is the wrong API here.** It writes the whole security descriptor
  including the SACL, and writing a SACL requires `SeSecurityPrivilege`. On a
  folder whose DACL is already protected - every folder this tool has touched -
  a non-elevated `Set-Acl` throws `PrivilegeNotHeldException` where
  `FileSystemAclExtensions::SetAccessControl` succeeds. Using it would have
  broken re-enforcement in exactly the steady state the guardian lives in. This
  was found empirically, not assumed.
- **Rights must be compared bitwise.** .NET normalises `Modify` to
  `Modify, Synchronize` when reading a descriptor back, so an equality check
  against `Modify` never matches and the folder is "fixed" on every sweep,
  forever.
- **An identity may appear in exactly one ACE set.** .NET merges ACEs that share
  an identity, type and flag set, so an account listed as both a service account
  and a browse principal produces a merged ACE that can never match the desired
  set - and gets rewritten on every sweep, forever.

## Testing

58 Pester tests against real directories with real ACLs. There are deliberately
no mocks around `Get-Acl` / `SetAccessControl`: mocking them would prove the code
calls the API, while every bug worth catching lives in what Windows does with
the descriptor afterwards. A `Benchmark`-tagged test builds 3,000 folders and
sweeps them twice.

```powershell
.\tools\Invoke-Tests.ps1                  # the suite, as CI runs it
.\tools\Invoke-Tests.ps1 -BenchmarkOnly   # the 3,000-folder scale test
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

Every push runs three gates, and all three have to be green:

| Gate | What it proves |
| --- | --- |
| **PSScriptAnalyzer** | Clean at Error and Warning, including `PSUseCompatibleSyntax` against 5.1 - no syntax that a file server cannot run |
| **Pester × 2 editions** | The suite passes on Windows PowerShell 5.1 *and* PowerShell 7, so the edition probe around `SetAccessControl` cannot silently rot |
| **Sanitisation** | Nothing in the tree looks like production data - see below |

## Why there are no screenshots

There are pictures in this repository, and none of them are screenshots. That is
deliberate.

The original console captures, log excerpts and permission dialogs from this
remediation contain real account names, a real host name, a real domain and a
real share path. Publishing them would leak exactly the information the tool
exists to protect. So `.gitignore` excludes `*.png`, `*.jpg` and `*.log`, and
[`tools/check-sanitised.sh`](tools/check-sanitised.sh) **fails the build** if any
image, log or key file is ever tracked - along with domain SIDs, credential
literals and third-party email addresses.

Everything visual here is therefore a reconstruction drawn as SVG, and every
name in it is a placeholder. The checker greps for *classes* of secret rather
than for the specific values it protects: a checker that hard-codes the real
domain name has itself leaked the real domain name.

## Documentation

| Document | What it covers |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, desired state, the three enforcement paths, failure handling |
| [RUNBOOK.md](docs/RUNBOOK.md) | Snapshot, audit, pilot, enforce, verify, roll back |
| [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Every failure mode seen in production, with the fix |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is protected, what is not, and which design decisions are deliberate |
| [Design record](docs/design/2026-09-01-scan-folder-acl-guardian-design.md) | Options considered, and why a script rather than a Windows service |
| [CHANGELOG.md](CHANGELOG.md) | Releases, and what was fixed relative to the original in-house script |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ground rules, local development, commit style |

## Licence

[MIT](LICENSE). Author: Anik Sarker Akash.

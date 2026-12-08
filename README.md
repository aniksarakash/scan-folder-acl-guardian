<p align="center">
  <img src="docs/assets/hero.svg" alt="Scan Folder ACL Guardian: per-user scan folders locked to their owner" width="100%">
</p>

<h1 align="center">Scan Folder ACL Guardian</h1>

<p align="center">
  Keeps every per-user folder under a shared scan destination private to its
  owner, including the folders that do not exist yet.
</p>

<p align="center">
  <a href="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml"><img src="https://github.com/aniksarakash/scan-folder-acl-guardian/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE" alt="Windows PowerShell 5.1 and PowerShell 7">
  <img src="https://img.shields.io/badge/tests-218%20Pester-3fb950" alt="218 Pester tests">
  <img src="https://img.shields.io/badge/dependencies-none-64748b" alt="No dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT licence"></a>
</p>

---

## The problem

Multi-function printers driven by a scan-management platform (MyQ, PaperCut,
uniFLOW, or a plain scan-to-folder job) write into one shared folder and create
a subfolder per user, named after the user's `sAMAccountName`.

Nothing sets permissions on those subfolders. They inherit the root's ACL. If
the root grants `Everyone` or `Domain Users` access, which is an easy way to
make such a share work, then every user can read every other user's scans. No
exploit is involved. The permissions do exactly what they were configured to do.

<p align="center">
  <img src="docs/assets/acl-before-after.svg" alt="One user's scan folder before and after: an inherited Everyone Full Control entry replaced by SYSTEM, Administrators, the service account and the folder's own owner" width="100%">
</p>

## What it does

Makes each subfolder private to the one user account whose name matches it, and
keeps it that way.

```mermaid
flowchart LR
    A["<b>Startup sweep</b><br/>every folder"]:::trigger
    B["<b>FileSystemWatcher</b><br/>folder created or renamed<br/>+ 3s settle delay"]:::trigger
    C["<b>Fallback sweep</b><br/>every 10 minutes,<br/>every folder again"]:::trigger

    A --> D
    B --> D
    C --> D

    D{"Compare the folder<br/>with the desired state"}:::decide
    D -->|already correct| E["Do nothing.<br/>No write. No log line."]:::quiet
    D -->|differs| F["Disable inheritance,<br/>remove the old entries,<br/>apply the desired ones"]:::act
    F --> G["Log the change"]:::act

    classDef trigger fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
    classDef decide  fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef quiet   fill:#334155,stroke:#94a3b8,color:#ffffff
    classDef act     fill:#15803d,stroke:#86efac,color:#ffffff
```

A new folder inherits from the locked root, so it starts out closed. The watcher
gives its owner access within seconds. The watcher can lose events, so the sweep
is the safety net. It checks every folder each time, because **changing a
directory's ACL does not update its `LastWriteTime`**, and there is no cheap way
to ask what changed.

A folder that is already correct is neither rewritten nor logged. A quiet log
means a quiet share.

### What happens to one folder

```mermaid
flowchart TD
    S(["A subfolder of the scan root"]):::start --> L{"Listed with<br/>-SharedFolder?"}:::decide
    L -->|yes| SH["Set to its group,<br/>or to administrators only"]:::act

    L -->|no| R{"Is its name<br/>a user account?"}:::decide
    R -->|yes| Q{"Was it<br/>somebody else's?"}:::decide
    Q -->|no| K["Modify for that user. Full Control<br/>for SYSTEM, Administrators and the<br/>service account. Nobody else."]:::act
    Q -->|yes| W1["<b>warned</b> - quarantined:<br/>administrators only until<br/>-ApproveFolder"]:::warn

    R -->|no| B{"Who can<br/>open it?"}:::decide
    B -->|only administrators| SK["<b>skipped</b> - left alone"]:::quiet
    B -->|a broad group, or anybody<br/>through the open root| W2["<b>warned</b> - closed to<br/>everyone but administrators"]:::warn
    B -->|other accounts with<br/>their own entry| W3["<b>warned</b> - left as it is,<br/>a person decides"]:::warn

    classDef start  fill:#0f172a,stroke:#64748b,color:#ffffff
    classDef decide fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef quiet  fill:#334155,stroke:#94a3b8,color:#ffffff
    classDef act    fill:#15803d,stroke:#86efac,color:#ffffff
    classDef warn   fill:#b45309,stroke:#fcd34d,color:#ffffff
```

- **Shared folders must be listed**, for example
  `-SharedFolder 'Team-Inbox=Team Leads', 'tmp'`. An unlisted one that people
  reach through the open root is closed by the first enforcing run. The dry run
  shows this beforehand.
- **A reused username does not inherit a leaver's scans.** The guardian records
  which account (by SID) each folder was approved for. When the name belongs to
  somebody new, the folder is locked until an administrator runs
  `-ApproveFolder`.
- **A folder named after a group is not opened to that group.** Only user
  accounts count.
- **It stops when it cannot trust its own answers.** If the root cannot be read
  or account lookups look broken, the sweep changes nothing, reports
  `compliant: false` and exits with `4`.

## Limits

Read these before you rely on it.

- **Only the folders are checked, not what is inside them.** A file that has its
  own permissions, or that was *moved* in from another folder on the same
  volume, keeps them. Anybody who knows its path may still be able to open it,
  and the guardian reports `compliant: true`. Reset the contents once after the
  first run: [runbook, step 4](docs/RUNBOOK.md#step-4-reset-the-contents-once).
- **The first run cannot recognise every leaver.** If a leaver's username
  already belongs to somebody new, and the old folder only had inherited access,
  the new person gets it. Move leavers' folders out first.
- **Share permissions are up to you.** Give users Change, not Full Control.
- Administrators and the service account can read everything. Backup and scan
  delivery need that.

## Desired state

Applied to each user subfolder, with inheritance disabled:

| Identity | Rights |
| --- | --- |
| `NT AUTHORITY\SYSTEM` | FullControl |
| `BUILTIN\Administrators` | FullControl |
| scan platform service account(s) | FullControl |
| `<DOMAIN>\<foldername>` | Modify (configurable) |

The root gets the first three, plus an optional browse group with **list-only**
rights that subfolders do not inherit. With it a user can open the share and see
the folder list, but not look inside a folder. Turn on access-based enumeration
on the SMB share, so that each user sees only their own.

The owner of these folders is set to Administrators, unless it is already
Administrators, SYSTEM or a service account. That needs an elevated process.

## Quick start

Windows PowerShell 5.1 or PowerShell 7. No modules, no dependencies, no reboot.

Run these in an elevated PowerShell on the server that owns the volume. Read the
[runbook](docs/RUNBOOK.md) before you use it on a live share.

**1. Audit first. This changes no permissions.**

```powershell
.\src\ScanFolderAclGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SweepOnly -DryRun
```

<p align="center">
  <img src="docs/assets/audit-terminal.svg" alt="Terminal output of the read-only audit: the guardian reports each folder it would lock, flags a folder that is not a user account, reports the root ACL, and exits with 2 without changing anything" width="100%">
</p>

Every folder that is not a user account and is open to somebody needs a decision
before you go on. List the shared ones with `-SharedFolder`.

**2. Install it as a scheduled task.**

```powershell
.\install\Install-ScanFolderGuardian.ps1 `
    -RootPath 'D:\Scans' `
    -Domain 'CONTOSO' `
    -ServiceAccount 'svc_scan_acl' `
    -BrowseGroup 'CONTOSO\Domain Users' `
    -SharedFolder 'Team-Inbox=Team Leads', 'tmp'
```

A first install leaves the task disabled, so nothing is enforced yet.

**3. Start enforcing.**

```powershell
Enable-ScheduledTask -TaskName 'ScanFolderAclGuardian'
Start-ScheduledTask  -TaskName 'ScanFolderAclGuardian'
```

## Rolling it out

The [runbook](docs/RUNBOOK.md) has the commands for each step.

```mermaid
flowchart LR
    S["<b>Prepare</b><br/>list shared folders,<br/>move leavers out,<br/>snapshot permissions"]:::plain
    A["<b>1. Audit</b><br/>-SweepOnly -DryRun"]:::plain
    P["<b>2. Pilot</b><br/>a few empty folders,<br/>checked as a user"]:::check
    E["<b>3. Install</b><br/>and enforce"]:::act
    C["<b>4. Reset contents</b><br/>once"]:::act
    M["<b>5. Monitor</b><br/>compliant <i>and</i><br/>summary age"]:::check

    S --> A --> P --> E --> C --> M

    classDef plain fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
    classDef check fill:#7c3aed,stroke:#c4b5fd,color:#ffffff
    classDef act   fill:#15803d,stroke:#86efac,color:#ffffff
```

`.\install\Uninstall-ScanFolderGuardian.ps1` removes the task and **changes no
permissions**. To go back to the old ones, see
[rollback](docs/RUNBOOK.md#rollback).

## Monitoring

The installed task writes a summary to `Logs\last-sweep.json` after every sweep.
In a manual run, `-JsonSummaryPath` does the same.

```json
{
  "timestampUtc": "2026-01-05T09:30:00.0000000Z",
  "rootPath": "D:\\Scans",
  "reason": "fallback",
  "totalFolders": 1000,
  "durationSeconds": 10,
  "fixed": 0,
  "alreadyCorrect": 999,
  "skipped": 1,
  "warned": 0,
  "errors": 0,
  "dryRun": false,
  "rootFailed": false,
  "aborted": false,
  "ownerChecked": true,
  "compliant": true
}
```

Alert on **both** `compliant` not being `true` and the age of `timestampUtc`.
The first means that the guardian found something. The second means that it is
not running, and then the last summary stays green for ever.
[`examples/monitor-check.ps1`](examples/monitor-check.ps1) is a
Nagios/Icinga-style probe that checks both.

Do not alert on the task's *Last Run Result*. `0x800710E0` is
[normal](docs/TROUBLESHOOTING.md#the-task-shows-last-run-result-0x800710e0).

Exit codes of a one-shot run:

| Code | Meaning |
| --- | --- |
| `0` | Already compliant, nothing changed |
| `1` | Changes applied, or pending in a dry run |
| `2` | Warnings, review needed |
| `3` | Errors during enforcement |
| `4` | Nothing was changed: the preflight failed, account lookups cannot be trusted, or the state file is damaged. Also when the root could not be read or protected |

The [sample log](examples/sample-sweep-log.txt) shows a first run, the quiet
after it, a new folder, and a permission that somebody changed by hand.

## Notes from building it

Three things that are easy to get wrong. [ARCHITECTURE.md](docs/ARCHITECTURE.md)
has the details.

- **`Set-Acl` is the wrong API here.** It writes the whole security descriptor,
  including the audit section, which needs `SeSecurityPrivilege`. On a folder
  that is already protected, a non-elevated `Set-Acl` fails where
  `SetAccessControl` works.
- **.NET does not read back what you wrote.** `Modify` comes back as
  `Modify, Synchronize`. A plain comparison never matches, and the folder is
  "fixed" on every sweep.
- **Decide first, write last.** Locking the root takes its old entries off every
  subfolder at once. Looking at the subfolders after that shows folders that
  seem to have been closed all along.

## Testing

218 Pester tests. The permission tests use real folders and real ACLs, because
the interesting bugs are in what Windows does with them. The Task Scheduler is
mocked; a separate CI job installs and removes the real task on a throwaway
runner.

```powershell
.\tools\Invoke-Tests.ps1                  # the suite, as CI runs it
.\tools\Invoke-Tests.ps1 -BenchmarkOnly   # times a sweep over 1,000 folders
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

| CI job | What it checks |
| --- | --- |
| **PSScriptAnalyzer** | No errors or warnings, and no syntax that Windows PowerShell 5.1 cannot run |
| **Pester, twice** | The suite on Windows PowerShell 5.1 and on PowerShell 7 |
| **Install and uninstall** | The real scheduled task, and the import of the task XML |
| **No secrets in tree** | Nothing in the repository looks like real data |

## Why there are no screenshots

A console capture or a log of this tool shows account names, host names and
share paths. So the pictures here are drawings, and every name and number in
them is a placeholder. [`tools/check-sanitised.sh`](tools/check-sanitised.sh)
fails the build when a screenshot, log or key file is tracked, or when a file
contains a domain SID, a password or somebody's email address.

## Documentation

| Document | What it covers |
| --- | --- |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, desired state, how a folder is judged, failure handling |
| [RUNBOOK.md](docs/RUNBOOK.md) | Snapshot, audit, pilot, enforce, leavers, quarantined folders, rollback |
| [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptoms, messages and what to do |
| [THREAT-MODEL.md](docs/THREAT-MODEL.md) | What is protected, what is not, and which design decisions are deliberate |
| [Design record](docs/design/2026-09-01-scan-folder-acl-guardian-design.md) | Options considered, and why a script rather than a Windows service |
| [CHANGELOG.md](CHANGELOG.md) | What changed |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Ground rules, local development, commit style |

## Licence

[MIT](LICENSE). Author: Anik Sarker Akash.

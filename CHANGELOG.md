# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Upgrading: run the installer again with all your settings. Before that, do a dry
run and list your shared folders with `-SharedFolder`.

### Added

- `-SharedFolder 'name=GROUP'` for folders that do not belong to one user.
- A state file (`-StateFile`) that records which account each folder was
  approved for, and `-ApproveFolder` to hand over a quarantined folder.
- `aborted` and `ownerChecked` in the JSON summary.
- The task has a second trigger that starts a stopped guardian again within five
  minutes.
- The installer and the task XML accept shared folders, and the installer
  supports Group Managed Service Accounts.
- Tests for the installer, the uninstaller, the watcher and the monitor, and a
  CI job that installs and removes the real task.
- A README, and `tools/Invoke-Tests.ps1`, which CI and contributors both use.

### Changed

- A folder whose name now belongs to a different account is locked to
  administrators until somebody approves it. So is one that was already locked
  to administrators and has no record yet.
- A folder that is not a user account and is open to somebody is a warning, not
  a silent skip.
- Every folder is judged before anything is written, and the root is written
  last. The dry run reports what the real run does.
- Folder owners are checked, and set to Administrators if necessary, when the
  guardian runs elevated.
- Rights must match exactly. A user raised from Modify to Full Control is put
  back.
- A first install leaves the task disabled unless `-StartNow` is given.
- Only administrators can write to the install folder. The installer refuses a
  folder that is a link or holds other files.
- `-RestoreInheritance` asks before it re-opens the folders. `-Force` skips the
  question.
- An unexpected error ends with exit code `3`.
- `-RootPath` has no default any more. Without it the guardian changes nothing
  and exits with `4`.

### Fixed

- The installer could not register the task, and deleted an existing one first.
- The sample monitor reported OK for a guardian that had stopped. It read fields
  that the guardian does not write.
- A folder named after a group was opened to the whole group.
- A failed account lookup counted as "not an account", so a sweep during a
  domain problem or with a wrong `-Domain` could report `compliant: true`.
- A shared folder that was open through the root lost its users without a
  warning.
- A folder with an object entry, which .NET does not list, could be reported as
  compliant while somebody else had access.
- For a folder whose name ends in a space or a dot, the permissions of the folder
  without that character were read and replaced.
- `Get-Help` did not show the help of the scripts.
- The test run passed when a test file could not be loaded.
- A junction was reported as compliant while the folder behind it stayed open.
  Hidden folders were not checked at all.
- Steady folder activity could put off the fallback sweep for ever, and a broken
  watcher was never replaced.
- An account with two roles, or a domain given by its DNS name, caused a rewrite
  on every sweep.
- Several accounts in `-ServiceAccount` did not work in the installed task, and
  neither did a `-RootPath` ending in a backslash.
- The task XML was not valid UTF-16.
- The snapshot in the runbook left out the root, and its restore command did not
  work in Windows PowerShell 5.1.
- The CI workflow did not start, because a step's `shell` key cannot use the
  matrix. Pester is pinned to 5.x.

### Known limits

- The contents of a user folder are not checked. See the
  [runbook](docs/RUNBOOK.md#step-4-reset-the-contents-once).

## 1.0.0 - 2026-09-01

First public version. It has no tag or GitHub release.

### Added

- Real-time enforcement through `FileSystemWatcher` with a 64 KB internal
  buffer and an `Error` subscription that triggers an immediate full sweep, so
  a buffer overflow degrades into a slow fix rather than a silent miss.
- A fallback sweep on a timer (10 minutes by default) that re-checks every
  folder unconditionally, because changing a directory's ACL does not update
  its `LastWriteTime` and no cheap "what changed" query exists.
- `-DryRun` and full `SupportsShouldProcess` support, so the first run on a new
  share can be read before it is trusted.
- Deterministic exit codes (`0` clean, `1` fixed, `2` warned, `3` errors,
  `4` preflight/root failure) and a machine-readable `-JsonSummaryPath`
  suitable for a monitoring probe.
- A preflight check that warns when the process does not hold
  `SeSecurityPrivilege`. It does not refuse to start.
- A preflight warning when the log or JSON summary is configured to live inside
  the managed root, where it would inherit the locked-down ACL.
- Log rotation by size, so an unattended service cannot fill the system drive.
- An installer and an uninstaller for the scheduled task. The uninstaller can
  turn inheritance back on.
- 58 Pester tests that operate on real directories with real ACLs, plus a scale
  benchmark behind a `Benchmark` tag.
- PSScriptAnalyzer enforcement including `PSUseCompatibleSyntax` for Windows
  PowerShell 5.1, run in CI against both PowerShell editions.

### Fixed

Compared with earlier drafts:

- A sweep that could not enumerate the managed root used to report
  `0 folder(s), 0 error(s)` and `compliant: true` - a green dashboard over a
  tree where not one folder was being enforced. It now reports an error, sets
  `rootFailed`, exits non-zero and is covered by a regression test.
- The JSON summary was not written when the root ACL write failed, leaving a
  monitor reading a stale file that still said everything was fine.
- ACL writes use `FileSystemAclExtensions::SetAccessControl` rather than
  `Set-Acl`. `Set-Acl` writes the whole security descriptor including the SACL,
  which needs `SeSecurityPrivilege`; on a folder whose DACL is already
  protected it fails where the direct call succeeds. Re-enforcement would have
  broken in exactly the steady state the guardian spends its life in.
- Folder paths are handled with `-LiteralPath`. Names arrive from the scanning
  platform, and a `[` in a name made `-Path` treat it as a wildcard.

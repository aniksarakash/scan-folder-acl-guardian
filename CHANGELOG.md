# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- CI never ran. Every job used `shell: ${{ matrix.shell }}` to pick the
  PowerShell edition, and a step's `shell` key is resolved outside the matrix
  context, so GitHub rejected the workflow at parse time with "Unrecognized
  named-value: 'matrix'" and scheduled nothing. Each matrix leg now invokes
  `powershell.exe` or `pwsh.exe` itself.
- The root-unreadable regression test staged its access-denied with a real ACL,
  which cannot hold for an elevated caller: the root is always written to grant
  `BUILTIN\Administrators` Full Control, so on a CI runner the enumeration
  succeeded and the test passed without entering the branch it exists to
  protect. The denial is now forced at the `Get-ChildItem` call.
- Pester was installed with `-MinimumVersion 5.5.0` alone, which resolves to the
  newest release on the gallery (6.x) rather than the 5.x line this suite
  targets. Pinned.
- The sample sweep log used log messages the tool does not emit, and showed a
  `SKIP:` line for a case the guardian deliberately keeps silent. Rewritten
  against the real message strings.

### Added

- `tools/Invoke-Tests.ps1`, so CI and a contributor run byte-for-byte the same
  Pester invocation.
- A README, with the enforcement model, the per-folder decision path and the
  rollout order drawn out, plus reconstructed diagrams of the audit output and
  of one folder's ACL before and after.

## [1.0.0] - 2026-09-01

First public release. This is the hardened, sanitised form of a script that has
been running in production on a ~3,000-user domain since the incident described
in the README.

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
- A preflight check that probes for `SeSecurityPrivilege` before touching
  anything, so the script refuses to start rather than half-applying a change.
- A preflight warning when the log or JSON summary is configured to live inside
  the managed root, where it would inherit the locked-down ACL.
- Log rotation by size, so an unattended service cannot fill the system drive.
- An installer and an uninstaller for the scheduled task, the uninstaller able
  to revert the folders it protected back to inheritance.
- 58 Pester tests that operate on real directories with real ACLs, plus a
  3,000-folder scale benchmark behind a `Benchmark` tag.
- PSScriptAnalyzer enforcement including `PSUseCompatibleSyntax` for Windows
  PowerShell 5.1, run in CI against both PowerShell editions.

### Fixed

Relative to the original in-house script this was extracted from:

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

[1.0.0]: https://github.com/aniksarakash/scan-folder-acl-guardian/releases/tag/v1.0.0

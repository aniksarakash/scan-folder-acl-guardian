# Design: Scan Folder ACL Guardian

**Date:** 2026-09-01
**Status:** Implemented, deployed
**Author:** Anik Sarker Akash

## Context

A Windows file and print server hosts the common scan destination for a
~3,000-employee manufacturing group. The scan-management platform creates one
subfolder per user, named after the user's `sAMAccountName`, on first use.

The root folder carried an inherited `Everyone: Full Control` ACE. Every
auto-created subfolder inherited it. The practical effect: any of the ~3,000
domain accounts could open any other person's scan folder and read whatever was
in it. The folders contained payslips, national ID cards, contracts, medical
certificates and HR correspondence.

No exploit was involved. The permissions were doing exactly what they had been
configured to do, and nobody had noticed the configuration.

## Requirements

**Must:**

1. Make each per-user folder readable only by its owner, plus SYSTEM,
   Administrators and the scan platform's service account.
2. Apply to folders that do not exist yet, without human involvement. The
   platform creates them continuously and unpredictably.
3. Never break the scan platform's ability to write into any folder.
4. Never guess an owner for a folder whose name is not an account.
5. Be provable, both before deployment (dry run) and continuously afterwards
   (a machine-readable compliance signal).
6. Run on Windows PowerShell 5.1, which is what the server has.

**Must not:**

7. Require a reboot, a schema change, or a change to the scan platform.
8. Lose a scan. Anything that could delete a user's data is out.

## Options considered

### A. Harden a single script, deploy as a scheduled task  (chosen)

One PowerShell file, one scheduled task. `FileSystemWatcher` for real-time
enforcement, a timer sweep as a backstop, idempotent comparison so the steady
state does no writes.

- **For:** deployable the same day; readable by the Windows admin who has to
  trust it; no build pipeline; Task Scheduler already provides start-at-boot,
  restart-on-failure and run-as-account; trivial rollback (stop the task).
- **Against:** a script is easier to edit in place on a server than a signed
  binary, so change control is a human process rather than a technical one.

### B. A PowerShell module with public/private functions and a manifest

- **For:** conventional structure, easier to unit test in isolation, publishable
  to an internal gallery.
- **Against:** YAGNI. There is one consumer and one entry point. A manifest, a
  build step and a versioning story buy nothing here, and the deployment story
  gets worse: `Copy-Item` becomes `Install-Module` from a repository the server
  cannot reach.

### C. A C#/.NET Windows Service

- **For:** sub-second latency, native event log integration, a signed binary,
  real service semantics.
- **Against:** needs a build pipeline, a signing certificate and a debugger
  before it can do anything the script cannot. The problem is not latency; the
  problem is that nothing was enforcing anything at all. Optimising the response
  time of a system that does not exist yet is the wrong first move.

**Decision: A.** C is recorded as future work, justified only if sub-second
enforcement or event-log integration becomes a requirement.

## Design

Detailed component and data-flow documentation lives in
[ARCHITECTURE.md](../ARCHITECTURE.md). The decisions worth recording here are
the ones where the obvious choice was wrong.

### Idempotence is the feature, not an optimisation

Compare before writing, and skip silently when the folder is already correct.
This is what makes the log readable (it records events, not heartbeats) and what
makes a 10-minute sweep over 3,000 folders acceptable (the steady state performs
zero writes).

### `Set-Acl` is not the API to use

`Set-Acl` writes the whole security descriptor including the SACL, which
requires `SeSecurityPrivilege`. On a folder whose DACL is already protected -
every folder this tool has touched - a non-elevated `Set-Acl` fails with
`PrivilegeNotHeldException` where `FileSystemAclExtensions::SetAccessControl`
succeeds. Since the guardian spends its entire life re-checking folders it has
already protected, using `Set-Acl` would have broken it in its own steady state.
This was verified empirically, not assumed.

### Fail safe, not fail closed

A folder whose name does not resolve to an account is not locked to a guessed
owner. It might be a legitimate department drop box, and breaking a business
process to fix a hypothetical is a bad trade. It is left alone if its ACL is
already narrow, and locked to administrators plus flagged for review only if it
grants a broad group. A human decides.

### Silence must not be able to look like success

The most dangerous failure mode for a compliance tool is a green light over a
system it never checked. The sweep therefore treats an unreadable root as a hard
error with a distinct `rootFailed` flag, a non-zero exit code and
`compliant: false`, and the JSON summary is written even on the failure path so
that a monitor reads today's bad news rather than yesterday's good news.

### The exhaustive sweep is not laziness

Changing a directory's ACL does not update its `LastWriteTime`. There is no
cheap "what changed" query to build an incremental sweep on. Measured cost of
being exhaustive: about 11 seconds for 3,000 folders.

## Testing

58 Pester tests, running against real directories with real ACLs. No mocks
around `Get-Acl` or `SetAccessControl`: mocking them would prove the code calls
the API, while every bug worth catching lives in what Windows does with the
descriptor afterwards.

The suite covers the desired-state builder, the bitwise rights comparison,
inheritance protection, broad-principal detection, the unresolvable-name paths,
dry-run write suppression, exit-code mapping, JSON summary shape, log rotation,
the path safety guard, and the root-unreadable regression. A `Benchmark`-tagged
test builds 3,000 folders and sweeps them twice.

CI runs PSScriptAnalyzer (including `PSUseCompatibleSyntax` for 5.1) and the
full suite on both Windows PowerShell 5.1 and PowerShell 7.

## Rollout

1. Read-only audit across the full tree. Reviewed every non-resolving name by
   hand.
2. Pilot on 40 folders. Verified from a standard user account that a user could
   open their own folder and was denied on someone else's.
3. Full enforcement across the tree.
4. Installed as a resident scheduled task with the JSON summary wired to
   monitoring.

## Consequences

**Good:** the exposure is closed and stays closed without human involvement;
new folders are private within seconds of being created; there is a machine
signal to alert on; the whole thing is one file that a Windows admin can read.

**Accepted costs:** administrators and the service account retain Full Control
everywhere, because backup and delivery require it; a brief window exists
between folder creation and enforcement; folders with non-account names need a
human decision; the tool is a script, so change control is procedural.

**Open:** historical exposure is an incident-response question, not a
permissions one. Backups taken before remediation still contain the permissive
ACLs.

# Design: Scan Folder ACL Guardian

**Date:** 2026-09-01, revised 2026-12-09
**Status:** Implemented
**Author:** Anik Sarker Akash

## Context

A Windows file server hosts the shared scan folder of an organisation. The
scan-management platform creates one subfolder per user, named after the user's
`sAMAccountName`, on first use.

When the root grants a group such as `Everyone`, every new subfolder inherits
that, and any domain user can read anybody's scans. No exploit is involved. The
permissions do exactly what they were configured to do.

## Requirements

**Must:**

1. Make each user folder private to its owner, plus SYSTEM, Administrators and
   the scan platform's service account.
2. Cover folders that do not exist yet, without human involvement.
3. Never break the scan platform's ability to write into any folder.
4. Never guess an owner for a folder whose name is not a user account.
5. Never hand one person's scans to another because a username was reused.
6. Be provable, before deployment (dry run) and afterwards (a machine-readable
   result).
7. Run on Windows PowerShell 5.1, the only version many file servers have.

**Must not:**

8. Require a reboot, a schema change or a change to the scan platform.
9. Lose a scan.

## Options considered

### A. One script, run as a scheduled task (chosen)

`FileSystemWatcher` for quick reaction, a timed sweep as the safety net, and a
comparison before every write so that the steady state writes nothing.

- **For:** readable by the administrator who has to trust it; no build pipeline;
  Task Scheduler provides start at boot, a repeating trigger and a run-as
  account; easy to stop.
- **Against:** a script is easier to change on the server than a signed binary.

### B. A PowerShell module with a manifest

- **For:** the usual structure, and it can be published to a gallery.
- **Against:** there is one consumer and one entry point. A manifest, a build
  step and a gallery add work and solve nothing here.

### C. A C#/.NET Windows service

- **For:** faster reaction, the Windows event log, a signed binary.
- **Against:** needs a build pipeline and a signing certificate before it can do
  anything the script cannot. A few seconds of delay are not the problem.

**Decision: A.** C makes sense if a response in under a second or the event log
becomes a requirement.

## Decisions

[ARCHITECTURE.md](../ARCHITECTURE.md) describes how it works. These are the
choices where the obvious answer was wrong.

### Compare before writing

A folder that is already correct is neither written nor logged. That keeps the
log readable and makes a sweep every 10 minutes acceptable.

### Not `Set-Acl`

It writes the whole security descriptor, including the audit section, which
needs `SeSecurityPrivilege`. On a folder that is already protected, a
non-elevated `Set-Acl` fails where `SetAccessControl` works.

### Decide about everything before writing anything

Locking the root takes its old entries off all subfolders at once. A sweep that
starts with the root sees shared folders that look as if they had always been
closed, and the dry run shows something else than the real run does. So every
folder gets a verdict first, and the root is written last.

### A name is not an identity

A username can be given to somebody new, and a name can belong to a group. So
only user accounts count, everything is compared by SID, and the SID each folder
was approved for is recorded. The record has to be kept outside the folder:
locking a folder removes the very entry that showed the conflict.

### Shared folders are listed, not guessed

The tool cannot know whether a folder that is not an account is a department's
inbox or a leftover. It closes such a folder when it is open to a broad group or
only through the open root, because that is the exposure it exists to close. It
leaves smaller groups alone and warns. `-SharedFolder` states the intent.

### Silence must not look like success

The worst failure of a compliance tool is a green light over something it never
checked. An unreadable root, a damaged state file and lookups that cannot be
trusted all end in `compliant: false` and a non-zero exit code. The age of the
summary shows a guardian that does not run.

### Every sweep checks every folder

Changing a directory's ACL does not update its `LastWriteTime`, so there is no
cheap way to ask what changed.

## Testing

The permission tests use real folders and real ACLs. Account lookups and
failures that cannot be staged are mocked, and so is the Task Scheduler. A
separate CI job installs and removes the real task. The suite runs on Windows
PowerShell 5.1 and PowerShell 7.

## Consequences

**Good:** user folders are private and stay so; new folders open to their owner
within seconds; there is a result to alert on.

**Accepted:** administrators and the service account can read everything;
somebody has to list the shared folders, read the warnings and approve
quarantined folders; change control for a script is a matter of procedure.

**Open:** the contents of a user folder are not checked. Items with their own
permissions, or moved in from the same volume, keep them until somebody resets
them with the command in the runbook.

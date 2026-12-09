# Security policy

## Reporting a vulnerability

Report privately through
[GitHub Security Advisories](https://github.com/aniksarakash/scan-folder-acl-guardian/security/advisories/new).
Please do not open a public issue for anything that would let someone read
another user's files.

Expect an acknowledgement within 72 hours and an assessment within 7 days.

## What counts as a vulnerability here

This tool has one job: keep each user's scan folder private to its owner.
Anything that breaks this, and is not a documented limit, is in scope:

| In scope | Example |
| --- | --- |
| A path that leaves a folder readable by a non-owner | a folder name that is matched to the wrong account, or a way around a quarantine |
| A silent no-op reported as success | a sweep that reports `compliant: true` without checking anything |
| Privilege escalation through the scheduled task | a standard user being able to change the script, its folder or the state file |
| Credential exposure | the service account password reaching a log, a transcript or an error message |
| A path traversal in the folder name | a junction or symbolic link causing the ACL write to land outside the managed root |

Out of scope, because they are documented in
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md):

- Administrators and the service account have Full Control of every folder.
  Backup and scan delivery need it.
- The contents of a user folder are not checked. Files with their own
  permissions, or moved in from the same volume, keep them.

## Reporting to us safely

The guardian's own log contains account names and share paths. If you need to
include evidence, redact the domain, the host name, the share path and every
user name first. A reproduction against a scratch folder on a lab machine is
always preferred over output from a live server.

## Supported versions

The `main` branch is the supported version. Fixes are not back-ported. To
upgrade, run the installer again with the same settings.

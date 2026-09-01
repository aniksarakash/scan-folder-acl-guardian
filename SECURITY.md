# Security policy

## Reporting a vulnerability

Report privately through
[GitHub Security Advisories](https://github.com/aniksarakash/scan-folder-acl-guardian/security/advisories/new).
Please do not open a public issue for anything that would let someone read
another user's files.

Expect an acknowledgement within 72 hours and an assessment within 7 days.

## What counts as a vulnerability here

This tool's single job is to guarantee that a per-user folder is readable by
its owner and by nobody else. Anything that breaks that guarantee is in scope:

| In scope | Example |
| --- | --- |
| A path that leaves a folder readable by a non-owner | a name the SID resolver maps to the wrong principal |
| A silent no-op reported as success | a sweep that reports `compliant: true` without checking anything |
| Privilege escalation through the scheduled task | the task's working directory or script path being writable by a standard user |
| Credential exposure | the service account password reaching a log, a transcript or an error message |
| A path traversal in the folder name | `..` or a symlink causing the ACL write to land outside the managed root |

Out of scope: the deliberate design decision that `BUILTIN\Administrators` and
the service account retain Full Control on every folder. That is required for
backup and restore, and is documented in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

## Reporting to us safely

The guardian's own log contains account names and share paths. If you need to
include evidence, redact the domain, the host name, the share path and every
user name first. A reproduction against a scratch folder on a lab machine is
always preferred over production output.

## Supported versions

The `main` branch is the supported version. There is no back-porting; the
tool is a single script and upgrading is a file copy.

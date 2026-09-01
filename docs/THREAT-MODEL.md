# Threat model

Scope: a shared scan-destination folder on a Windows file server in an Active
Directory domain, into which a scan-management platform auto-creates one
subfolder per user. The organisation has roughly 3,000 employees.

## What is being protected

Scanned documents. In the deployment this project came from that meant
payslips, national ID cards, signed contracts, medical certificates and HR
correspondence. These are the documents people scan *because* they are
sensitive enough to need a paper trail.

The asset is not the file server. It is the reasonable expectation of ~3,000
people that a document they scanned for HR is not readable by the entire
company.

## Assumptions

- The domain controllers and the file server are not already compromised.
- `BUILTIN\Administrators` on the file server is a trusted group. If it is not,
  no NTFS ACL helps, because an administrator can take ownership of anything.
- The scan platform's service account is trusted to write everywhere. It has to
  be: it creates the folders and drops the files.
- Users authenticate as themselves over SMB. Shared logins defeat any per-user
  permission scheme, this one included.
- NTFS, not ReFS-with-no-ACLs, not a network share mounted from somewhere else.

## The original exposure

| | |
| --- | --- |
| **Threat** | Any authenticated domain user reading any other user's scans |
| **Vector** | The scan root carried an inherited `Everyone: Full Control`; every auto-created subfolder inherited it |
| **Actor** | Any of ~3,000 employees with a domain account and a file explorer |
| **Skill required** | Typing a UNC path |
| **Detection** | None. SMB reads of a share that everyone is allowed to read generate no alert |
| **Impact** | Confidentiality loss on HR, payroll and identity documents, organisation-wide |

The uncomfortable part of that table is the "skill required" row. This was not
an exploit. The permissions were, as configured, working exactly as configured.

## Threats after remediation

| # | Threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| 1 | A newly created folder is exposed between creation and enforcement | Watcher fires in about 3 seconds; the window is bounded and the folder is empty for most of it | A file scanned into a brand-new folder within the settle window is briefly exposed |
| 2 | A dropped filesystem event leaves a folder unmanaged forever | 10-minute fallback sweep; watcher `Error` triggers an immediate sweep | Worst case exposure is one sweep interval |
| 3 | An administrator re-adds a broad group by hand | Every sweep re-asserts the desired state and logs the correction | Exposure until the next sweep |
| 4 | A folder name collides with a different real account | Names come from the platform's `sAMAccountName`, which is unique in the domain | A renamed folder could be re-matched; renames are enforced like creations |
| 5 | A folder name resolves to no account (shared, legacy, typo) | Never guessed at. Left alone if narrow; locked to administrators and flagged `warned` if it grants a broad group | An operator must review warnings |
| 6 | The guardian silently stops running | Scheduled task restart-on-failure, plus a JSON summary whose file age is monitored | Requires the monitor to actually be configured |
| 7 | The guardian reports success without checking anything | An unreadable root is a hard error with `rootFailed: true` and a non-zero exit, covered by a regression test | - |
| 8 | The service account's password is exposed | Never passed on a command line or written to the log; the installer takes a `SecureString` and hands it to Task Scheduler | Task Scheduler's own credential storage |
| 9 | An attacker with local admin reads everything | Out of scope by assumption; local admin can take ownership regardless | Accepted |
| 10 | Backup media or a snapshot preserves the old permissive ACLs | Out of scope for this tool; handled by backup retention policy | Accepted, flagged to the business |

## Deliberate design decisions that are not bugs

**Administrators and the service account keep Full Control everywhere.** Backup,
restore, e-discovery and the scan platform itself all need it. Removing it
produces folders nobody can back up and a scanner that cannot deliver.

**Users get Modify, not Full Control.** Modify lets a user read, add and delete
their own scans. Full Control would additionally let them change permissions on
their own folder, which would let a user re-share their folder with the company
and quietly recreate the original problem one folder at a time.

**Unresolvable names are never guessed at.** A folder called `finance-shared`
might be a department drop box that three people legitimately use. Locking it to
one invented principal would break a business process to fix a hypothetical. It
is flagged instead, and a human decides.

**The root keeps a list-only ACE for a browse group.** Without it, users cannot
open the share to reach their own folder. It is not inheritable, so it never
reaches inside a folder. Combine with Access-Based Enumeration so users do not
even see the list of everyone else's folder names, which is itself mildly
disclosive (it enumerates staff).

## What this tool does not do

- It does not encrypt anything at rest.
- It does not audit reads. Enable object-access auditing separately if you need
  to know who opened what.
- It does not fix historical exposure. Anything copied out before remediation
  is gone; that is an incident-response question, not a permissions one.
- It does not manage nested folders below the per-user level. Those inherit
  from the per-user folder, which is the intent.

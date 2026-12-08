# Threat model

Scope: a shared scan folder on a Windows file server in an Active Directory
domain, into which a scan-management platform creates one subfolder per user.

## What is being protected

Scanned documents. People scan things because they matter, and they expect that
nobody else in the organisation can read them.

## Assumptions

- The domain controllers and the file server are not compromised.
- The administrators of the file server are trusted. No NTFS permission helps
  against them, because an administrator can take ownership of anything.
- The scan platform's service account is trusted. It has to write everywhere.
- Users sign in to the share as themselves. Shared logins defeat any per-user
  permission.
- The guardian runs on the server that owns the volume, and the volume is NTFS.
- Only administrators can change the script, its folder and its state file. The
  installer sets this up. With a custom `-InstallPath`, the parent folders must
  be protected too.

## The exposure

| | |
| --- | --- |
| **Threat** | Any domain user reads any other user's scans |
| **Cause** | The scan root grants a group such as `Everyone`, and every new subfolder inherits that |
| **Skill required** | Typing a UNC path |
| **Detection** | None by default. Reading a file you are allowed to read raises no alert |

No exploit is involved. The permissions work exactly as configured.

## Threats and what is left

| # | Threat | Mitigation | What is left |
| --- | --- | --- | --- |
| 1 | A new folder is open before the guardian gets to it | It inherits from the locked root, so it starts out closed to other users. The watcher then lets its owner in, after about 3 seconds | A folder **moved** into the root keeps its old permissions until the watcher or the next sweep handles it |
| 2 | A lost filesystem event leaves a folder unhandled | A sweep every 10 minutes, which events cannot postpone, and at once after a watcher error | One sweep interval |
| 3 | Somebody adds a broad group to a user folder by hand | Every sweep puts the folder back and logs it | One sweep interval |
| 4 | A leaver's username is given to somebody new, who gets the old scans | The SID each folder was approved for is recorded. A folder that was somebody else's is locked to administrators until a person approves it | On the **first run** there is no record. A leaver's folder that had only inherited access looks like any other, and goes to the new person. Move leavers' folders out first |
| 5 | A folder is named after a group, and opens to the whole group | Only user accounts count as owners | - |
| 6 | A folder belongs to no user (shared, old, a typo) | Never guessed at. Locked if a broad group can open it, otherwise a warning. Shared folders are listed with `-SharedFolder` | Somebody has to read the warnings |
| 7 | The owner of a folder changes its permissions back | The owner is set to Administrators when the guardian runs elevated. Users get Modify, which does not include changing permissions | Users own the **files** they create and can change permissions on those. Change-only share permissions stop that over the network |
| 8 | A user folder or the root is a junction, and the real folder stays open | A linked root is refused. A linked subfolder is a warning on every sweep and is never written to | The folder behind a linked subfolder is not protected. Neither is a folder whose name ends in a space or a dot, which Windows cannot reach through an ordinary path. It is a warning on every sweep too |
| 9 | The guardian stops running | A trigger every five minutes starts it again. The age of the summary shows a guardian that stays down | Somebody has to set up the monitor |
| 10 | The guardian reports success without having checked anything | An unreadable root, a damaged state file and account lookups that cannot be trusted all end in `compliant: false` and exit code `4` | With fewer than five folders, the checks on lookups cover only the domain itself |
| 11 | A user changes the script that runs as SYSTEM | Only administrators can write to the install folder, and the installer refuses one that is a link or holds other files | Parent folders of a custom `-InstallPath` are not checked |
| 12 | Somebody changes the state file to get a folder | It sits in the install folder, and the guardian refuses a state file inside the scan root | If the file is **lost**, a quarantined folder stays locked only while inheritance is off and nobody but administrators and service accounts has an entry on it. Otherwise the person who has the name gets it |
| 13 | The password of the task's account leaks | The default is SYSTEM, which has none. Otherwise the installer asks for it as a `SecureString` and hands it to Task Scheduler. It is never logged or put on a command line | Task Scheduler's own storage |
| 14 | Backups keep files with the old permissions | Out of scope | Check after every restore |

## Deliberate decisions

**Administrators and the service account keep Full Control.** Backup, restore
and the scan platform need it.

**Users get Modify, not Full Control.** With Full Control a user could open
their folder to everybody again.

**A folder without an owner is not guessed at, but it can be closed.** A small
group on an unlisted folder is left alone with a warning. A broad group is not,
and neither is access that came only from the open root: leaving those would
leave the exposure in place. The dry run shows both beforehand, and
`-SharedFolder` keeps a folder open to the group that needs it.

**A conflict locks the folder.** When it is unclear whose scans these are, a
person waiting for access is better than the wrong person having it.

**The browse group can list the root.** Without that, users cannot open the
share. Turn on access-based enumeration, or the folder names show everybody a
list of all users.

## What this tool does not do

- **It does not check the contents of a user folder.** A file with its own entry
  for Everyone, or one moved in from an open folder on the same volume, keeps
  those permissions. Windows lets users skip the check on parent folders, so
  anybody who knows the path can still open it, while the guardian reports
  `compliant: true`. The [runbook](RUNBOOK.md#step-4-reset-the-contents-once)
  has the command that resets the contents.
- It does not manage the permissions of the SMB share.
- It does not encrypt anything.
- It does not record who read what. Use object-access auditing for that.
- It does not undo past exposure. Whatever was copied before stays copied.

# Recovery boundaries and escalation

## Read before real recovery

Work on a disposable VM first. For a real incident, establish authorization, downtime constraints, a trusted recovery environment, and the expected recovery scope. Preserve independent backups and relevant incident evidence. A compromised OS or rootkit can falsify local observations; use trusted rescue media and independent verification when compromise is suspected.

This tool's `restore`, `rollback`, and `service-restart` commands are previews unless `--apply` is supplied. `backup` and `demo` intentionally create only new output directories. `diagnose` and `verify` make no repair changes, but HTTP verification sends a request to a local endpoint and reading files may update access timestamps.

Use root only when needed. Run privileged operations from a reviewed root-owned installation and trusted parent directories. Do not use a backup, case directory or code checkout writable by another user. Directory-descriptor protections do not provide transaction isolation against a hostile process that can rename directories or change mounts concurrently. Stop applications that write the selected files, or recover from a filesystem snapshot/offline image. Mount namespace changes, hostile directory moves and hardware failure are outside the concurrency guarantees.

## What each recovery branch can establish

| Situation | Supported action | Additional work required |
| --- | --- | --- |
| Missing/corrupt selected regular files, with a known-good backup | Restore, verify and optionally roll back selected files | Validate surrounding application state and dependencies |
| Failed named noncritical systemd service | Diagnose, one explicit restart, state observations | Investigate root cause, verify health endpoint and transactions, monitor stability |
| Full disk/inodes | Capacity diagnosis | Approved retention/cleanup plan; no automatic deletion |
| Interrupted Debian package state | Read-only dpkg audit | Distribution-specific repair in a maintenance window; package repair can execute maintainer scripts |
| Broken bootloader or unbootable kernel | Offline selected-file recovery from rescue media, where appropriate | Distribution rescue workflow, boot checks and kernel/module validation |
| Filesystem structural corruption | No automated repair | Identify filesystem/device, preserve evidence/image, ensure offline/unmounted conditions, follow filesystem-specific repair guidance |
| Failing disk, deleted sectors or no usable backup | No block-level recovery | Image the failing media with specialist tooling, minimize writes, consider professional recovery |
| Database damage | Selected files only when a consistent native backup is supplied | Database-native recovery, integrity queries and application-level transaction checks |
| ACLs, SELinux labels, capabilities, special bits or hardlinks | Refused | Metadata-aware backup/restore and native label/permission validation |

Do not run filesystem repair against a mounted live data filesystem through this tool. It intentionally never invokes fsck, formatters, partitioners, raw disk writes, bootloader installers, package repairs, or credential reset commands. Do not interpret this omission as a substitute for those procedures when they are needed.

## Limits that affect completeness

- Selected-file backups are not full-system images. They exclude directory metadata, timestamps, ACLs/xattrs, sparse layout, devices, links and boot records.
- Files with any extended attributes, special permission bits or multiple hardlinks are refused rather than silently losing security metadata.
- Files must be individually stable while read. Multiple files may still represent different application moments unless the application is quiesced or a snapshot is used.
- Each file replacement is atomic; a multi-file recovery is not one transaction. Before-images and journal intents are saved before replacements, but crash/power-loss outcomes still depend on filesystem/hardware behavior.
- Ownership is numeric. Verify UID/GID mappings before restoring to another host. Backups and cases must be owned by the effective caller and mode 0700 or equivalently private.
- Service-active checks are short observations. They do not prove application correctness, dependency health, network reachability, future stability or data consistency.
- Mount verification checks the declared mountpoint and options. It is not an on-disk filesystem integrity scan or a write-through durability test.
- HTTP checks are loopback-only with TLS validation, no proxies/redirects, and a 1 MiB body limit. They do not test public reachability or authenticated user journeys.
- Missing tools/permissions, absent systemd and empty requirements are unknown/incomplete rather than success.
- The case journal is not signed. Trust and protect its directory and the source backup. Hash verification alone cannot authenticate a fully substituted backup.
- Command output is capped for reporting, and commands have timeouts. A timed-out systemd restart may still be running. Inspect the unit/job before any manual retry.
- This version has no fleet control, unattended repairs, remote agents or account-wide integrations. No private repository access is necessary.

## Suggested recovery acceptance record

Record the affected system and scope; incident/change identifier; trusted backup source and collection time; selected file manifest; application downtime and quiescing method; recovery plan; case directory; file verification; required service/mount/application checks; unknown or failed checks; independent boot/database checks when relevant; approver/owner and handover decision.

Only declare the scoped recovery complete once every required check has evidence. If the scope itself is unknown, report that limitation instead of claiming a complete system.

# AiDiD Linux Recovery & Verification — Python Recovery Toolkit

[![Recovery validation](https://github.com/MH1983-web/aidid-linux-recovery-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/MH1983-web/aidid-linux-recovery-verifier/actions/workflows/ci.yml)

Diagnose Linux health problems, restore selected files from a verified backup, recover an explicitly named service, and verify the declared recovery requirements. Built for Ubuntu, Debian and Kali workflows, with portable Linux file checks and systemd-based service checks. Maintained by [Mohammad M Haque](https://github.com/MH1983-web).

**A successful repair command is not proof of a recovered system.** This toolkit reports `passed`, `failed`, or `incomplete` for the checks it actually performs. Whole-system completeness requires a known recovery scope and independent application/data validation.

Version 0.1.0 uses Python's standard library, has no runtime package dependencies, and includes an isolated recovery demonstration, an accessible local HTML report, conflict-aware rollback, and automated tests. No API keys, telemetry or cloud service are needed. This public repository is independent of private projects; it contains no private configuration, credentials, real backups, or private repository integrations.

## Try it without touching your system

Use Linux with Python 3.11 or newer. On Windows or macOS, use a disposable Linux VM. You can download **Code → Download ZIP** and extract it instead of using Git.

```bash
git clone https://github.com/MH1983-web/aidid-linux-recovery-verifier.git
cd aidid-linux-recovery-verifier
python3 -m recoververify start
```

Choose **1** and press Enter to use a fictional recovery example. It creates a new `recovery-demo/` folder, deliberately damages files **inside that folder**, recovers them, verifies them, then demonstrates rollback to the pre-recovery state. It never changes host services. Open `recovery-demo/demo-report.html` in your browser to read the results. Existing output folders are never overwritten.

To run the same demonstration directly:

```bash
python3 -m recoververify demo --output recovery-demo-2
```

## What works in this release

| Need | Command | Result |
| --- | --- | --- |
| Diagnose live host issues | `diagnose` | Capacity/inode checks, systemd manager state, failed units, optional Debian package-state audit |
| Preserve selected healthy files | `backup` | Read-back-verified content blobs plus SHA-256, size, mode, numeric owner and group |
| Recover damaged or missing selected files | `restore` | Preview by default; explicit apply saves preimages, journals actions and replaces files atomically one at a time |
| Undo a file recovery | `rollback` | Conflict-aware preimage restoration; removes a recovery-created file only if it still matches the recovered version |
| Recover a failed noncritical service | `service-restart` | Preview by default; root-only apply, one restart attempt, then repeated active-state observations |
| Confirm the declared recovery scope | `verify` | File baseline, required service states, required mounts, loopback HTTP health/status and optional body hash |
| Make results understandable | `--format html` | A local, script-free report with status explanation and evidence |

The tool does **not** carve deleted files, repair bad sectors, repair mounted filesystems, rebuild bootloaders, reinstall an OS, recover encryption keys, or perform database-native recovery. It does not automatically change package state, firewall rules, access controls, or SSH/network services. See [SAFETY.md](SAFETY.md) for recovery boundaries and manual escalation paths.

## 1. Diagnose without applying repairs

```bash
python3 -m recoververify diagnose --package-audit
python3 -m recoververify diagnose --package-audit --format html > diagnosis.html
```

`--package-audit` runs read-only `dpkg --audit`, suitable for Ubuntu/Debian/Kali. It checks package database state, not every installed package file. Omit this option on other Linux families. Capacity checks flag less than 5% available blocks or inodes as a local heuristic. No logs are deleted and no packages are installed.

Containers, rescue systems and Linux installations without systemd may return `incomplete`. Missing or inaccessible evidence is never treated as a healthy system. A path supplied with `--path` affects capacity checks only; service/package checks still describe the live host.

## 2. Back up the exact files you intend to recover

Make a backup while the source is known good and quiet. A backup made after damage does not reconstruct the original data.

```bash
# Fictional lab example: the source files must already exist.
python3 -m recoververify backup \
  --root ./lab-system \
  --files etc/myapp.conf var/lib/myapp/settings.json \
  --destination ./known-good-backup
```

The destination must be a new directory with an existing parent. It is created with mode 0700; blobs and the manifest use 0600. Backup creation re-reads the stored content before reporting success. Select 1–1000 regular files, at most 64 MiB each and 512 MiB total. Duplicates, symlinks, hardlinks, special permission bits, ACLs and other extended attributes are refused.

For real root-owned configuration, run the backup as root and store it in a trusted root-owned location. Recovery refuses a backup owned by another caller or readable/writable by other users. Root operations should use a reviewed installation in a root-owned directory or a root-owned virtual environment; do not execute a user-writable project checkout as root.

Backups can contain credentials or private data. Keep them outside this public repository and protect an independent trusted copy. Hashes detect a blob that no longer matches its manifest; they do not authenticate a maliciously replaced manifest and blobs together. Multi-file consistency requires quiescing the application or using a filesystem/database-native snapshot.

## 3. Review the recovery plan, then apply it explicitly

```bash
# Read-only preview of selected-file recovery.
python3 -m recoververify restore \
  --root ./lab-system --backup ./known-good-backup

# Explicit write step; case directory must be new.
python3 -m recoververify restore \
  --root ./lab-system --backup ./known-good-backup \
  --case-dir ./recovery-case-001 --apply
```

The apply step validates every backup blob before target writes, saves existing target files in the case's `before/` backup, writes intent records, performs an atomic replacement of each selected file, and verifies content, mode and numeric ownership. File paths are anchored with Linux directory descriptors and no-follow opens. Parent directories for missing files are created as needed. Existing targets are checked for changes before replacement; quiescent and trusted directories are required.

This is a sequence of individually atomic file updates, not a multi-file transaction. An interruption can leave a partial recovery. The case journal and preimages support review and rollback; filesystems and application-native snapshots are still required where transactional consistency matters. Snapshot copies do not preserve timestamps, ACLs, labels, capabilities, sparse layout or application state.

For an offline mounted target, use the target mount as `--root`. File paths remain relative to that root. Service commands never act inside an offline root, and verification refuses to silently mix an offline target with live-host policy checks.

## 4. Verify before declaring recovery complete

```bash
# Checks only the selected file baseline.
python3 -m recoververify verify \
  --root ./lab-system --backup ./known-good-backup

# Live-host checks: edit the example requirements for your own system first.
python3 -m recoververify verify \
  --root / --policy example-policy.json
```

Example policy:

```json
{
  "schema": "aidid-recovery-policy-v1",
  "services": ["nginx.service"],
  "mounts": [{"target": "/", "writable": true}],
  "http": [{"url": "http://127.0.0.1:8080/health", "status": 200}]
}
```

Use the services, mountpoints and health endpoints that represent your actual recovery scope. The example does not imply nginx or that endpoint is installed. `http` entries can also include `body_sha256` for an exact expected body. HTTP checks contact numeric loopback addresses only, use normal TLS certificate validation for HTTPS, disable proxies, refuse redirects, and never include response bodies in reports. Endpoint requests must be read-only; avoid health routes with side effects. Body reads are limited to 1 MiB.

| Verdict | Meaning | Exit code |
| --- | --- | --- |
| `passed` | All declared, supported checks passed | 0 |
| `failed` | At least one declared check failed | 1 |
| Input/operational error | Tool could not perform the requested action | 2 |
| `incomplete` | No requirements, missing evidence, unavailable tools, or an uncertain timed-out action | 3 |

When both a failure and an unknown observation exist, the overall verdict is `failed`; the unknown remains visible in individual checks. Plans and successfully created backups return 0 without claiming whole-system health. A `verify` command with neither backup nor policy is an input error; an empty policy is incomplete.

**Operational** means the declared service/application checks pass. **Consistent** means selected files match the trusted baseline and declared metadata. **Complete** means all items in your defined scope were checked, not that every file, device, dependency, user account or application transaction was validated. Bootability, filesystem structural integrity and database semantic consistency require separate procedures.

## 5. Recover a named service

```bash
# Preview only; does not restart anything.
python3 -m recoververify service-restart nginx.service

# From a reviewed, root-owned installation:
sudo aidid-recover service-restart nginx.service \
  --case-dir /root/nginx-recovery-case-001 --apply
```

Apply requires root, a loaded unit, a new case directory, and a literal `.service` name. It performs one restart and five short state observations. A timeout is reported as incomplete because the systemd job may continue; there is no automatic retry. A process can fail after the observation window, so run application health verification and monitor afterward. Restarting a process is not reversible and may interrupt transactions; file rollback does not undo a service restart.

SSH, network manager, systemd-prefixed and selected core access services are blocked from automated restart. Use a local console and your distribution's recovery procedure for those services. The blocklist is a guardrail, not an exhaustive catalog of critical services; review dependencies and impact for every named unit.

## 6. Roll back a file recovery

```bash
python3 -m recoververify rollback \
  --root ./lab-system --case-dir ./recovery-case-001

python3 -m recoververify rollback \
  --root ./lab-system --case-dir ./recovery-case-001 --apply
```

Rollback checks the recorded root, preimages and current file states before making changes. It refuses to overwrite a file that changed after recovery. Newly created files are removed only when their current contents/metadata match the recovered version. Empty directories created during recovery may remain. Rollback deliberately restores the state immediately before recovery, even if that state was damaged; it is not another healthy backup.

## Install and test

The module works directly from the repository. Optional console command installation:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
aidid-recover --help
python -m unittest discover -s tests -v
```

CI uses Ubuntu 22.04/24.04 and Python 3.11, 3.12 and 3.14. A separate disposable-runner job exercises a real transient systemd service and the privileged paths. Ordinary local tests skip that opt-in integration case. Kali/Debian-specific end-to-end recovery has not been certified by this matrix; test your chosen distribution/version in a disposable VM before real use.

## Recovery records and privacy

Each file-recovery case contains `plan.json`, a private `before/` backup, append-only `events.jsonl`, and a scoped `after.json` verification. Records include paths, metadata, outcomes and timestamps; they may reveal sensitive system information. Journals are local append logs, not cryptographically tamper-evident audit trails. Storage and power-loss guarantees depend on the filesystem/hardware even though writes are flushed and files/directories synced.

The core has no private repository imports, tokens, remote uploads or deployment hooks. CI has read-only repository permissions, pinned official actions, GitHub-hosted runners and no secret references. Do not add account-wide tokens. Ignore rules help exclude backups and recovery artifacts, but review every staged file before publishing.

## Primary references

- [systemd systemctl documentation](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) — unit state and restart behavior.
- [Debian dpkg manual](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html) — audit package state and understand recovery boundaries.
- [Linux fsck manual](https://man7.org/linux/man-pages/man8/fsck.8.html) — filesystem-specific repair and exit-status interpretation; fsck is never executed by this project.
- [Python descriptor-relative filesystem operations](https://docs.python.org/3/library/os.html#files-and-directories) — no-follow opens and directory-relative operations.

Contributions should include a synthetic failure reproduction, a regression test and updated scope/limitations. Never attach real backups, secrets or customer data. For a suspected security issue, use GitHub private vulnerability reporting if available; otherwise open a minimal issue asking for a private channel without posting exploit details or sensitive evidence. Licensed under [MIT](LICENSE).

## Explore related public projects

Choose by the task you want to practise. Each project documents its own prerequisites, evidence and limitations.

| Project | What you can do |
|---|---|
| [Learn Kali tools](https://github.com/MH1983-web/kali-linux-hands-on-labs) | 18 tool guides, 8 local labs and repeatable checks |
| [Analyse saved security evidence](https://github.com/MH1983-web/aidid-security-research-toolkit) | Offline Python SOC analysis and synthetic practice |
| [Learn AI training freelance work](https://github.com/MH1983-web/ai-training-freelance-starter-kit) | Annotation, response evaluation and an offline workbook |
| [Clean CSV files privately](https://github.com/MH1983-web/csv-rescue) | A free browser app that works locally |
| [Study post-quantum cryptography](https://github.com/MH1983-web/pqc-tls-learning-lab) | A roadmap and experiment design; no invented measurements |
| [Fix Kali VM connectivity](https://github.com/MH1983-web/-kali-network-recovery-example-) | A Windows-host and VirtualBox diagnosis guide |
| [Plan a VirtualBox lab](https://github.com/MH1983-web/virtualbox-network-playbook) | Networking choices, snapshots and verification |

Found this useful? Star or share the project, and open an issue if a beginner step is unclear. Include the exact step, expected result and actual result using fictional data. Never post credentials, customer material or private repository content.

"""Selected-file backups, guarded restoration and conflict-aware rollback.

Linux directory descriptors and O_NOFOLLOW anchor path traversal to the chosen
root. This is not a filesystem snapshot or a forensic acquisition engine.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import uuid

MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    with open(path, "rb") as stream:
        data = stream.read(2 * 1024 * 1024 + 1)
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("JSON exceeds 2 MiB")
    return json.loads(data)


def write_json(path, value):
    with open(path, "x", encoding="utf-8") as stream:
        os.chmod(path, 0o600)
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def relative(value):
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise ValueError("file paths must be nonempty relative POSIX paths")
    parsed = PurePosixPath(value)
    if parsed.is_absolute() or ".." in parsed.parts or parsed.as_posix() != value or value == ".":
        raise ValueError("absolute, parent and non-normalized file paths are refused")
    return parsed.parts


@contextmanager
def parent(root, name, create=False):
    parts = relative(name)
    root = Path(root)
    if root.is_symlink():
        raise ValueError("root must not be a symlink")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o755, dir_fd=descriptor)
                os.fsync(descriptor)
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        yield descriptor, parts[-1]
    finally:
        os.close(descriptor)


def inspect(root, name, content=False):
    with parent(root, name) as (directory, leaf):
        descriptor = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError(f"{name}: only regular files with one hard link are supported")
            if before.st_mode & 0o7000:
                raise ValueError(f"{name}: special permission bits require manual recovery")
            if os.listxattr(stream.fileno()):
                raise ValueError(f"{name}: ACLs, labels or extended attributes require a metadata-aware recovery tool")
            data = stream.read(MAX_FILE + 1)
            after = os.fstat(stream.fileno())
    if len(data) > MAX_FILE:
        raise ValueError(f"{name}: file exceeds 64 MiB")
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError(f"{name}: changed while reading; use a quiescent source")
    result = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
              "mode": stat.S_IMODE(before.st_mode), "uid": before.st_uid, "gid": before.st_gid}
    return (result, data) if content else result


def state(root, name):
    try:
        return inspect(root, name)
    except FileNotFoundError:
        return None


def make_private(path):
    path = Path(path)
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    os.chmod(path, 0o700)
    return path


def trusted_directory(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("backup/case directory must be owned by the caller and not writable by others")
    return path


def snapshot(root, names, destination):
    names = list(names)
    if not names or len(names) > 1000 or len(set(names)) != len(names):
        raise ValueError("select 1–1000 unique regular files")
    for name in names:
        relative(name)
    destination = make_private(destination)
    (destination / "blobs").mkdir(mode=0o700)
    files = {}
    total = 0
    for name in sorted(names):
        metadata, data = inspect(root, name, content=True)
        total += len(data)
        if total > MAX_TOTAL:
            raise ValueError("selected files exceed 512 MiB; incomplete backup has no manifest")
        blob = destination / "blobs" / metadata["sha256"]
        if not blob.exists():
            with blob.open("xb") as stream:
                os.chmod(blob, 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        files[name] = metadata
    manifest = {"schema": "aidid-recovery-backup-v1", "created_at": now(), "files": files}
    write_json(destination / "manifest.json", manifest)
    return load_backup(destination)


def checked_root(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("root must be an existing real directory")
    return root.resolve(strict=True)


def load_backup(directory):
    directory = trusted_directory(directory)
    with parent(directory, "manifest.json") as (fd, name):
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("backup manifest too large")
    manifest = json.loads(raw)
    if not isinstance(manifest, dict) or manifest.get("schema") != "aidid-recovery-backup-v1":
        raise ValueError("unsupported backup schema")
    records = manifest.get("files")
    if not isinstance(records, dict) or len(records) > 1000:
        raise ValueError("backup files must be a bounded object")
    total = 0
    for name, record in records.items():
        relative(name)
        if not isinstance(record, dict) or set(record) != {"sha256", "size", "mode", "uid", "gid"}:
            raise ValueError("invalid file metadata")
        if not isinstance(record["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", record["sha256"]):
            raise ValueError("invalid content digest")
        for key in ("size", "mode", "uid", "gid"):
            if type(record[key]) is not int or record[key] < 0:
                raise ValueError("invalid numeric metadata")
        if record["size"] > MAX_FILE or record["mode"] > 0o777 or record["uid"] > 2**32 - 2 or record["gid"] > 2**32 - 2:
            raise ValueError("metadata outside supported limits")
        total += record["size"]
        if total > MAX_TOTAL:
            raise ValueError("backup exceeds 512 MiB")
        actual, data = inspect(directory, "blobs/" + record["sha256"], content=True)
        if actual["sha256"] != record["sha256"] or len(data) != record["size"]:
            raise ValueError(f"{name}: backup content failed verification")
    return manifest


def event(case, kind, **details):
    path = Path(case) / "events.jsonl"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
        stream.write(json.dumps({"time": now(), "event": kind, **details}, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def replace(root, name, data, metadata, expected):
    # Fail on concurrent changes observed before replacement. This does not
    # provide transaction isolation against a malicious concurrent writer.
    if state(root, name) != expected:
        raise ValueError(f"{name}: changed since planning; refusing overwrite")
    with parent(root, name, create=True) as (directory, leaf):
        temporary = ".aidid-recovery-" + uuid.uuid4().hex
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                if os.geteuid() == 0:
                    os.fchown(stream.fileno(), metadata["uid"], metadata["gid"])
                elif (metadata["uid"], metadata["gid"]) != (os.geteuid(), os.getegid()):
                    raise ValueError("ownership restoration requires root or matching caller uid/gid")
                os.fchmod(stream.fileno(), metadata["mode"])
                stream.flush()
                os.fsync(stream.fileno())
            if state(root, name) != expected:
                raise ValueError(f"{name}: changed during recovery; refusing overwrite")
            os.replace(temporary, leaf, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(temporary, dir_fd=directory)
            except FileNotFoundError:
                pass


def restore(root, backup, case=None, apply=False):
    root = checked_root(root)
    manifest = load_backup(backup)
    if not manifest["files"]:
        raise ValueError("empty backups cannot be restored")
    before = {name: state(root, name) for name in manifest["files"]}
    plan = {"schema": "aidid-recovery-case-v1", "root": str(root), "before": before,
            "desired": manifest["files"], "action": "restore", "mode": "apply" if apply else "plan"}
    if not apply:
        return plan
    if case is None:
        raise ValueError("--case-dir is required for apply")
    if os.geteuid() != 0 and any((m["uid"], m["gid"]) != (os.geteuid(), os.getegid()) for m in manifest["files"].values()):
        raise ValueError("desired ownership differs from caller; root is required")
    case = make_private(case)
    # A recovery store or case must not overlap a selected destination.
    for name in manifest["files"]:
        target = root / name
        if target.is_relative_to(case.resolve()) or target.is_relative_to(Path(backup).resolve()):
            raise ValueError("recovery targets overlap the backup or case directory")
    write_json(case / "plan.json", plan)
    existing = [name for name, value in before.items() if value is not None]
    if existing:
        saved = snapshot(root, existing, case / "before")
        if saved["files"] != {n: before[n] for n in existing}:
            raise ValueError("target files changed while preimages were being saved; no restore attempted")
    else:
        before_dir = make_private(case / "before")
        (before_dir / "blobs").mkdir(mode=0o700)
        write_json(before_dir / "manifest.json", {"schema": "aidid-recovery-backup-v1", "files": {}})
    event(case, "preimages_saved")
    try:
        for name, desired in manifest["files"].items():
            if before[name] == desired:
                continue
            _, data = inspect(backup, "blobs/" + desired["sha256"], content=True)
            event(case, "file_intent", path=name)
            replace(root, name, data, desired, before[name])
            event(case, "file_applied", path=name)
        result = verify_files(root, manifest)
        write_json(case / "after.json", result)
        event(case, "restore_finished", verdict=result["verdict"])
        return {"action": "restore", "mode": "applied", "case_dir": str(case), **result}
    except Exception as exc:
        event(case, "restore_interrupted", error=type(exc).__name__)
        raise


def verify_files(root, manifest):
    checks = []
    for name, expected in manifest["files"].items():
        try:
            actual = state(root, name)
            checks.append({"check": "file:" + name, "status": "pass" if actual == expected else "fail",
                           "expected": expected, "observed": actual})
        except (ValueError, OSError) as exc:
            checks.append({"check": "file:" + name, "status": "unknown", "detail": str(exc)})
    verdict = "failed" if any(c["status"] == "fail" for c in checks) else (
        "incomplete" if not checks or any(c["status"] == "unknown" for c in checks) else "passed")
    return {"scope": "selected file contents, sizes, modes, uid and gid", "verdict": verdict, "checks": checks}


def rollback(root, case, apply=False):
    case = trusted_directory(case)
    plan = read_json(case / "plan.json")
    root = checked_root(root)
    if plan.get("schema") != "aidid-recovery-case-v1" or plan.get("root") != str(root):
        raise ValueError("case root/schema mismatch")
    previous = load_backup(case / "before")
    if set(plan["before"]) != set(plan["desired"]) or previous["files"] != {
        k: v for k, v in plan["before"].items() if v is not None}:
        raise ValueError("case preimages do not match recovery plan")
    changes = []
    for name, desired in plan["desired"].items():
        relative(name)
        current = state(root, name)
        if current == plan["before"][name]:
            continue
        if current != desired:
            raise ValueError(f"{name}: changed after recovery; rollback requires manual conflict review")
        changes.append(name)
    if not apply:
        return {"action": "rollback", "mode": "plan", "files": changes, "remove_only_if_created":
                [n for n in changes if plan["before"][n] is None]}
    event(case, "rollback_started")
    for name in changes:
        event(case, "rollback_file_intent", path=name)
        expected = plan["before"][name]
        if expected is None:
            if state(root, name) != plan["desired"][name]:
                raise ValueError("file changed during rollback")
            with parent(root, name) as (directory, leaf):
                os.unlink(leaf, dir_fd=directory)
                os.fsync(directory)
        else:
            _, data = inspect(case / "before", "blobs/" + expected["sha256"], content=True)
            replace(root, name, data, expected, plan["desired"][name])
        event(case, "rollback_file_applied", path=name)
    passed = all(state(root, n) == v for n, v in plan["before"].items())
    event(case, "rollback_finished", verified=passed)
    return {"action": "rollback", "mode": "applied", "verdict": "passed" if passed else "failed",
            "files": changes, "scope": "restored selected pre-recovery files; newly created empty directories may remain"}

"""Read-only Linux diagnostics and explicitly requested systemd recovery."""

import http.client
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from . import files

SEARCH_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
PROTECTED_UNITS = {"ssh.service", "sshd.service", "networking.service", "NetworkManager.service",
                   "dbus.service", "systemd-logind.service", "systemd-journald.service"}


def unit_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,200}\.service", value):
        raise ValueError("use a literal service name ending in .service; no patterns or options")
    return value


def run(program, arguments, timeout=20):
    if program not in ("systemctl", "findmnt", "dpkg"):
        raise ValueError("command not allowlisted")
    binary = shutil.which(program, path=SEARCH_PATH)
    if binary is None:
        return {"available": False, "returncode": None, "detail": program + " is not installed"}
    # Store bounded output in a temporary file, rather than accumulating an
    # unlimited pipe. These tools are trusted OS binaries, not user commands.
    import tempfile
    with tempfile.TemporaryFile() as output:
        try:
            result = subprocess.run([binary, *arguments], stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT, timeout=timeout,
                                    env={"PATH": SEARCH_PATH, "LC_ALL": "C", "SYSTEMD_PAGER": "cat"},
                                    check=False)
            output.seek(0)
            raw = output.read(65537)
            return {"available": True, "returncode": result.returncode,
                    "output": raw[:65536].decode("utf-8", "replace"), "truncated": len(raw) > 65536}
        except subprocess.TimeoutExpired:
            return {"available": True, "returncode": None, "timed_out": True,
                    "detail": "command timed out; an initiated systemd job may still be running"}


def service_state(unit, runner=run):
    unit_name(unit)
    result = runner("systemctl", ["show", "--no-pager", "--property=LoadState,ActiveState,SubState,Result", "--", unit])
    if result.get("returncode") != 0 or result.get("truncated"):
        return {"check": "service:" + unit, "status": "unknown", "detail": result}
    properties = dict(line.split("=", 1) for line in result.get("output", "").splitlines() if "=" in line)
    if not {"LoadState", "ActiveState", "SubState", "Result"} <= properties.keys():
        return {"check": "service:" + unit, "status": "unknown", "detail": "systemctl returned incomplete properties"}
    return {"check": "service:" + unit, "status": "pass" if properties["LoadState"] == "loaded"
            and properties["ActiveState"] == "active" else "fail", "observed": properties}


def diagnose(path="/", package_audit=False, runner=run):
    checks = []
    if platform.system() != "Linux":
        raise ValueError("host diagnostics require Linux")
    usage = shutil.disk_usage(path)
    info = os.statvfs(path)
    free_percent = 100 * info.f_bavail / info.f_blocks if info.f_blocks else None
    inode_percent = 100 * info.f_favail / info.f_files if info.f_files else None
    checks.append({"check": "storage_capacity", "status": "pass" if free_percent is not None and free_percent >= 5 else "fail",
                   "available_bytes": info.f_bavail * info.f_frsize, "total_bytes": usage.total,
                   "available_percent": free_percent, "path": str(path)})
    checks.append({"check": "inode_capacity", "status": "unknown" if inode_percent is None else
                   ("pass" if inode_percent >= 5 else "fail"), "available_percent": inode_percent})
    result = runner("systemctl", ["is-system-running", "--no-pager"])
    manager_state = result.get("output", "").strip()
    checks.append({"check": "systemd_manager", "status": "pass" if result.get("returncode") == 0 and manager_state == "running"
                   else ("fail" if manager_state in ("degraded", "maintenance", "emergency") else "unknown"),
                   "observed": manager_state or result.get("detail", "unavailable")})
    failed = runner("systemctl", ["list-units", "--failed", "--plain", "--no-legend", "--no-pager"])
    checks.append({"check": "failed_units", "status": "unknown" if failed.get("returncode") != 0 or failed.get("truncated") else
                   ("fail" if failed.get("output", "").strip() else "pass"), "evidence": failed})
    if package_audit:
        audit = runner("dpkg", ["--audit"], timeout=30)
        checks.append({"check": "debian_package_state", "status": "unknown" if audit.get("returncode") != 0 or audit.get("truncated") else
                       ("fail" if audit.get("output", "").strip() else "pass"), "evidence": audit,
                       "boundary": "Package database audit; does not validate all installed file contents."})
    return {"tool": "diagnose", "kernel": platform.release(), "checks": checks,
            "verdict": verdict(checks), "scope": "capacity, systemd and optional Debian package-state observations",
            "next_steps": ["Free capacity through an approved retention plan; this tool never deletes logs automatically.",
                           "Investigate failed-unit causes before attempting a named service restart.",
                           "For failing disks or filesystem corruption, use rescue media and preserve an image before manual repair."]}


def verdict(checks):
    if any(c["status"] == "fail" for c in checks):
        return "failed"
    if not checks or any(c["status"] == "unknown" for c in checks):
        return "incomplete"
    return "passed"


def validate_policy(policy):
    if not isinstance(policy, dict) or policy.get("schema") != "aidid-recovery-policy-v1":
        raise ValueError("unsupported verification policy")
    if set(policy) - {"schema", "services", "mounts", "http"}:
        raise ValueError("unknown policy fields; refusing silently ignored requirements")
    for key in ("services", "mounts", "http"):
        if not isinstance(policy.get(key, []), list) or len(policy.get(key, [])) > 100:
            raise ValueError("policy lists must contain at most 100 items")
    for unit in policy.get("services", []):
        unit_name(unit)
    if len(set(policy.get("services", []))) != len(policy.get("services", [])):
        raise ValueError("duplicate services")
    for mount in policy.get("mounts", []):
        if not isinstance(mount, dict) or set(mount) != {"target", "writable"} or not isinstance(mount["target"], str) or not mount["target"].startswith("/") or type(mount["writable"]) is not bool:
            raise ValueError("mount requirement needs absolute target and boolean writable")
    for check in policy.get("http", []):
        if not isinstance(check, dict) or set(check) - {"url", "status", "body_sha256"} or not {"url", "status"} <= check.keys():
            raise ValueError("HTTP requirement needs url/status and optional body_sha256")
        if not isinstance(check["url"], str):
            raise ValueError("health URL must be a string")
        url = urllib.parse.urlsplit(check["url"])
        if url.scheme not in ("http", "https") or url.hostname not in ("127.0.0.1", "::1") or url.username or url.password or url.fragment or url.query:
            raise ValueError("health checks require a numeric loopback URL without credentials, query or fragment")
        if type(check["status"]) is not int or not 100 <= check["status"] <= 599:
            raise ValueError("invalid expected HTTP status")
        if "body_sha256" in check and (not isinstance(check["body_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", check["body_sha256"])):
            raise ValueError("invalid HTTP body digest")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_check(requirement):
    import hashlib
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        try:
            response = opener.open(requirement["url"], timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            data = response.read(1024 * 1024 + 1)
            matched = response.code == requirement["status"] and len(data) <= 1024 * 1024
            if "body_sha256" in requirement:
                matched = matched and hashlib.sha256(data).hexdigest() == requirement["body_sha256"]
        return {"check": "http:" + requirement["url"], "status": "pass" if matched else "fail",
                "observed_status": response.code, "body_recorded": False}
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {"check": "http:" + requirement["url"], "status": "fail", "detail": type(exc).__name__}


def verify_policy(policy, runner=run):
    validate_policy(policy)
    checks = [service_state(unit, runner) for unit in policy.get("services", [])]
    for requirement in policy.get("mounts", []):
        result = runner("findmnt", ["--json", "--mountpoint", requirement["target"], "--output", "TARGET,OPTIONS"])
        try:
            if result.get("returncode") != 0 or result.get("truncated"):
                raise ValueError("mount observation unavailable")
            observed = json.loads(result["output"])["filesystems"]
            matched = len(observed) == 1 and observed[0]["target"] == requirement["target"] and (
                not requirement["writable"] or "rw" in observed[0]["options"].split(","))
            checks.append({"check": "mount:" + requirement["target"], "status": "pass" if matched else "fail", "observed": observed})
        except (ValueError, KeyError, TypeError) as exc:
            checks.append({"check": "mount:" + requirement["target"], "status": "unknown", "detail": str(exc)})
    checks.extend(http_check(req) for req in policy.get("http", []))
    return {"tool": "verify", "scope": "explicit service, mount and loopback application requirements",
            "checks": checks, "verdict": verdict(checks)}


def restart(unit, case=None, apply=False, runner=run, attempts=5):
    unit_name(unit)
    if unit in PROTECTED_UNITS or unit.startswith("systemd-"):
        raise ValueError("critical access/manager service: use a local console and distribution recovery procedure")
    before = service_state(unit, runner)
    plan = {"action": "service_restart", "unit": unit, "mode": "plan", "before": before,
            "impact": "May interrupt users and transactions. Restart is not a reversible process-state backup.",
            "command": ["systemctl", "restart", "--", unit]}
    if not apply:
        return plan
    if os.geteuid() != 0:
        raise ValueError("service restart apply requires root; no automatic privilege escalation")
    if before.get("observed", {}).get("LoadState") != "loaded":
        raise ValueError("service is not a loaded unit; diagnose before applying")
    if not case:
        raise ValueError("--case-dir is required for service apply")
    case = files.make_private(case)
    files.write_json(case / "plan.json", plan)
    files.event(case, "service_restart_intent", unit=unit)
    result = runner("systemctl", ["restart", "--", unit], timeout=60)
    files.event(case, "service_restart_returned", result=result)
    if result.get("returncode") != 0:
        return {**plan, "mode": "applied", "verdict": "incomplete" if result.get("timed_out") else "failed", "result": result,
                "scope": "restart outcome only; no automatic retry", "case_dir": str(case)}
    observed = []
    for attempt in range(attempts):
        observed.append(service_state(unit, runner))
        if attempt + 1 < attempts:
            time.sleep(0.2)
    outcome = verdict(observed)
    files.event(case, "service_verification", checks=observed, verdict=outcome)
    return {**plan, "mode": "applied", "verdict": outcome, "checks": observed,
            "scope": "service active observations only; run verify with application health requirements next", "case_dir": str(case)}

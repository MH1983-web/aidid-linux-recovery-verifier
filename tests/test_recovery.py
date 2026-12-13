"""Regression tests on isolated files and fake service adapters; no host repair."""

from contextlib import redirect_stdout, redirect_stderr
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

from recoververify import files, host
from recoververify.__main__ import main, demo, report_html


def service_reply(active="active", load="loaded"):
    return {"available": True, "returncode": 0,
            "output": f"LoadState={load}\nActiveState={active}\nSubState=running\nResult=success\n"}


class FileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "root"
        self.root.mkdir()
        (self.root / "etc").mkdir()
        (self.root / "etc/a").write_bytes(b"original")
        os.chmod(self.root / "etc/a", 0o640)
        self.backup = self.base / "backup"
        self.manifest = files.snapshot(self.root, ["etc/a"], self.backup)

    def test_backup_private_and_readback_verified(self):
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o700)
        self.assertEqual(files.load_backup(self.backup), self.manifest)
        self.assertEqual(self.manifest["files"]["etc/a"]["sha256"], hashlib.sha256(b"original").hexdigest())

    def test_matching_file_verifies(self):
        self.assertEqual(files.verify_files(self.root, self.manifest)["verdict"], "passed")

    def test_missing_and_changed_files_fail(self):
        (self.root / "etc/a").write_bytes(b"damaged")
        self.assertEqual(files.verify_files(self.root, self.manifest)["verdict"], "failed")
        (self.root / "etc/a").unlink()
        self.assertEqual(files.verify_files(self.root, self.manifest)["verdict"], "failed")

    def test_mode_change_detected(self):
        os.chmod(self.root / "etc/a", 0o600)
        self.assertEqual(files.verify_files(self.root, self.manifest)["verdict"], "failed")

    def test_plan_never_writes_targets_or_case(self):
        (self.root / "etc/a").write_bytes(b"damaged")
        case = self.base / "case"
        result = files.restore(self.root, self.backup, case)
        self.assertEqual(result["mode"], "plan")
        self.assertEqual((self.root / "etc/a").read_bytes(), b"damaged")
        self.assertFalse(case.exists())

    def test_restore_saves_preimages_and_rolls_back(self):
        (self.root / "etc/a").write_bytes(b"damaged")
        case = self.base / "case"
        result = files.restore(self.root, self.backup, case, apply=True)
        self.assertEqual(result["verdict"], "passed")
        self.assertEqual((self.root / "etc/a").read_bytes(), b"original")
        self.assertEqual(files.inspect(self.root, "etc/a")["mode"], 0o640)
        self.assertTrue((case / "before/manifest.json").exists())
        self.assertIn("file_intent", (case / "events.jsonl").read_text())
        self.assertEqual(files.rollback(self.root, case)["mode"], "plan")
        self.assertEqual(files.rollback(self.root, case, apply=True)["verdict"], "passed")
        self.assertEqual((self.root / "etc/a").read_bytes(), b"damaged")

    def test_rollback_deletes_only_recovery_created_file(self):
        (self.root / "etc/a").unlink()
        case = self.base / "case"
        files.restore(self.root, self.backup, case, apply=True)
        self.assertEqual(files.rollback(self.root, case)["remove_only_if_created"], ["etc/a"])
        files.rollback(self.root, case, apply=True)
        self.assertFalse((self.root / "etc/a").exists())

    def test_rollback_refuses_later_user_change(self):
        (self.root / "etc/a").write_bytes(b"damaged")
        case = self.base / "case"
        files.restore(self.root, self.backup, case, apply=True)
        (self.root / "etc/a").write_bytes(b"new legitimate work")
        with self.assertRaisesRegex(ValueError, "changed after recovery"):
            files.rollback(self.root, case, apply=True)
        self.assertEqual((self.root / "etc/a").read_bytes(), b"new legitimate work")

    def test_idempotent_restore_and_rollback(self):
        case = self.base / "case"
        files.restore(self.root, self.backup, case, apply=True)
        self.assertEqual(files.rollback(self.root, case, apply=True)["files"], [])

    def test_corrupt_blob_rejected_before_any_target_write(self):
        blob = self.backup / "blobs" / self.manifest["files"]["etc/a"]["sha256"]
        blob.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "failed verification"):
            files.restore(self.root, self.backup, self.base / "case", apply=True)
        self.assertEqual((self.root / "etc/a").read_bytes(), b"original")
        self.assertFalse((self.base / "case").exists())

    def test_symlink_leaf_refused(self):
        (self.root / "etc/a").unlink()
        (self.root / "etc/a").symlink_to("/etc/passwd")
        with self.assertRaises(OSError):
            files.restore(self.root, self.backup, self.base / "case", apply=True)

    def test_symlink_parent_refused(self):
        (self.root / "etc/a").unlink()
        (self.root / "etc").rmdir()
        (self.root / "etc").symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(OSError):
            files.restore(self.root, self.backup, self.base / "case", apply=True)

    def test_root_symlink_refused(self):
        link = self.base / "root-link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            files.restore(link, self.backup)

    def test_traversal_and_absolute_paths_refused(self):
        for path in ("../etc/a", "/etc/a", "etc//a", "etc/./a", "", ".", "a\\b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                files.relative(path)

    def test_hardlinks_refused(self):
        os.link(self.root / "etc/a", self.root / "etc/b")
        with self.assertRaises(ValueError):
            files.inspect(self.root, "etc/a")

    def test_special_permission_bits_refused(self):
        os.chmod(self.root / "etc/a", 0o4640)
        with self.assertRaises(ValueError):
            files.inspect(self.root, "etc/a")

    def test_extended_attributes_refused(self):
        try:
            os.setxattr(self.root / "etc/a", "user.test", b"present")
        except OSError:
            self.skipTest("filesystem does not support test xattr")
        with self.assertRaisesRegex(ValueError, "extended attributes"):
            files.inspect(self.root, "etc/a")

    def test_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.root / "fifo")
        with self.assertRaises(ValueError):
            files.inspect(self.root, "fifo")

    def test_changed_target_conflicts_with_atomic_replace(self):
        expected = files.inspect(self.root, "etc/a")
        (self.root / "etc/a").write_bytes(b"newer")
        with self.assertRaisesRegex(ValueError, "changed since planning"):
            files.replace(self.root, "etc/a", b"original", expected, expected)
        self.assertEqual((self.root / "etc/a").read_bytes(), b"newer")

    def test_backup_manifest_symlink_refused(self):
        path = self.backup / "manifest.json"
        path.unlink()
        path.symlink_to(self.root / "etc/a")
        with self.assertRaises(OSError):
            files.load_backup(self.backup)

    def test_backup_permissions_must_be_private(self):
        os.chmod(self.backup, 0o755)
        with self.assertRaises(ValueError):
            files.load_backup(self.backup)

    def test_invalid_manifest_metadata_refused(self):
        for key, value in (("sha256", "../outside"), ("mode", 0o4755), ("uid", -1), ("size", True)):
            record = dict(self.manifest["files"]["etc/a"])
            record[key] = value
            altered = {**self.manifest, "files": {"etc/a": record}}
            (self.backup / "manifest.json").write_text(json.dumps(altered))
            with self.subTest(key=key), self.assertRaises(ValueError):
                files.load_backup(self.backup)

    def test_wrong_rollback_root_refused(self):
        case = self.base / "case"
        files.restore(self.root, self.backup, case, apply=True)
        with self.assertRaises(ValueError):
            files.rollback(self.base, case, apply=True)

    def test_missing_case_required_before_restore(self):
        with self.assertRaises(ValueError):
            files.restore(self.root, self.backup, apply=True)

    def test_empty_requirements_never_pass(self):
        self.assertEqual(files.verify_files(self.root, {"files": {}})["verdict"], "incomplete")

    def test_file_size_limit(self):
        with patch("recoververify.files.MAX_FILE", 2):
            with self.assertRaises(ValueError):
                files.inspect(self.root, "etc/a")

    def test_partial_apply_can_roll_back_only_applied_files(self):
        (self.root / "etc/b").write_bytes(b"original b")
        second_backup = self.base / "two-file-backup"
        files.snapshot(self.root, ["etc/a", "etc/b"], second_backup)
        (self.root / "etc/a").write_bytes(b"damaged a")
        (self.root / "etc/b").write_bytes(b"damaged b")
        actual_replace = files.replace
        def interrupted(root, name, data, metadata, expected):
            if name == "etc/b":
                raise OSError("simulated interrupted write")
            return actual_replace(root, name, data, metadata, expected)
        case = self.base / "partial-case"
        with patch("recoververify.files.replace", side_effect=interrupted), self.assertRaises(OSError):
            files.restore(self.root, second_backup, case, apply=True)
        self.assertEqual((self.root / "etc/a").read_bytes(), b"original")
        self.assertEqual(files.rollback(self.root, case, apply=True)["verdict"], "passed")
        self.assertEqual((self.root / "etc/a").read_bytes(), b"damaged a")
        self.assertEqual((self.root / "etc/b").read_bytes(), b"damaged b")

    def test_existing_case_never_reused(self):
        case = self.base / "case"
        files.restore(self.root, self.backup, case, apply=True)
        with self.assertRaises(FileExistsError):
            files.restore(self.root, self.backup, case, apply=True)

    def test_empty_backup_cannot_claim_recovery(self):
        empty = self.base / "empty"
        empty.mkdir(mode=0o700)
        (empty / "blobs").mkdir()
        (empty / "manifest.json").write_text('{"schema":"aidid-recovery-backup-v1","files":{}}')
        with self.assertRaises(ValueError):
            files.restore(self.root, empty)


class HostTests(unittest.TestCase):
    def test_service_state_and_failure(self):
        self.assertEqual(host.service_state("demo.service", lambda *a, **kw: service_reply())["status"], "pass")
        self.assertEqual(host.service_state("demo.service", lambda *a, **kw: service_reply("failed"))["status"], "fail")

    def test_no_systemd_is_unknown(self):
        result = host.service_state("demo.service", lambda *a, **kw: {"returncode": 1})
        self.assertEqual(result["status"], "unknown")

    def test_incomplete_properties_are_unknown(self):
        result = host.service_state("demo.service", lambda *a, **kw: {"returncode": 0, "output": "ActiveState=active"})
        self.assertEqual(result["status"], "unknown")

    def test_unit_injection_and_critical_services_refused(self):
        for unit in ("--all", "*.service", "a.service;id", "../a.service", "ssh.service", "systemd-resolved.service"):
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                host.restart(unit)

    def test_plan_never_calls_restart(self):
        calls = []
        def runner(program, args, **kw):
            calls.append(args)
            return service_reply()
        result = host.restart("demo.service", runner=runner)
        self.assertEqual(result["mode"], "plan")
        self.assertTrue(all(args[0] == "show" for args in calls))

    def test_apply_restart_and_stability_observations(self):
        calls = []
        def runner(program, args, **kw):
            calls.append(args)
            return service_reply() if args[0] == "show" else {"returncode": 0}
        with tempfile.TemporaryDirectory() as temp, patch("os.geteuid", return_value=0), patch("time.sleep"):
            result = host.restart("demo.service", Path(temp) / "case", True, runner)
        self.assertEqual(result["verdict"], "passed")
        self.assertEqual(sum(a[0] == "restart" for a in calls), 1)
        self.assertEqual(len(result["checks"]), 5)

    def test_timeout_is_incomplete_and_never_retried(self):
        calls = []
        def runner(program, args, **kw):
            calls.append(args)
            return service_reply() if args[0] == "show" else {"returncode": None, "timed_out": True}
        with tempfile.TemporaryDirectory() as temp, patch("os.geteuid", return_value=0):
            result = host.restart("demo.service", Path(temp) / "case", True, runner)
        self.assertEqual(result["verdict"], "incomplete")
        self.assertEqual(sum(a[0] == "restart" for a in calls), 1)

    def test_post_restart_failure_does_not_pass(self):
        count = 0
        def runner(program, args, **kw):
            nonlocal count
            if args[0] == "restart":
                count += 1
                return {"returncode": 0}
            return service_reply("failed" if count else "active")
        with tempfile.TemporaryDirectory() as temp, patch("os.geteuid", return_value=0), patch("time.sleep"):
            result = host.restart("demo.service", Path(temp) / "case", True, runner)
        self.assertEqual(result["verdict"], "failed")

    def test_nonroot_cannot_apply_service_restart(self):
        with patch("os.geteuid", return_value=1000), self.assertRaises(ValueError):
            host.restart("demo.service", apply=True, runner=lambda *a, **kw: service_reply())

    def test_policy_rejects_unknown_fields_and_external_urls(self):
        policies = [{"schema": "aidid-recovery-policy-v1", "typo": []}]
        for url in ("https://example.com/health", "http://localhost/", "http://127.0.0.1/?token=x", "http://user@127.0.0.1/"):
            policies.append({"schema": "aidid-recovery-policy-v1", "http": [{"url": url, "status": 200}]})
        for policy in policies:
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                host.validate_policy(policy)

    def test_readonly_mount_fails_write_requirement(self):
        policy = {"schema": "aidid-recovery-policy-v1", "mounts": [{"target": "/data", "writable": True}]}
        runner = lambda *a, **kw: {"returncode": 0, "output": json.dumps({"filesystems": [{"target": "/data", "options": "ro,relatime"}]})}
        self.assertEqual(host.verify_policy(policy, runner)["verdict"], "failed")

    def test_missing_mount_observation_is_not_pass(self):
        policy = {"schema": "aidid-recovery-policy-v1", "mounts": [{"target": "/data", "writable": True}]}
        self.assertEqual(host.verify_policy(policy, lambda *a, **kw: {"returncode": 1})["verdict"], "incomplete")

    def test_package_audit_output_fails_even_when_exit_zero(self):
        def runner(program, args, **kw):
            if program == "dpkg":
                return {"returncode": 0, "output": "package half configured"}
            return {"returncode": 0, "output": "running" if args[0] == "is-system-running" else ""}
        result = host.diagnose(package_audit=True, runner=runner)
        self.assertEqual(next(c for c in result["checks"] if c["check"] == "debian_package_state")["status"], "fail")

    def test_empty_policy_is_incomplete(self):
        self.assertEqual(host.verify_policy({"schema": "aidid-recovery-policy-v1"})["verdict"], "incomplete")

    def test_only_trusted_commands_allowed(self):
        with self.assertRaises(ValueError):
            host.run("bash", ["-c", "anything"])


class HttpTests(unittest.TestCase):
    def test_loopback_health_and_redirect_rejection(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://example.com/")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"healthy")
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            self.assertEqual(host.http_check({"url": url, "status": 200})["status"], "pass")
            self.assertEqual(host.http_check({"url": url, "status": 200, "body_sha256": "0" * 64})["status"], "fail")
            self.assertEqual(host.http_check({"url": url + "/redirect", "status": 200})["status"], "fail")
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


class CLITests(unittest.TestCase):
    def invoke(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_demo_full_lifecycle(self):
        with tempfile.TemporaryDirectory() as temp:
            code, output, error = self.invoke(["demo", "--output", str(Path(temp) / "demo")])
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(json.loads(output)["verdict"], "passed")

    def test_missing_requirements_error(self):
        code, output, error = self.invoke(["verify", "--root", "/"])
        self.assertEqual((code, output), (2, ""))
        self.assertIn("requirements", json.loads(error)["error"])

    def test_empty_policy_exit_three(self):
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "policy.json"
            policy.write_text('{"schema":"aidid-recovery-policy-v1"}')
            code, _, _ = self.invoke(["verify", "--root", "/", "--policy", str(policy)])
            self.assertEqual(code, 3)

    def test_offline_root_never_silently_checks_live_services(self):
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "policy.json"
            policy.write_text('{"schema":"aidid-recovery-policy-v1"}')
            code, _, _ = self.invoke(["verify", "--root", temp, "--policy", str(policy)])
            self.assertEqual(code, 2)

    def test_html_escapes_untrusted_evidence(self):
        output = report_html({"verdict": "failed", "value": "</pre><script>bad</script>"})
        self.assertNotIn("<script>", output)
        self.assertIn("&lt;script&gt;", output)
        self.assertIn("default-src 'none'", output)


@unittest.skipUnless(os.environ.get("AIDID_SYSTEMD_INTEGRATION") == "1", "opt-in disposable CI host only")
class SystemdIntegration(unittest.TestCase):
    def test_real_temporary_service_restart(self):
        self.assertEqual(os.geteuid(), 0)
        unit = "aidid-recovery-test-" + uuid.uuid4().hex + ".service"
        subprocess.run(["systemd-run", "--unit", unit, "--property=Type=simple", "/usr/bin/sleep", "120"], check=True)
        try:
            with tempfile.TemporaryDirectory() as temp:
                result = host.restart(unit, Path(temp) / "case", apply=True)
            self.assertEqual(result["verdict"], "passed")
            self.assertEqual(host.service_state(unit)["status"], "pass")
        finally:
            subprocess.run(["systemctl", "stop", "--", unit], check=False)
            subprocess.run(["systemctl", "reset-failed", "--", unit], check=False)


if __name__ == "__main__":
    unittest.main()

"""Command line, reports and reproducible sandbox recovery demonstration."""

import argparse
import html
import json
import os
from pathlib import Path
import platform
import sys

from . import __version__, files, host


def report_html(result):
    outcome = result.get("verdict", result.get("mode", "recorded"))
    explanations = {"passed": "The checks in the stated scope passed. This is not proof of whole-system completeness.",
                    "failed": "One or more requirements failed. Review the details before declaring recovery complete.",
                    "incomplete": "Evidence is missing or a check could not finish. The tool cannot confirm recovery.",
                    "plan": "Preview only. No recovery changes were made."}
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>AiDiD recovery verification</title><style>body{background:#eef3f7;color:#162d41;font:17px/1.6 system-ui;margin:0}main{max-width:960px;margin:40px auto;padding:24px}article{background:white;border:1px solid #d0dce6;border-radius:14px;padding:24px;margin:18px 0}h1{line-height:1.2}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 monospace}small{color:#445c70}</style></head><body><main>
<small>AiDiD / RECOVERY &amp; VERIFICATION</small><h1>Recovery status: """ + html.escape(outcome) + """</h1><article><h2>What this means</h2><p>""" + html.escape(explanations.get(outcome, "A recovery record was created. Inspect the evidence below.")) + """</p><p>Scope: """ + html.escape(result.get("scope", "the selected action only")) + """</p></article><article><h2>Evidence and action record</h2><pre>""" + html.escape(json.dumps(result, indent=2, sort_keys=True)) + """</pre></article><small>Local report. No scripts, external resources, telemetry or uploads. Keep real recovery records private.</small></main></body></html>"""


def demo(destination):
    destination = files.make_private(destination)
    root = destination / "fictional-system"
    root.mkdir(mode=0o700)
    (root / "etc").mkdir()
    (root / "etc/demo.conf").write_text("service_enabled=true\n", encoding="utf-8")
    (root / "etc/missing.conf").write_text("required=true\n", encoding="utf-8")
    names = ["etc/demo.conf", "etc/missing.conf"]
    snapshot = destination / "good-backup"
    manifest = files.snapshot(root, names, snapshot)
    (root / "etc/demo.conf").write_text("damaged\n", encoding="utf-8")
    (root / "etc/missing.conf").unlink()
    failed = files.verify_files(root, manifest)
    plan = files.restore(root, snapshot)
    case = destination / "restore-case"
    restored = files.restore(root, snapshot, case, apply=True)
    verified = files.verify_files(root, manifest)
    rollback_plan = files.rollback(root, case)
    rolled_back = files.rollback(root, case, apply=True)
    result = {"tool": "demo", "verdict": "passed" if failed["verdict"] == "failed" and
              restored["verdict"] == "passed" and verified["verdict"] == "passed" and
              rolled_back["verdict"] == "passed" and (root / "etc/demo.conf").read_text() == "damaged\n" and
              not (root / "etc/missing.conf").exists() else "failed",
              "scope": "synthetic selected-file damage, recovery, verification and rollback in a new folder only",
              "before_recovery": failed, "plan": plan, "restore": restored, "verification": verified,
              "rollback_plan": rollback_plan, "rollback": rolled_back,
              "note": "Rollback deliberately returns the fictional system to its damaged pre-recovery state. No real host service was changed."}
    files.write_json(destination / "demo-report.json", result)
    with (destination / "demo-report.html").open("x", encoding="utf-8") as stream:
        stream.write(report_html(result))
    return result


def guide():
    print("AiDiD recovery guide\n1. Try a fictional recovery example\n2. Diagnose this Linux host without repairing it\n0. Exit")
    try:
        choice = input("Choose [1]: ").strip() or "1"
        if choice == "0":
            return 0
        if choice == "1":
            path = input("New output folder [recovery-demo]: ").strip().strip('"') or "recovery-demo"
            result = demo(path)
            print(f"Demo {result['verdict']}. Open {path}/demo-report.html to read the results.")
        elif choice == "2":
            result = host.diagnose()
            print(json.dumps(result, indent=2))
        else:
            raise ValueError("choose 0, 1 or 2")
        print("For real recovery, first create a verified backup, review a plan, and read README.md. The guide never applies host repairs.")
        return exit_code(result)
    except (EOFError, KeyboardInterrupt):
        print("\nGuide closed.")
        return 0


def exit_code(result):
    return {"failed": 1, "incomplete": 3}.get(result.get("verdict"), 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Linux recovery and scoped verification; changes require --apply")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    diagnosis = commands.add_parser("diagnose", help="Read-only live host health observations")
    diagnosis.add_argument("--path", default="/", help="existing path for disk/inode capacity checks")
    diagnosis.add_argument("--package-audit", action="store_true", help="include read-only dpkg --audit")
    backup = commands.add_parser("backup", help="Save selected regular files in a new private backup directory")
    backup.add_argument("--root", required=True)
    backup.add_argument("--files", nargs="+", required=True)
    backup.add_argument("--destination", required=True)
    for name in ("restore", "rollback"):
        action = commands.add_parser(name, help="Preview or explicitly apply " + name)
        action.add_argument("--root", required=True)
        action.add_argument("--case-dir", required=name == "rollback")
        action.add_argument("--apply", action="store_true")
        if name == "restore":
            action.add_argument("--backup", required=True)
    verify = commands.add_parser("verify", help="Verify selected backup files and/or explicit live-host requirements")
    verify.add_argument("--root", required=True)
    verify.add_argument("--backup")
    verify.add_argument("--policy")
    restart = commands.add_parser("service-restart", help="Preview or apply a named noncritical systemd service restart")
    restart.add_argument("unit")
    restart.add_argument("--case-dir")
    restart.add_argument("--apply", action="store_true")
    example = commands.add_parser("demo", help="Recover fictional files in a new directory; no host service changes")
    example.add_argument("--output", default="recovery-demo")
    for subparser in commands.choices.values():
        subparser.add_argument("--format", choices=("json", "html"), default="json")
    commands.add_parser("start", help="Plain-language guided start")
    args = parser.parse_args(argv)
    try:
        if platform.system() != "Linux":
            raise ValueError("this release requires Linux; use a disposable Linux VM for practice")
        if args.command == "start":
            return guide()
        if args.command == "diagnose":
            result = host.diagnose(args.path, args.package_audit)
        elif args.command == "backup":
            manifest = files.snapshot(args.root, args.files, args.destination)
            result = {"tool": "backup", "verdict": "passed", "scope": "selected file backup created",
                      "destination": args.destination, "file_count": len(manifest["files"])}
        elif args.command == "restore":
            result = files.restore(args.root, args.backup, args.case_dir, args.apply)
        elif args.command == "rollback":
            result = files.rollback(args.root, args.case_dir, args.apply)
        elif args.command == "service-restart":
            result = host.restart(args.unit, args.case_dir, args.apply)
        elif args.command == "demo":
            result = demo(args.output)
        else:
            checks = []
            if not args.backup and not args.policy:
                raise ValueError("verification requires --backup and/or --policy; no requirements means no completeness claim")
            if args.backup:
                checks.extend(files.verify_files(args.root, files.load_backup(args.backup))["checks"])
            if args.policy:
                if Path(args.root).resolve() != Path("/"):
                    raise ValueError("policy checks operate on the live host; require --root /; offline file checks use --backup only")
                checks.extend(host.verify_policy(files.read_json(args.policy))["checks"])
            result = {"tool": "verify", "verdict": host.verdict(checks), "checks": checks,
                      "scope": "only the selected backup files and explicitly declared live-host requirements",
                      "boundary": "No claim of whole-system completeness, filesystem integrity, bootability or database consistency."}
        print(report_html(result) if args.format == "html" else json.dumps(result, indent=2, sort_keys=True))
        return exit_code(result)
    except (ValueError, OSError, TypeError, KeyError, OverflowError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

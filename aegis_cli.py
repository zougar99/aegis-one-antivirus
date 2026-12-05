"""Aegis One command-line interface.

The GUI is the primary product, but scanning belongs in scripts, CI pipelines and
scheduled tasks. Everything here calls the same backend the UI uses, so results
are identical — no second code path to drift.

Exit codes are stable so scripts can rely on them:
    0  clean
    1  threats found
    2  usage / configuration error
    3  scan error (target missing, unreadable)

Examples
--------
    python aegis_cli.py scan path/to/folder
    python aegis_cli.py scan big.iso --json -o report.json
    python aegis_cli.py hash suspicious.bin
    python aegis_cli.py intel --list
    python aegis_cli.py intel --add-sha <hash> --name "Known dropper"
    python aegis_cli.py intel --check-history
    python aegis_cli.py quota list
    python aegis_cli.py quota restore 3 --yes
    python aegis_cli.py config --get scan_archives
    python aegis_cli.py config --set scan_archives false
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

EXIT_CLEAN, EXIT_THREAT, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 3


# --------------------------------------------------------------------- output ---
def _supports_colour() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


class C:
    on = _supports_colour()
    RED = "\033[91m" if on else ""
    YEL = "\033[93m" if on else ""
    GRN = "\033[92m" if on else ""
    CYN = "\033[96m" if on else ""
    DIM = "\033[2m" if on else ""
    BOLD = "\033[1m" if on else ""
    END = "\033[0m" if on else ""


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


# ---------------------------------------------------------------------- scan ---
def cmd_scan(args: argparse.Namespace) -> int:
    from scan_orchestrator import ScanOrchestrator

    target = os.path.abspath(args.target)
    if not os.path.exists(target):
        print(f"{C.RED}error{C.END}: no such file or directory: {target}", file=sys.stderr)
        return EXIT_ERROR

    orch = ScanOrchestrator(profile=args.profile)
    if os.path.isdir(target):
        if not args.quiet:
            print(f"{C.DIM}scanning folder{C.END} {target}")
        result = orch.scan_folder(target, recursive=not args.no_recursive, max_files=args.max_files)
    else:
        if not args.quiet:
            print(f"{C.DIM}scanning file{C.END} {target}")
        single = orch.scan_file(target)
        result = {
            "target": target,
            "status": "completed" if single.get("scan_status") != "error" else "error",
            "scanned": 1,
            "threats": 1 if single.get("is_threat") else 0,
            "suspicious": 0 if single.get("is_threat") else (1 if int(single.get("risk_score") or 0) >= 35 else 0),
            "clean": 0 if single.get("is_threat") else 1,
            "errors": 1 if single.get("scan_status") == "error" else 0,
            "risk_score": single.get("risk_score", 0),
            "findings": ([{
                "file": target,
                "risk_score": single.get("risk_score"),
                "threat_name": single.get("threat_name"),
                "recommended_action": single.get("recommended_action"),
            }] if single.get("is_threat") else []),
            "duration_seconds": 0.0,
            "verdict": "THREAT" if single.get("is_threat") else "CLEAN",
        }

    if args.json:
        payload = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(payload + "\n")
            if not args.quiet:
                print(f"wrote {args.output}")
        else:
            print(payload)
    else:
        verdict = str(result.get("verdict") or "CLEAN")
        colour = C.RED if verdict == "THREAT" else (C.YEL if verdict == "SUSPICIOUS" else C.GRN)
        if not args.quiet:
            print()
            print(f"  target      {result.get('target')}")
            print(f"  status      {result.get('status')}")
            print(f"  scanned     {result.get('scanned')} file(s)")
            print(f"  clean       {result.get('clean')}")
            print(f"  suspicious  {result.get('suspicious')}")
            print(f"  threats     {result.get('threats')}")
            print(f"  errors      {result.get('errors')}")
            print(f"  duration    {float(result.get('duration_seconds') or 0):.2f}s")
            print(f"  verdict     {colour}{C.BOLD}{verdict}{C.END}")
            findings = result.get("findings") or []
            if findings:
                print()
                print(f"  {C.BOLD}findings{C.END}")
                for f in findings[:40]:
                    name = f.get("threat_name") or "heuristic"
                    print(f"    {C.RED}●{C.END} {f.get('file')}  {C.DIM}({name}, score {f.get('risk_score')}){C.END}")
                if len(findings) > 40:
                    print(f"    … and {len(findings) - 40} more")
        if args.output and not args.quiet:
            print(f"\nwrote {args.output}")

    if result.get("status") == "error":
        return EXIT_ERROR
    return EXIT_THREAT if int(result.get("threats") or 0) > 0 else EXIT_CLEAN


# ---------------------------------------------------------------------- hash ---
def cmd_hash(args: argparse.Namespace) -> int:
    import verdicts

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print(f"{C.RED}error{C.END}: not a file: {target}", file=sys.stderr)
        return EXIT_ERROR
    sha = verdicts.file_sha256(target)
    size = os.path.getsize(target)
    print(f"path    {target}")
    print(f"sha256  {sha}")
    print(f"size    {_fmt_bytes(size)} ({size} bytes)")
    current = verdicts.get(sha)
    if current:
        print(f"verdict {C.YEL}{current}{C.END}")
    return EXIT_CLEAN


# --------------------------------------------------------------------- intel ---
def cmd_intel(args: argparse.Namespace) -> int:
    import threat_intel as ti

    if args.list:
        s = ti.stats()
        data = ti.load_bundle()
        print(f"indicators  {s['total']}  (sha256 {s['counts']['sha256']}, "
              f"pattern {s['counts']['pattern']}, filename {s['counts']['filename']})")
        print(f"version     {s['version']}")
        print(f"updated     {s['updated_at'] or 'never'}")
        print(f"store       {s['path']}")
        if s["total"]:
            print()
            for it in data.get("indicators", [])[:60]:
                print(f"  {str(it.get('type')):9} {str(it.get('value'))[:64]:64} {it.get('severity')}  {it.get('name')}")
        return EXIT_CLEAN

    if args.import_bundle:
        imported, rejected, msg = ti.import_file(args.import_bundle)
        print(f"imported {imported}, rejected {rejected} ({msg})")
        return EXIT_CLEAN if imported else EXIT_USAGE

    if args.export_bundle:
        n = ti.export_bundle(args.export_bundle)
        print(f"exported {n} indicator(s) to {args.export_bundle}")
        return EXIT_CLEAN if n else EXIT_USAGE

    if args.add_sha or args.add_pattern or args.add_filename:
        items = []
        if args.add_sha:
            items.append({"type": "sha256", "value": args.add_sha, "name": args.name, "severity": args.severity})
        if args.add_pattern:
            items.append({"type": "pattern", "value": args.add_pattern, "name": args.name, "severity": args.severity})
        if args.add_filename:
            items.append({"type": "filename", "value": args.add_filename, "name": args.name, "severity": args.severity})
        imported, rejected = ti.import_indicators(items)
        print(f"imported {imported}, rejected {rejected}")
        return EXIT_CLEAN if imported else EXIT_USAGE

    if args.check_history:
        hits = ti.Matcher().match_database()
        if not hits:
            print("no stored finding matches current indicators")
            return EXIT_CLEAN
        for path, sha, level, inds in hits:
            names = ", ".join(i["name"] for i in inds[:2])
            print(f"{level:8} {path}  ({names})")
        return EXIT_THREAT

    if args.clear:
        if not args.yes:
            return _confirm_required("--clear")
        ti.clear()
        print("all indicators removed")
        return EXIT_CLEAN

    print("nothing to do — see --help", file=sys.stderr)
    return EXIT_USAGE


# --------------------------------------------------------------------- quota ---
def cmd_quota(args: argparse.Namespace) -> int:
    import database_manager as db

    if args.action == "list":
        items = db.get_quarantine_items(500, include_deleted=args.all)
        if not items:
            print("quarantine is empty")
            return EXIT_CLEAN
        for it in items:
            state = "restored" if it.get("restored_at") else ("deleted" if it.get("deleted_at") else "quarantined")
            print(f"{it['id']:4}  {state:11} {_fmt_bytes(float(it.get('size') or 0)):9} "
                  f"{str(it.get('threat_name') or '—')[:24]:24} {it.get('original_path')}")
        return EXIT_CLEAN

    if args.action in ("restore", "delete"):
        if args.id is None:
            print("error: give an item id", file=sys.stderr)
            return EXIT_USAGE
        if not args.yes:
            return _confirm_required(f"--action {args.action}")
        from quarantine_manager import get_manager

        mgr = get_manager()
        if args.action == "restore":
            res = mgr.restore_item(int(args.id), confirm=True)
        else:
            res = mgr.delete_item(int(args.id), confirm=True)
        if res.get("ok"):
            print(f"{args.action}d item {args.id}" + (f" -> {res.get('restored_to')}" if res.get("restored_to") else ""))
            return EXIT_CLEAN
        print(f"error: {res.get('error')}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_USAGE


def _confirm_required(what: str) -> int:
    print(f"refusing to run {what} without --yes (destructive action)", file=sys.stderr)
    return EXIT_USAGE


# -------------------------------------------------------------------- config ---
def cmd_config(args: argparse.Namespace) -> int:
    import config

    cfg = config.load_config()
    if args.get:
        if args.get not in cfg:
            print(f"error: unknown key {args.get}", file=sys.stderr)
            return EXIT_USAGE
        value = cfg[args.get]
        print(json.dumps(value) if isinstance(value, (dict, list)) else value)
        return EXIT_CLEAN

    if args.set:
        key, _, raw = args.set.partition("=")
        key = key.strip()
        if not key:
            print("error: --set expects key=value", file=sys.stderr)
            return EXIT_USAGE
        if key not in cfg:
            print(f"error: refusing to create unknown key '{key}'", file=sys.stderr)
            return EXIT_USAGE
        value: Any = raw.strip()
        current = cfg.get(key)
        if isinstance(current, bool):
            value = str(value).lower() in ("1", "true", "yes", "on")
        elif isinstance(current, int):
            try:
                value = int(value)
            except ValueError:
                print("error: expected an integer", file=sys.stderr)
                return EXIT_USAGE
        elif isinstance(current, list):
            try:
                value = json.loads(value)
            except Exception:
                print("error: expected a JSON list", file=sys.stderr)
                return EXIT_USAGE
        cfg[key] = value
        if not config.save_config(cfg):
            print("error: could not write config", file=sys.stderr)
            return EXIT_ERROR
        print(f"{key} = {json.dumps(value) if isinstance(value, (dict, list)) else value}")
        return EXIT_CLEAN

    if args.list or (not args.get and not args.set):
        for key in sorted(cfg):
            value = cfg[key]
            shown = json.dumps(value) if isinstance(value, (dict, list)) else value
            print(f"{key:32} {shown}")
        return EXIT_CLEAN
    return EXIT_USAGE


# ---------------------------------------------------------------------- main ---
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis One command-line interface (same backend as the GUI).",
        epilog="exit codes: 0 clean · 1 threats · 2 usage · 3 scan error",
    )
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a file or folder")
    s.add_argument("target")
    s.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    s.add_argument("-o", "--output", help="also write the result (JSON) to this path")
    s.add_argument("--profile", default="balanced", choices=["balanced", "aggressive", "permissive"])
    s.add_argument("--max-files", type=int, default=5000)
    s.add_argument("--no-recursive", action="store_true")
    s.add_argument("-q", "--quiet", action="store_true", help="only set the exit code")
    s.set_defaults(func=cmd_scan)

    h = sub.add_parser("hash", help="hash a file and show its stored verdict")
    h.add_argument("target")
    h.set_defaults(func=cmd_hash)

    i = sub.add_parser("intel", help="manage local threat-intel indicators")
    i.add_argument("--list", action="store_true")
    i.add_argument("--import", dest="import_bundle", metavar="PATH")
    i.add_argument("--export", dest="export_bundle", metavar="PATH")
    i.add_argument("--add-sha", metavar="HASH")
    i.add_argument("--add-pattern", metavar="BYTES")
    i.add_argument("--add-filename", metavar="GLOB")
    i.add_argument("--name", default=None)
    i.add_argument("--severity", default="high", choices=["critical", "high", "medium", "low"])
    i.add_argument("--check-history", action="store_true")
    i.add_argument("--clear", action="store_true")
    i.add_argument("--yes", action="store_true")
    i.set_defaults(func=cmd_intel)

    q = sub.add_parser("quarantine", aliases=["quota"], help="inspect or act on quarantined files")
    q.add_argument("action", nargs="?", default="list", choices=["list", "restore", "delete"])
    q.add_argument("id", nargs="?", type=int)
    q.add_argument("--all", action="store_true", help="include restored/deleted records")
    q.add_argument("--yes", action="store_true")
    q.set_defaults(func=cmd_quota)

    c = sub.add_parser("config", help="read or change settings")
    c.add_argument("--get", metavar="KEY")
    c.add_argument("--set", metavar="KEY=VALUE")
    c.add_argument("--list", action="store_true")
    c.set_defaults(func=cmd_config)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return EXIT_USAGE
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 — CLI must never dump a traceback
        print(f"{C.RED}error{C.END}: {exc}", file=sys.stderr)
        from aegis_log import debug_exc

        debug_exc("cli", f"command {args.command}")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

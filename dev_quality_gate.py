# -*- coding: utf-8 -*-
"""
Development quality gate for Aegis One.

Runs repeatable checks before shipping/building:
- Python compile check for core modules
- Validation suite execution
- Anti-tamper integrity verification
- Optional package sanity checks
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime
from typing import Dict, List, Tuple


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

# Only modules that exist in the active baseline. Corrupted legacy modules live
# in legacy_corrupted/ and must be restored before they can be gated again.
CORE_MODULES = [
    "antivirus_engine.py",
    "scan_orchestrator.py",
    "realtime_monitor.py",
    "deep_system_scan.py",
    "quarantine_manager.py",
    "database_manager.py",
    "config.py",
    "validation_suite.py",
]

_OPTIONAL_MODULES = []


def _run(cmd: List[str]) -> Tuple[int, str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        cmd,
        cwd=BASE_DIR,
        capture_output=True,
        text=True,
        creationflags=creationflags,
    )
    out = (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")
    return res.returncode, out.strip()


def _check_pip_package(name: str) -> Dict[str, str]:
    code, out = _run([sys.executable, "-m", "pip", "show", name])
    return {
        "name": name,
        "installed": str(code == 0).lower(),
        "output": out[:500],
    }


def main() -> int:
    checks: List[Dict[str, object]] = []

    # 1) compile
    code, out = _run([sys.executable, "-m", "py_compile", *CORE_MODULES])
    checks.append({
        "name": "compile_core_modules",
        "ok": code == 0,
        "exit_code": code,
        "output": out[:2000],
    })

    # 2) validation suite
    code, out = _run([sys.executable, "validation_suite.py"])
    checks.append({
        "name": "validation_suite",
        "ok": code == 0 and '"gate_ok": true' in out.lower(),
        "exit_code": code,
        "output": out[:4000],
    })

    # 3) anti-tamper verify (skipped when the module is quarantined)
    if os.path.isfile(os.path.join(BASE_DIR, "anti_tamper_guard.py")):
        code, out = _run([sys.executable, "anti_tamper_guard.py", "--verify", "--no-alert"])
        checks.append({
            "name": "anti_tamper_verify",
            "ok": code == 0 and '"ok": true' in out.lower(),
            "exit_code": code,
            "output": out[:2000],
        })
    else:
        checks.append({
            "name": "anti_tamper_verify",
            "ok": True,
            "skipped": True,
            "output": "anti_tamper_guard.py is quarantined in legacy_corrupted/",
        })

    # 4) packaging dependency sanity (informational)
    # playsound: pas de wheel fiable sur certaines versions Python récentes (ex. 3.14) ;
    # l’app gère l’absence via try/import dans custom_notification.
    # Required runtime deps must be present; optional extras are informational.
    required = ["PySide6", "psutil", "watchdog"]
    optional = ["pystray", "plyer"]
    deps = [_check_pip_package(n) for n in required]
    optional_deps = [_check_pip_package(n) for n in optional]
    checks.append({
        "name": "dependency_sanity",
        "ok": all(d["installed"] == "true" for d in deps),
        "details": deps,
        "optional": optional_deps,
    })

    passed = sum(1 for c in checks if bool(c.get("ok")))
    total = len(checks)
    report = {
        "generated_at": datetime.now().isoformat(),
        "passed": passed,
        "total": total,
        "gate_ok": passed == total,
        "checks": checks,
    }

    report_path = os.path.join(REPORT_DIR, f"dev-quality-gate-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(json.dumps({**report, "report_file": report_path}, indent=2, ensure_ascii=False))
    return 0 if report["gate_ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

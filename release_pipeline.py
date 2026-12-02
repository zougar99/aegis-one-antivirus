# -*- coding: utf-8 -*-
"""
One-click release pipeline for Aegis One.

Stages:
1) Development quality gate
2) Build executable
3) Anti-tamper verification
4) Launch smoke test
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime
from typing import Dict, List, Tuple


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)


def _run(cmd: List[str], timeout: int = 900) -> Tuple[int, str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        cmd,
        cwd=BASE_DIR,
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=creationflags,
    )
    out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
    return proc.returncode, out.strip()


def _stage(name: str, cmd: List[str], timeout: int = 900, success_contains: str = "") -> Dict[str, object]:
    start = time.time()
    try:
        code, output = _run(cmd, timeout=timeout)
        ok = (code == 0)
        if success_contains:
            ok = ok and (success_contains.lower() in output.lower())
        return {
            "name": name,
            "ok": ok,
            "exit_code": code,
            "elapsed_sec": round(time.time() - start, 2),
            "output": output[:6000],
        }
    except Exception as exc:
        return {
            "name": name,
            "ok": False,
            "exit_code": -1,
            "elapsed_sec": round(time.time() - start, 2),
            "output": str(exc),
        }


def main() -> int:
    stages: List[Dict[str, object]] = []

    # 1) Quality gate
    stages.append(_stage("dev_quality_gate", ["py", "-3", "dev_quality_gate.py"], timeout=240))
    if not stages[-1]["ok"]:
        return _write_report(stages, gate_ok=False)

    # 2) Build
    stages.append(_stage("build_executable", ["py", "-3", "build.py"], timeout=900, success_contains="BUILD SUCCESSFUL"))
    if not stages[-1]["ok"]:
        return _write_report(stages, gate_ok=False)

    # 3) Anti-tamper verify
    stages.append(_stage("anti_tamper_verify", ["py", "-3", "anti_tamper_guard.py", "--verify", "--no-alert"], timeout=120, success_contains='"ok": true'))
    if not stages[-1]["ok"]:
        return _write_report(stages, gate_ok=False)

    # 4) Launch smoke test (run + process check + stop)
    smoke_cmd = [
        "powershell",
        "-NoProfile",
        "-Command",
        "./run.bat; Start-Sleep -Seconds 4; "
        "$p = Get-Process 'Aegis_One' -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "if ($p) { 'RUNNING:' + $p.Id; Stop-Process -Id $p.Id -Force } else { 'NOT_RUNNING' }",
    ]
    stages.append(_stage("launch_smoke_test", smoke_cmd, timeout=180, success_contains="RUNNING:"))

    gate_ok = all(bool(s.get("ok")) for s in stages)
    return _write_report(stages, gate_ok=gate_ok)


def _write_report(stages: List[Dict[str, object]], gate_ok: bool) -> int:
    report = {
        "generated_at": datetime.now().isoformat(),
        "pipeline_ok": gate_ok,
        "passed": sum(1 for s in stages if bool(s.get("ok"))),
        "total": len(stages),
        "stages": stages,
    }
    out_file = os.path.join(REPORT_DIR, f"release-pipeline-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(json.dumps({**report, "report_file": out_file}, indent=2, ensure_ascii=False))
    return 0 if gate_ok else 2


if __name__ == "__main__":
    raise SystemExit(main())

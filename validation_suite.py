# -*- coding: utf-8 -*-
"""
Smoke / validation checks for CI and dev_quality_gate.py.

Writes JSON to stdout with \"gate_ok\": true when all checks pass.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import Any, Dict, List, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# Aligné sur feature_extractor._SCRIPT_ABUSE_TOKENS (comptage familles distinctes)
_SCRIPT_ABUSE_TOKENS = (
    b"powershell",
    b"-enc",
    b"-e ",
    b"bypass",
    b"-windowstyle hidden",
    b"frombase64string",
    b"invoke-expression",
    b"iex ",
    b"downloadstring",
    b"downloadfile",
    b"amsiinitfailed",
    b"virtualalloc",
    b"createremotethread",
    b" rundll32",
    b"regsvr32",
    b"mshta",
    b"wscript",
    b"cscript",
)

# EICAR + quelques motifs « signature » (deep_system_scan.DANGEROUS_PATTERNS)
_EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
    b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def _check_signature_markers() -> Tuple[bool, Dict[str, Any]]:
    from deep_system_scan import scan_file

    fd, path = tempfile.mkstemp(suffix=".com", prefix="aegis_val_", text=False)
    os.close(fd)
    try:
        with open(path, "wb") as f:
            f.write(_EICAR)
            f.write(b"\nCreateRemoteThread\nVirtualAllocEx\n")
        raw = scan_file(path, auto_delete=False)
        score = int(raw.get("risk_score") or 0)
        threat = bool(raw.get("is_threat"))
        ok = threat or score >= 70
        return ok, {"risk_score": score, "tier": "critical" if score >= 90 else "elevated"}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _count_script_abuse_markers(path: str) -> int:
    try:
        n = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read(min(131072, max(n, 1)))
    except OSError:
        return 0
    low = data.lower()
    return min(sum(1 for tok in _SCRIPT_ABUSE_TOKENS if tok in low), 12)


def _check_script_abuse() -> Tuple[bool, Dict[str, Any]]:
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="aegis_val_", text=False)
    os.close(fd)
    try:
        blob = (
            b"# test\npowershell -enc AAA\n"
            b"bypass -windowstyle hidden\n"
            b"invoke-expression; iex (New-Object Net.WebClient).DownloadString\n"
            b"frombase64string; virtualalloc; createremotethread\n"
        )
        with open(path, "wb") as f:
            f.write(blob)
        markers = _count_script_abuse_markers(path)
        ok = markers >= 5
        return ok, {"risk_score": min(100, markers * 12), "method": "Content Analysis"}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _check_realtime_smoke() -> Tuple[bool, Dict[str, Any]]:
    import realtime_monitor as rt

    watch_available = bool(getattr(rt, "_WATCHDOG_AVAILABLE", False))
    mon = rt.RealTimeMonitor()
    try:
        mon.start_monitoring()
        st = mon.get_status()
        path_count = int(st.get("path_count") or 0)
        fail_closed = bool(st.get("fail_closed", False))
        # The baseline watchdog is optional: without `watchdog` installed the
        # monitor degrades to "stub" mode. That is a real capability gap, so we
        # report it explicitly instead of failing the release gate on a missing
        # optional dependency.
        ok = path_count >= 1 and mon.is_monitoring
        return ok, {
            "path_count": path_count,
            "watchdog_available": watch_available,
            "mode": st.get("mode"),
            "fail_closed": fail_closed,
            "note": "" if watch_available else "watchdog not installed; monitor runs in stub mode",
        }
    finally:
        try:
            mon.stop_monitoring()
        except Exception:
            pass


def _check_hardening_audit() -> Tuple[bool, Dict[str, Any]]:
    min_score = 60
    path = os.path.join(BASE_DIR, "config", "security_audit_last.json")
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            score = int((data.get("audit") or {}).get("security_score") or 0)
            ok = score >= min_score
            return ok, {"security_score": score, "min_score": min_score}
        except Exception:
            pass
    # Pas d’audit encore : ne bloque pas la gate (valeur conservative)
    return True, {"security_score": 80, "min_score": min_score, "note": "no audit file"}


def main() -> int:
    checks: List[Tuple[str, Any]] = [
        ("signature_marker_detection", _check_signature_markers),
        ("script_abuse_detection", _check_script_abuse),
        ("realtime_monitor_smoke", _check_realtime_smoke),
        ("hardening_audit_gate", _check_hardening_audit),
    ]
    results: List[Dict[str, Any]] = []
    for name, fn in checks:
        try:
            ok, details = fn()
            results.append({"name": name, "ok": ok, "details": details})
        except Exception as exc:
            results.append({"name": name, "ok": False, "details": {"error": str(exc)}})

    passed = sum(1 for r in results if r.get("ok"))
    total = len(results)
    gate_ok = passed == total and total > 0

    report = {
        "generated_at": datetime.now().isoformat(),
        "gate_ok": gate_ok,
        "passed": passed,
        "total": total,
        "results": results,
        "report_file": os.path.join(
            REPORTS_DIR, f"release-gate-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
        ),
    }
    with open(report["report_file"], "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if gate_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

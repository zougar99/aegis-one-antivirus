"""Run each test module in isolation and print a verdict table.

Used by CI (and by hand) to answer one question fast: *which module failed on
this platform, and with what error*. Running the modules one at a time also
distinguishes "a test is broken" from "a test poisons global state for the
next one", which a single combined run hides.

Exit code is 0 only when every module passes, so it can gate a release.

Usage:
    python scripts/diagnose_tests.py            # all modules
    python scripts/diagnose_tests.py smoke cli  # a subset
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Kept explicit (not glob) so a deleted module is a loud failure, not a silent skip.
MODULES = [
    "smoke", "cli", "config_service", "core_models", "persistence",
    "quarantine_hardening", "scan_contract", "scheduler", "threat_intel",
    "ui_smoke", "verdicts", "vulnerabilities", "integrity", "syntax",
    "performance", "build_config",
]

INTERESTING = re.compile(r"^(FAIL|ERROR):|AssertionError|^\w*Error:|Traceback", re.M)


def main(argv: list[str]) -> int:
    wanted = argv[1:] or MODULES
    env = dict(os.environ)
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    env.setdefault("PYTHONIOENCODING", "utf-8")

    failures: list[tuple[str, str]] = []
    for name in wanted:
        module = f"tests.test_{name}"
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", module, "-v"],
            cwd=ROOT, env=env, capture_output=True, text=True, errors="replace",
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        ok = proc.returncode == 0
        tail = output.strip().splitlines()[-1] if output.strip() else "(no output)"
        print(f"{'PASS' if ok else 'FAIL'}  {name:22} {tail}")
        if not ok:
            lines = [ln for ln in output.splitlines() if INTERESTING.search(ln)]
            failures.append((name, "\n".join(lines[:40]) or output[-2000:]))
    print()
    if failures:
        print(f"{len(failures)} module(s) failed:\n")
        for name, detail in failures:
            print(f"--- {name} ---")
            print(detail)
            print()
        return 1
    print(f"all {len(wanted)} modules passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

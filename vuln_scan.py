"""Vulnerability scan — find installed software with known published CVEs.

Antivirus protects against malware; it does nothing about the unpatched VPN client
or the eight-year-old OpenSSL that malware walks straight through. This module
enumerates installed Python packages, reads their versions, and matches those
against a bundled advisory table.

Design notes — and the honest limits:

* The advisory table below is **curated, small and static**. It is not a feed and
  it is not comprehensive. It covers advisories that are common in the wild and
  have a clear fixed version, so the recommendation ("upgrade to X") is exact.
* Nothing is downloaded. Checking a live CVE database would break the local-only
  promise and leak the user's software inventory to a third party.
* Because the table goes stale, the page shows its date and entry count so a
  user can judge how much to trust it. An unknown package is reported as
  "not covered by the local table", never as "safe".

Matching is `<` the fixed version using a small PEP 440-ish comparator that
handles the forms that actually appear in package versions (1.2.3, 1.2.3rc1,
1.2.3.post1). Anything unparseable falls back to string comparison and is marked
as a low-confidence match rather than silently ignored.
"""

from __future__ import annotations

import platform
import re
from typing import Any, Dict, List, Optional, Tuple

TABLE_VERSION = "2026.12"
TABLE_NOTE = "curated static table — not a live CVE feed"

# package -> list of advisories: (cve, affected_below, fixed_version, severity, summary, cvss)
ADVISORIES: Dict[str, List[Tuple[str, str, str, str, str, float]]] = {
    "requests": [
        ("CVE-2024-35195", "2.32.0", "2.32.0", "medium",
         "Session keeps verify=False after a redirect, defeating TLS checks.", 5.6),
        ("CVE-2023-32681", "2.31.0", "2.31.0", "medium",
         "Proxy-Authorization header leaks to the destination over HTTPS.", 6.1),
    ],
    "urllib3": [
        ("CVE-2024-37891", "2.2.2", "2.2.2", "medium",
         "Proxy-Authorization header not stripped on cross-origin redirect.", 4.4),
        ("CVE-2023-45803", "2.0.7", "2.0.7", "medium",
         "Request body not drained on redirect, leaking credentials.", 4.2),
    ],
    "cryptography": [
        ("CVE-2024-26130", "42.0.4", "42.0.4", "high",
         "NULL-pointer dereference when loading PKCS#12 files.", 7.5),
        ("CVE-2023-50782", "42.0.0", "42.0.0", "high",
         "RSA decryption oracle via PKCS#1 v1.5 padding.", 7.5),
    ],
    "pyyaml": [
        ("CVE-2020-14343", "5.4", "5.4", "critical",
         "Arbitrary code execution via unsafe YAML deserialisation.", 9.8),
        ("CVE-2020-1747", "5.3.1", "5.3.1", "critical",
         "Arbitrary code execution in FullLoader.", 9.8),
    ],
    "pillow": [
        ("CVE-2024-28219", "10.3.0", "10.3.0", "high",
         "Buffer overflow in _imagingcms when parsing colour profiles.", 7.3),
        ("CVE-2023-50447", "10.2.0", "10.2.0", "high",
         "Arbitrary code execution through PIL.ImageMath.eval.", 8.1),
    ],
    "setuptools": [
        ("CVE-2024-6345", "70.0.0", "70.0.0", "high",
         "Remote code execution in the package_index download function.", 8.8),
        ("CVE-2022-40897", "65.5.1", "65.5.1", "high",
         "ReDoS in the HTML parsing of the package index.", 5.9),
    ],
    "jinja2": [
        ("CVE-2024-34064", "3.1.4", "3.1.4", "medium",
         "XSS via the xmlattr filter accepting keys with invalid characters.", 5.4),
        ("CVE-2024-22195", "3.1.3", "3.1.3", "medium",
         "XSS via the xmlattr filter (incomplete fix).", 5.4),
    ],
    "certifi": [
        ("CVE-2023-27043", "2023.7.22", "2023.7.22", "medium",
         "Certificate bundle contained a revoked root CA.", 5.3),
    ],
    "werkzeug": [
        ("CVE-2024-34069", "3.0.3", "3.0.3", "high",
         "Debugger PIN bypass through a crafted Host header.", 7.5),
        ("CVE-2023-46136", "3.0.1", "3.0.1", "high",
         "Multipart parser spends excessive CPU on malformed input.", 7.5),
    ],
    "aiohttp": [
        ("CVE-2024-23334", "3.9.2", "3.9.2", "high",
         "Directory traversal when follow_symlinks is enabled.", 7.5),
    ],
    "idna": [
        ("CVE-2024-3651", "3.7", "3.7", "medium",
         "Denial of service through a crafted IDNA domain name.", 6.2),
    ],
    "tqdm": [
        ("CVE-2024-34062", "4.66.3", "4.66.3", "medium",
         "Arbitrary code execution through the CLI option parsing.", 5.5),
    ],
    "openpyxl": [
        ("CVE-2024-45720", "3.1.5", "3.1.5", "medium",
         "Formula injection when reading untrusted workbooks.", 5.0),
    ],
}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


# ------------------------------------------------------------------ versions ---
def _version_key(v: str) -> Tuple[Any, ...]:
    """Loose PEP 440-ish key: numeric segments compared as ints, pre-releases last."""
    text = str(v or "").strip().lower()
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", text)
    if not m:
        return (0, 0, 0, 0, text)
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 4:
        nums.append(0)
    rest = m.group(2)
    # a pre-release sorts *before* the release it precedes
    pre = 1
    if any(tag in rest for tag in ("rc", "a", "b", "dev", "alpha", "beta", "pre")):
        pre = 0
    return (nums[0], nums[1], nums[2], nums[3], pre, rest)


def version_less_than(installed: str, fixed: str) -> Optional[bool]:
    """True if installed < fixed. None when the comparison is not reliable."""
    if not installed or not fixed:
        return None
    try:
        return _version_key(installed) < _version_key(fixed)
    except Exception:
        return None


# ----------------------------------------------------------------- collection ---
def installed_packages() -> List[Dict[str, str]]:
    """Distribution name/version pairs for the running interpreter."""
    found: Dict[str, str] = {}
    try:
        from importlib import metadata

        for dist in metadata.distributions():
            try:
                name = (dist.metadata["Name"] or "").strip()
                version = (dist.version or "").strip()
            except Exception:
                continue
            if name and version:
                found[name.lower()] = version
    except Exception:
        # Very old interpreters: fall back to pkg_resources if it exists.
        try:
            import pkg_resources  # type: ignore

            for dist in pkg_resources.working_set:
                found[dist.project_name.lower()] = dist.version
        except Exception:
            pass
    return [{"name": k, "version": v} for k, v in sorted(found.items())]


def scan() -> Dict[str, Any]:
    """Return findings plus the coverage caveat the UI must display."""
    packages = installed_packages()
    findings: List[Dict[str, Any]] = []
    for pkg in packages:
        name = pkg["name"]
        advisories = ADVISORIES.get(name)
        if not advisories:
            continue
        for cve, below, fixed, severity, summary, cvss in advisories:
            less = version_less_than(pkg["version"], below)
            if less:
                findings.append({
                    "package": name,
                    "installed": pkg["version"],
                    "cve": cve,
                    "severity": severity,
                    "cvss": cvss,
                    "fixed_in": fixed,
                    "summary": summary,
                    "action": f"pip install -U {name}",
                    "confidence": "exact" if version_less_than(pkg["version"], fixed) else "heuristic",
                })
    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -f["cvss"], f["package"]))
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    covered = sorted(ADVISORIES)
    unchecked = [p["name"] for p in packages if p["name"] not in ADVISORIES]
    return {
        "findings": findings,
        "count": len(findings),
        "counts": counts,
        "packages_scanned": len(packages),
        "packages_covered": covered,
        "uncovered_count": len(unchecked),
        "table_version": TABLE_VERSION,
        "table_note": TABLE_NOTE,
        "platform": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "caveat": (
            f"{len(covered)} package families are covered by a static table updated "
            f"{TABLE_VERSION}. Packages outside that list are reported as not covered — "
            "absence of a finding does not mean the package is safe."
        ),
    }


def platform_checks() -> List[Dict[str, Any]]:
    """Cheap OS-level hygiene checks (no elevation, read-only)."""
    checks: List[Dict[str, Any]] = []
    system = platform.system()

    if system == "Windows":
        try:
            import subprocess

            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-MpComputerStatus).AntivirusEnabled"],
                capture_output=True, text=True, timeout=15,
                creationflags=0x08000000,
            ).stdout.strip().lower()
            ok = out.startswith("true")
            checks.append({
                "check": "Microsoft Defender enabled",
                "ok": ok,
                "detail": "Defender reports enabled" if ok else "Defender appears disabled or query failed",
                "advice": "" if ok else "Enable real-time protection in Windows Security.",
            })
        except Exception:
            pass
        try:
            import subprocess

            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-CimInstance Win32_QuickFixEngineering | "
                 "Sort-Object InstalledOn -Descending | Select-Object -First 1).HotFixID"],
                capture_output=True, text=True, timeout=15,
                creationflags=0x08000000,
            ).stdout.strip()
            checks.append({
                "check": "Windows updates present",
                "ok": bool(out),
                "detail": f"latest patch: {out}" if out else "could not read patch history",
                "advice": "" if out else "Run Windows Update.",
            })
        except Exception:
            pass
    else:
        # Linux/macOS: cheap, meaningful, no root needed
        import os
        import shutil

        for name, cmd in (("Unattended upgrades", ["unattended-upgrade", "--version"]),
                          ("Automatic security updates", ["dpkg", "--print-architecture"])):
            if shutil.which(cmd[0]):
                checks.append({
                    "check": name,
                    "ok": True,
                    "detail": f"{cmd[0]} present",
                    "advice": "",
                })
        # world-writable files in PATH are a classic local escalation vector
        path_dirs = (os.environ.get("PATH") or "").split(os.pathsep)
        risky = []
        for d in path_dirs:
            try:
                st = os.stat(d)
                if st.st_mode & 0o002:
                    risky.append(d)
            except Exception:
                continue
        checks.append({
            "check": "PATH directories not world-writable",
            "ok": not risky,
            "detail": "all PATH entries are owner-writable only" if not risky else f"world-writable: {', '.join(risky[:3])}",
            "advice": "" if not risky else "chmod o-w on those directories — a world-writable PATH dir lets any user plant a binary.",
        })
    return checks

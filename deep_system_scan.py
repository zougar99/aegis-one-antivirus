# -*- coding: utf-8 -*-
"""
Deep system scan - lightweight rebuilt module (original file was corrupted).
Provides scan_file() and DeepSystemScanner used by the dashboard and engine.
"""

from __future__ import annotations

import os
import hashlib
import time
from typing import Any, Callable, Dict, List, Optional

from aegis_log import debug_exc

# Indicators used by cyber_defense_audit.py
SUSPICIOUS_PORTS = {
    4444: "Metasploit", 5555: "Backdoor", 6666: "Backdoor",
    31337: "BackOrifice", 12345: "NetBus", 54321: "Backdoor",
    1337: "Backdoor", 9999: "Backdoor", 8888: "Backdoor",
    3333: "Miner", 14444: "Miner", 14433: "Miner", 45700: "Miner",
    2222: "Backdoor",
}
EXFIL_INDICATORS = {"tor_ports": [9050, 9150]}

# Simple signature markers
DANGEROUS_PATTERNS = [
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    b"CreateRemoteThread", b"VirtualAllocEx", b"WriteProcessMemory",
    b"powershell -enc", b"powershell -e ", b"Invoke-Expression",
    b"DownloadString", b"DownloadFile", b"FromBase64String",
    b"mimikatz", b"nc.exe -e", b"cmd.exe /c whoami",
]

SUSPICIOUS_EXTS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jse", ".wsf", ".wsh", ".msi", ".com", ".pif", ".hta", ".jar",
}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_bytes(data: bytes, name: str = "member") -> Dict[str, Any]:
    """Scan in-memory content (archive members) without touching the filesystem.

    Returns the same normalized shape as scan_file(), with `file` set to the
    member name and `file_size` to the real size.
    """
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ext = os.path.splitext(name)[1].lower()
    score = 0
    reasons: List[str] = []
    evidence: List[Dict[str, Any]] = []

    if ext in SUSPICIOUS_EXTS:
        score += 5
        reasons.append(f"Extension sensible: {ext}")
        evidence.append({"engine": "heuristic", "signal": "suspicious_extension", "score": 5, "detail": ext})

    chunk = data[: 2 * 1024 * 1024]
    lower = chunk.lower()
    for pat in DANGEROUS_PATTERNS:
        if pat.lower() in lower:
            ptxt = pat[:40].decode("utf-8", errors="ignore")
            score += 25
            reasons.append(f"Pattern: {ptxt}")
            evidence.append({"engine": "heuristic", "signal": "pattern_match", "score": 25, "detail": ptxt})

    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in chunk:
        score = 100
        reasons.append("EICAR test file")
        evidence.append({"engine": "signature", "signal": "eicar", "score": 100, "detail": "EICAR test string"})

    if chunk[:2] == b"MZ" and len(chunk) > 0:
        sample = chunk[:4096]
        high = sum(1 for b in sample if b > 127)
        if high / len(sample) > 0.85:
            score += 15
            reasons.append("High entropy / possibly packed")
            evidence.append({"engine": "heuristic", "signal": "high_entropy", "score": 15, "detail": "ratio>0.85"})

    score = max(0, min(100, score))
    sev = ("critical" if score >= 90 else "high" if score >= 70
           else "medium" if score >= 45 else "low" if score >= 20 else "clean")
    return {
        "file": name, "file_path": name,
        "sha256": hashlib.sha256(chunk).hexdigest(), "file_size": len(data),
        "detection_status": "threat" if score >= 60 else ("suspicious" if score >= 20 else "clean"),
        "is_threat": score >= 60, "risk_score": score,
        "severity": sev, "threat_level": sev,
        "detection_method": "archive_heuristic", "method": "archive_heuristic",
        "evidence": evidence, "reasons": reasons, "threats": reasons,
        "recommended_action": "quarantine" if score >= 70 else ("review" if score >= 45 else "allow"),
        "timestamp": ts,
        "threat_name": reasons[0] if reasons else "Heuristic.Member",
        "engine_health": [{"name": "signature_heuristic", "available": True, "status": "active"}],
        "message": "Menace détectée" if score >= 60 else "Aucune menace détectée",
    }


def scan_file(file_path: str, auto_delete: bool = False) -> Dict[str, Any]:
    """Scan a single file and return a normalized result dict."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    result: Dict[str, Any] = {
        "file": file_path,
        "file_path": file_path,
        "sha256": "",
        "file_size": 0,
        "detection_status": "clean",
        "is_threat": False,
        "risk_score": 0,
        "severity": "clean",
        "threat_level": "clean",
        "detection_method": "heuristic",
        "method": "heuristic",
        "evidence": [],
        "reasons": [],
        "threats": [],
        "recommended_action": "allow",
        "timestamp": ts,
        "engine_health": [{"name": "signature_heuristic", "available": True, "status": "active"}],
        "message": "Aucune menace détectée",
    }
    if not file_path or not os.path.isfile(file_path):
        result["message"] = "Fichier introuvable"
        result["detection_status"] = "missing"
        result["scan_status"] = "missing"
        return result

    try:
        size = os.path.getsize(file_path)
    except OSError:
        size = 0
    result["file_size"] = size
    try:
        result["sha256"] = _sha256(file_path)
    except Exception:
        result["sha256"] = ""

    # ---- user verdicts (allowlist / denylist) win over heuristics ----
    try:
        import config as _cfg

        verdicts = _cfg.load_config().get("file_verdicts") or {}
    except Exception:
        verdicts = {}
    verdict = verdicts.get(result.get("sha256") or "")
    if verdict == "trusted":
        result.update({
            "detection_status": "clean", "is_threat": False, "risk_score": 0,
            "severity": "clean", "threat_level": "clean", "recommended_action": "allow",
            "detection_method": "allowlist", "method": "allowlist",
            "message": "Trusted by user (SHA-256 allowlist)",
            "user_verdict": "trusted",
        })
        return result
    if verdict == "blocked":
        result.update({
            "detection_status": "threat", "is_threat": True, "risk_score": 100,
            "severity": "critical", "threat_level": "critical", "recommended_action": "quarantine",
            "detection_method": "denylist", "method": "denylist",
            "reasons": ["Blocked by user (SHA-256 denylist)"],
            "threats": ["Blocked by user (SHA-256 denylist)"],
            "threat_name": "User.Blocked",
            "message": "Blocked by user (SHA-256 denylist)",
            "user_verdict": "blocked",
        })
        return result

    # ---- local threat-intel indicators ----
    try:
        import threat_intel

        _matcher = threat_intel.Matcher()
        if len(_matcher):
            intel = _matcher.match_file(file_path)
            if intel["hit"]:
                names = ", ".join(i["name"] for i in intel["indicators"][:3])
                result.update({
                    "detection_status": "threat",
                    "is_threat": True,
                    "risk_score": max(int(result.get("risk_score") or 0), intel["score"]),
                    "severity": intel["indicators"][0]["severity"],
                    "threat_level": intel["indicators"][0]["severity"],
                    "recommended_action": "quarantine",
                    "detection_method": "threat_intel",
                    "method": "threat_intel",
                    "reasons": [f"Threat intel: {i['name']}" for i in intel["indicators"]],
                    "threats": [f"Threat intel: {i['name']}" for i in intel["indicators"]],
                    "threat_name": f"Intel.{intel['indicators'][0]['name']}",
                    "message": f"Matched {len(intel['indicators'])} local indicator(s): {names}",
                    "intel_indicators": [i["name"] for i in intel["indicators"]],
                })
                return result
    except Exception:
        debug_exc("deep_scan", "threat intel match")

    ext = os.path.splitext(file_path)[1].lower()
    score = 0
    reasons: List[str] = []
    evidence: List[Dict[str, Any]] = []

    if ext in SUSPICIOUS_EXTS:
        score += 5
        reasons.append(f"Extension sensible: {ext}")
        evidence.append({"engine": "heuristic", "signal": "suspicious_extension", "score": 5, "detail": ext})

    try:
        with open(file_path, "rb") as f:
            data = f.read(2 * 1024 * 1024)
    except Exception:
        data = b""

    lower = data.lower()
    for pat in DANGEROUS_PATTERNS:
        if pat.lower() in lower:
            ptxt = pat[:40].decode("utf-8", errors="ignore")
            score += 25
            reasons.append(f"Pattern: {ptxt}")
            evidence.append({"engine": "heuristic", "signal": "pattern_match", "score": 25, "detail": ptxt})

    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        score = max(score, 100)
        if "EICAR test file" not in reasons:
            reasons.append("EICAR test file")
            evidence.append({"engine": "signature", "signal": "eicar", "score": 100, "detail": "EICAR test string"})

    if data[:2] == b"MZ" and size > 0:
        sample = data[:4096]
        if sample:
            high = sum(1 for b in sample if b > 127)
            ratio = high / len(sample)
            if ratio > 0.85:
                score += 15
                reasons.append("High entropy / possibly packed")
                evidence.append({"engine": "heuristic", "signal": "high_entropy", "score": 15, "detail": f"ratio={ratio:.2f}"})

    score = max(0, min(100, score))
    if score >= 90:
        sev = "critical"; action = "quarantine"
    elif score >= 70:
        sev = "high"; action = "quarantine"
    elif score >= 45:
        sev = "medium"; action = "review"
    elif score >= 20:
        sev = "low"; action = "allow"
    else:
        sev = "clean"; action = "allow"

    is_threat = score >= 60
    result.update({
        "risk_score": score,
        "threats": reasons,
        "reasons": reasons,
        "evidence": evidence,
        "is_threat": is_threat,
        "detection_status": "threat" if is_threat else ("suspicious" if score >= 20 else "clean"),
        "severity": sev,
        "threat_level": sev,
        "recommended_action": action,
    })

    # ---- archive contents (a zip is not "clean" just because its bytes are) ----
    try:
        import config as _cfg_mod

        inspect_archives = bool(_cfg_mod.load_config().get("scan_archives", True))
    except Exception:
        inspect_archives = True
    if inspect_archives:
        try:
            from archive_inspector import inspect_archive, is_archive, summarize

            if is_archive(file_path):
                info = inspect_archive(file_path, scan_bytes)
                result["archive"] = {
                    "members": info.get("members", 0),
                    "bytes": info.get("bytes", 0),
                    "suspicious": [m.get("name") for m in info.get("suspicious_members", [])],
                    "nested": len(info.get("nested_archives") or []),
                    "bomb_suspected": bool(info.get("bomb_suspected")),
                    "note": info.get("note") or summarize(info),
                }
                if info.get("suspicious_members"):
                    worst = max(m.get("risk_score", 0) for m in info["suspicious_members"])
                    score = max(score, int(worst))
                    for m in info["suspicious_members"][:6]:
                        reasons.append(f"Archive member: {m['name']} (score {m['risk_score']})")
                        evidence.append({
                            "engine": "archive", "signal": "member_threat",
                            "score": int(m.get("risk_score", 0)), "detail": m.get("name"),
                        })
                    reasons.insert(0, f"Threat inside archive: {info['suspicious_members'][0]['name']}")
                    result["threat_name"] = f"Archive.{info['suspicious_members'][0].get('threat_name', 'Threat')}"
                if info.get("bomb_suspected"):
                    score = max(score, 72)
                    reasons.append("Possible archive bomb (extreme compression ratio)")
                score = max(0, min(100, score))
                is_threat = score >= 60
                sev = ("critical" if score >= 90 else "high" if score >= 70
                       else "medium" if score >= 45 else "low" if score >= 20 else "clean")
                result.update({
                    "risk_score": score, "threats": reasons, "reasons": reasons,
                    "evidence": evidence, "is_threat": is_threat,
                    "detection_status": "threat" if is_threat else ("suspicious" if score >= 20 else "clean"),
                    "severity": sev, "threat_level": sev,
                    "recommended_action": "quarantine" if score >= 70 else ("review" if score >= 45 else "allow"),
                })
        except Exception:
            debug_exc("deep_scan", "inspect archive")

    if is_threat:
        result["message"] = f"Menace détectée (score {score})"
        if auto_delete:
            try:
                os.remove(file_path)
                result["message"] += " — supprimé"
                result["deleted"] = True
            except Exception as e:
                result["delete_error"] = str(e)
    else:
        result["message"] = "Aucune menace détectée"
    return result


class DeepSystemScanner:
    """Scanner used by the main dashboard."""

    def __init__(
        self,
        callback: Optional[Callable[[str, str], None]] = None,
        auto_delete: bool = False,
        use_ai_fusion: bool = False,
    ):
        self.callback = callback
        self.auto_delete = auto_delete
        self.use_ai_fusion = use_ai_fusion
        self.running = False
        self.stats = {"scanned": 0, "threats": 0, "clean": 0, "errors": 0}
        self.threats: List[Dict[str, Any]] = []
        self._start_ts: float = 0.0

    def log(self, msg: str, level: str = "info") -> None:
        if self.callback:
            try:
                self.callback(level, msg)
            except Exception:
                pass

    def _scan_file(self, path: str) -> None:
        self.stats["scanned"] += 1
        try:
            res = scan_file(path, auto_delete=self.auto_delete)
            if res.get("is_threat"):
                self.stats["threats"] += 1
                self.threats.append(res)
                self.log(f"[MENACE] {path} — score {res.get('risk_score')}", "warn")
            else:
                self.stats["clean"] += 1
        except Exception as e:
            self.stats["errors"] += 1
            self.log(f"[ERREUR] {path}: {e}", "error")

    def _scan_directory(self, root: str, max_depth: int = 6) -> None:
        if not root or not os.path.isdir(root):
            self.log(f"Dossier introuvable: {root}", "error")
            return
        root = os.path.abspath(root)
        base_depth = root.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            if not self.running:
                break
            depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
            if depth > max_depth:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d.lower() not in {
                "$recycle.bin", "system volume information", "windows", "program files",
                "program files (x86)", "programdata", "appdata",
            }]
            for fn in filenames:
                if not self.running:
                    break
                ext = os.path.splitext(fn)[1].lower()
                if ext not in SUSPICIOUS_EXTS and ext not in {".txt", ".doc", ".docx", ".pdf", ".zip", ".rar"}:
                    continue
                self._scan_file(os.path.join(dirpath, fn))
                if self.stats["scanned"] % 50 == 0:
                    self.log(f"… {self.stats['scanned']} fichiers analysés", "info")

    def start_quick_scan(self) -> None:
        self.running = True
        self._start_ts = time.time()
        self.stats = {"scanned": 0, "threats": 0, "clean": 0, "errors": 0}
        self.threats = []
        scan_id = None
        try:
            import database_manager as db
            scan_id = db.create_scan("quick", "quick_targets", "balanced")
        except Exception:
            pass
        targets = []
        home = os.path.expanduser("~")
        for p in [
            os.path.join(home, "Downloads"),
            os.path.join(home, "Desktop"),
            os.path.join(home, "Documents"),
            os.environ.get("TEMP", ""),
        ]:
            if p and os.path.isdir(p):
                targets.append(p)
        self.log(f"Scan rapide: {len(targets)} emplacements")
        for t in targets:
            if not self.running:
                break
            self.log(f"Analyse: {t}")
            self._scan_directory(t, max_depth=5)
        self.running = False
        self._print_summary()
        try:
            import database_manager as db
            if scan_id:
                db.finish_scan(scan_id, "completed", self.stats["scanned"], self.stats["threats"], self.stats["errors"])
                for th in self.threats[-200:]:
                    db.add_finding(scan_id, th)
        except Exception:
            pass

    def start_full_scan(self) -> None:
        self.running = True
        self._start_ts = time.time()
        self.stats = {"scanned": 0, "threats": 0, "clean": 0, "errors": 0}
        self.threats = []
        scan_id = None
        try:
            import database_manager as db
            home = os.path.expanduser("~")
            scan_id = db.create_scan("full", home, "balanced")
        except Exception:
            home = os.path.expanduser("~")
        self.log(f"Scan complet (profil utilisateur): {home}")
        self._scan_directory(home, max_depth=10)
        self.running = False
        self._print_summary()
        try:
            import database_manager as db
            if scan_id:
                db.finish_scan(scan_id, "completed", self.stats["scanned"], self.stats["threats"], self.stats["errors"])
                for th in self.threats[-500:]:
                    db.add_finding(scan_id, th)
        except Exception:
            pass

    def stop(self) -> None:
        self.running = False

    def _print_summary(self) -> None:
        elapsed = time.time() - self._start_ts if self._start_ts else 0
        self.log(
            f"Terminé en {elapsed:.1f}s — {self.stats['scanned']} fichiers, "
            f"{self.stats['threats']} menaces, {self.stats['errors']} erreurs"
        )

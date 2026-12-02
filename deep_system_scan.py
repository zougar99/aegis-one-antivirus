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


def scan_file(file_path: str, auto_delete: bool = False) -> Dict[str, Any]:
    """Scan a single file and return a normalized result dict."""
    result: Dict[str, Any] = {
        "file": file_path,
        "is_threat": False,
        "risk_score": 0,
        "threat_level": "clean",
        "message": "Aucune menace détectée",
        "threats": [],
        "method": "heuristic",
    }
    if not file_path or not os.path.isfile(file_path):
        result["message"] = "Fichier introuvable"
        return result

    try:
        size = os.path.getsize(file_path)
    except OSError:
        size = 0

    ext = os.path.splitext(file_path)[1].lower()
    score = 0
    threats: List[str] = []

    # Extension heuristic
    if ext in SUSPICIOUS_EXTS:
        score += 5

    # Content scan (read up to 2MB)
    try:
        with open(file_path, "rb") as f:
            data = f.read(2 * 1024 * 1024)
    except Exception:
        data = b""

    lower = data.lower()
    for pat in DANGEROUS_PATTERNS:
        if pat.lower() in lower:
            score += 25
            threats.append(f"Pattern: {pat[:40].decode('utf-8', errors='ignore')}")

    # EICAR exact
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        score = max(score, 100)
        if "EICAR test file" not in threats:
            threats.append("EICAR test file")

    # Packed/entropy hint for PE
    if data[:2] == b"MZ" and size > 0:
        sample = data[:4096]
        if sample:
            high = sum(1 for b in sample if b > 127)
            ratio = high / len(sample)
            if ratio > 0.85:
                score += 15
                threats.append("High entropy / possibly packed")

    score = max(0, min(100, score))
    result["risk_score"] = score
    result["threats"] = threats
    result["is_threat"] = score >= 60
    if score >= 90:
        result["threat_level"] = "critical"
    elif score >= 70:
        result["threat_level"] = "high"
    elif score >= 45:
        result["threat_level"] = "medium"
    elif score >= 20:
        result["threat_level"] = "low"
    else:
        result["threat_level"] = "clean"

    if result["is_threat"]:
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

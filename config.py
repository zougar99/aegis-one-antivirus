# -*- coding: utf-8 -*-
"""
Aegis One Antivirus Configuration

Project: Antivirus-AI-Scanner
Description: Windows antivirus/anti-malware suite combining signature-based
detection with AI/ML-enhanced threat detection.

Configuration options:
- use_ai_detection: Enable AI-powered threat detection (default: True)
- ai_security_pack_licensed: Whether the AI security pack is licensed
- sandboxie_launch_tools: Path to Sandboxie launch tools
- sandboxie_box: Sandboxie box path
- sandboxie_start_exe: Sandboxie start executable
- quarantine_dir: Directory for quarantined files
- scan_extensions: File extensions to scan
- max_file_size_mb: Maximum file size for AI analysis (50MB)
"""

# Scan settings
use_ai_detection = True
ai_security_pack_licensed = True
quarantine_dir = "quarantine"
max_file_size_mb = 50

# File extensions covered for AI scanning (.exe through .reg)
scan_extensions = [
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs",
    ".js", ".jse", ".wsf", ".wsh", ".msi", ".scr",
    ".com", ".pif", ".hta", ".cpl", ".jar", ".reg"
]

# AI fusion weights (v2 algorithm)
# Signature: 38%, AI Risk: 24%, Deep Learning: 22%, Advanced AI: 16%
FUSION_WEIGHTS = {
    "signature": 0.38,
    "ai_risk": 0.24,
    "deep_learning": 0.22,
    "advanced_ai": 0.16
}

# Tier thresholds (balanced profile)
# Aggressive: critical=70, high=52, medium=35
# Balanced: critical=82, high=65, medium=45
TIER_THRESHOLDS = {
    "critical": 82,
    "high": 65,
    "medium": 45
}

# --- Centralized config service (baseline) ---
import json as _json
import os as _os
from copy import deepcopy as _deepcopy

_DEFAULTS = {
    "use_ai_detection": use_ai_detection,
    "ai_security_pack_licensed": ai_security_pack_licensed,
    "quarantine_dir": quarantine_dir,
    "max_file_size_mb": max_file_size_mb,
    "scan_extensions": list(scan_extensions),
    "realtime_enabled": False,
    "realtime_paths": [],
    "auto_quarantine": False,
    "telemetry_enabled": False,
    "external_reputation_enabled": False,
    "local_only_mode": True,
}

_CONFIG_PATH = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "config", "app_config.json")


def _ensure_config_dir():
    _os.makedirs(_os.path.dirname(_CONFIG_PATH), exist_ok=True)


def load_config() -> dict:
    cfg = _deepcopy(_DEFAULTS)
    try:
        if _os.path.isfile(_CONFIG_PATH):
            with open(_CONFIG_PATH, "r", encoding="utf-8") as f:
                data = _json.load(f)
            if isinstance(data, dict):
                for k in _DEFAULTS:
                    if k in data:
                        cfg[k] = data[k]
    except Exception:
        pass
    if _os.getenv("AEGIS_REALTIME_ENABLED") in ("0", "1"):
        cfg["realtime_enabled"] = _os.getenv("AEGIS_REALTIME_ENABLED") == "1"
    if _os.getenv("AEGIS_LOCAL_ONLY_MODE") in ("0", "1"):
        cfg["local_only_mode"] = _os.getenv("AEGIS_LOCAL_ONLY_MODE") == "1"
    try:
        cfg["max_file_size_mb"] = max(1, min(1024, int(cfg.get("max_file_size_mb", 50))))
    except Exception:
        cfg["max_file_size_mb"] = 50
    if not isinstance(cfg.get("scan_extensions"), list):
        cfg["scan_extensions"] = list(_DEFAULTS["scan_extensions"])
    if not isinstance(cfg.get("realtime_paths"), list):
        cfg["realtime_paths"] = []
    for b in ["use_ai_detection", "ai_security_pack_licensed", "realtime_enabled", "auto_quarantine", "telemetry_enabled", "external_reputation_enabled", "local_only_mode"]:
        cfg[b] = bool(cfg.get(b, _DEFAULTS[b]))
    return cfg


def save_config(cfg: dict) -> bool:
    try:
        _ensure_config_dir()
        data = load_config()
        if isinstance(cfg, dict):
            for k in _DEFAULTS:
                if k in cfg:
                    data[k] = cfg[k]
        with open(_CONFIG_PATH, "w", encoding="utf-8") as f:
            _json.dump(data, f, indent=2, ensure_ascii=False)
        return True
    except Exception:
        return False


def get_setting(key: str, default=None):
    return load_config().get(key, default)

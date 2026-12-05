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
    "suspicious_extensions": [
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
        ".jse", ".wsf", ".wsh", ".msi", ".com", ".pif", ".hta", ".jar",
        ".lnk", ".reg",
    ],
    "realtime_enabled": False,
    "realtime_paths": [],
    "realtime_protection": False,
    "auto_quarantine": False,
    "auto_delete_threats": False,
    "telemetry_enabled": False,
    "external_reputation_enabled": False,
    "local_only_mode": True,
    "sandboxie_launch_tools": False,
    "sandboxie_box": "DefaultBox",
    "sandboxie_start_exe": "",
    "ui_theme": "dark",
    "ui_accent": "teal",
    "onboarding_done": False,
    "scan_archives": True,
    "archive_max_members": 2000,
    "file_verdicts": {},
    "silent_mode": False,
}

# Keys kept as free-form passthrough (never dropped on save).
_PASSTHROUGH_KEYS = frozenset(
    {"sandboxie_box", "sandboxie_start_exe", "quarantine_dir", "ui_theme", "ui_accent"}
)

_BOOL_KEYS = (
    "use_ai_detection",
    "ai_security_pack_licensed",
    "realtime_enabled",
    "realtime_protection",
    "auto_quarantine",
    "auto_delete_threats",
    "telemetry_enabled",
    "external_reputation_enabled",
    "local_only_mode",
    "sandboxie_launch_tools",
    "onboarding_done",
)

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
                # Merge every persisted key (known defaults win validation,
                # unknown keys are preserved instead of being silently lost).
                for k, v in data.items():
                    cfg[k] = v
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
    for b in _BOOL_KEYS:
        cfg[b] = bool(cfg.get(b, _DEFAULTS.get(b, False)))
    # realtime_protection mirrors realtime_enabled for legacy callers.
    cfg["realtime_protection"] = bool(cfg.get("realtime_protection") or cfg.get("realtime_enabled"))
    if not isinstance(cfg.get("suspicious_extensions"), list):
        cfg["suspicious_extensions"] = list(_DEFAULTS["suspicious_extensions"])
    try:
        cfg["archive_max_members"] = max(10, min(20000, int(cfg.get("archive_max_members", 2000))))
    except Exception:
        cfg["archive_max_members"] = 2000
    if not isinstance(cfg.get("file_verdicts"), dict):
        cfg["file_verdicts"] = {}
    return cfg


def save_config(cfg: dict) -> bool:
    try:
        _ensure_config_dir()
        data = load_config()
        if isinstance(cfg, dict):
            # Persist the caller payload, then re-apply sanitized defaults so a
            # partial save never wipes settings that were not supplied.
            for k, v in cfg.items():
                data[k] = v
            for k, v in load_config().items():
                if k not in cfg:
                    data.setdefault(k, v)
        with open(_CONFIG_PATH, "w", encoding="utf-8") as f:
            _json.dump(data, f, indent=2, ensure_ascii=False)
        return True
    except Exception:
        return False


def get_setting(key: str, default=None):
    return load_config().get(key, default)

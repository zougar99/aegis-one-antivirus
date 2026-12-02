"""Clean UI-facing adapters over existing legacy backend. No fake data."""
from __future__ import annotations

import os
from typing import Any, Dict, List, Tuple


def get_stats() -> Tuple[Dict[str, Any], str | None]:
    try:
        import database_manager as db
        return db.get_stats() or {}, None
    except Exception as e:
        return {}, str(e)


def get_engine_health() -> Tuple[Dict[str, Any], str | None]:
    try:
        from scan_orchestrator import ScanOrchestrator
        return ScanOrchestrator().get_engine_health().get("engines", {}), None
    except Exception as e:
        return {}, str(e)


def get_recent_scans(limit: int = 100) -> Tuple[List[Dict[str, Any]], str | None]:
    try:
        import database_manager as db
        return db.get_recent_scans(limit), None
    except Exception as e:
        return [], str(e)


def get_findings(limit: int = 200) -> Tuple[List[Dict[str, Any]], str | None]:
    try:
        import database_manager as db
        return db.get_recent_findings(limit), None
    except Exception as e:
        return [], str(e)


def get_events(limit: int = 200) -> Tuple[List[Dict[str, Any]], str | None]:
    try:
        import database_manager as db
        return db.get_events(limit), None
    except Exception as e:
        return [], str(e)


def get_quarantine(limit: int = 200) -> Tuple[List[Dict[str, Any]], str | None]:
    try:
        import database_manager as db
        return db.get_quarantine_items(limit), None
    except Exception as e:
        return [], str(e)


def restore_quarantine(item_id: int) -> Dict[str, Any]:
    try:
        from quarantine_manager import get_manager
        return get_manager().restore_item(int(item_id), confirm=True)
    except Exception as e:
        return {"ok": False, "error": str(e)}


def delete_quarantine(item_id: int) -> Dict[str, Any]:
    try:
        from quarantine_manager import get_manager
        return get_manager().delete_item(int(item_id), confirm=True)
    except Exception as e:
        return {"ok": False, "error": str(e)}


def load_config() -> Tuple[Dict[str, Any], str | None]:
    try:
        import config
        return config.load_config(), None
    except Exception as e:
        return {}, str(e)


def save_config(cfg: Dict[str, Any]) -> Tuple[bool, str | None]:
    try:
        import config
        ok = config.save_config(cfg)
        return bool(ok), None if ok else "Save failed"
    except Exception as e:
        return False, str(e)


def is_safe_path(path: str) -> bool:
    if not path or not isinstance(path, str):
        return False
    # basic traversal/unsafe checks
    norm = os.path.normpath(path)
    if ".." in norm.split(os.sep):
        return False
    return True

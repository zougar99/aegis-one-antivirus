# -*- coding: utf-8 -*-
"""SQLite persistence for scans, findings, quarantine, events, and settings."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "av_data.db")
_LOCK = threading.Lock()


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    # journal_mode=WAL persists in the database file, so it is set once at
    # schema creation (see _init_schema). Re-issuing it per connection forced a
    # write lock on every read.
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


_INIT_LOCK = threading.Lock()
_init_done_for: Optional[float] = None


def _db_mtime() -> float:
    try:
        return os.path.getmtime(DB_PATH)
    except OSError:
        return 0.0


def init_db(force: bool = False) -> None:
    """Create the schema once per process (cheap, idempotent).

    Previously every insert/select called this, which opened a connection,
    re-ran the whole DDL script and took the global lock each time. The schema
    is now applied once; a replaced DB file (or ``force``) re-applies it.
    """
    global _init_done_for
    with _INIT_LOCK:
        if not force and _init_done_for is not None and _init_done_for == _db_mtime():
            return
        _init_schema()
        _init_done_for = _db_mtime()


def _init_schema() -> None:
    with _LOCK:
        c = _conn()
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER NOT NULL,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    scan_type TEXT NOT NULL,
                    target TEXT,
                    status TEXT NOT NULL,
                    scanned INTEGER DEFAULT 0,
                    threats INTEGER DEFAULT 0,
                    errors INTEGER DEFAULT 0,
                    profile TEXT
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    ts TEXT NOT NULL,
                    path TEXT,
                    sha256 TEXT,
                    score INTEGER,
                    severity TEXT,
                    verdict TEXT,
                    threat_name TEXT,
                    details_json TEXT,
                    FOREIGN KEY(scan_id) REFERENCES scans(id)
                );
                CREATE TABLE IF NOT EXISTS quarantine (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    original_path TEXT,
                    quarantine_path TEXT,
                    sha256 TEXT,
                    size INTEGER,
                    reason TEXT,
                    restored_at TEXT,
                    item_id TEXT,
                    sha256_after TEXT,
                    threat_name TEXT,
                    threat_type TEXT,
                    score INTEGER,
                    metadata_json TEXT,
                    deleted_at TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    level TEXT,
                    source TEXT,
                    message TEXT,
                    details_json TEXT
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            # lightweight migrations for existing DBs
            existing_cols = {r["name"] for r in c.execute("PRAGMA table_info(quarantine)").fetchall()}
            for col, ddl in [
                ("item_id", "ALTER TABLE quarantine ADD COLUMN item_id TEXT"),
                ("sha256_after", "ALTER TABLE quarantine ADD COLUMN sha256_after TEXT"),
                ("threat_name", "ALTER TABLE quarantine ADD COLUMN threat_name TEXT"),
                ("threat_type", "ALTER TABLE quarantine ADD COLUMN threat_type TEXT"),
                ("score", "ALTER TABLE quarantine ADD COLUMN score INTEGER"),
                ("metadata_json", "ALTER TABLE quarantine ADD COLUMN metadata_json TEXT"),
                ("deleted_at", "ALTER TABLE quarantine ADD COLUMN deleted_at TEXT"),
            ]:
                if col not in existing_cols:
                    try:
                        c.execute(ddl)
                    except Exception:
                        pass
            cur = c.execute("SELECT COUNT(*) n FROM schema_version")
            if cur.fetchone()["n"] == 0:
                c.execute("INSERT INTO schema_version(version, applied_at) VALUES(?,?)", (1, _now()))
            c.commit()
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS aegis_schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    path TEXT DEFAULT '',
                    cadence TEXT NOT NULL,
                    time_of_day TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_run REAL,
                    next_run REAL,
                    created REAL
                );
                CREATE TABLE IF NOT EXISTS fim_baseline (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    baseline TEXT NOT NULL,
                    path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    mtime REAL NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fim_baseline_name
                    ON fim_baseline(baseline);
                CREATE INDEX IF NOT EXISTS idx_fim_baseline_path
                    ON fim_baseline(baseline, path);
                """
            )
        finally:
            c.close()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def log_event(level: str, source: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute(
                "INSERT INTO events(ts,level,source,message,details_json) VALUES(?,?,?,?,?)",
                (_now(), level, source, message, json.dumps(details or {}, ensure_ascii=False)),
            )
            c.commit()
        finally:
            c.close()


def add_event(event_type: str, message: str, severity: str = "info", details: Optional[Dict[str, Any]] = None) -> None:
    """Compatibility wrapper used by newer modules."""
    log_event(severity, event_type, message, details)


def create_scan(scan_type: str, target: str = "", profile: str = "balanced") -> int:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            cur = c.execute(
                "INSERT INTO scans(started_at,scan_type,target,status,profile) VALUES(?,?,?,?,?)",
                (_now(), scan_type, target, "running", profile),
            )
            c.commit()
            return int(cur.lastrowid)
        finally:
            c.close()


def finish_scan(scan_id: int, status: str, scanned: int, threats: int, errors: int) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute(
                "UPDATE scans SET finished_at=?, status=?, scanned=?, threats=?, errors=? WHERE id=?",
                (_now(), status, scanned, threats, errors, scan_id),
            )
            c.commit()
        finally:
            c.close()


def add_finding(scan_id: int, finding: Dict[str, Any]) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute(
                "INSERT INTO findings(scan_id,ts,path,sha256,score,severity,verdict,threat_name,details_json) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    scan_id,
                    _now(),
                    finding.get("file") or finding.get("path"),
                    finding.get("sha256"),
                    int(finding.get("risk_score") or finding.get("score") or 0),
                    finding.get("threat_level") or finding.get("severity"),
                    "threat" if finding.get("is_threat") else "clean",
                    finding.get("threat_name") or finding.get("message"),
                    json.dumps(finding, ensure_ascii=False),
                ),
            )
            c.commit()
        finally:
            c.close()


def add_quarantine(
    original_path: str,
    quarantine_path: str,
    sha256: str = "",
    size: int = 0,
    reason: str = "",
    item_id: str = "",
    sha256_after: str = "",
    threat_name: str = "",
    threat_type: str = "",
    score: int = 0,
    metadata_json: str = "",
) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute(
                """INSERT INTO quarantine(ts,original_path,quarantine_path,sha256,size,reason,item_id,sha256_after,threat_name,threat_type,score,metadata_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (_now(), original_path, quarantine_path, sha256, size, reason, item_id, sha256_after, threat_name, threat_type, int(score or 0), metadata_json),
            )
            c.commit()
        finally:
            c.close()


def get_stats() -> Dict[str, Any]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            scans = c.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
            threats = c.execute("SELECT COUNT(*) n FROM findings WHERE verdict='threat'").fetchone()["n"]
            quarantined = c.execute("SELECT COUNT(*) n FROM quarantine WHERE restored_at IS NULL AND deleted_at IS NULL").fetchone()["n"]
            last_scan = c.execute("SELECT started_at, scan_type, status, scanned, threats FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            return {
                "scans": scans,
                "threats": threats,
                "quarantined": quarantined,
                "last_scan": dict(last_scan) if last_scan else None,
            }
        finally:
            c.close()


def get_recent_scans(limit: int = 20) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            c.close()


def get_recent_findings(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT * FROM findings WHERE verdict='threat' ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            c.close()


def get_quarantine_items(limit: int = 100, include_deleted: bool = False) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            if include_deleted:
                rows = c.execute("SELECT * FROM quarantine ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM quarantine WHERE deleted_at IS NULL ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            c.close()


def mark_quarantine_restored(item_id: int) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute("UPDATE quarantine SET restored_at=? WHERE id=?", (_now(), item_id))
            c.commit()
        finally:
            c.close()


def mark_quarantine_deleted(item_id: int) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute("UPDATE quarantine SET deleted_at=? WHERE id=?", (_now(), item_id))
            c.commit()
        finally:
            c.close()


def delete_quarantine_item(item_id: int) -> None:
    # Backward-compatible: mark deleted instead of hard-deleting DB record
    mark_quarantine_deleted(item_id)


def get_events(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            c.close()

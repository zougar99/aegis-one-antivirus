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
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def init_db() -> None:
    with _LOCK:
        c = _conn()
        try:
            c.executescript(
                """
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
                    restored_at TEXT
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
            c.commit()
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


def add_quarantine(original_path: str, quarantine_path: str, sha256: str = "", size: int = 0, reason: str = "") -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute(
                "INSERT INTO quarantine(ts,original_path,quarantine_path,sha256,size,reason) VALUES(?,?,?,?,?,?)",
                (_now(), original_path, quarantine_path, sha256, size, reason),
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
            quarantined = c.execute("SELECT COUNT(*) n FROM quarantine WHERE restored_at IS NULL").fetchone()["n"]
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


def get_quarantine_items(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT * FROM quarantine ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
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


def delete_quarantine_item(item_id: int) -> None:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            c.execute("DELETE FROM quarantine WHERE id=?", (item_id,))
            c.commit()
        finally:
            c.close()


def get_events(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    with _LOCK:
        c = _conn()
        try:
            rows = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            c.close()

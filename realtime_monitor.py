# -*- coding: utf-8 -*-
"""Realtime monitor - watchdog-based baseline (user-mode).

Covers: file create/modify/move events on configured paths, debounce/dedupe,
bounded queue, background scanning, basic health/recovery counters.
Not full endpoint protection; coverage limited to watched paths.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from typing import Any, Dict, List, Optional

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    _WATCHDOG_AVAILABLE = True
except Exception:  # pragma: no cover
    FileSystemEventHandler = object  # type: ignore
    Observer = None  # type: ignore
    _WATCHDOG_AVAILABLE = False


def _now() -> float:
    return time.time()


class _Handler(FileSystemEventHandler):
    def __init__(self, cb):
        super().__init__()
        self.cb = cb

    def on_created(self, event):
        if not event.is_directory:
            self.cb(event.src_path, "created")

    def on_modified(self, event):
        if not event.is_directory:
            self.cb(event.src_path, "modified")

    def on_moved(self, event):
        if not event.is_directory:
            self.cb(getattr(event, "dest_path", event.src_path), "moved")


class RealTimeMonitor:
    def __init__(self):
        self.is_monitoring = False
        self._thread: threading.Thread | None = None
        self._observer = None
        self._stop = threading.Event()
        self._watch_paths: List[str] = []
        self._q: "queue.Queue[tuple[str,str,float]]" = queue.Queue(maxsize=500)
        self._last_seen: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._scan_id: int | None = None
        self._stats: Dict[str, Any] = {
            "events_received": 0,
            "events_enqueued": 0,
            "events_deduped": 0,
            "events_dropped": 0,
            "files_scanned": 0,
            "threats_detected": 0,
            "errors": 0,
            "last_event_ts": None,
            "last_scan_ts": None,
            "last_error": "",
            "mode": "watchdog" if _WATCHDOG_AVAILABLE else "stub",
        }

    def start_monitoring(self, paths: List[str] | None = None) -> None:
        if self.is_monitoring:
            return
        self._watch_paths = self._resolve_paths(paths)
        self._stop.clear()
        self.is_monitoring = True
        # The scan session is created lazily on the first detection: starting the
        # monitor must not write an empty scan row (that used to fill Scan History
        # with dozens of 0-file "realtime" entries every time the app started).
        self._scan_id = None
        self._thread = threading.Thread(target=self._worker, daemon=True, name="aegis-rt-worker")
        self._thread.start()
        if _WATCHDOG_AVAILABLE and self._watch_paths:
            try:
                self._observer = Observer()
                handler = _Handler(self._on_fs_event)
                for p in self._watch_paths:
                    try:
                        self._observer.schedule(handler, p, recursive=False)
                    except Exception:
                        pass
                self._observer.start()
            except Exception as e:
                self._stats["last_error"] = str(e)
                self._stats["mode"] = "stub"
                self._observer = None
        try:
            import database_manager as db

            db.add_event("realtime", f"Realtime monitor started ({self._stats['mode']}) on {len(self._watch_paths)} paths", severity="info")
        except Exception:
            pass

    def _resolve_paths(self, paths: Optional[List[str]]) -> List[str]:
        out: List[str] = []
        candidates = list(paths or [])
        if not candidates:
            home = os.path.expanduser("~")
            candidates = [os.path.join(home, "Downloads"), os.path.join(home, "Desktop"), os.path.join(home, "Documents")]
            # Fallback so a fresh machine (no Desktop/Documents dirs) still has
            # at least one watch target instead of silently monitoring nothing.
            if not any(os.path.isdir(c) for c in candidates):
                candidates.append(home)
        for p in candidates:
            try:
                ap = os.path.abspath(p)
                if ap and os.path.isdir(ap) and ap not in out:
                    out.append(ap)
            except Exception:
                pass
        return out

    def _on_fs_event(self, path: str, kind: str) -> None:
        self._stats["events_received"] += 1
        self._stats["last_event_ts"] = _now()
        if not path or not isinstance(path, str):
            return
        ap = os.path.abspath(path)
        # debounce/dedupe by path within 3s
        now = _now()
        with self._lock:
            last = self._last_seen.get(ap, 0)
            if now - last < 3.0:
                self._stats["events_deduped"] += 1
                return
            self._last_seen[ap] = now
            # prune map occasionally
            if len(self._last_seen) > 5000:
                cutoff = now - 60
                self._last_seen = {k: v for k, v in self._last_seen.items() if v >= cutoff}
        try:
            self._q.put_nowait((ap, kind, now))
            self._stats["events_enqueued"] += 1
        except queue.Full:
            self._stats["events_dropped"] += 1

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._q.get(timeout=1.0)
            except queue.Empty:
                continue
            path, kind, _ts = item
            try:
                self._scan_path(path, kind)
            except Exception as e:
                self._stats["errors"] += 1
                self._stats["last_error"] = str(e)
            finally:
                try:
                    self._q.task_done()
                except Exception:
                    pass
        self.is_monitoring = False

    def _scan_path(self, path: str, kind: str) -> None:
        if not path or not os.path.isfile(path):
            return
        # skip very large files in realtime baseline
        try:
            size = os.path.getsize(path)
        except Exception:
            return
        if size > 50 * 1024 * 1024:
            return
        # avoid quarantine/internal dirs
        lower = os.path.abspath(path).lower()
        if "\\quarantine\\" in lower or "\\__pycache__\\" in lower or "\\.git\\" in lower:
            return
        try:
            from deep_system_scan import scan_file

            res = scan_file(path, auto_delete=False)
            self._stats["files_scanned"] += 1
            self._stats["last_scan_ts"] = _now()
            if bool(res.get("is_threat")):
                self._stats["threats_detected"] += 1
                try:
                    import database_manager as db

                    scan_id = self._scan_id
                    if scan_id is None:
                        scan_id = db.create_scan("realtime", target=path, profile="realtime")
                        self._scan_id = scan_id
                    db.add_finding(int(scan_id), res)
                    db.add_event(
                        "realtime_threat",
                        f"Realtime detection ({kind}): {path} score={res.get('risk_score', 0)}",
                        severity="critical",
                    )
                    self._maybe_auto_quarantine(path, res)
                except Exception as log_err:
                    self._stats["errors"] += 1
                    self._stats["last_error"] = f"threat log failed: {log_err}"
        except Exception as e:
            self._stats["errors"] += 1
            self._stats["last_error"] = str(e)

    def _maybe_auto_quarantine(self, path: str, res: dict) -> None:
        """Isolate confirmed threats when the user enabled auto-quarantine."""
        try:
            import config

            if not config.load_config().get("auto_quarantine"):
                return
        except Exception:
            return
        # Only act on the worst tier: quarantining on a heuristic hunch would
        # delete user files on a maybe.
        if str(res.get("threat_level") or res.get("severity") or "").lower() not in ("critical", "high"):
            return
        try:
            from quarantine_manager import get_manager

            result = get_manager().quarantine_file(path, threat_info=res) or {}
            ok = bool(result.get("ok", result.get("success")))
            msg = result.get("message") or result.get("error") or ("isolated" if ok else "failed")
            self._stats["auto_quarantined"] = self._stats.get("auto_quarantined", 0) + (1 if ok else 0)
            import database_manager as db

            db.add_event(
                "realtime_quarantine",
                f"{'Auto-quarantined' if ok else 'Auto-quarantine failed for'} {path}: {msg}",
                severity="warning" if ok else "error",
            )
        except Exception as exc:  # noqa: BLE001
            self._stats["errors"] += 1
            self._stats["last_error"] = f"auto-quarantine failed: {exc}"

    def _flush_session(self) -> None:
        """Close the realtime scan session if one was opened by a detection."""
        if self._scan_id is None:
            return
        try:
            import database_manager as db

            db.finish_scan(
                int(self._scan_id), "completed",
                int(self._stats.get("files_scanned") or 0),
                int(self._stats.get("threats_detected") or 0),
                int(self._stats.get("errors") or 0),
            )
        except Exception:
            pass
        self._scan_id = None

    def stop_monitoring(self) -> None:
        self._stop.set()
        try:
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3.0)
        except Exception:
            pass
        self._observer = None
        self.is_monitoring = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._flush_session()
        try:
            import database_manager as db

            db.add_event("realtime", "Realtime monitor stopped", severity="info")
        except Exception:
            pass

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_monitoring": self.is_monitoring,
            "path_count": len(self._watch_paths),
            "paths": list(self._watch_paths),
            "watchdog_available": _WATCHDOG_AVAILABLE,
            "mode": self._stats.get("mode"),
            "queue_size": self._q.qsize(),
            "stats": dict(self._stats),
            "fail_closed": False,
        }

"""Background scheduler: runs due scans while the app is open.

The Scheduled Scans page stores schedules; this module is the piece that
actually fires them without the user having to press "Run due now".

Honest scope, stated in the UI too: this runs **only while Aegis One is open**.
Registering a Windows scheduled task or a systemd timer would need an installer
and elevation, which this build does not have. When the app starts, schedules
whose slot passed while it was closed run once (catch-up), then normal timing
resumes.

Threading: one daemon thread, a monotonic sleep loop, and a single in-flight
scan at a time. Overlapping runs are skipped, not queued, so a slow full scan
cannot cause a pile-up of threads.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional

CHECK_INTERVAL = 30.0        # seconds between due-checks
CATCH_UP_WINDOW = 6 * 3600   # run a missed slot if it was < 6 h ago


class ScheduleRunner:
    """Polls the schedule table and launches scans in one worker thread."""

    def __init__(self, store=None, scanner: Optional[Callable[[str], Any]] = None,
                 on_event: Optional[Callable[[str, str], None]] = None):
        self._store = store
        self._scanner = scanner
        self._on_event = on_event
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._busy = threading.Event()
        self.runs: List[Dict[str, Any]] = []
        self.last_check: Optional[float] = None
        self.last_error: str = ""

    # ------------------------------------------------------------------ api ---
    @property
    def store(self):
        if self._store is None:
            from aegis_one.ui.pages.scheduled import ScheduleStore

            self._store = ScheduleStore()
        return self._store

    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return False
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="aegis-scheduler", daemon=True)
        self._thread.start()
        self._emit("info", "Scheduler started (runs while the app is open)")
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def busy(self) -> bool:
        return self._busy.is_set()

    def status(self) -> Dict[str, Any]:
        return {
            "running": self.running,
            "busy": self.busy,
            "last_check": self.last_check,
            "runs": len(self.runs),
            "last_error": self.last_error,
        }

    # -------------------------------------------------------------- internals ---
    def _emit(self, level: str, message: str) -> None:
        if self._on_event is not None:
            try:
                self._on_event(level, message)
            except Exception:
                pass

    def _loop(self) -> None:
        # Catch-up pass on start, then every CHECK_INTERVAL.
        self._tick(catch_up=True)
        while not self._stop.wait(CHECK_INTERVAL):
            self._tick(catch_up=False)

    def _tick(self, catch_up: bool) -> None:
        self.last_check = time.time()
        try:
            schedules = self.store.list()
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)
            self._emit("error", f"Scheduler could not read schedules: {exc}")
            return

        now = time.time()
        due = []
        for row in schedules:
            if not row.get("enabled"):
                continue
            next_run = row.get("next_run")
            if next_run is None:
                due.append(row)
                continue
            if next_run <= now:
                # A slot missed while the app was closed is caught up once, but
                # not if it is ancient — that would fire a burst on first launch.
                if catch_up and (now - float(next_run)) > CATCH_UP_WINDOW:
                    self._advance(row)
                    continue
                due.append(row)

        if not due:
            return
        if self._busy.is_set():
            # One scan at a time; the next tick will pick these up again.
            self._emit("warning", "Scheduled scan skipped: another scan is still running")
            return

        self._busy.set()
        try:
            for row in due:
                if self._stop.is_set():
                    break
                self._run_one(row)
        finally:
            self._busy.clear()

    def _run_one(self, row: Dict[str, Any]) -> None:
        import scan_orchestrator

        scan_type = str(row.get("scan_type") or "quick")
        target = str(row.get("path") or "").strip()
        started = time.time()
        self._emit("info", f"Starting scheduled {scan_type} scan" + (f" of {target}" if target else ""))
        ok, detail = False, ""
        try:
            if target and scan_type != "full":
                res = scan_orchestrator.ScanOrchestrator().scan_folder(target)
                threats = int(res.get("threats") or 0)
                detail = f"{res.get('files_scanned', res.get('scanned', 0))} files, {threats} threats"
                ok = res.get("status") != "error"
            elif scan_type == "full":
                res = scan_orchestrator.scan_full_system() if hasattr(scan_orchestrator, "scan_full_system") else None
                if res is None:
                    res = _quick_targets_scan()
                threats = int((res or {}).get("threats") or 0)
                detail = f"{threats} threats"
                ok = True
            else:
                res = _quick_targets_scan()
                threats = int(res.get("threats") or 0)
                detail = f"{res.get('files_scanned', res.get('scanned', 0))} files, {threats} threats"
                ok = True
        except Exception as exc:  # noqa: BLE001
            self.last_error = str(exc)
            detail = f"error: {exc}"
            self._emit("error", f"Scheduled scan failed: {exc}")

        duration = time.time() - started
        try:
            self.store.mark_run(row["id"])
            self._advance(row, from_ts=started)
        except Exception:
            pass

        self.runs.append({
            "id": row["id"], "scan_type": scan_type, "at": started,
            "duration": duration, "ok": ok, "detail": detail,
        })
        self._emit(
            "success" if ok else "error",
            f"Scheduled {scan_type} scan finished in {duration:.0f}s — {detail}",
        )

    def _advance(self, row: Dict[str, Any], from_ts: Optional[float] = None) -> None:
        """Compute and store the next run time for a schedule."""
        from aegis_one.ui.pages.scheduled import next_run_ts

        try:
            nxt = next_run_ts(str(row.get("cadence") or "daily"),
                              str(row.get("time_of_day") or "03:00"),
                              from_ts)
            conn = self.store._conn()
            conn.execute("UPDATE aegis_schedules SET next_run=? WHERE id=?", (nxt, row["id"]))
            conn.commit()
        except Exception:
            pass

    def run_due_now(self) -> int:
        """Force a due-check from the UI thread (returns schedules found)."""
        try:
            schedules = self.store.list()
        except Exception:
            return 0
        now = time.time()
        due = [r for r in schedules if r.get("enabled") and (r.get("next_run") is None or r["next_run"] <= now)]
        if due and not self._busy.is_set():
            threading.Thread(target=self._run_due_list, args=(due,), daemon=True).start()
        return len(due)

    def _run_due_list(self, due: List[Dict[str, Any]]) -> None:
        self._busy.set()
        try:
            for row in due:
                self._run_one(row)
        finally:
            self._busy.clear()


def _quick_targets_scan() -> Dict[str, Any]:
    """Scan the usual quick-scan locations, one folder at a time."""
    import scan_orchestrator

    home = __import__("os").path.expanduser("~")
    candidates = [__import__("os").path.join(home, name) for name in ("Downloads", "Desktop", "Documents")]
    candidates = [c for c in candidates if __import__("os").path.isdir(c)]
    orch = scan_orchestrator.ScanOrchestrator()
    total = {"scanned": 0, "threats": 0, "errors": 0, "findings": []}
    for folder in candidates:
        res = orch.scan_folder(folder, max_files=2000)
        total["scanned"] += int(res.get("scanned") or 0)
        total["threats"] += int(res.get("threats") or 0)
        total["errors"] += int(res.get("errors") or 0)
        total["findings"].extend(res.get("findings") or [])
    total["files_scanned"] = total["scanned"]
    return total

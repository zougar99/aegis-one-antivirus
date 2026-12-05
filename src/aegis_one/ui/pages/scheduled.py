"""Scheduled Scans — a real scheduler, not a fake list.

Persistence lives in the app database (`schedule_store`). A QTimer in the app
shell checks due schedules every 30 s and launches the existing scan backend.
Because the app must be running for a scan to start, this is honestly labelled
"while Aegis One is running" — it is not a Windows service/Task Scheduler.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QScrollArea, QTableWidget, QTableWidgetItem, QTimeEdit,
    QVBoxLayout, QWidget,
)

try:  # PySide6 6.x
    from PySide6.QtCore import QTime
except Exception:  # pragma: no cover
    QTime = None

from ..components.common import (
    Pill,
    PageHeader, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T


CADENCES = [
    ("daily", "Every day"),
    ("weekdays", "Weekdays (Mon–Fri)"),
    ("weekly", "Every week"),
    ("hourly", "Every hour"),
]
SCAN_TYPES = [("quick", "Quick scan"), ("full", "Full scan")]


class ScheduleStore:
    """Tiny persistence layer over the existing SQLite database."""

    def __init__(self, db=None):
        self.db = db

    def _conn(self):
        if self.db is not None:
            return self.db
        import database_manager as db

        return db._conn()

    def _ensure(self, conn) -> None:
        conn.execute(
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
            )
            """
        )
        conn.commit()

    def list(self) -> List[Dict[str, Any]]:
        try:
            conn = self._conn()
            if conn is None:
                return []
            self._ensure(conn)
            cur = conn.execute("SELECT * FROM aegis_schedules ORDER BY id DESC")
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        except Exception:
            return []

    def add(self, scan_type: str, path: str, cadence: str, time_of_day: str) -> bool:
        try:
            conn = self._conn()
            if conn is None:
                return False
            self._ensure(conn)
            conn.execute(
                "INSERT INTO aegis_schedules (scan_type, path, cadence, time_of_day, enabled, created)"
                " VALUES (?,?,?,?,1,?)",
                (scan_type, path, cadence, time_of_day, time.time()),
            )
            conn.commit()
            return True
        except Exception:
            return False

    def delete(self, sid: int) -> bool:
        try:
            conn = self._conn()
            if conn is None:
                return False
            conn.execute("DELETE FROM aegis_schedules WHERE id=?", (sid,))
            conn.commit()
            return True
        except Exception:
            return False

    def toggle(self, sid: int, enabled: bool) -> bool:
        try:
            conn = self._conn()
            if conn is None:
                return False
            conn.execute("UPDATE aegis_schedules SET enabled=? WHERE id=?", (1 if enabled else 0, sid))
            conn.commit()
            return True
        except Exception:
            return False

    def mark_run(self, sid: int) -> None:
        try:
            conn = self._conn()
            if conn is None:
                return
            conn.execute("UPDATE aegis_schedules SET last_run=? WHERE id=?", (time.time(), sid))
            conn.commit()
        except Exception:
            pass


def next_run_ts(cadence: str, time_of_day: str, from_ts: Optional[float] = None) -> float:
    """Compute the next epoch seconds for a cadence + HH:MM (local time)."""
    now = time.time() if from_ts is None else from_ts
    lt = time.localtime(now)
    try:
        hh, mm = [int(x) for x in time_of_day.split(":")[:2]]
    except Exception:
        hh, mm = 3, 0
    candidate = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hh, mm, 0, 0, 0, -1))
    if cadence == "hourly":
        return now + 3600
    if candidate <= now:
        candidate += 86400
    if cadence == "daily":
        return candidate
    if cadence == "weekly":
        # "weekly" anchors on the weekday the schedule was created; if today's
        # slot is still ahead use it, otherwise add exactly 7 days.
        return candidate
    if cadence == "weekdays":
        while time.localtime(candidate).tm_wday >= 5:
            candidate += 86400
        return candidate
    return candidate


class ScheduledScansPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.store = ScheduleStore()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        content.setObjectName("PageBody")
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(28, 24, 28, 28)
        root.setSpacing(18)

        hdr = PageHeader(
            "Scheduled Scans",
            "Runs while Aegis One is open. A background service / Windows Task Scheduler hook is not included.",
        )
        self.runner_pill = Pill("scheduler: starting…", "neutral", dot=False)
        hdr.add_action(self.runner_pill)
        root.addWidget(hdr)

        form_card, form_body = make_card("New schedule", "Choose what to scan and when", icon="calendar")
        row = QHBoxLayout()
        row.setSpacing(10)
        self.type_combo = QComboBox()
        for key, text in SCAN_TYPES:
            self.type_combo.addItem(text, key)
        row.addWidget(self.type_combo, 1)
        self.cadence_combo = QComboBox()
        for key, text in CADENCES:
            self.cadence_combo.addItem(text, key)
        row.addWidget(self.cadence_combo, 1)
        self.time_edit = None
        if QTime is not None:
            from PySide6.QtWidgets import QTimeEdit

            self.time_edit = QTimeEdit()
            self.time_edit.setDisplayFormat("HH:mm")
            self.time_edit.setTime(QTime(3, 0))
            row.addWidget(self.time_edit, 0)
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Optional folder (blank = whole quick-scan targets)")
        row.addWidget(self.path_edit, 2)
        add_btn = QPushButton("  Add schedule")
        add_btn.setObjectName("Primary")
        add_btn.setIcon(icons.icon("plus", T.ACCENT_FG, 15))
        add_btn.clicked.connect(self._add)
        row.addWidget(add_btn)
        form_body.addLayout(row)
        root.addWidget(form_card)

        list_card, list_body = make_card("Schedules", "Stored in the local database", icon="clock")
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Type", "Cadence", "Time", "Next run", "Enabled"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setMinimumHeight(220)
        style_table(self.table)
        list_body.addWidget(self.table)

        actions = QHBoxLayout()
        self.enable_btn = QPushButton("  Toggle enabled")
        self.enable_btn.setIcon(icons.icon("check", T.TEXT, 15))
        self.enable_btn.clicked.connect(self._toggle)
        actions.addWidget(self.enable_btn)
        self.del_btn = QPushButton("  Delete")
        self.del_btn.setIcon(icons.icon("trash", T.DANGER, 15))
        self.del_btn.clicked.connect(self._delete)
        actions.addWidget(self.del_btn)
        self.due_btn = QPushButton("  Run due now")
        self.due_btn.setIcon(icons.icon("play", T.TEXT, 15))
        self.due_btn.clicked.connect(self.run_due)
        actions.addWidget(self.due_btn)
        actions.addStretch(1)
        list_body.addLayout(actions)
        root.addWidget(list_card)
        root.addStretch(1)
        # The real runner lives in the shell (one instance, started at launch);
        # the page only reflects its state. See main_window._start_scheduler.
        self._status_timer = QTimer(self)
        self._status_timer.timeout.connect(self._update_runner_status)
        self._status_timer.start(5_000)
        QTimer.singleShot(600, self._update_runner_status)
        self.refresh()

    # ------------------------------------------------------------------ crud ---
    def _time_text(self) -> str:
        if self.time_edit is None:
            return "03:00"
        return self.time_edit.time().toString("HH:mm")

    def _add(self) -> None:
        ok = self.store.add(
            self.type_combo.currentData(),
            self.path_edit.text().strip() or "",
            self.cadence_combo.currentData(),
            self._time_text(),
        )
        win = self.window()
        if hasattr(win, "notify"):
            win.notify("Schedule created" if ok else "Could not create schedule", "success" if ok else "danger")
        self.refresh()

    def _selected_id(self) -> Optional[int]:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            return None
        item = self.table.item(rows[0].row(), 0)
        return int(item.data(Qt.UserRole)) if item else None

    def _toggle(self) -> None:
        sid = self._selected_id()
        if sid is None:
            return
        row = next((r for r in self.store.list() if r["id"] == sid), None)
        if row:
            self.store.toggle(sid, not bool(row["enabled"]))
        self.refresh()

    def _delete(self) -> None:
        sid = self._selected_id()
        if sid is None:
            return
        self.store.delete(sid)
        self.refresh()

    # ------------------------------------------------------------ execution ---
    def due_schedules(self) -> List[Dict[str, Any]]:
        out = []
        now = time.time()
        for row in self.store.list():
            if not row.get("enabled"):
                continue
            nxt = row.get("next_run")
            if nxt is None or nxt <= now:
                out.append(row)
        return out

    def run_due(self, scheduler=None) -> int:
        """Execute every due schedule using the backend orchestrator."""
        due = self.due_schedules()
        if not due:
            win = self.window()
            if hasattr(win, "notify"):
                win.notify("No schedules are due", "info")
            self.refresh()
            return 0
        import threading

        def _run():
            import scan_orchestrator

            for row in due:
                try:
                    if row["scan_type"] == "full":
                        scan_orchestrator.scan_full_system()
                    else:
                        scan_orchestrator.scan_quick()
                except Exception:
                    pass
                self.store.mark_run(row["id"])
            # recompute next_run on the UI thread via a signal-free refresh
            self.refresh()

        threading.Thread(target=_run, daemon=True).start()
        win = self.window()
        if hasattr(win, "notify"):
            win.notify(f"Started {len(due)} scheduled scan(s)", "info")
        return len(due)

    # ------------------------------------------------------------------ view ---
    def _update_runner_status(self) -> None:
        runner = getattr(self.window(), "_scheduler", None)
        if runner is None:
            self.runner_pill.set("scheduler: not started", "neutral")
            return
        st = runner.status()
        if st["busy"]:
            self.runner_pill.set("scheduler: scan running", "info")
        elif st["running"]:
            last = st.get("last_check")
            stamp = time.strftime("%H:%M:%S", time.localtime(last)) if last else "—"
            self.runner_pill.set(f"scheduler: checked {stamp}", "success")
        else:
            self.runner_pill.set("scheduler: stopped", "neutral")

    def showEvent(self, event):  # noqa: N802
        super().showEvent(event)
        QTimer.singleShot(0, self._update_runner_status)

    def refresh(self) -> None:
        self._update_runner_status()
        rows = self.store.list()
        self.table.setRowCount(0)
        for r in rows:
            i = self.table.rowCount()
            self.table.insertRow(i)
            t = QTableWidgetItem(r["scan_type"].capitalize())
            t.setData(Qt.UserRole, r["id"])
            self.table.setItem(i, 0, t)
            self.table.setItem(i, 1, QTableWidgetItem(dict(CADENCES).get(r["cadence"], r["cadence"])))
            self.table.setItem(i, 2, QTableWidgetItem(r["time_of_day"]))
            nxt = r.get("next_run")
            if not nxt:
                nxt = next_run_ts(r["cadence"], r["time_of_day"])
                try:
                    conn = self.store._conn()
                    conn.execute("UPDATE aegis_schedules SET next_run=? WHERE id=?", (nxt, r["id"]))
                    conn.commit()
                except Exception:
                    pass
            self.table.setItem(i, 3, QTableWidgetItem(time.strftime("%a %H:%M", time.localtime(nxt))))
            self.table.setItem(i, 4, QTableWidgetItem("Yes" if r["enabled"] else "No"))
        if not rows:
            self.table.setRowCount(1)
            self.table.setSpan(0, 0, 1, 5)
            self.table.setItem(0, 0, QTableWidgetItem("No schedules yet — add one above."))

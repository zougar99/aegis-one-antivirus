"""Notifications — audit event stream (severity, source, message).

Events are written by the backend (scan finished, quarantine, realtime monitor,
restore/delete). The page also offers a local desktop notification test that
uses the same code path as real-time alerts, so users can verify toasts work.
"""

from __future__ import annotations

import csv
import json
from typing import Any, Dict, List

from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPushButton, QScrollArea, QSpinBox, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from ..components.common import (
    style_table,
    EmptyState, PageHeader, StatTile, label, make_card, semantic_for_severity,
)
from ..theme import icons
from ..theme import tokens as T


class NotificationsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows: List[Dict[str, Any]] = []
        self._filtered: List[Dict[str, Any]] = []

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

        header = PageHeader(
            "Notifications",
            "Local audit stream — scans, detections, quarantine actions and monitor events.",
        )
        self.test_btn = QPushButton("  Test desktop toast")
        self.test_btn.setIcon(icons.icon("bell", T.TEXT, 15))
        self.test_btn.clicked.connect(self._test_toast)
        header.add_action(self.test_btn)
        root.addWidget(header)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_total = StatTile("Events", "0", "in audit log", tone="info", icon="bell")
        self.tile_alerts = StatTile("Alerts", "0", "warning or critical", tone="danger", icon="shield-alert")
        self.tile_last = StatTile("Latest event", "—", "timestamp", tone="neutral", icon="clock")
        for t in (self.tile_total, self.tile_alerts, self.tile_last):
            tiles.addWidget(t)
        root.addLayout(tiles)

        card, body = make_card("Event log", "Newest first", icon="bell")
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search source, severity or message…")
        self.search.textChanged.connect(self._render)
        bar.addWidget(self.search, 1)
        self.level_filter = QComboBox()
        self.level_filter.addItems(["All levels", "critical", "error", "warning", "info"])
        self.level_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.level_filter)
        self.limit = QSpinBox()
        self.limit.setRange(20, 2000)
        self.limit.setValue(300)
        self.limit.setFixedWidth(96)
        bar.addWidget(self.limit)
        self.refresh_btn = QPushButton("  Refresh")
        self.refresh_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.refresh_btn.clicked.connect(self.refresh)
        bar.addWidget(self.refresh_btn)
        self.json_btn = QPushButton("  JSON")
        self.json_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.json_btn.clicked.connect(self._export_json)
        bar.addWidget(self.json_btn)
        self.csv_btn = QPushButton("  CSV")
        self.csv_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.csv_btn.clicked.connect(self._export_csv)
        bar.addWidget(self.csv_btn)
        body.addLayout(bar)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Time", "Level", "Source", "Message"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setMinimumHeight(330)
        style_table(self.table)
        body.addWidget(self.table)

        self.empty = EmptyState(
            "bell", "No events yet",
            "Scan completions, threats, quarantine and monitor activity will show up here.",
            "neutral", compact=True,
        )
        body.addWidget(self.empty)
        root.addWidget(card)
        root.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        from ..services.backend import get_events

        self._rows, err = get_events(int(self.limit.value()))
        self._rows = self._rows or []
        alerts = sum(
            1 for r in self._rows
            if str(r.get("level", "")).lower() in ("critical", "error", "warning")
        )
        self.tile_total.set_value(len(self._rows))
        self.tile_alerts.set_value(alerts)
        if self._rows:
            self.tile_last.set_value(str(self._rows[0].get("ts", "—"))[:16].replace("T", " "))
        else:
            self.tile_last.set_value("—")
        if err:
            self.tile_total.set_caption(f"DB error: {err}")
        self._render()

    def _render(self) -> None:
        q = self.search.text().strip().lower()
        lvl = self.level_filter.currentText()
        rows = self._rows
        if q:
            rows = [r for r in rows if q in json.dumps(r, ensure_ascii=False, default=str).lower()]
        if lvl != "All levels":
            rows = [r for r in rows if str(r.get("level", "")).lower() == lvl]
        self._filtered = rows
        self.table.setRowCount(0)
        from PySide6.QtGui import QColor

        for r in rows[:2000]:
            i = self.table.rowCount()
            self.table.insertRow(i)
            level = str(r.get("level", "info")).lower()
            tone = semantic_for_severity(level)
            color = {"danger": T.DANGER, "warning": T.WARNING, "info": T.ACCENT2,
                     "success": T.SUCCESS}.get(tone, T.TEXT2)
            lvl_item = QTableWidgetItem(level.upper())
            lvl_item.setForeground(QColor(color))
            vals = [
                QTableWidgetItem(str(r.get("ts", "")).replace("T", " ")),
                lvl_item,
                QTableWidgetItem(str(r.get("source", ""))),
                QTableWidgetItem(str(r.get("message", ""))),
            ]
            for c, item in enumerate(vals):
                self.table.setItem(i, c, item)
        self.table.setVisible(bool(rows))
        self.empty.setVisible(not rows)

    def _test_toast(self) -> None:
        win = self.window()
        if hasattr(win, "notify"):
            win.notify("Desktop toasts are working — this is a local test.", "info")
        try:
            from notification_system import show_notification

            show_notification("Aegis One", "Desktop notifications are enabled.", timeout=4)
        except Exception:
            pass

    def _export_json(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export events", "events.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._filtered, f, indent=2, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", str(exc))

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export events", "events.csv", "CSV (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["ts", "level", "source", "message"], extrasaction="ignore")
                w.writeheader()
                for r in self._filtered:
                    w.writerow({k: r.get(k, "") for k in w.fieldnames})
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", str(exc))

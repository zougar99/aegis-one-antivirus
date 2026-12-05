"""Reports & History — three data views over real SQLite records.

Tabs: Scan history · Threat history · Quarantine history.
Each tab: search, limit, refresh, JSON/CSV export, row count and empty state.
No PDF export (not implemented — stated in the UI).
"""

from __future__ import annotations

import csv
import json
from typing import Any, Callable, Dict, List, Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPushButton, QScrollArea, QSpinBox, QTableWidget, QTableWidgetItem,
    QTabWidget, QVBoxLayout, QWidget,
)

from ..components.common import style_table, EmptyState, PageHeader, StatTile, label, make_card
from ..theme import icons
from ..theme import tokens as T


class _DataTable(QWidget):
    def __init__(
        self,
        headers: Sequence[str],
        keys: Sequence[str],
        loader: Callable[[int], Any],
        empty_title: str,
        empty_msg: str,
        empty_icon: str = "report",
        parent=None,
    ):
        super().__init__(parent)
        self.headers = list(headers)
        self.keys = list(keys)
        self.loader = loader
        self._rows: List[Dict[str, Any]] = []
        self._filtered: List[Dict[str, Any]] = []
        self._empty_title = empty_title
        self._empty_msg = empty_msg
        self._empty_icon = empty_icon

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search…")
        self.search.textChanged.connect(self._render)
        bar.addWidget(self.search, 1)
        bar.addWidget(label("Rows", "Muted"))
        self.limit = QSpinBox()
        self.limit.setRange(10, 5000)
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
        lay.addLayout(bar)

        self.table = QTableWidget(0, len(self.headers))
        self.table.setHorizontalHeaderLabels(self.headers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setMinimumHeight(300)
        style_table(self.table)
        lay.addWidget(self.table)

        self.empty = EmptyState(self._empty_icon, self._empty_title, self._empty_msg, "neutral", compact=True)
        lay.addWidget(self.empty)

        self.status = label("", "Caption")
        lay.addWidget(self.status)
        self.refresh()

    def refresh(self) -> None:
        self._rows, err = self.loader(int(self.limit.value()))
        self._rows = self._rows or []
        self.status.setText(f"{len(self._rows)} record(s) loaded" + (f" · error: {err}" if err else ""))
        self._render()

    def _render(self) -> None:
        q = self.search.text().strip().lower()
        rows = self._rows if not q else [
            r for r in self._rows if q in json.dumps(r, ensure_ascii=False, default=str).lower()
        ]
        self._filtered = rows
        self.table.setRowCount(0)
        for r in rows[:2000]:
            i = self.table.rowCount()
            self.table.insertRow(i)
            for c, k in enumerate(self.keys):
                v = r.get(k, "")
                if k == "status" and not v and "restored_at" in r:
                    v = "restored" if r.get("restored_at") else "deleted" if r.get("deleted_at") else "quarantined"
                self.table.setItem(i, c, QTableWidgetItem(str(v)))
        self.table.setVisible(bool(rows))
        self.empty.setVisible(not rows)
        if rows:
            self.status.setText(f"Showing {len(rows)} of {len(self._rows)} record(s)")

    def _export_json(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", "aegis-report.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._filtered, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Aegis One", f"Exported {len(self._filtered)} row(s).")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", str(exc))

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "aegis-report.csv", "CSV (*.csv)")
        if not path:
            return
        rows = self._filtered
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=self.keys, extrasaction="ignore")
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in self.keys})
            QMessageBox.information(self, "Aegis One", f"Exported {len(rows)} row(s).")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", str(exc))


class ReportsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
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

        root.addWidget(PageHeader(
            "Reports & History",
            "Auditable records stored locally in SQLite. Export to JSON or CSV for offline review.",
        ))

        from ..services.backend import get_findings, get_quarantine, get_recent_scans

        card, body = make_card()
        tabs = QTabWidget()
        self.scans_tab = _DataTable(
            ["Started", "Type", "Target", "Status", "Scanned", "Threats", "Errors", "Profile"],
            ["started_at", "scan_type", "target", "status", "scanned", "threats", "errors", "profile"],
            get_recent_scans,
            "No scans recorded", "Run a scan and it will appear here with its full counters.", "scan",
        )
        self.threats_tab = _DataTable(
            ["Detected", "Severity", "Threat", "File", "Score", "Engine", "Action"],
            ["ts", "severity", "threat_name", "path", "score", "detection_method", "recommended_action"],
            get_findings,
            "No threat history", "Threats found by any scan land in this table.", "shield-check",
        )
        self.quarantine_tab = _DataTable(
            ["Date", "State", "Original file", "Threat", "SHA-256", "Reason"],
            ["ts", "status", "original_path", "threat_name", "sha256", "reason"],
            get_quarantine,
            "No quarantine history", "Files isolated by the quarantiner appear here.", "box",
        )
        tabs.addTab(self.scans_tab, "Scan history")
        tabs.addTab(self.threats_tab, "Threat history")
        tabs.addTab(self.quarantine_tab, "Quarantine history")
        body.addWidget(tabs)

        note = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(icons.pixmap("info", T.TEXT3, 14))
        note.addWidget(ic)
        note.addWidget(label(
            "PDF export is not implemented in this baseline. JSON and CSV are complete.",
            "Caption", True,
        ), 1)
        body.addLayout(note)
        root.addWidget(card)
        root.addStretch(1)

    def refresh(self) -> None:
        for tab in (self.scans_tab, self.threats_tab, self.quarantine_tab):
            try:
                tab.refresh()
            except Exception:
                pass

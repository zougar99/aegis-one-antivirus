import csv
import json

from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton,
    QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..services.backend import get_events


class NotificationsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        root.addWidget(QLabel("<span style='font-size:24px;font-weight:700'>Notifications</span>"))

        card, cl = make_card()
        top = QHBoxLayout()
        self.search = QLineEdit(); self.search.setPlaceholderText("Search events...")
        self.limit = QSpinBox(); self.limit.setRange(10, 1000); self.limit.setValue(200); self.limit.setPrefix("Limit ")
        self.refresh_btn = QPushButton("Refresh")
        self.export_json = QPushButton("Export JSON")
        self.export_csv = QPushButton("Export CSV")
        top.addWidget(self.search, 1); top.addWidget(self.limit); top.addWidget(self.refresh_btn); top.addWidget(self.export_json); top.addWidget(self.export_csv)
        cl.addLayout(top)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Time", "Severity", "Source", "Message"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        cl.addWidget(self.table)
        self.status = QLabel(""); self.status.setObjectName("Muted")
        cl.addWidget(self.status)
        root.addWidget(card, 1)

        self.refresh_btn.clicked.connect(self.refresh)
        self.search.textChanged.connect(self._render)
        self.export_json.clicked.connect(self._export_json)
        self.export_csv.clicked.connect(self._export_csv)
        self.refresh()

    def refresh(self):
        self._rows, err = get_events(int(self.limit.value()))
        self.status.setText(f"Loaded {len(self._rows)} event(s)." + (f" Error: {err}" if err else ""))
        self._render()

    def _filtered(self):
        q = self.search.text().strip().lower()
        if not q: return self._rows
        return [r for r in self._rows if q in json.dumps(r, ensure_ascii=False).lower()]

    def _render(self):
        rows = self._filtered()
        self.table.setRowCount(0)
        for r in rows:
            i = self.table.rowCount(); self.table.insertRow(i)
            vals = [r.get("ts",""), r.get("level", r.get("severity","")), r.get("source", r.get("event_type","")), r.get("message","")]
            for c,v in enumerate(vals): self.table.setItem(i,c,QTableWidgetItem(str(v)))
        self.status.setText(f"Showing {len(rows)} / {len(self._rows)} event(s).")

    def _export_json(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export events", "events.json", "JSON (*.json)")
        if not path: return
        try:
            with open(path, "w", encoding="utf-8") as f: json.dump(self._filtered(), f, indent=2, ensure_ascii=False)
        except Exception as e:
            QMessageBox.warning(self, "Aegis One", str(e))

    def _export_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export events", "events.csv", "CSV (*.csv)")
        if not path: return
        rows = self._filtered()
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=["ts","level","source","message"])
                w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, r.get("severity" if k=="level" else "event_type" if k=="source" else k, "")) for k in w.fieldnames})
        except Exception as e:
            QMessageBox.warning(self, "Aegis One", str(e))

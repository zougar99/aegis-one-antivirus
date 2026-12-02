import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTableWidget,
    QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..services.backend import get_findings


class ThreatDetailDialog(QDialog):
    def __init__(self, data: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Threat Details")
        self.resize(720, 480)
        lay = QVBoxLayout(self)
        t = QTextEdit()
        t.setReadOnly(True)
        t.setPlainText(json.dumps(data, indent=2, ensure_ascii=False))
        lay.addWidget(t)
        btn = QPushButton("Close")
        btn.clicked.connect(self.accept)
        lay.addWidget(btn, 0, Qt.AlignRight)


class ThreatsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        h = QLabel("Threat Detection")
        h.setObjectName("H1")
        root.addWidget(h)

        card, cl = make_card()
        top = QHBoxLayout()
        top.addWidget(QLabel("Detected Threats (from database)"))
        top.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search path/name/severity...")
        self.search.textChanged.connect(self._render)
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        self.details_btn = QPushButton("View Details")
        self.details_btn.clicked.connect(self.show_details)
        top.addWidget(self.search, 1)
        top.addWidget(self.refresh_btn)
        top.addWidget(self.details_btn)
        cl.addLayout(top)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["Time", "Severity", "Threat", "Category", "File", "Engine", "Action"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        cl.addWidget(self.table)
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        cl.addWidget(self.status)
        root.addWidget(card, 1)
        self.refresh()

    def refresh(self):
        self._rows, err = get_findings(300)
        self.status.setText(f"Loaded {len(self._rows)} finding(s)." + (f" Error: {err}" if err else ""))
        self._render()

    def _render(self):
        q = self.search.text().strip().lower()
        rows = self._rows
        if q:
            rows = [r for r in rows if q in json.dumps(r, ensure_ascii=False).lower()]
        self.table.setRowCount(0)
        for r in rows[:300]:
            row = self.table.rowCount()
            self.table.insertRow(row)
            vals = [
                str(r.get("ts", r.get("timestamp", ""))),
                str(r.get("severity", r.get("threat_level", ""))),
                str(r.get("threat_name", r.get("message", ""))),
                str(r.get("category", r.get("detection_method", ""))),
                str(r.get("path", r.get("file_path", ""))),
                str(r.get("engine", r.get("detection_method", ""))),
                str(r.get("recommended_action", "")),
            ]
            for c, v in enumerate(vals):
                self.table.setItem(row, c, QTableWidgetItem(v))
        if not rows:
            self.status.setText(self.status.text() + "  No matching records.")

    def show_details(self):
        row = self.table.currentRow()
        if row < 0:
            return
        path = self.table.item(row, 4).text() if self.table.item(row, 4) else ""
        # find best match in rows
        match = next((r for r in self._rows if str(r.get("path", r.get("file_path", ""))) == path), None)
        ThreatDetailDialog(match or {"row": row}, self).exec()

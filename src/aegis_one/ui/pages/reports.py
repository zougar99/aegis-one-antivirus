import csv
import json

from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton,
    QSpinBox, QTabWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..services.backend import get_findings, get_quarantine, get_recent_scans


class _Table(QWidget):
    def __init__(self, headers, keys, loader, parent=None):
        super().__init__(parent)
        self.headers = headers
        self.keys = keys
        self.loader = loader
        self._rows = []
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.search = QLineEdit(); self.search.setPlaceholderText("Search...")
        self.limit = QSpinBox(); self.limit.setRange(10, 1000); self.limit.setValue(200)
        self.refresh_btn = QPushButton("Refresh")
        self.export_json = QPushButton("Export JSON")
        self.export_csv = QPushButton("Export CSV")
        top.addWidget(self.search, 1); top.addWidget(QLabel("Limit")); top.addWidget(self.limit)
        top.addWidget(self.refresh_btn); top.addWidget(self.export_json); top.addWidget(self.export_csv)
        lay.addLayout(top)
        self.table = QTableWidget(0, len(headers))
        self.table.setHorizontalHeaderLabels(headers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        lay.addWidget(self.table)
        self.status = QLabel(""); self.status.setObjectName("Muted"); lay.addWidget(self.status)
        self.refresh_btn.clicked.connect(self.refresh)
        self.search.textChanged.connect(self.render)
        self.export_json.clicked.connect(self.export_json_file)
        self.export_csv.clicked.connect(self.export_csv_file)
        self.refresh()

    def refresh(self):
        self._rows, err = self.loader(int(self.limit.value()))
        self.status.setText(f"Loaded {len(self._rows)} record(s)." + (f" Error: {err}" if err else ""))
        self.render()

    def filtered(self):
        q = self.search.text().strip().lower()
        return [r for r in self._rows if not q or q in json.dumps(r, ensure_ascii=False).lower()]

    def render(self):
        rows = self.filtered()
        self.table.setRowCount(0)
        for r in rows:
            i = self.table.rowCount(); self.table.insertRow(i)
            for c, k in enumerate(self.keys):
                v = r.get(k, "")
                if k == "status" and not v and "restored_at" in r:
                    v = "restored" if r.get("restored_at") else "deleted" if r.get("deleted_at") else "quarantined"
                self.table.setItem(i, c, QTableWidgetItem(str(v)))
        self.status.setText(f"Showing {len(rows)} / {len(self._rows)}")

    def export_json_file(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", "report.json", "JSON (*.json)")
        if not path: return
        try:
            with open(path, "w", encoding="utf-8") as f: json.dump(self.filtered(), f, indent=2, ensure_ascii=False)
        except Exception as e: QMessageBox.warning(self, "Aegis One", str(e))

    def export_csv_file(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "report.csv", "CSV (*.csv)")
        if not path: return
        rows = self.filtered()
        if not rows: return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=self.keys); w.writeheader()
                for r in rows:
                    w.writerow({k: r.get(k, "") for k in self.keys})
        except Exception as e: QMessageBox.warning(self, "Aegis One", str(e))


class ReportsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        root.addWidget(QLabel("<span style='font-size:24px;font-weight:700'>Reports & History</span>"))
        card, cl = make_card()
        tabs = QTabWidget()
        tabs.addTab(_Table(["Time","Type","Target","Status","Scanned","Threats","Profile"],
                           ["started_at","scan_type","target","status","scanned","threats","profile"], get_recent_scans), "Scan History")
        tabs.addTab(_Table(["Time","Path","Severity","Score","Threat","Engine","Action"],
                           ["ts","path","severity","score","threat_name","detection_method","recommended_action"], get_findings), "Threat History")
        tabs.addTab(_Table(["Time","Original","Quarantine","SHA256","Reason","Status"],
                           ["ts","original_path","quarantine_path","sha256","reason","status"], get_quarantine), "Quarantine History")
        cl.addWidget(tabs)
        note = QLabel("Reports use real SQLite records. PDF export is not implemented in this baseline; JSON/CSV are available.")
        note.setObjectName("Muted"); note.setWordWrap(True); cl.addWidget(note)
        root.addWidget(card, 1)

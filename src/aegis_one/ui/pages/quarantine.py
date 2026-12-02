import json
import os

from PySide6.QtWidgets import (
    QDialog, QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPushButton,
    QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..services.backend import delete_quarantine, get_quarantine, is_safe_path, restore_quarantine


class DetailDialog(QDialog):
    def __init__(self, data, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Quarantine Details")
        self.resize(720, 480)
        lay = QVBoxLayout(self)
        t = QTextEdit(); t.setReadOnly(True)
        t.setPlainText(json.dumps(data, indent=2, ensure_ascii=False))
        lay.addWidget(t)
        b = QPushButton("Close"); b.clicked.connect(self.accept); lay.addWidget(b, 0, 2)


class QuarantinePage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows = []
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        root.addWidget(QLabel("<span style='font-size:24px;font-weight:700'>Quarantine</span>"))

        card, cl = make_card()
        top = QHBoxLayout()
        top.addWidget(QLabel("Quarantined Files (backend database)"))
        top.addStretch(1)
        self.refresh_btn = QPushButton("Refresh")
        self.details_btn = QPushButton("View Details")
        self.restore_btn = QPushButton("Restore File")
        self.delete_btn = QPushButton("Permanently Delete")
        self.delete_btn.setObjectName("Danger")
        self.export_btn = QPushButton("Export Report")
        for b in [self.refresh_btn, self.details_btn, self.restore_btn, self.delete_btn, self.export_btn]:
            top.addWidget(b)
        cl.addLayout(top)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["ID", "Date", "Original Path", "Quarantine Path", "SHA256", "Reason", "Status"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        cl.addWidget(self.table)
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        self.status.setWordWrap(True)
        cl.addWidget(self.status)
        root.addWidget(card, 1)

        self.refresh_btn.clicked.connect(self.refresh)
        self.details_btn.clicked.connect(self.show_details)
        self.restore_btn.clicked.connect(self.restore_selected)
        self.delete_btn.clicked.connect(self.delete_selected)
        self.export_btn.clicked.connect(self.export_report)
        self.refresh()

    def refresh(self):
        self._rows, err = get_quarantine(300)
        self.table.setRowCount(0)
        for r in self._rows:
            row = self.table.rowCount()
            self.table.insertRow(row)
            status = "restored" if r.get("restored_at") else "deleted" if r.get("deleted_at") else "quarantined"
            vals = [r.get("id",""), r.get("ts",""), r.get("original_path",""), r.get("quarantine_path",""),
                    r.get("sha256",""), r.get("reason", r.get("threat_name","")), status]
            for c,v in enumerate(vals):
                self.table.setItem(row, c, QTableWidgetItem(str(v)))
        self.status.setText(f"{len(self._rows)} record(s)." + (f" Error: {err}" if err else ""))

    def _selected(self):
        row = self.table.currentRow()
        if row < 0: return None
        id_item = self.table.item(row, 0)
        if not id_item: return None
        try:
            item_id = int(id_item.text())
        except Exception:
            return None
        return next((r for r in self._rows if int(r.get("id",-1)) == item_id), None)

    def show_details(self):
        r = self._selected()
        if r: DetailDialog(r, self).exec()

    def restore_selected(self):
        r = self._selected()
        if not r: return
        if r.get("restored_at") or r.get("deleted_at"):
            QMessageBox.information(self, "Aegis One", "Item is not in quarantined state.")
            return
        orig = str(r.get("original_path",""))
        if not is_safe_path(orig):
            QMessageBox.warning(self, "Aegis One", "Unsafe original path detected. Restore blocked.")
            return
        if QMessageBox.warning(self, "Aegis One",
            f"Restore this file?\n\n{orig}\n\nOnly restore if you trust this file. Integrity will be checked by backend.",
            QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        res = restore_quarantine(int(r["id"]))
        if res.get("ok"):
            QMessageBox.information(self, "Aegis One", f"Restored: {res.get('restored_to', orig)}")
        else:
            QMessageBox.warning(self, "Aegis One", f"Restore failed: {res.get('error')}")
        self.refresh()

    def delete_selected(self):
        r = self._selected()
        if not r: return
        if QMessageBox.warning(self, "Aegis One",
            f"Permanently delete quarantined item #{r.get('id')}?\n\nThis cannot be undone.",
            QMessageBox.Yes | QMessageBox.No) != QMessageBox.Yes:
            return
        res = delete_quarantine(int(r["id"]))
        if res.get("ok"):
            QMessageBox.information(self, "Aegis One", "Quarantined item deleted.")
        else:
            QMessageBox.warning(self, "Aegis One", f"Delete failed: {res.get('error')}")
        self.refresh()

    def export_report(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export quarantine report", "quarantine_report.json", "JSON (*.json)")
        if not path: return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._rows, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Aegis One", f"Exported: {path}")
        except Exception as e:
            QMessageBox.warning(self, "Aegis One", str(e))

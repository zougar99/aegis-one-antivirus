"""Quarantine — isolated files with integrity state and explicit actions.

Safety rules surfaced in the UI (and enforced by the backend):
- Restore verifies SHA-256 before moving the file back.
- Restore refuses to overwrite an existing file.
- Delete asks for confirmation and is logged as an audit event.
- Every record shows whether it is still quarantined, restored or deleted.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    style_table,
    EmptyState, PageHeader, Pill, StatTile, label, make_card,
)
from ..theme import icons
from ..theme import tokens as T


class QuarantineDetailDialog(QDialog):
    def __init__(self, row: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Quarantine item")
        self.resize(720, 560)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)
        head = QHBoxLayout()
        head.addWidget(label(os.path.basename(str(row.get("original_path", "item"))), "H2"), 1)
        state = "quarantined"
        if row.get("restored_at"):
            state = "restored"
        elif row.get("deleted_at"):
            state = "deleted"
        tone = {"quarantined": "warning", "restored": "info", "deleted": "neutral"}[state]
        head.addWidget(Pill(state.title(), tone, dot=False))
        lay.addLayout(head)

        box = QFrame()
        box.setObjectName("CardFlat")
        gl = QVBoxLayout(box)
        gl.setContentsMargins(14, 12, 14, 12)
        gl.setSpacing(4)
        fields = [
            ("Original path", str(row.get("original_path", "—"))),
            ("Quarantine path", str(row.get("quarantine_path", "—"))),
            ("Threat", str(row.get("threat_name") or row.get("reason") or "—")),
            ("Type", str(row.get("threat_type") or "—")),
            ("Score", str(row.get("score", "—"))),
            ("Size", f"{row.get('size', 0)} bytes"),
            ("SHA-256 (before)", str(row.get("sha256") or "—")),
            ("SHA-256 (after)", str(row.get("sha256_after") or "—")),
            ("Quarantined at", str(row.get("ts", "—"))),
            ("Restored at", str(row.get("restored_at") or "—")),
            ("Deleted at", str(row.get("deleted_at") or "—")),
        ]
        for k, v in fields:
            r = QHBoxLayout()
            kl = label(k, "Muted")
            kl.setFixedWidth(150)
            r.addWidget(kl)
            vl = label(v, "Body", wrap=True)
            vl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            r.addWidget(vl, 1)
            gl.addLayout(r)
        lay.addWidget(box)

        lay.addWidget(label("Raw metadata", "H3"))
        raw = QPlainTextEdit()
        raw.setObjectName("Code")
        raw.setReadOnly(True)
        meta = row.get("metadata_json")
        try:
            meta = json.dumps(json.loads(meta), indent=2, ensure_ascii=False) if meta else "{}"
        except Exception:
            pass
        raw.setPlainText(str(meta or "{}"))
        lay.addWidget(raw, 1)
        b = QPushButton("Close")
        b.clicked.connect(self.accept)
        lay.addWidget(b, 0, Qt.AlignRight)


class QuarantinePage(QWidget):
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
            "Quarantine",
            "Isolated files. Restores are integrity-checked; deletes are permanent and audited.",
        )
        refresh = QPushButton("  Refresh")
        refresh.setIcon(icons.icon("refresh", T.TEXT, 15))
        refresh.clicked.connect(self.refresh)
        self.enc_pill = Pill("encryption: checking…", "neutral", dot=False)
        header.add_action(self.enc_pill)
        header.add_action(refresh)
        root.addWidget(header)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_active = StatTile("In quarantine", "0", "isolated files", tone="warning", icon="box")
        self.tile_restored = StatTile("Restored", "0", "integrity verified", tone="info", icon="restore")
        self.tile_deleted = StatTile("Deleted", "0", "permanent", tone="neutral", icon="trash")
        self.tile_size = StatTile("Total isolated", "0 B", "on disk", tone="accent", icon="database")
        for t in (self.tile_active, self.tile_restored, self.tile_deleted, self.tile_size):
            tiles.addWidget(t)
        root.addLayout(tiles)

        card, body = make_card("Quarantined files", "Newest first", icon="box")
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search path, threat or SHA-256…")
        self.search.textChanged.connect(self._render)
        bar.addWidget(self.search, 1)
        self.state_filter = QComboBox()
        self.state_filter.addItems(["All states", "Quarantined", "Restored", "Deleted"])
        self.state_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.state_filter)
        self.details_btn = QPushButton("  Details")
        self.details_btn.setIcon(icons.icon("info", T.TEXT, 15))
        self.details_btn.clicked.connect(self.show_details)
        bar.addWidget(self.details_btn)
        self.restore_btn = QPushButton("  Restore")
        self.restore_btn.setIcon(icons.icon("restore", T.TEXT, 15))
        self.restore_btn.clicked.connect(self.restore_selected)
        bar.addWidget(self.restore_btn)
        self.delete_btn = QPushButton("  Delete")
        self.delete_btn.setObjectName("Danger")
        self.delete_btn.setIcon(icons.icon("trash", T.DANGER, 15))
        self.delete_btn.clicked.connect(self.delete_selected)
        bar.addWidget(self.delete_btn)
        self.export_btn = QPushButton("  Export")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.clicked.connect(self._export)
        bar.addWidget(self.export_btn)
        body.addLayout(bar)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["State", "Original file", "Threat", "Size", "SHA-256 (short)", "Quarantined", "ID"]
        )
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setMinimumHeight(330)
        self.table.doubleClicked.connect(lambda _: self.show_details())
        style_table(self.table)
        body.addWidget(self.table)

        self.empty = EmptyState(
            "box", "Quarantine is empty",
            "Files sent here are hashed, renamed and isolated. Quarantine one from Threat Detection.",
            "neutral", compact=True,
        )
        body.addWidget(self.empty)
        root.addWidget(card)
        root.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        from ..services.backend import get_quarantine

        self._rows, err = get_quarantine(500)
        self._rows = self._rows or []
        active = [r for r in self._rows if not r.get("restored_at") and not r.get("deleted_at")]
        restored = [r for r in self._rows if r.get("restored_at")]
        deleted = [r for r in self._rows if r.get("deleted_at")]
        total = sum(int(r.get("size") or 0) for r in active)
        self.tile_active.set_value(len(active))
        self.tile_restored.set_value(len(restored))
        self.tile_deleted.set_value(len(deleted))
        self.tile_size.set_value(self._fmt_bytes(total))
        try:
            import quarantine_crypto as qc

            self.enc_pill.set(qc.status_text(), "success" if qc.available() else "danger")
        except Exception:
            self.enc_pill.set("encryption state unknown", "neutral")
        if err:
            self.tile_active.set_caption(f"DB error: {err}")
        self._render()

    @staticmethod
    def _fmt_bytes(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024 or unit == "GB":
                return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024.0
        return f"{n} B"

    def _state_of(self, r: Dict[str, Any]) -> str:
        if r.get("restored_at"):
            return "Restored"
        if r.get("deleted_at"):
            return "Deleted"
        return "Quarantined"

    def _render(self) -> None:
        q = self.search.text().strip().lower()
        filt = self.state_filter.currentText()
        rows = self._rows
        if q:
            rows = [r for r in rows if q in json.dumps(r, ensure_ascii=False, default=str).lower()]
        if filt != "All states":
            rows = [r for r in rows if self._state_of(r) == filt]
        self._filtered = rows
        self.table.setRowCount(0)
        for r in rows[:400]:
            i = self.table.rowCount()
            self.table.insertRow(i)
            state = self._state_of(r)
            from PySide6.QtGui import QColor

            color = {"Quarantined": T.WARNING, "Restored": T.ACCENT2, "Deleted": T.TEXT3}[state]
            st_item = QTableWidgetItem(state)
            st_item.setForeground(QColor(color))
            vals = [
                st_item,
                QTableWidgetItem(str(r.get("original_path", "—"))),
                QTableWidgetItem(str(r.get("threat_name") or r.get("reason") or "—")),
                QTableWidgetItem(self._fmt_bytes(int(r.get("size") or 0))),
                QTableWidgetItem((str(r.get("sha256") or "")[:16] + "…") if r.get("sha256") else "—"),
                QTableWidgetItem(str(r.get("ts", "")).replace("T", " ")),
                QTableWidgetItem(str(r.get("id", ""))),
            ]
            for c, item in enumerate(vals):
                self.table.setItem(i, c, item)
        self.table.setVisible(bool(rows))
        self.empty.setVisible(not rows)

    def _selected(self) -> Dict[str, Any]:
        i = self.table.currentRow()
        if i < 0 or i >= len(self._filtered):
            return {}
        return self._filtered[i]

    def show_details(self) -> None:
        row = self._selected()
        if row:
            QuarantineDetailDialog(row, self).exec()

    def restore_selected(self) -> None:
        row = self._selected()
        if not row:
            QMessageBox.information(self, "Aegis One", "Select a quarantined file first.")
            return
        if self._state_of(row) != "Quarantined":
            QMessageBox.information(self, "Aegis One", "Only items still in quarantine can be restored.")
            return
        orig = str(row.get("original_path", ""))
        if QMessageBox.warning(
            self, "Aegis One",
            f"Restore this file?\n\n{orig}\n\n"
            "Restoring puts the file back on disk. Only restore files you trust.\n"
            "Integrity is verified before the move.",
            QMessageBox.Yes | QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        from ..services.backend import restore_quarantine

        res = restore_quarantine(int(row["id"]))
        if res.get("ok"):
            win = self.window()
            if hasattr(win, "notify"):
                win.notify(f"Restored: {res.get('restored_to')}", "info")
            QMessageBox.information(self, "Aegis One", f"Restored to:\n{res.get('restored_to')}")
        else:
            QMessageBox.warning(self, "Aegis One", f"Restore failed:\n{res.get('error')}")
        self.refresh()

    def delete_selected(self) -> None:
        row = self._selected()
        if not row or self._state_of(row) == "Deleted":
            QMessageBox.information(self, "Aegis One", "Select a quarantined file first.")
            return
        if QMessageBox.warning(
            self, "Aegis One",
            f"Permanently delete item #{row.get('id')}?\n\nThis cannot be undone.",
            QMessageBox.Yes | QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        from ..services.backend import delete_quarantine

        res = delete_quarantine(int(row["id"]))
        if res.get("ok"):
            win = self.window()
            if hasattr(win, "notify"):
                win.notify("Quarantined file deleted", "warning")
        else:
            QMessageBox.warning(self, "Aegis One", f"Delete failed:\n{res.get('error')}")
        self.refresh()

    def _export(self) -> None:
        if not self._filtered:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export quarantine report", "quarantine.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._filtered, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Aegis One", f"Exported {len(self._filtered)} record(s).")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", str(exc))

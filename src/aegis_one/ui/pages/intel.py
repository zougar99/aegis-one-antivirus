"""Threat Intel — local indicator bundles (hashes, patterns, filename globs).

No network fetches happen here on purpose: Aegis One has no update channel, so
intel is imported explicitly from a JSON bundle the user chooses. The page shows
what is loaded, lets you add single indicators, import/export bundles, and
re-check everything already in the database against the current set.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    EmptyState, PageHeader, Pill, StatTile, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T


class ThreatIntelPage(QWidget):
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

        header = PageHeader(
            "Threat Intel",
            "Locally stored indicators matched during every scan. Nothing is downloaded automatically.",
        )
        self.export_btn = QPushButton("  Export bundle")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.clicked.connect(self.export_bundle)
        header.add_action(self.export_btn)
        root.addWidget(header)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_total = StatTile("Indicators", "0", "loaded", tone="accent", icon="database")
        self.tile_hashes = StatTile("File hashes", "0", "SHA-256", tone="info", icon="file")
        self.tile_patterns = StatTile("Byte patterns", "0", "first 2 MB", tone="warning", icon="terminal")
        self.tile_names = StatTile("Filename globs", "0", "lure names", tone="neutral", icon="folder")
        for t in (self.tile_total, self.tile_hashes, self.tile_patterns, self.tile_names):
            tiles.addWidget(t)
        root.addLayout(tiles)

        # --------------------------------------------------------- add form ---
        add_card, add_body = make_card(
            "Add an indicator", "Stored in config/threat_intel.json", icon="plus",
        )
        row = QHBoxLayout()
        row.setSpacing(10)
        self.type_combo = QComboBox()
        self.type_combo.addItem("SHA-256", "sha256")
        self.type_combo.addItem("Byte pattern", "pattern")
        self.type_combo.addItem("Filename glob", "filename")
        row.addWidget(self.type_combo)
        self.value_edit = QLineEdit()
        self.value_edit.setPlaceholderText("hash, byte pattern, or glob such as invoice_*.pdf")
        row.addWidget(self.value_edit, 2)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Name (shown in findings)")
        row.addWidget(self.name_edit, 1)
        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["critical", "high", "medium", "low"])
        self.sev_combo.setCurrentText("high")
        row.addWidget(self.sev_combo)
        add_btn = QPushButton("  Add")
        add_btn.setObjectName("Primary")
        add_btn.setIcon(icons.icon("plus", T.ACCENT_FG, 15))
        add_btn.clicked.connect(self.add_indicator)
        row.addWidget(add_btn)
        add_body.addLayout(row)
        self.add_status = label("", "Caption", wrap=True)
        add_body.addWidget(self.add_status)
        root.addWidget(add_card)

        # ------------------------------------------------------- import ---
        io_card, io_body = make_card("Bundle import / export", "JSON, format aegis-threat-intel-v1", icon="folder")
        irow = QHBoxLayout()
        irow.setSpacing(10)
        imp = QPushButton("  Import bundle…")
        imp.setIcon(icons.icon("download", T.TEXT, 15))
        imp.clicked.connect(self.import_bundle)
        irow.addWidget(imp)
        exp = QPushButton("  Export bundle…")
        exp.setIcon(icons.icon("upload", T.TEXT, 15))
        exp.clicked.connect(self.export_bundle)
        irow.addWidget(exp)
        clr = QPushButton("  Clear all")
        clr.setIcon(icons.icon("trash", T.DANGER, 15))
        clr.clicked.connect(self.clear_all)
        irow.addWidget(clr)
        irow.addStretch(1)
        io_body.addLayout(irow)
        io_body.addWidget(label(
            "No feed subscription exists. Bundles exported here can be shared with "
            "other machines and re-imported with the same format.",
            "Caption", True,
        ))
        root.addWidget(io_card)

        # --------------------------------------------------------- table ---
        list_card, list_body = make_card("Loaded indicators", "Newest last", icon="shield-alert")
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Type", "Value", "Name", "Severity"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setMinimumHeight(260)
        style_table(self.table)
        list_body.addWidget(self.table)
        self.empty = EmptyState(
            "database", "No indicators loaded",
            "Import a bundle or add a hash/pattern above. Scans still work without intel — "
            "signature and heuristic detection run regardless.",
            "neutral", compact=True,
        )
        list_body.addWidget(self.empty)
        root.addWidget(list_card)

        # ------------------------------------------------------- recheck ---
        check_card, check_body = make_card(
            "Re-check history", "Match current intel against findings already in the database", icon="scan",
        )
        self.recheck_btn = QPushButton("  Re-check stored findings")
        self.recheck_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.recheck_btn.clicked.connect(self.recheck_history)
        check_body.addLayout(self._row(self.recheck_btn))
        self.recheck_result = label("", "Body", wrap=True)
        check_body.addWidget(self.recheck_result)
        root.addWidget(check_card)
        root.addStretch(1)
        self.refresh()

    @staticmethod
    def _row(*widgets):
        lay = QHBoxLayout()
        lay.setSpacing(10)
        for w in widgets:
            lay.addWidget(w)
        lay.addStretch(1)
        return lay

    # ------------------------------------------------------------ actions ---
    def add_indicator(self) -> None:
        import threat_intel

        item = {
            "type": self.type_combo.currentData(),
            "value": self.value_edit.text().strip(),
            "name": self.name_edit.text().strip() or None,
            "severity": self.sev_combo.currentText(),
        }
        imported, rejected = threat_intel.import_indicators([item])
        if imported:
            self.add_status.setText(f"Added “{item['name'] or item['value'][:24]}”.")
            self.value_edit.clear()
            self.name_edit.clear()
        else:
            self.add_status.setText(
                "Rejected: a SHA-256 must be 64 hex characters, and the value cannot be empty "
                "or already present."
            )
        self.refresh()

    def import_bundle(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import indicators", "", "JSON (*.json);;All files (*)")
        if not path:
            return
        import threat_intel

        imported, rejected, msg = threat_intel.import_file(path)
        QMessageBox.information(
            self, "Aegis One",
            f"Imported {imported} indicator(s); {rejected} rejected.\n{msg}",
        ) if imported or rejected else QMessageBox.warning(self, "Aegis One", msg)
        self.refresh()

    def export_bundle(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export indicators", "aegis-intel.json", "JSON (*.json)")
        if not path:
            return
        import threat_intel

        n = threat_intel.export_bundle(path)
        QMessageBox.information(self, "Aegis One", f"Exported {n} indicator(s) to\n{path}")

    def clear_all(self) -> None:
        if QMessageBox.question(
            self, "Clear indicators", "Remove every loaded indicator?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        import threat_intel

        threat_intel.clear()
        self.refresh()

    def recheck_history(self) -> None:
        import threat_intel

        hits = threat_intel.Matcher().match_database()
        if not hits:
            self.recheck_result.setText(
                "No stored finding matches the current indicators."
            )
            return
        lines = [f"{len(hits)} stored finding(s) match current intel:"]
        for path, sha, level, inds in hits[:12]:
            names = ", ".join(i["name"] for i in inds[:2])
            lines.append(f"• {path}  —  {level}  ({names})")
        self.recheck_result.setText("\n".join(lines))

    # ------------------------------------------------------------- render ---
    def refresh(self) -> None:
        import threat_intel

        data = threat_intel.load_bundle()
        s = threat_intel.stats(data)
        self.tile_total.set_value(s["total"])
        self.tile_hashes.set_value(s["counts"]["sha256"])
        self.tile_patterns.set_value(s["counts"]["pattern"])
        self.tile_names.set_value(s["counts"]["filename"])

        items: List[Dict[str, Any]] = list(data.get("indicators") or [])
        self.table.setRowCount(0)
        for it in items:
            i = self.table.rowCount()
            self.table.insertRow(i)
            self.table.setItem(i, 0, QTableWidgetItem(str(it.get("type", "")).upper()))
            value = str(it.get("value", ""))
            self.table.setItem(i, 1, QTableWidgetItem(value))
            self.table.setItem(i, 2, QTableWidgetItem(str(it.get("name", ""))))
            sev = str(it.get("severity", "high")).lower()
            self.table.setItem(i, 3, QTableWidgetItem(sev))
        self.table.setVisible(bool(items))
        self.empty.setVisible(not items)

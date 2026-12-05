"""Persistence & Autoruns — what will start again on the next boot.

A file scanner answers "is this file bad?". This page answers the question after
an infection: "what is set to run automatically?". It enumerates run keys,
startup folders, scheduled tasks, services, IFEO shims, Winlogon hijacks, WMI
consumers (Windows), systemd/cron/XDG autostart (Linux) and launchd (macOS), and
scores each entry with visible reasons.

Read-only by design: Aegis One never disables or deletes an autorun entry. The
page tells you where it lives and how to change it yourself.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFrame,
    QHBoxLayout, QLineEdit, QMessageBox, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    EmptyState, PageHeader, Pill, StatTile, label, make_card, semantic_for_severity,
    style_table,
)
from ..theme import icons
from ..theme import tokens as T


class PersistencePage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._entries: List[Dict[str, Any]] = []
        self._filtered: List[Dict[str, Any]] = []
        self._result: Dict[str, Any] = {}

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
            "Persistence & Autoruns",
            "Everything configured to start automatically — read-only audit, nothing is disabled or deleted.",
        )
        self.scan_btn = QPushButton("  Run audit")
        self.scan_btn.setObjectName("Primary")
        self.scan_btn.setIcon(icons.icon("play", T.ACCENT_FG, 15))
        self.scan_btn.clicked.connect(self.run_audit)
        header.add_action(self.scan_btn)
        self.export_btn = QPushButton("  Export")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.clicked.connect(self.export_json)
        header.add_action(self.export_btn)
        root.addWidget(header)

        notice_card, notice_body = make_card("Why this matters", icon="info")
        notice_body.addWidget(label(
            "Malware that only drops a file is harmless once the file is gone. The damage is "
            "the autorun entry it leaves behind. This audit lists those entries so you can spot "
            "a launcher you never created — it does not remove anything.",
            "Muted", wrap=True,
        ))
        root.addWidget(notice_card)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_total = StatTile("Entries", "0", "auto-start points", tone="info", icon="list")
        self.tile_suspect = StatTile("Suspicious", "0", "score ≥ 35", tone="danger", icon="shield-alert")
        self.tile_locations = StatTile("Locations", "0", "distinct types", tone="accent", icon="folder")
        self.tile_status = StatTile("Audit", "—", "not run", tone="neutral", icon="clock")
        for t in (self.tile_total, self.tile_suspect, self.tile_locations, self.tile_status):
            tiles.addWidget(t)
        root.addLayout(tiles)

        list_card, list_body = make_card(
            "Autorun entries", "Highest risk first — click a row for the evidence", icon="pulse",
        )
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search name, command or location…")
        self.search.textChanged.connect(self._render)
        bar.addWidget(self.search, 1)
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All entries", "Suspicious only", "critical", "high", "medium", "low"])
        self.sev_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.sev_filter)
        self.loc_filter = QComboBox()
        self.loc_filter.addItem("All locations")
        self.loc_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.loc_filter)
        self.detail_btn = QPushButton("  Details")
        self.detail_btn.setIcon(icons.icon("info", T.TEXT, 15))
        self.detail_btn.clicked.connect(self.show_details)
        bar.addWidget(self.detail_btn)
        self.code_btn = QPushButton("  Inspect code")
        self.code_btn.setIcon(icons.icon("file", T.TEXT, 15))
        self.code_btn.setToolTip("Open the target script with syntax highlighting and highlighted dangerous calls")
        self.code_btn.clicked.connect(self.inspect_code)
        bar.addWidget(self.code_btn)
        list_body.addLayout(bar)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Risk", "Location", "Name", "Command"])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setMinimumHeight(330)
        self.table.doubleClicked.connect(lambda _: self.show_details())
        style_table(self.table)
        list_body.addWidget(self.table)

        self.empty = EmptyState(
            "list", "No audit has run yet",
            "Run the audit to enumerate every configured auto-start entry on this device.",
            "neutral", compact=True,
        )
        list_body.addWidget(self.empty)
        root.addWidget(list_card)

        self.hint = label(
            "How to remove an entry: Windows — Task Manager → Startup, or Settings → Apps → Startup. "
            "Linux — `systemctl --user disable <unit>`, `crontab -e`, or delete the .desktop file. "
            "macOS — System Settings → General → Login Items.",
            "Caption", wrap=True,
        )
        root.addWidget(self.hint)
        root.addStretch(1)
        self.refresh()

    # --------------------------------------------------------------- actions ---
    def run_audit(self) -> None:
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("  Auditing…")
        try:
            import persistence_audit

            self._result = persistence_audit.collect()
            self._entries = list(self._result.get("entries") or [])
        except Exception as exc:  # noqa: BLE001
            self._result = {"entries": [], "error": str(exc)}
            self._entries = []
            QMessageBox.warning(self, "Aegis One", f"Audit failed:\n{exc}")
        finally:
            self.scan_btn.setEnabled(True)
            self.scan_btn.setText("  Run audit")
        self._populate_filters()
        self._render()
        win = self.window()
        if hasattr(win, "notify"):
            n = len(self._entries)
            bad = sum(1 for e in self._entries if int(e.get("risk_score") or 0) >= 35)
            win.notify(
                f"Persistence audit: {n} entries, {bad} suspicious",
                "danger" if bad else "success",
            )

    def export_json(self) -> None:
        if not self._entries:
            QMessageBox.information(self, "Aegis One", "Run the audit first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export autoruns", "aegis-autoruns.json", "JSON (*.json)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "format": "aegis-autoruns-v1",
                    "platform": self._result.get("platform"),
                    "counts": self._result.get("counts"),
                    "entries": self._entries,
                },
                fh, indent=2, ensure_ascii=False,
            )
        QMessageBox.information(self, "Aegis One", f"Exported {len(self._entries)} entries to\n{path}")

    def inspect_code(self) -> None:
        """Open the file an autorun entry points at, in the syntax-highlighted viewer.

        Autoruns store either an absolute path, a command line, or a shell
        snippet. We resolve the first token that looks like a real file and open
        that; if nothing resolves, say so instead of opening an empty viewer.
        """
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Aegis One", "Select an entry first.")
            return
        item = self.table.item(row, 0)
        idx = item.data(Qt.UserRole) if item is not None else None
        if idx is None or idx >= len(self._filtered):
            return
        entry = self._filtered[idx]
        candidate = entry.get("details_path") or ""
        if not candidate:
            import re as _re
            import os as _os

            cmd = str(entry.get("command") or "")
            for tok in _re.split(r'[\s"\']+', cmd):
                tok = tok.strip().rstrip(",")
                if not tok or tok.startswith("-"):
                    continue
                expanded = _os.path.expandvars(_os.path.expanduser(tok))
                if _os.path.isfile(expanded):
                    candidate = expanded
                    break
        if not candidate:
            QMessageBox.information(
                self, "Aegis One",
                "This entry does not point at a readable file (it may be a service, "
                "a registry value or a shell snippet).\n\nCommand:\n" + str(entry.get("command") or "—"),
            )
            return
        from ..dialogs.code_dialog import open_code_dialog

        open_code_dialog(self, candidate, title=f"Inspect — {entry.get('name') or 'autorun'}")

    def show_details(self) -> None:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if not rows:
            QMessageBox.information(self, "Aegis One", "Select an entry first.")
            return
        row = self.table.item(rows[0].row(), 0)
        if row is None:
            return
        idx = row.data(Qt.UserRole)
        if idx is None or idx >= len(self._filtered):
            return
        entry = self._filtered[idx]

        dlg = QDialog(self)
        dlg.setWindowTitle("Autorun entry")
        dlg.resize(720, 460)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(20, 18, 20, 16)
        lay.setSpacing(10)
        title = label(f"{entry.get('name') or '(unnamed)'}", "H2")
        lay.addWidget(title)
        tone = semantic_for_severity(entry.get("severity", "clean"))[0]
        lay.addWidget(Pill(f"{entry.get('severity', 'clean')} · score {entry.get('risk_score', 0)}", 
                           {"clean": "success", "low": "info", "medium": "warning"}.get(
                               str(entry.get("severity")), "danger"), dot=False), 0, Qt.AlignLeft)
        lay.addWidget(label("Location", "Eyebrow"))
        lay.addWidget(label(str(entry.get("location")), "Body", wrap=True))
        lay.addWidget(label("Command", "Eyebrow"))
        cmd = label(str(entry.get("command")), "Mono", wrap=True)
        cmd.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lay.addWidget(cmd)
        if entry.get("details_path"):
            lay.addWidget(label("File", "Eyebrow"))
            lay.addWidget(label(str(entry["details_path"]), "Caption", wrap=True))
        reasons = entry.get("reasons") or []
        lay.addWidget(label("Why it was flagged", "Eyebrow"))
        if reasons:
            for r in reasons:
                lay.addWidget(label("•  " + str(r), "Muted", wrap=True))
        else:
            lay.addWidget(label("No risk signals matched — this looks like a normal entry.", "Muted", wrap=True))
        box = QDialogButtonBox(QDialogButtonBox.Close)
        box.rejected.connect(dlg.reject)
        box.accepted.connect(dlg.accept)
        lay.addWidget(box)
        dlg.exec()

    def refresh(self) -> None:
        self._render()

    # ---------------------------------------------------------------- render ---
    def _populate_filters(self) -> None:
        current = self.loc_filter.currentText()
        self.loc_filter.blockSignals(True)
        self.loc_filter.clear()
        self.loc_filter.addItem("All locations")
        for loc in sorted({str(e.get("location") or "?") for e in self._entries}):
            self.loc_filter.addItem(loc)
        idx = self.loc_filter.findText(current)
        self.loc_filter.setCurrentIndex(idx if idx >= 0 else 0)
        self.loc_filter.blockSignals(False)

        self.tile_total.set_value(len(self._entries))
        bad = sum(1 for e in self._entries if int(e.get("risk_score") or 0) >= 35)
        self.tile_suspect.set_value(bad)
        self.tile_suspect.set_tone("danger" if bad else "success")
        self.tile_locations.set_value(len({str(e.get("location") or "?") for e in self._entries}))
        if self._result.get("error"):
            self.tile_status.set_value("error", "danger")
            self.tile_status.set_caption(str(self._result["error"])[:40])
        elif self._entries:
            self.tile_status.set_value("done", "success")
            self.tile_status.set_caption(f"{self._result.get('platform', '')} · read-only")
        else:
            self.tile_status.set_value("—", "neutral")

    def _render(self) -> None:
        query = self.search.text().strip().lower()
        sev = self.sev_filter.currentText()
        loc = self.loc_filter.currentText()

        rows = list(self._entries)
        if sev == "Suspicious only":
            rows = [r for r in rows if int(r.get("risk_score") or 0) >= 35]
        elif sev != "All entries":
            rows = [r for r in rows if str(r.get("severity")) == sev]
        if loc and loc != "All locations":
            rows = [r for r in rows if str(r.get("location")) == loc]
        if query:
            rows = [
                r for r in rows
                if query in str(r.get("name", "")).lower()
                or query in str(r.get("command", "")).lower()
                or query in str(r.get("location", "")).lower()
            ]
        self._filtered = rows

        self.table.setRowCount(0)
        for i, e in enumerate(rows):
            r = self.table.rowCount()
            self.table.insertRow(r)
            sev_name = str(e.get("severity") or "clean")
            risk = QTableWidgetItem(f"{sev_name} · {int(e.get('risk_score') or 0)}")
            risk.setData(Qt.UserRole, i)
            fg = semantic_for_severity(sev_name)[0]
            risk.setForeground(QColor(fg))
            self.table.setItem(r, 0, risk)
            self.table.setItem(r, 1, QTableWidgetItem(str(e.get("location") or "")))
            self.table.setItem(r, 2, QTableWidgetItem(str(e.get("name") or "")))
            self.table.setItem(r, 3, QTableWidgetItem(str(e.get("command") or "")))

        has_rows = bool(rows)
        self.table.setVisible(has_rows)
        self.empty.setVisible(not has_rows)
        if not has_rows:
            if self._entries:
                self.empty.set_state(
                    "Search filters everything out",
                    "Clear the search box or choose 'All entries'.",
                )
            else:
                self.empty.set_state(
                    "No audit has run yet",
                    "Run the audit to enumerate every configured auto-start entry on this device.",
                )

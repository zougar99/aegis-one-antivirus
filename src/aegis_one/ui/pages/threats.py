"""Threat Detection — review findings with evidence, then act.

Each row opens a detail drawer showing the real evidence (engine, signal,
score, detail) stored by the scanner, the SHA-256, and the recommended action.
Actions are explicit: quarantine (backend verifies + hashes) or dismiss.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPlainTextEdit, QPushButton, QScrollArea, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from ..components.common import (
    style_table,
    EmptyState, PageHeader, Pill, StatTile, hline, label, make_card,
    semantic_for_severity,
)
from ..theme import icons
from ..theme import tokens as T


class ThreatDetailDialog(QDialog):
    """Detail drawer for a single finding (real evidence only)."""

    def __init__(self, row: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Threat details")
        self.resize(760, 620)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        head = QHBoxLayout()
        head.addWidget(label(row.get("threat_name") or "Unknown threat", "H2"), 1)
        sev = str(row.get("severity", "medium"))
        head.addWidget(Pill(sev.upper(), semantic_for_severity(sev), dot=False))
        lay.addLayout(head)

        lay.addWidget(label(str(row.get("path") or row.get("file") or "—"), "Mono", wrap=True))

        grid = QFrame()
        grid.setObjectName("CardFlat")
        gl = QVBoxLayout(grid)
        gl.setContentsMargins(14, 12, 14, 12)
        gl.setSpacing(4)
        fields = [
            ("Detected at", str(row.get("ts", "—")).replace("T", " ")),
            ("Risk score", f"{row.get('score', row.get('risk_score', '—'))} / 100"),
            ("Engine / method", str(row.get("detection_method") or row.get("engine") or "—")),
            ("Recommended action", str(row.get("recommended_action") or "review")),
            ("SHA-256", str(row.get("sha256") or "—")),
        ]
        for k, v in fields:
            r = QHBoxLayout()
            kl = label(k, "Muted")
            kl.setFixedWidth(170)
            r.addWidget(kl)
            vl = label(v, "Body", wrap=True)
            vl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            r.addWidget(vl, 1)
            gl.addLayout(r)
        lay.addWidget(grid)

        lay.addWidget(label("Raw record (database JSON)", "H3"))
        raw = QPlainTextEdit()
        raw.setObjectName("Code")
        raw.setReadOnly(True)
        content = row.get("details_json")
        if isinstance(content, str):
            try:
                content = json.dumps(json.loads(content), indent=2, ensure_ascii=False)
            except Exception:
                pass
        raw.setPlainText(content if isinstance(content, str) else json.dumps(
            {k: v for k, v in row.items() if k != "metadata_json"}, indent=2, ensure_ascii=False, default=str))
        lay.addWidget(raw, 1)

        btns = QHBoxLayout()
        btns.addStretch(1)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        btns.addWidget(close)
        self.quarantine_btn = QPushButton("  Quarantine file")
        self.quarantine_btn.setObjectName("Danger")
        self.quarantine_btn.setIcon(icons.icon("box", T.DANGER, 15))
        btns.addWidget(self.quarantine_btn)
        lay.addLayout(btns)


class ThreatsPage(QWidget):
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
            "Threat Detection",
            "Every finding the engine wrote to the local database, with the evidence that produced it.",
        )
        self.refresh_btn = QPushButton("  Refresh")
        self.refresh_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.refresh_btn.clicked.connect(self.refresh)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_total = StatTile("Total findings", "0", "all time", tone="danger", icon="threat")
        self.tile_critical = StatTile("Critical / high", "0", "needs action", tone="warning", icon="shield-alert")
        self.tile_last = StatTile("Latest detection", "—", "local time", tone="info", icon="clock")
        for t in (self.tile_total, self.tile_critical, self.tile_last):
            tiles.addWidget(t)
        root.addLayout(tiles)

        card, body = make_card("Findings", "Newest first", icon="threat")
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search file, threat name or severity…")
        self.search.textChanged.connect(self._render)
        bar.addWidget(self.search, 1)
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All severities", "critical", "high", "medium", "low"])
        self.sev_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.sev_filter)
        self.details_btn = QPushButton("  Details")
        self.details_btn.setIcon(icons.icon("info", T.TEXT, 15))
        self.details_btn.clicked.connect(self.show_details)
        bar.addWidget(self.details_btn)
        self.quarantine_btn = QPushButton("  Quarantine")
        self.quarantine_btn.setObjectName("Danger")
        self.quarantine_btn.setIcon(icons.icon("box", T.DANGER, 15))
        self.quarantine_btn.clicked.connect(self.quarantine_selected)
        bar.addWidget(self.quarantine_btn)
        self.trust_btn = QPushButton("  Trust file")
        self.trust_btn.setIcon(icons.icon("check", T.TEXT, 15))
        self.trust_btn.setToolTip(
            "Allowlist this exact file by SHA-256. It will be reported clean on "
            "every later scan until you remove the verdict."
        )
        self.trust_btn.clicked.connect(self.trust_selected)
        bar.addWidget(self.trust_btn)
        body.addLayout(bar)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Severity", "Detected", "Threat", "File", "Score", "Action"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setMinimumHeight(330)
        self.table.doubleClicked.connect(lambda _: self.show_details())
        style_table(self.table)
        body.addWidget(self.table)

        self.empty = EmptyState(
            "shield-check", "No threats detected",
            "The local database has no findings. Run a scan from the Scan Center or Overview.",
            "success", compact=True,
        )
        body.addWidget(self.empty)
        root.addWidget(card)
        root.addStretch(1)
        self.refresh()

    # ---------------------------------------------------------------- data ---
    def refresh(self) -> None:
        from ..services.backend import get_findings

        self._rows, err = get_findings(500)
        self._rows = self._rows or []
        crit = sum(1 for r in self._rows if str(r.get("severity", "")).lower() in ("critical", "high"))
        self.tile_total.set_value(len(self._rows))
        self.tile_critical.set_value(crit)
        self.tile_critical.set_caption("Quarantine these first" if crit else "Nothing urgent")
        if self._rows:
            self.tile_last.set_value(str(self._rows[0].get("ts", "—")).replace("T", " ")[:16])
        else:
            self.tile_last.set_value("—")
            self.tile_last.set_caption("no detections")
        if err:
            self.tile_total.set_caption(f"DB error: {err}")
        self._render()

    def _render(self) -> None:
        q = self.search.text().strip().lower()
        sev = self.sev_filter.currentText()
        rows = self._rows
        if q:
            rows = [r for r in rows if q in json.dumps(r, ensure_ascii=False, default=str).lower()]
        if sev != "All severities":
            rows = [r for r in rows if str(r.get("severity", "")).lower() == sev]
        self._filtered = rows
        self.table.setRowCount(0)
        for r in rows[:400]:
            i = self.table.rowCount()
            self.table.insertRow(i)
            s = str(r.get("severity", "medium")).lower()
            sev_item = QTableWidgetItem(s.upper())
            color = {"critical": T.DANGER, "high": T.DANGER, "medium": T.WARNING, "low": T.ACCENT2}.get(s, T.TEXT2)
            from PySide6.QtGui import QColor
            sev_item.setForeground(QColor(color))
            vals = [
                sev_item,
                QTableWidgetItem(str(r.get("ts", "")).replace("T", " ")),
                QTableWidgetItem(str(r.get("threat_name") or "—")),
                QTableWidgetItem(str(r.get("path") or "—")),
                QTableWidgetItem(str(r.get("score", ""))),
                QTableWidgetItem(str(r.get("recommended_action") or "review")),
            ]
            for c, item in enumerate(vals):
                self.table.setItem(i, c, item)
        has_rows = bool(rows)
        # The table keeps its header even when empty so the columns stay legible;
        # the empty-state explains why there are no rows.
        self.table.setVisible(True)
        self.empty.setVisible(not has_rows)
        if not has_rows:
            self.table.setMinimumHeight(0)
            self.table.setMaximumHeight(0)
        else:
            self.table.setMinimumHeight(330)
            self.table.setMaximumHeight(16777215)


    def _selected_row(self) -> Dict[str, Any]:
        i = self.table.currentRow()
        if i < 0 or i >= len(self._filtered):
            return {}
        return self._filtered[i]

    def show_details(self) -> None:
        row = self._selected_row()
        if not row:
            QMessageBox.information(self, "Aegis One", "Select a finding first.")
            return
        dlg = ThreatDetailDialog(row, self)
        dlg.quarantine_btn.clicked.connect(lambda: (dlg.accept(), self._quarantine(row)))
        dlg.exec()

    def trust_selected(self) -> None:
        """Allowlist the selected finding by content hash (false-positive handling)."""
        row = self._selected_row()
        if not row:
            QMessageBox.information(self, "Aegis One", "Select a finding first.")
            return
        sha = str(row.get("sha256") or "")
        path = str(row.get("file_path") or row.get("file") or "")
        if not sha:
            QMessageBox.warning(self, "Aegis One", "This finding has no SHA-256, so it cannot be allowlisted.")
            return
        if QMessageBox.question(
            self, "Trust this file?",
            f"{path}\n\nSHA-256 {sha[:16]}…\n\n"
            "Trusted files are reported clean on all later scans. Only do this if you "
            "are sure the detection is a false positive.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        ) != QMessageBox.Yes:
            return
        import verdicts

        ok, msg = verdicts.set_verdict(sha, "trusted")
        win = self.window()
        if hasattr(win, "notify"):
            win.notify(f"Allowlisted {path}" if ok else f"Could not allowlist: {msg}",
                       "success" if ok else "danger")
        self.refresh()

    def quarantine_selected(self) -> None:
        row = self._selected_row()
        if not row:
            QMessageBox.information(self, "Aegis One", "Select a finding first.")
            return
        self._quarantine(row)

    def _quarantine(self, row: Dict[str, Any]) -> None:
        path = row.get("path") or row.get("file") or ""
        if not path:
            QMessageBox.warning(self, "Aegis One", "This finding has no file path.")
            return
        if QMessageBox.question(
            self, "Aegis One",
            f"Move this file to quarantine?\n\n{path}\n\n"
            "The backend hashes the file before and after the move and writes an audit event.",
        ) != QMessageBox.Yes:
            return
        try:
            from quarantine_manager import get_manager

            res = get_manager().quarantine_file(
                path,
                threat_name=str(row.get("threat_name") or "Threat"),
                threat_type="Malware",
                score=int(row.get("score") or 0),
                reason=f"Manual from Threat Detection (score {row.get('score', '?')})",
            )
        except Exception as exc:  # noqa: BLE001
            res = {"ok": False, "error": str(exc)}
        if res.get("ok"):
            QMessageBox.information(self, "Aegis One", f"Quarantined:\n{res.get('quarantined_to')}")
            win = self.window()
            if hasattr(win, "notify"):
                win.notify("File quarantined (SHA-256 verified)", "success")
            self.refresh()
        else:
            QMessageBox.warning(self, "Aegis One", f"Quarantine failed:\n{res.get('error')}")

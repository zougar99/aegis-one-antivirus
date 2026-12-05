"""Vulnerabilities — installed software with known published CVEs, plus OS checks.

Malware is only half the risk. An unpatched library with a public exploit is how
most real intrusions start, and no amount of file scanning fixes it. This page
matches installed package versions against a bundled static advisory table and
runs a few cheap OS hygiene checks.

The coverage caveat is part of the UI, not a footnote: the table is curated and
static, so "no finding" means "not in the table", never "safe".
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFrame, QHBoxLayout, QMessageBox,
    QPushButton, QScrollArea, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    SEMANTIC, EmptyState, PageHeader, Pill, StatTile, label, make_card,
    semantic_for_severity, style_table,
)
from ..theme import icons
from ..theme import tokens as T


class VulnerabilitiesPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._findings: List[Dict[str, Any]] = []
        self._checks: List[Dict[str, Any]] = []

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
            "Vulnerabilities",
            "Installed software with publicly known CVEs, matched against a bundled advisory table.",
        )
        self.scan_btn = QPushButton("  Scan software")
        self.scan_btn.setObjectName("Primary")
        self.scan_btn.setIcon(icons.icon("scan", T.ACCENT_FG, 15))
        self.scan_btn.clicked.connect(self.run_scan)
        header.add_action(self.scan_btn)
        self.export_btn = QPushButton("  Export")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.clicked.connect(self.export_json)
        header.add_action(self.export_btn)
        root.addWidget(header)

        self.caveat_pill = Pill("table: loading…", "neutral", dot=False)
        root.addWidget(self.caveat_pill, 0, Qt.AlignLeft)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_crit = StatTile("Critical / high", "0", "patch first", tone="danger", icon="shield-alert")
        self.tile_total = StatTile("Findings", "0", "known CVEs", tone="warning", icon="threat")
        self.tile_pkgs = StatTile("Packages checked", "0", "installed", tone="info", icon="database")
        self.tile_uncovered = StatTile("Not covered", "0", "outside the table", tone="neutral", icon="info")
        for t in (self.tile_crit, self.tile_total, self.tile_pkgs, self.tile_uncovered):
            tiles.addWidget(t)
        root.addLayout(tiles)

        caveat_card, caveat_body = make_card("What this does and does not cover", icon="info")
        self.caveat_text = label("", "Muted", wrap=True)
        caveat_body.addWidget(self.caveat_text)
        caveat_body.addWidget(label(
            "There is no live CVE feed: checking one would send your software inventory to a "
            "third party and break the local-only promise. Update the table in vuln_scan.py, "
            "or use the OS package manager for OS-level patches.",
            "Caption", True,
        ))
        root.addWidget(caveat_card)

        findings_card, findings_body = make_card(
            "Findings", "Sorted by severity then CVSS score", icon="shield-alert",
        )
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.sev_filter = QComboBox()
        self.sev_filter.addItems(["All severities", "critical", "high", "medium"])
        self.sev_filter.currentTextChanged.connect(self._render)
        bar.addWidget(self.sev_filter)
        bar.addStretch(1)
        findings_body.addLayout(bar)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Severity", "Package", "Installed", "Fixed in", "CVE", "Summary"]
        )
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setMinimumHeight(280)
        style_table(self.table)
        findings_body.addWidget(self.table)

        self.empty = EmptyState(
            "scan", "No scan has run yet",
            "Scan software to compare installed versions against the advisory table.",
            "neutral", compact=True,
        )
        findings_body.addWidget(self.empty)
        root.addWidget(findings_card)

        checks_card, checks_body = make_card("System checks", "Cheap read-only hygiene checks", icon="check")
        self.checks_box = QVBoxLayout()
        self.checks_box.setSpacing(8)
        checks_body.addLayout(self.checks_box)
        root.addWidget(checks_card)
        root.addStretch(1)
        self.refresh()

    # ---------------------------------------------------------------- actions ---
    def run_scan(self) -> None:
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("  Scanning…")
        try:
            import vuln_scan

            data = vuln_scan.scan()
            self._findings = list(data.get("findings") or [])
            self._checks = list(vuln_scan.platform_checks())
            self.caveat_text.setText(str(data.get("caveat") or ""))
            self.caveat_pill.set(
                f"table {data.get('table_version')} · {len(data.get('packages_covered') or [])} families",
                "info",
            )
            self.tile_total.set_value(int(data.get("count") or 0))
            crit = sum(1 for f in self._findings if f.get("severity") in ("critical", "high"))
            self.tile_crit.set_value(crit)
            self.tile_crit.set_tone("danger" if crit else "success")
            self.tile_pkgs.set_value(int(data.get("packages_scanned") or 0))
            self.tile_uncovered.set_value(int(data.get("uncovered_count") or 0))
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", f"Scan failed:\n{exc}")
        finally:
            self.scan_btn.setEnabled(True)
            self.scan_btn.setText("  Scan software")
        self._render_checks()
        self._render()
        win = self.window()
        if hasattr(win, "notify"):
            n = len(self._findings)
            win.notify(
                f"Software scan: {n} vulnerable package(s) found" if n else "Software scan: no known-vulnerable packages",
                "warning" if n else "success",
            )

    def export_json(self) -> None:
        if not self._findings and not self._checks:
            QMessageBox.information(self, "Aegis One", "Run the scan first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export findings", "aegis-vulns.json", "JSON (*.json)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(
                {"format": "aegis-vulns-v1", "findings": self._findings, "checks": self._checks},
                fh, indent=2, ensure_ascii=False,
            )
        QMessageBox.information(self, "Aegis One", f"Exported to\n{path}")

    def refresh(self) -> None:
        self._render()

    # ----------------------------------------------------------------- render ---
    def _render_checks(self) -> None:
        while self.checks_box.count():
            w = self.checks_box.takeAt(0).widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        if not self._checks:
            self.checks_box.addWidget(label("No system checks ran.", "Muted"))
            return
        for c in self._checks:
            row = QWidget()
            lay = QHBoxLayout(row)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(12)
            lay.addWidget(Pill("Pass" if c.get("ok") else "Attention",
                               "success" if c.get("ok") else "warning"), 0, Qt.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(label(str(c.get("check")), "Body"))
            col.addWidget(label(str(c.get("detail") or ""), "Caption", wrap=True))
            if c.get("advice"):
                col.addWidget(label("→  " + str(c["advice"]), "Muted", wrap=True))
            lay.addLayout(col, 1)
            self.checks_box.addWidget(row)

    def _render(self) -> None:
        sev = self.sev_filter.currentText()
        rows = self._findings
        if sev != "All severities":
            rows = [f for f in rows if f.get("severity") == sev]

        self.table.setRowCount(0)
        for f in rows:
            r = self.table.rowCount()
            self.table.insertRow(r)
            sev_name = str(f.get("severity") or "medium")
            item = QTableWidgetItem(f"{sev_name} · {f.get('cvss')}")
            item.setForeground(QColor(SEMANTIC.get(semantic_for_severity(sev_name), SEMANTIC["neutral"])[0]))
            self.table.setItem(r, 0, item)
            self.table.setItem(r, 1, QTableWidgetItem(str(f.get("package"))))
            self.table.setItem(r, 2, QTableWidgetItem(str(f.get("installed"))))
            self.table.setItem(r, 3, QTableWidgetItem(str(f.get("fixed_in"))))
            self.table.setItem(r, 4, QTableWidgetItem(str(f.get("cve"))))
            self.table.setItem(r, 5, QTableWidgetItem(str(f.get("summary"))))

        has_rows = bool(rows)
        self.table.setVisible(has_rows)
        self.empty.setVisible(not has_rows)
        if not has_rows:
            if self._findings:
                self.empty.set_state("Nothing matches this filter", "Choose 'All severities'.")
            else:
                self.empty.set_state(
                    "No known-vulnerable packages found",
                    "Everything installed is either up to date or outside the local table — "
                    "check 'Not covered' above to see how much that means.",
                )

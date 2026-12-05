"""About — version, capability matrix and honest limits.

The capability matrix is the single place in the UI where every major feature's
real status is listed, so a user can never be misled about what this build does.
"""

from __future__ import annotations

import platform
from typing import Dict, List, Tuple

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QGridLayout, QHBoxLayout, QPushButton, QScrollArea, QVBoxLayout,
    QWidget,
)

from ..components.common import MetricRow, PageHeader, Pill, label, make_card
from ..theme import icons
from ..theme import tokens as T

# (feature, status, note) — status in {"working", "partial", "absent"}
CAPABILITIES: List[Tuple[str, str, str]] = [
    ("Signature + heuristic scanning", "working",
     "EICAR and known patterns are detected; results are written to SQLite."),
    ("Archive inspection (zip/tar)", "working",
     "Members and nested archives are scanned in memory; nothing is extracted."),
    ("Weighted verdict fusion", "partial",
     "Only one engine is available, so fusion is exercised but not multi-engine."),
    ("Quarantine + restore", "partial",
     "SHA-256 verified, sidecar metadata, integrity checked on restore."),
    ("At-rest encryption (AES-256-GCM)", "working",
     "Quarantined blobs are encrypted; the local key lives in config/quarantine.key."),
    ("Per-file allowlist / denylist", "working",
     "Mark a finding as trusted by SHA-256; it is skipped on later scans."),
    ("Local history & export", "working",
     "Scans, findings, events; JSON and CSV export from Reports."),
    ("Real-time watchdog", "partial",
     "User-mode only, folder-scoped, requires `watchdog`; not kernel/EDR."),
    ("Auto-quarantine on detection", "working",
     "Confirmed high/critical realtime detections are isolated automatically."),
    ("Scheduled scans", "working",
     "Runs while the app is open; no Windows service integration."),
    ("Persistence / autorun audit", "working",
     "Read-only enumeration of run keys, services, cron, systemd and launchd; scored."),
    ("Vulnerability scan (offline)", "partial",
     "Static advisory table, 13 package families; no live CVE feed by design."),
    ("File integrity baselines", "working",
     "SHA-256 per file; detects modification, removal, addition and timestomping."),
    ("Code inspector + syntax highlighting", "working",
     "17 languages, line numbers, flags known-abused API calls; never executes code."),
    ("Network visibility", "working",
     "Local socket table + known-bad port matching; no blocking."),
    ("Firewall control", "absent",
     "Read-only OS state display; Aegis One installs no rules."),
    ("Notification / quiet hours", "partial",
     "Event feed + desktop toasts; quiet hours suppress toasts only."),
    ("AI / deep-learning engines", "absent",
     "Original modules were corrupted (0xFF) and archived; not reimplemented."),
    ("Signed updates / VirusTotal", "absent",
     "No update channel and no cloud reputation lookup are implemented."),
]


class AboutPage(QWidget):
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
            "About Aegis One",
            "Version, capability matrix, diagnostics and the limits you should not ignore.",
        ))

        # ------------------------------------------------------------- hero ---
        hero_card, hero_body = make_card(
            "Aegis One · local-first antivirus baseline",
            "Built for Windows, runs anywhere Python does", icon="shield",
        )
        row = QHBoxLayout()
        row.setSpacing(22)
        mark = label("", "H1")
        mark.setPixmap(icons.pixmap("shield", T.ACCENT, 64, stroke=1.4))
        mark.setFixedSize(76, 76)
        mark.setAlignment(Qt.AlignCenter)
        row.addWidget(mark)
        col = QVBoxLayout()
        col.setSpacing(6)
        col.addWidget(label("Aegis One 2.7.1 · local-first", "H2"))
        col.addWidget(label(
            "A prototype antivirus shell with a real scan, quarantine and history "
            "pipeline. It does not guarantee 100% protection and does not replace "
            "Microsoft Defender or a mature commercial product.",
            "Muted", wrap=True,
        ))
        chips = QHBoxLayout()
        chips.setSpacing(8)
        chips.addWidget(Pill("Local only", "success"))
        chips.addWidget(Pill("No telemetry", "success"))
        chips.addWidget(Pill("No cloud AI", "info", dot=False))
        chips.addStretch(1)
        col.addLayout(chips)
        row.addLayout(col, 1)
        hero_body.addLayout(row)
        root.addWidget(hero_card)

        # ----------------------------------------------------------- matrix ---
        matrix_card, matrix_body = make_card(
            "Capability matrix", "Every claim in this UI is listed here with its real status", icon="check",
        )
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(10)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 0)
        grid.setColumnStretch(2, 5)
        for c, text in enumerate(("Feature", "Status", "What actually happens")):
            grid.addWidget(label(text.upper(), "Eyebrow"), 0, c)
        for i, (name, status, note) in enumerate(CAPABILITIES, start=1):
            grid.addWidget(label(name, "Body"), i, 0)
            tone = {"working": "success", "partial": "warning", "absent": "danger"}[status]
            cell = QWidget()
            cl = QHBoxLayout(cell)
            cl.setContentsMargins(0, 0, 0, 0)
            cl.addWidget(Pill(status.capitalize(), tone), 0, Qt.AlignLeft)
            cell.setMinimumWidth(96)
            grid.addWidget(cell, i, 1)
            grid.addWidget(label(note, "Muted", wrap=True), i, 2)
        matrix_body.addLayout(grid)
        root.addWidget(matrix_card)

        # ------------------------------------------------------ environment ---
        env_row = QHBoxLayout()
        env_row.setSpacing(14)
        env_card, env_body = make_card("Environment", "Where this instance runs", icon="cpu")
        self.row_python = MetricRow("Python", platform.python_version())
        self.row_os = MetricRow("Operating system", f"{platform.system()} {platform.release()}")
        self.row_qt = MetricRow("Qt / PySide6", "—")
        self.row_db = MetricRow("Database", "—")
        self.row_crypto = MetricRow("Quarantine encryption", "—")
        for r in (self.row_python, self.row_os, self.row_qt, self.row_db, self.row_crypto):
            env_body.addWidget(r)
        env_row.addWidget(env_card, 3)

        engines_card, engines_body = make_card("Detection engines", "Live health from the orchestrator", icon="pulse")
        self.engines_box = QVBoxLayout()
        self.engines_box.setSpacing(6)
        engines_body.addLayout(self.engines_box)
        env_row.addWidget(engines_card, 2)
        root.addLayout(env_row)

        # -------------------------------------------------------- diagnostics ---
        diag_card, diag_body = make_card(
            "Diagnostics", "Best-effort failures are logged, never silently swallowed", icon="terminal",
        )
        self.diag_summary = label("No diagnostics yet.", "Muted", wrap=True)
        diag_body.addWidget(self.diag_summary)
        self.diag_view = label("", "Mono")
        self.diag_view.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.diag_view.setMaximumHeight(190)
        self.diag_view.hide()
        diag_body.addWidget(self.diag_view)
        drow = QHBoxLayout()
        self.diag_btn = QPushButton("  Show last entries")
        self.diag_btn.setIcon(icons.icon("terminal", T.TEXT, 15))
        self.diag_btn.clicked.connect(self._toggle_diag)
        drow.addWidget(self.diag_btn)
        drow.addStretch(1)
        diag_body.addLayout(drow)
        root.addWidget(diag_card)

        # -------------------------------------------------------------- about ---
        limits_card, limits_body = make_card("Honest limits", icon="info")
        for txt in [
            "No kernel driver, no boot-time protection, no process termination.",
            "No packet filtering: the firewall page reports OS state only.",
            "Heuristic scoring produces false positives; review before deleting.",
            "No signed updates and no remote telemetry endpoint in this build.",
        ]:
            limits_body.addWidget(label("•  " + txt, "Muted", wrap=True))
        root.addWidget(limits_card)
        root.addStretch(1)
        self.refresh()

    # ------------------------------------------------------------ behaviour ---
    def _toggle_diag(self) -> None:
        from aegis_log import tail

        if self.diag_view.isVisible():
            self.diag_view.hide()
            self.diag_btn.setText("  Show last entries")
            return
        lines = tail(120)
        if not lines:
            self.diag_summary.setText(
                "No diagnostics recorded — nothing has failed silently in this session."
            )
            return
        self.diag_view.setText("".join(lines[-70:]).strip())
        self.diag_view.show()
        self.diag_btn.setText("  Hide entries")

    def refresh(self) -> None:
        try:
            from PySide6 import __version__ as pyside_version

            self.row_qt.set_value(pyside_version)
        except Exception:
            self.row_qt.set_value("unavailable")

        try:
            import database_manager as db

            self.row_db.set_value(db.DB_PATH)
        except Exception:
            self.row_db.set_value("unavailable")

        try:
            import quarantine_crypto as qc

            self.row_crypto.set_value(qc.status_text())
        except Exception:
            self.row_crypto.set_value("module unavailable")

        try:
            from aegis_log import tail

            n = len(tail(1000))
            self.diag_summary.setText(
                f"{n} diagnostic line(s) logged — best-effort failures only, the app "
                "kept working in each case."
                if n else
                "No diagnostics recorded — nothing has failed silently in this session."
            )
        except Exception:
            pass

        while self.engines_box.count():
            w = self.engines_box.takeAt(0).widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        try:
            from scan_orchestrator import ScanOrchestrator

            health: Dict[str, bool] = ScanOrchestrator().get_engine_health().get("engines", {})
        except Exception:
            health = {}
        if not health:
            self.engines_box.addWidget(label("No engine reported health.", "Muted"))
            return
        for name, ok in health.items():
            row = QHBoxLayout()
            row.addWidget(label(str(name).replace("_", " ").title(), "Muted"), 1)
            row.addWidget(Pill("Active" if ok else "Unavailable", "success" if ok else "neutral"), 0, Qt.AlignRight)
            holder = QWidget()
            holder.setLayout(row)
            self.engines_box.addWidget(holder)

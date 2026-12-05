"""Settings — only keys the backend actually honours.

Layout: grouped cards (Scanning · Protection · Privacy · Application).
Each control is bound to config.load_config()/save_config(); a status line
reports exactly what was persisted. Unsupported settings are not rendered as
if they existed — this page never lies about capability.
"""

from __future__ import annotations

import os
from typing import Any, Dict

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
    QPushButton, QScrollArea, QSpinBox, QVBoxLayout, QWidget,
)

from ..components.common import PageHeader, Pill, label, make_card
from ..theme import icons
from ..theme import tokens as T


def _switch_row(title: str, desc: str, checkbox: QCheckBox) -> QWidget:
    w = QWidget()
    row = QHBoxLayout(w)
    row.setContentsMargins(0, 8, 0, 8)
    row.setSpacing(14)
    col = QVBoxLayout()
    col.setSpacing(2)
    col.addWidget(label(title, "Body"))
    d = label(desc, "Caption", wrap=True)
    col.addWidget(d)
    row.addLayout(col, 1)
    row.addWidget(checkbox, 0, Qt.AlignTop)
    return w


class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._cfg: Dict[str, Any] = {}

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
            "Settings",
            "Only settings the backend actually reads are shown. Unsupported options are intentionally absent.",
        ))

        # ------------------------------------------------------- scanning ---
        scan_card, scan_body = make_card("Scanning", "Defaults applied to every scan", icon="scan")
        row1 = QHBoxLayout()
        row1.setSpacing(12)
        row1.addWidget(label("Max file size for deep analysis", "Body"), 1)
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setSuffix(" MB")
        self.max_size.setFixedWidth(120)
        row1.addWidget(self.max_size)
        scan_body.addLayout(row1)
        scan_body.addWidget(label(
            "Larger files are skipped when they are not in the suspicious-extension list.",
            "Caption", True,
        ))

        row2 = QHBoxLayout()
        row2.setSpacing(12)
        row2.addWidget(label("Detection profile", "Body"), 1)
        self.profile = QComboBox()
        self.profile.addItems(["balanced", "aggressive"])
        self.profile.setFixedWidth(160)
        row2.addWidget(self.profile)
        scan_body.addLayout(row2)
        scan_body.addWidget(label(
            "Aggressive lowers the action thresholds (more detections, more false positives).",
            "Caption", True,
        ))
        self.scan_archives = QCheckBox()
        scan_body.addWidget(_switch_row(
            "Inspect archive contents",
            "Opens zip/tar members in memory and scans them. Nested archives are "
            "followed two levels deep; nothing is extracted to disk.",
            self.scan_archives,
        ))
        root.addWidget(scan_card)

        # ----------------------------------------------------- protection ---
        prot_card, prot_body = make_card("Protection", "Real-time watchdog (user-mode)", icon="pulse")
        self.realtime = QCheckBox()
        prot_body.addWidget(_switch_row(
            "Enable real-time monitor on startup",
            "Watches your Downloads/Desktop/Documents for new files and scans them. "
            "Path-limited and user-mode — not kernel enforcement.",
            self.realtime,
        ))
        self.realtime_paths = QLineEdit()
        self.realtime_paths.setPlaceholderText("Extra folders, separated by ; (optional)")
        prot_body.addWidget(self.realtime_paths)
        self.auto_quarantine = QCheckBox()
        prot_body.addWidget(_switch_row(
            "Auto-quarantine confirmed threats",
            "When the watchdog detects a file at the critical tier, isolate it automatically. "
            "Requires real-time monitor enabled.",
            self.auto_quarantine,
        ))
        root.addWidget(prot_card)

        # -------------------------------------------------------- privacy ---
        priv_card, priv_body = make_card("Privacy & data", "Local-first by default", icon="lock")
        self.local_only = QCheckBox()
        priv_body.addWidget(_switch_row(
            "Local-only mode",
            "No file content, hash or telemetry leaves this device. Keep this on unless you "
            "explicitly integrate a reputation service.",
            self.local_only,
        ))
        self.telemetry = QCheckBox()
        priv_body.addWidget(_switch_row(
            "Telemetry",
            "No telemetry pipeline is implemented in this build. The switch is stored so a "
            "future build can honour it, but nothing is uploaded today.",
            self.telemetry,
        ))
        self.external_rep = QCheckBox()
        priv_body.addWidget(_switch_row(
            "External reputation lookups",
            "Requires an integration (VirusTotal etc.) that does not exist in this build.",
            self.external_rep,
        ))
        root.addWidget(priv_card)

        # -------------------------------------------------------- verdicts ---
        verdict_card, verdict_body = make_card(
            "Allowlist / denylist", "Per-file verdicts keyed by SHA-256", icon="check",
        )
        self.verdict_summary = label("No verdicts stored.", "Muted", wrap=True)
        verdict_body.addWidget(self.verdict_summary)
        vrow = QHBoxLayout()
        vrow.setSpacing(10)
        self.trust_path = QLineEdit()
        self.trust_path.setPlaceholderText("Path to a file you want to trust or block…")
        vrow.addWidget(self.trust_path, 1)
        trust_btn = QPushButton("  Trust")
        trust_btn.setIcon(icons.icon("check", T.TEXT, 15))
        trust_btn.clicked.connect(lambda: self._set_verdict("trusted"))
        vrow.addWidget(trust_btn)
        block_btn = QPushButton("  Block")
        block_btn.setIcon(icons.icon("shield-alert", T.DANGER, 15))
        block_btn.clicked.connect(lambda: self._set_verdict("blocked"))
        vrow.addWidget(block_btn)
        export_btn = QPushButton("  Export")
        export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        export_btn.clicked.connect(self._export_verdicts)
        vrow.addWidget(export_btn)
        verdict_body.addLayout(vrow)
        verdict_body.addWidget(label(
            "Trusted files are reported clean on every later scan. Blocked files are "
            "always reported as threats, even if the heuristics miss them.",
            "Caption", True,
        ))
        root.addWidget(verdict_card)

        # -------------------------------------------------- sandboxie/dev ---
        dev_card, dev_body = make_card("Sandboxie integration (optional)", "Launch tools sandboxed", icon="box")
        self.sandboxie_enabled = QCheckBox()
        dev_body.addWidget(_switch_row(
            "Launch helper tools through Sandboxie",
            "Only used by the legacy Tk dashboard tool launcher. Ignored when Sandboxie is absent.",
            self.sandboxie_enabled,
        ))
        sb_row = QHBoxLayout()
        sb_row.setSpacing(10)
        sb_row.addWidget(label("Sandboxie Start.exe", "Muted"))
        self.sandboxie_exe = QLineEdit()
        self.sandboxie_exe.setPlaceholderText(r"C:\Program Files\Sandboxie-Plus\Start.exe (auto-detected if blank)")
        sb_row.addWidget(self.sandboxie_exe, 1)
        sb_row.addWidget(label("Box", "Muted"))
        self.sandboxie_box = QLineEdit()
        self.sandboxie_box.setPlaceholderText("DefaultBox")
        self.sandboxie_box.setFixedWidth(140)
        sb_row.addWidget(self.sandboxie_box)
        dev_body.addLayout(sb_row)
        root.addWidget(dev_card)

        cluster = QHBoxLayout()
        cluster.setSpacing(10)
        self.save_btn = QPushButton("  Save settings")
        self.save_btn.setObjectName("Primary")
        self.save_btn.setIcon(icons.icon("check", T.ACCENT_FG, 15))
        self.save_btn.setFixedHeight(36)
        self.save_btn.clicked.connect(self.save)
        cluster.addWidget(self.save_btn)
        self.reload_btn = QPushButton("  Reload")
        self.reload_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.reload_btn.clicked.connect(self.refresh)
        cluster.addWidget(self.reload_btn)
        self.reset_btn = QPushButton("  Reset to defaults")
        self.reset_btn.setIcon(icons.icon("restore", T.TEXT, 15))
        self.reset_btn.clicked.connect(self.reset_defaults)
        cluster.addWidget(self.reset_btn)
        cluster.addStretch(1)
        self.status = label("", "Caption")
        cluster.addWidget(self.status)
        root.addLayout(cluster)
        root.addStretch(1)
        self.refresh()

    # -------------------------------------------------------------- verdicts ---
    def _refresh_verdicts(self) -> None:
        try:
            import verdicts

            items = verdicts.all_verdicts()
        except Exception:
            items = []
        if not items:
            self.verdict_summary.setText("No verdicts stored.")
            return
        trusted = sum(1 for i in items if i["verdict"] == "trusted")
        blocked = len(items) - trusted
        self.verdict_summary.setText(
            f"{trusted} trusted file(s), {blocked} blocked file(s) — identified by content hash."
        )

    def _set_verdict(self, verdict: str) -> None:
        from PySide6.QtWidgets import QMessageBox

        path = self.trust_path.text().strip().strip('"')
        if not path or not os.path.isfile(path):
            QMessageBox.information(self, "Aegis One", "Enter the path to an existing file.")
            return
        import verdicts

        ok, msg, sha = verdicts.set_for_path(path, verdict)
        self.status.setText(
            f"{'Trusted' if verdict == 'trusted' else 'Blocked'} {os.path.basename(path)} "
            f"({sha[:10]}…)" if ok else f"Failed: {msg}"
        )
        if ok:
            self.trust_path.clear()
        self._refresh_verdicts()

    def _export_verdicts(self) -> None:
        from PySide6.QtWidgets import QFileDialog, QMessageBox

        path, _ = QFileDialog.getSaveFileName(
            self, "Export verdicts", "aegis-verdicts.json", "JSON (*.json)"
        )
        if not path:
            return
        import verdicts

        n = verdicts.export(path)
        QMessageBox.information(self, "Aegis One", f"Exported {n} verdict(s) to\n{path}")

    # ------------------------------------------------------------- binding ---
    def refresh(self) -> None:
        from ..services.backend import load_config

        cfg, err = load_config()
        self._cfg = cfg or {}
        c = self._cfg
        self.max_size.setValue(int(c.get("max_file_size_mb", 50) or 50))
        self.realtime.setChecked(bool(c.get("realtime_enabled") or c.get("realtime_protection")))
        if hasattr(self, "scan_archives"):
            self.scan_archives.setChecked(bool(c.get("scan_archives", True)))
        self._refresh_verdicts()
        paths = c.get("realtime_paths") or []
        self.realtime_paths.setText(";".join(str(p) for p in paths) if isinstance(paths, list) else str(paths))
        self.auto_quarantine.setChecked(bool(c.get("auto_quarantine")))
        self.local_only.setChecked(bool(c.get("local_only_mode", True)))
        self.telemetry.setChecked(bool(c.get("telemetry_enabled")))
        self.external_rep.setChecked(bool(c.get("external_reputation_enabled")))
        self.sandboxie_enabled.setChecked(bool(c.get("sandboxie_launch_tools")))
        self.sandboxie_exe.setText(str(c.get("sandboxie_start_exe") or ""))
        self.sandboxie_box.setText(str(c.get("sandboxie_box") or "DefaultBox"))
        prof = str(c.get("scan_profile") or "balanced")
        self.profile.setCurrentText(prof if prof in ("balanced", "aggressive") else "balanced")
        self.status.setText("Loaded from config/app_config.json" + (f" · {err}" if err else ""))

    def save(self) -> None:
        from ..services.backend import save_config

        cfg = dict(self._cfg)
        cfg.update({
            "max_file_size_mb": int(self.max_size.value()),
            "realtime_enabled": self.realtime.isChecked(),
            "realtime_protection": self.realtime.isChecked(),
            "realtime_paths": [p.strip() for p in self.realtime_paths.text().split(";") if p.strip()],
            "auto_quarantine": self.auto_quarantine.isChecked(),
            "scan_archives": self.scan_archives.isChecked(),
            "local_only_mode": self.local_only.isChecked(),
            "telemetry_enabled": self.telemetry.isChecked(),
            "external_reputation_enabled": self.external_rep.isChecked(),
            "sandboxie_launch_tools": self.sandboxie_enabled.isChecked(),
            "sandboxie_start_exe": self.sandboxie_exe.text().strip(),
            "sandboxie_box": self.sandboxie_box.text().strip() or "DefaultBox",
            "scan_profile": self.profile.currentText(),
        })
        ok, err = save_config(cfg)
        if ok:
            self.status.setText("Saved.")
            win = self.window()
            if hasattr(win, "notify"):
                win.notify("Settings saved", "success")
        else:
            self.status.setText(f"Save failed: {err}")
            QMessageBox.warning(self, "Aegis One", f"Could not save settings:\n{err}")
        self.refresh()

    def reset_defaults(self) -> None:
        if QMessageBox.question(
            self, "Aegis One",
            "Reset supported settings to their defaults?\n\nFiles in quarantine are not touched.",
        ) != QMessageBox.Yes:
            return
        from ..services.backend import save_config

        defaults = {
            "max_file_size_mb": 50,
            "realtime_enabled": False,
            "realtime_protection": False,
            "realtime_paths": [],
            "auto_quarantine": False,
            "local_only_mode": True,
            "telemetry_enabled": False,
            "external_reputation_enabled": False,
            "sandboxie_launch_tools": False,
            "sandboxie_box": "DefaultBox",
            "sandboxie_start_exe": "",
            "scan_profile": "balanced",
        }
        ok, err = save_config(defaults)
        self.refresh()
        if not ok:
            QMessageBox.warning(self, "Aegis One", f"Reset failed: {err}")

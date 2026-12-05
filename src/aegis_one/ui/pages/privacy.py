"""Privacy — data-handling facts and one-click local-data controls.

This page is deliberately plain: it states what is stored, where, and for how
long, and lets the user export or purge it. There is no telemetry and no
network upload anywhere in the app, so the page can say that truthfully.
"""

from __future__ import annotations

import os
import time
from typing import List, Tuple

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QMessageBox, QPushButton, QScrollArea,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    MetricRow, PageHeader, Pill, hline, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T


def _db_files() -> List[Tuple[str, int, float]]:
    import database_manager as db

    base = db.DB_PATH
    out = []
    for suffix in ("", "-wal", "-shm"):
        p = base + suffix
        if os.path.isfile(p):
            st = os.stat(p)
            out.append((os.path.basename(p), st.st_size, st.st_mtime))
    qdir = os.path.join(os.path.dirname(base), "quarantine")
    if os.path.isdir(qdir):
        n = sum(len(files) for _root, _dirs, files in os.walk(qdir))
        out.append(("quarantine/", n, os.stat(qdir).st_mtime))
    return out


def _sizes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}"
        n /= 1024.0
    return f"{n:.0f} GB"


class PrivacyPage(QWidget):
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
            "Privacy",
            "Everything Aegis One knows lives on this device. No account, no cloud, no telemetry.",
        )
        self.refresh_btn = QPushButton("  Refresh")
        self.refresh_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.refresh_btn.clicked.connect(self.refresh)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        pills = QHBoxLayout()
        pills.setSpacing(8)
        pills.addWidget(Pill("Network uploads: none", "success"))
        pills.addWidget(Pill("Telemetry: none", "success"))
        pills.addWidget(Pill("Cloud AI: none", "success"))
        pills.addStretch(1)
        root.addLayout(pills)

        facts_card, facts_body = make_card("What is stored", "All paths are local", icon="database")
        self.row_db = MetricRow("Database", "—")
        self.row_quar = MetricRow("Quarantine", "—")
        self.row_cfg = MetricRow("Settings", "—")
        self.row_logs = MetricRow("Event log", "—")
        for r in (self.row_db, self.row_quar, self.row_cfg, self.row_logs):
            facts_body.addWidget(r)
        root.addWidget(facts_card)

        data_card, data_body = make_card("Local data files", "Sizes and modification time", icon="folder")
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["File", "Size", "Modified"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setMinimumHeight(160)
        style_table(self.table)
        data_body.addWidget(self.table)
        root.addWidget(data_card)

        ctrl_card, ctrl_body = make_card("Your controls", icon="settings")
        row = QHBoxLayout()
        row.setSpacing(10)
        open_btn = QPushButton("  Open data folder")
        open_btn.setIcon(icons.icon("folder", T.TEXT, 15))
        open_btn.clicked.connect(self._open_folder)
        row.addWidget(open_btn)
        export_btn = QPushButton("  Export a copy")
        export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        export_btn.clicked.connect(self._export_hint)
        row.addWidget(export_btn)
        purge_btn = QPushButton("  Purge history…")
        purge_btn.setIcon(icons.icon("trash", T.DANGER, 15))
        purge_btn.clicked.connect(self._purge)
        row.addWidget(purge_btn)
        row.addStretch(1)
        ctrl_body.addLayout(row)
        ctrl_body.addWidget(label(
            "Purging deletes scans, findings and events from the local database. "
            "Quarantined files must be deleted from the Quarantine page (they are real files on disk).",
            "Caption", True,
        ))
        root.addWidget(ctrl_card)

        limits_card, limits_body = make_card("Honest limits", icon="info")
        for txt in [
            "Aegis One cannot see what other software sends over the network; it has no packet visibility.",
            "Findings include the file path and the matched evidence — that is sensitive; treat exports as such.",
            "Sandboxie integration, if enabled, runs programs in a separate sandbox; it is not a privacy shield.",
            "Uninstalling removes the app but leaves av_data.db and quarantine/ unless you delete them.",
        ]:
            limits_body.addWidget(label("•  " + txt, "Muted", wrap=True))
        root.addWidget(limits_card)
        root.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        import database_manager as db

        self.row_db.set_value(db.DB_PATH)
        cfg_path = os.path.join(os.path.dirname(db.DB_PATH), "config.json")
        try:
            import config as cfg_mod

            for attr in ("CONFIG_PATH", "CONFIG_FILE", "_CONFIG_PATH"):
                if getattr(cfg_mod, attr, None):
                    cfg_path = getattr(cfg_mod, attr)
                    break
        except Exception:
            pass
        self.row_cfg.set_value(cfg_path)
        try:
            from quarantine_manager import get_manager

            items = get_manager().list_items()  # type: ignore[attr-defined]
            self.row_quar.set_value(f"{len(items)} item(s)")
        except Exception:
            try:
                self.row_quar.set_value(f"{len(db.get_quarantine_items(500))} item(s)")
            except Exception:
                self.row_quar.set_value("unavailable")
        try:
            n = db.get_events(limit=100000)
            self.row_logs.set_value(f"{len(n)} event(s)")
        except Exception:
            self.row_logs.set_value("unavailable")

        self.table.setRowCount(0)
        for name, size, mtime in _db_files():
            i = self.table.rowCount()
            self.table.insertRow(i)
            label_txt = name if not name.endswith("/") else f"{name} ({int(size)} files)"
            self.table.setItem(i, 0, QTableWidgetItem(label_txt))
            self.table.setItem(i, 1, QTableWidgetItem(_sizes(int(size)) if not name.endswith("/") else "—"))
            self.table.setItem(i, 2, QTableWidgetItem(time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))))

    def _open_folder(self) -> None:
        import subprocess
        import sys

        import database_manager as db

        folder = os.path.dirname(db.DB_PATH)
        try:
            if os.name == "nt":
                os.startfile(folder)  # noqa: S606
            elif sys.platform == "darwin":
                subprocess.Popen(["open", folder])
            else:
                subprocess.Popen(["xdg-open", folder])
        except Exception:
            QMessageBox.information(self, "Aegis One", f"Data folder:\n{folder}")

    def _export_hint(self) -> None:
        QMessageBox.information(
            self, "Export a copy",
            "Use Reports & History → Export, or copy av_data.db while the app is closed.\n\n"
            "Exports contain file paths and matched evidence; store them accordingly.",
        )

    def _purge(self) -> None:
        ok = QMessageBox.question(
            self, "Purge local history",
            "Delete all scans, findings and audit events from the local database?\n\n"
            "Quarantined files stay on disk until you remove them in Quarantine.",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if ok != QMessageBox.Yes:
            return
        try:
            import database_manager as db

            with db._LOCK:
                c = db._conn()
                try:
                    for table in ("findings", "scans", "events"):
                        c.execute(f"DELETE FROM {table}")
                    c.commit()
                finally:
                    c.close()
            db.log_event("info", "privacy", "Local history purged by user")
            win = self.window()
            if hasattr(win, "notify"):
                win.notify("Local history purged", "success")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Aegis One", f"Purge failed:\n{exc}")
        self.refresh()

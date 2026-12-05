"""Scan Center — run, watch and cancel scans with real progress.

Design:
- Mode selector (Quick · Full · Custom) as segmented cards, not plain buttons.
- Live panel: determinate progress bar, counter, current file, threats, elapsed,
  and a scrolling file feed (only real scan events).
- Cancel actually stops the backend at the next file boundary.
- Results panel summarises the finished scan and lists each finding with severity.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea,
    QSizePolicy, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    style_table,
    EmptyState, IconButton, PageHeader, Pill, StatTile, label, make_card,
    semantic_for_severity,
)
from ..theme import icons
from ..theme import tokens as T


class ScanWorker(QThread):
    progress = Signal(int, int, str, int)     # scanned, total, path, threats
    file_done = Signal(str, int, bool)        # path, score, is_threat
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, target: str, mode: str = "folder", profile: str = "balanced"):
        super().__init__()
        self.target = target
        self.mode = mode
        self.profile = profile
        self._orch = None

    def cancel(self) -> None:
        if self._orch is not None:
            self._orch.request_cancel()
        self.requestInterruption()

    def run(self) -> None:
        try:
            from scan_orchestrator import ScanOrchestrator

            self._orch = ScanOrchestrator(profile=self.profile)
            if self.mode == "file":
                res = self._orch.scan_file(self.target)
                self.file_done.emit(self.target, int(res.get("risk_score", 0)), bool(res.get("is_threat")))
                self.finished_ok.emit(res)
                return
            res = self._orch.scan_folder(
                self.target,
                progress_cb=lambda s, t, p, th: self.progress.emit(int(s), int(t), str(p), int(th)),
                should_cancel=self._cancelled,
            )
            self.finished_ok.emit(res)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))

    def _cancelled(self) -> bool:
        return self.isInterruptionRequested()


class ModeCard(QFrame):
    """Selectable scan mode card with icon, title, description and scope list."""

    clicked = Signal(str)

    def __init__(self, key: str, title: str, desc: str, scope: str, icon: str, parent=None):
        super().__init__(parent)
        self.key = key
        self.setObjectName("Card")
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(148)
        self._selected = False

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)
        top = QHBoxLayout()
        ic = QLabel()
        ic.setPixmap(icons.pixmap(icon, T.ACCENT, 20))
        ic.setFixedSize(22, 22)
        top.addWidget(ic)
        top.addStretch(1)
        self.check = QLabel()
        self.check.setFixedSize(18, 18)
        top.addWidget(self.check)
        lay.addLayout(top)
        lay.addWidget(label(title, "H3"))
        d = label(desc, "Muted", wrap=True)
        lay.addWidget(d)
        lay.addStretch(1)
        lay.addWidget(label(scope, "Caption", wrap=True))
        self._restyle()

    def _restyle(self) -> None:
        if self._selected:
            self.setStyleSheet(
                f"QFrame#Card {{ background:{T.ACCENT_SOFT}; border:1px solid {T.ACCENT};"
                f"border-radius:{T.RADIUS}px; }}"
            )
            self.check.setPixmap(icons.pixmap("check", T.ACCENT, 16))
        else:
            self.setStyleSheet("")
            self.check.setPixmap(icons.pixmap("chevron-right", T.TEXT3, 14))

    def set_selected(self, selected: bool) -> None:
        self._selected = selected
        self._restyle()

    def mousePressEvent(self, event):  # noqa: N802
        self.clicked.emit(self.key)
        super().mousePressEvent(event)


class ScanCenterPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker: Optional[ScanWorker] = None
        self._started_at: float = 0.0
        self._mode = "quick"
        self._targets: Dict[str, str] = {}
        self._last_result: Dict[str, Any] = {}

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
            "Scan Center",
            "Choose a scope, watch real progress, cancel at any time. Findings are written to the local database.",
        )
        root.addWidget(header)

        # ------------------------------------------------------ mode cards ---
        modes_card, modes_body = make_card("Scan mode", "One scan at a time", icon="scan")
        modes = QHBoxLayout()
        modes.setSpacing(12)
        home = os.path.expanduser("~")
        quick_target = home
        for name in ("Downloads", "Desktop", "Documents"):
            cand = os.path.join(home, name)
            if os.path.isdir(cand):
                quick_target = cand
                break
        self._targets = {"quick": quick_target, "full": home, "custom": ""}
        self.mode_cards: Dict[str, ModeCard] = {}
        specs = [
            ("quick", "Quick scan", "Fast check of your most exposed folders.",
             f"Scope: {quick_target}", "zap"),
            ("full", "Full scan", "Every file in your user profile, up to the safety limit.",
             "Scope: entire home directory", "scan"),
            ("custom", "Custom scan", "Pick any folder and scan only that.",
             "Scope: you choose", "folder"),
        ]
        for key, title, desc, scope, ic in specs:
            card = ModeCard(key, title, desc, scope, ic)
            card.clicked.connect(self._select_mode)
            self.mode_cards[key] = card
            modes.addWidget(card)
        modes_body.addLayout(modes)

        opt_row = QHBoxLayout()
        opt_row.setSpacing(10)
        opt_row.addWidget(label("Profile", "Muted"))
        from ..components.common import SegmentedControl
        self.profile_seg = SegmentedControl(["balanced", "aggressive"])
        opt_row.addWidget(self.profile_seg)
        opt_row.addSpacing(12)
        self.custom_path = QLineEdit()
        self.custom_path.setPlaceholderText("Custom folder path…")
        self.custom_path.setVisible(False)
        opt_row.addWidget(self.custom_path, 1)
        self.pick_btn = QPushButton("  Browse")
        self.pick_btn.setIcon(icons.icon("folder", T.TEXT, 15))
        self.pick_btn.setVisible(False)
        self.pick_btn.clicked.connect(self._pick_folder)
        opt_row.addWidget(self.pick_btn)
        opt_row.addStretch(1)

        self.start_btn = QPushButton("  Start scan")
        self.start_btn.setObjectName("Primary")
        self.start_btn.setIcon(icons.icon("play", T.ACCENT_FG, 15))
        self.start_btn.setFixedHeight(38)
        self.start_btn.setMinimumWidth(150)
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.clicked.connect(self._start)
        opt_row.addWidget(self.start_btn)

        self.cancel_btn = QPushButton("  Cancel")
        self.cancel_btn.setObjectName("Danger")
        self.cancel_btn.setIcon(icons.icon("stop", T.DANGER, 15))
        self.cancel_btn.setFixedHeight(38)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.setCursor(Qt.PointingHandCursor)
        self.cancel_btn.clicked.connect(self._cancel)
        opt_row.addWidget(self.cancel_btn)
        modes_body.addLayout(opt_row)
        root.addWidget(modes_card)

        # ---------------------------------------------------- live panel ---
        live_card, live_body = make_card("Live status", "Streaming real events from the scanner", icon="pulse")
        stat_row = QHBoxLayout()
        stat_row.setSpacing(12)
        self.tile_scanned = StatTile("Files scanned", "0", "of —", tone="info", icon="file")
        self.tile_threats = StatTile("Threats found", "0", "written to DB", tone="danger", icon="shield-alert")
        self.tile_elapsed = StatTile("Elapsed", "0s", "since start", tone="neutral", icon="clock")
        self.tile_engine = StatTile("Progress", "—", "files / total", tone="accent", icon="pulse")
        for t in (self.tile_scanned, self.tile_threats, self.tile_elapsed, self.tile_engine):
            stat_row.addWidget(t)
        live_body.addLayout(stat_row)

        progress_row = QHBoxLayout()
        progress_row.setSpacing(10)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(10)
        progress_row.addWidget(self.bar, 1)
        self.pct = label("0%", "H3")
        self.pct.setFixedWidth(48)
        self.pct.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        progress_row.addWidget(self.pct)
        live_body.addLayout(progress_row)

        self.current_file = label("Idle — no scan running.", "Mono")
        self.current_file.setTextInteractionFlags(Qt.TextSelectableByMouse)
        live_body.addWidget(self.current_file)

        self.feed = QPlainTextEdit()
        self.feed.setObjectName("Code")
        self.feed.setReadOnly(True)
        self.feed.setMaximumBlockCount(500)
        self.feed.setFixedHeight(150)
        self.feed.setPlaceholderText("Scan events will stream here…")
        live_body.addWidget(self.feed)
        root.addWidget(live_card)

        # ------------------------------------------------------ results ---
        res_card, res_body = make_card("Findings", "Everything the last scan flagged", icon="threat")
        res_top = QHBoxLayout()
        self.result_summary = label("No scan in this session.", "Muted")
        res_top.addWidget(self.result_summary, 1)
        self.export_btn = QPushButton("  Export JSON")
        self.export_btn.setIcon(icons.icon("download", T.TEXT, 15))
        self.export_btn.setEnabled(False)
        self.export_btn.clicked.connect(self._export)
        res_top.addWidget(self.export_btn)
        res_body.addLayout(res_top)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Severity", "File", "Score", "Threat", "Action"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setMinimumHeight(210)
        style_table(self.table)
        res_body.addWidget(self.table)
        self.empty = EmptyState(
            "shield-check", "No findings to review",
            "Run a scan — detected files will appear here with severity and the recommended action.",
            "neutral", compact=True,
        )
        res_body.addWidget(self.empty)
        root.addWidget(res_card)
        root.addStretch(1)

        self._tick_timer = QTimer(self)
        self._tick_timer.timeout.connect(self._tick)
        self._select_mode("quick")

    # -------------------------------------------------------------- modes ---
    def _select_mode(self, key: str) -> None:
        self._mode = key
        for k, card in self.mode_cards.items():
            card.set_selected(k == key)
        is_custom = key == "custom"
        self.custom_path.setVisible(is_custom)
        self.pick_btn.setVisible(is_custom)

    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if path:
            self.custom_path.setText(path)

    def _resolve_target(self) -> str:
        if self._mode == "custom":
            return self.custom_path.text().strip()
        return self._targets.get(self._mode, "")

    # -------------------------------------------------------------- scan ---
    def quick_scan(self) -> None:
        self._select_mode("quick")
        self._start()

    def _start(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(self, "Aegis One", "A scan is already running. Cancel it first.")
            return
        target = self._resolve_target()
        if not target:
            QMessageBox.warning(self, "Aegis One", "Choose a folder first.")
            return
        if not os.path.isdir(target):
            QMessageBox.warning(self, "Aegis One", f"Folder not found:\n{target}")
            return
        if self._mode == "full" and QMessageBox.question(
            self, "Aegis One",
            f"Full scan walks every file in:\n{target}\n\nThis can take a while. Continue?",
        ) != QMessageBox.Yes:
            return

        self.feed.clear()
        self.table.setRowCount(0)
        self.empty.setVisible(False)
        self._last_result = {}
        self.export_btn.setEnabled(False)
        self._started_at = time.time()

        for b in (self.start_btn,):
            b.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.bar.setValue(0)
        self.pct.setText("0%")
        self.tile_scanned.set_value(0)
        self.tile_threats.set_value(0)
        self.tile_elapsed.set_value("0s")
        self.tile_engine.set_value("—")
        self.current_file.setText(f"Starting · {target}")
        self.feed.appendPlainText(f"[start] {self._mode} scan · profile={self.profile_seg.current}")
        self.feed.appendPlainText(f"[target] {target}")
        self._tick_timer.start(1000)

        worker = ScanWorker(target, "folder", self.profile_seg.current)
        worker.progress.connect(self._on_progress)
        worker.finished_ok.connect(self._on_done)
        worker.failed.connect(self._on_failed)
        self._worker = worker
        worker.start()

    def _cancel(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self.cancel_btn.setEnabled(False)
            self.current_file.setText("Cancelling after the current file…")
            self.feed.appendPlainText("[cancel] requested by user")

    def _on_progress(self, scanned: int, total: int, path: str, threats: int) -> None:
        pct = int((scanned / total) * 100) if total else 0
        self.bar.setValue(pct)
        self.pct.setText(f"{pct}%")
        self.tile_scanned.set_value(scanned)
        self.tile_scanned.set_caption(f"of {total} files")
        self.tile_threats.set_value(threats)
        self.tile_engine.set_value(f"{scanned}/{total}" if total else "—")
        if path:
            name = path if len(path) < 96 else "…" + path[-93:]
            self.current_file.setText(name)
            if scanned % 25 == 0:
                self.feed.appendPlainText(f"[{scanned}/{total}] {name}")

    def _on_done(self, result: Dict[str, Any]) -> None:
        self._last_result = result
        self._tick_timer.stop()
        self.start_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        status = str(result.get("status", "completed"))
        scanned = int(result.get("scanned", 0) or 0)
        total = int(result.get("total_files", scanned) or scanned)
        threats = int(result.get("threats", 0) or 0)
        findings = result.get("findings", []) or []

        self.bar.setValue(100 if status == "completed" else self.bar.value())
        if status == "completed":
            self.pct.setText("100%")
        self.tile_scanned.set_value(scanned)
        self.tile_scanned.set_caption(f"of {total} files")
        self.tile_threats.set_value(threats)
        self.tile_engine.set_value(f"{scanned}/{total}" if total else str(scanned))
        elapsed = float(result.get("duration_seconds", time.time() - self._started_at) or 0)
        self.tile_elapsed.set_value(f"{elapsed:.1f}s")

        self.feed.appendPlainText(f"[done] status={status} scanned={scanned} threats={threats} errors={result.get('errors', 0)}")
        if status == "cancelled":
            self.current_file.setText("Scan cancelled by user.")
            self.result_summary.setText(f"Cancelled after {scanned} of {total} files.")
        elif status == "partial":
            self.current_file.setText("Stopped at the safety limit.")
            self.result_summary.setText(f"Partial scan · {scanned} files · safety limit reached.")
        else:
            self.current_file.setText(f"Completed · {scanned} files in {elapsed:.1f}s.")
            self.result_summary.setText(
                f"{scanned} files · {threats} threat(s) · {result.get('suspicious', 0)} suspicious · "
                f"{result.get('clean', 0)} clean · {result.get('errors', 0)} errors"
            )

        self.table.setRowCount(0)
        for f in findings:
            row = self.table.rowCount()
            self.table.insertRow(row)
            sev = str(f.get("severity", "medium"))
            tone = semantic_for_severity(sev)
            sev_item = QTableWidgetItem(sev.upper())
            sev_item.setForeground(Qt.red if tone == "danger" else Qt.yellow if tone == "warning" else Qt.gray)
            cells = [
                sev_item,
                QTableWidgetItem(str(f.get("file", ""))),
                QTableWidgetItem(str(f.get("risk_score", ""))),
                QTableWidgetItem(str(f.get("threat_name") or "—")),
                QTableWidgetItem(str(f.get("recommended_action") or "review")),
            ]
            for c, item in enumerate(cells):
                self.table.setItem(row, c, item)
        self.empty.setVisible(not findings)
        self.table.setVisible(bool(findings))
        self.export_btn.setEnabled(bool(result))

        win = self.window()
        if hasattr(win, "notify"):
            win.notify(
                f"Scan {status}: {scanned} files · {threats} threat(s)",
                "danger" if threats else ("success" if status == "completed" else "warning"),
            )
        if hasattr(win, "set_scan_status"):
            win.set_scan_status(f"Last scan: {status} · {scanned} files · {threats} threats")
        if hasattr(win, "on_scan_finished"):
            win.on_scan_finished()

    def _on_failed(self, message: str) -> None:
        self._tick_timer.stop()
        self.start_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.current_file.setText(f"Failed: {message}")
        self.feed.appendPlainText(f"[error] {message}")
        QMessageBox.critical(self, "Aegis One", f"Scan failed:\n{message}")

    def _tick(self) -> None:
        if self._started_at and self.cancel_btn.isEnabled():
            self.tile_elapsed.set_value(f"{int(time.time() - self._started_at)}s")

    def _export(self) -> None:
        if not self._last_result:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export scan report", "aegis-scan.json", "JSON (*.json)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._last_result, f, indent=2, ensure_ascii=False)
            win = self.window()
            if hasattr(win, "notify"):
                win.notify(f"Report saved: {os.path.basename(path)}", "success")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", f"Export failed: {exc}")

    def refresh(self) -> None:
        """Called by the shell on navigation; never disturbs a running scan."""
        pass

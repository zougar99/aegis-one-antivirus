import json
import os
import time

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QFileDialog, QGridLayout, QHBoxLayout, QLabel, QMessageBox, QProgressBar,
    QPushButton, QTextEdit, QVBoxLayout, QWidget
)

from ..components.common import make_card
from ..theme import tokens as T


class ScanWorker(QThread):
    progress = Signal(str)
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, target: str, mode: str):
        super().__init__()
        self.target = target
        self.mode = mode  # file|folder

    def run(self):
        try:
            from scan_orchestrator import ScanOrchestrator
            orch = ScanOrchestrator()
            self.progress.emit(f"Scanning: {self.target}")
            if self.mode == "file":
                res = orch.scan_file(self.target)
            else:
                if hasattr(orch, "scan_folder"):
                    res = orch.scan_folder(self.target)
                else:
                    res = {"status": "unsupported", "message": "Folder scan not available in current orchestrator", "target": self.target}
            if not isinstance(res, dict):
                res = {"result": res}
            self.finished_ok.emit(res)
        except Exception as e:
            self.failed.emit(str(e))


class ScanCenterPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._worker = None
        self._start_ts = None
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        h = QLabel("Scan Center")
        h.setObjectName("H1")
        root.addWidget(h)

        # Modes
        mode_card, ml = make_card()
        ml.addWidget(QLabel("Scan Modes"))
        row = QHBoxLayout()
        self.quick_btn = QPushButton("Quick Scan")
        self.quick_btn.setObjectName("Primary")
        self.full_btn = QPushButton("Full System Scan")
        self.custom_file_btn = QPushButton("Custom Scan: File")
        self.custom_folder_btn = QPushButton("Custom Scan: Folder")
        for b in [self.quick_btn, self.full_btn, self.custom_file_btn, self.custom_folder_btn]:
            row.addWidget(b)
        row.addStretch(1)
        ml.addLayout(row)
        note = QLabel("Scans run asynchronously via backend orchestrator. Progress percentage is not fabricated; backend does not provide granular progress callbacks.")
        note.setObjectName("Muted")
        note.setWordWrap(True)
        ml.addWidget(note)
        root.addWidget(mode_card)

        # Live status
        live_card, ll = make_card()
        ll.addWidget(QLabel("Live Scan Status"))
        grid = QGridLayout()
        self.stage_lbl = QLabel("Stage: Idle")
        self.file_lbl = QLabel("Current target: -")
        self.elapsed_lbl = QLabel("Elapsed: 0s")
        self.scanned_lbl = QLabel("Files scanned: -")
        self.threats_lbl = QLabel("Threats detected: -")
        self.stage_lbl.setObjectName("Muted")
        for w in [self.file_lbl, self.elapsed_lbl, self.scanned_lbl, self.threats_lbl]:
            w.setObjectName("Muted")
            w.setWordWrap(True)
        grid.addWidget(self.stage_lbl, 0, 0)
        grid.addWidget(self.elapsed_lbl, 0, 1)
        grid.addWidget(self.file_lbl, 1, 0, 1, 2)
        grid.addWidget(self.scanned_lbl, 2, 0)
        grid.addWidget(self.threats_lbl, 2, 1)
        ll.addLayout(grid)
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)  # indeterminate while running
        self.bar.setVisible(False)
        ll.addWidget(self.bar)
        ctrl = QHBoxLayout()
        self.cancel_btn = QPushButton("Cancel Scan")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.setToolTip("Cancellation not supported by current backend orchestrator")
        ctrl.addWidget(self.cancel_btn)
        ctrl.addStretch(1)
        ll.addLayout(ctrl)
        root.addWidget(live_card)

        # Results
        res_card, rl = make_card()
        rl.addWidget(QLabel("Scan Results / Detailed Report"))
        self.results = QTextEdit()
        self.results.setReadOnly(True)
        self.results.setMinimumHeight(260)
        rl.addWidget(self.results)
        root.addWidget(res_card)
        root.addStretch(1)

        self.quick_btn.clicked.connect(self.quick_scan)
        self.full_btn.clicked.connect(self.full_scan)
        self.custom_file_btn.clicked.connect(self.custom_file_scan)
        self.custom_folder_btn.clicked.connect(self.custom_folder_scan)

    def _set_running(self, running: bool, target: str = "-"):
        self.bar.setVisible(running)
        self.bar.setRange(0, 0 if running else 1)
        for b in [self.quick_btn, self.full_btn, self.custom_file_btn, self.custom_folder_btn]:
            b.setEnabled(not running)
        self.cancel_btn.setEnabled(False)  # honest: backend has no cancel
        if running:
            self._start_ts = time.time()
            self.stage_lbl.setText("Stage: Scanning (backend running)")
            self.file_lbl.setText(f"Current target: {target}")
            self.scanned_lbl.setText("Files scanned: pending backend result")
            self.threats_lbl.setText("Threats detected: pending backend result")
            self._timer.start(500)
        else:
            self._timer.stop()

    def _tick(self):
        if self._start_ts:
            self.elapsed_lbl.setText(f"Elapsed: {int(time.time() - self._start_ts)}s")

    def _start(self, target: str, mode: str, label: str):
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, "Aegis One", f"Target not found:\n{target}")
            return
        if self._worker and self._worker.isRunning():
            QMessageBox.information(self, "Aegis One", "A scan is already running.")
            return
        self._set_running(True, target)
        self.results.append(f"\n=== {label} ===\nTarget: {target}")
        self._worker = ScanWorker(target, mode)
        self._worker.progress.connect(lambda m: self.stage_lbl.setText(f"Stage: {m}"))
        self._worker.failed.connect(self._on_failed)
        self._worker.finished_ok.connect(lambda r: self._on_done(label, r))
        self._worker.finished.connect(lambda: self._set_running(False))
        self._worker.start()

    def _on_failed(self, msg):
        self.stage_lbl.setText("Stage: Failed")
        self.scan_status_style_error(msg)
        self.results.append(f"ERROR: {msg}")

    def scan_status_style_error(self, msg):
        self.file_lbl.setText(f"Error: {msg}")

    def _on_done(self, label, res: dict):
        status = str(res.get("status") or res.get("scan_status") or "completed").lower()
        if status in ("unsupported", "error", "missing"):
            self.stage_lbl.setText(f"Stage: {status.capitalize()}")
            self.file_lbl.setText(f"Result: {res.get('message') or res.get('error') or status}")
        elif status == "partial":
            self.stage_lbl.setText("Stage: Partial (limit reached)")
        else:
            self.stage_lbl.setText("Stage: Completed")
        scanned = res.get("scanned", res.get("files_scanned", res.get("total_files", "-")))
        threats = res.get("threats", res.get("threats_found", res.get("detections_count", "-")))
        suspicious = res.get("suspicious", "-")
        clean = res.get("clean", "-")
        duration = int(time.time() - self._start_ts) if self._start_ts else res.get("duration_seconds", "-")
        self.scanned_lbl.setText(f"Files scanned: {scanned}")
        self.threats_lbl.setText(f"Threats detected: {threats}")
        recommended = res.get("recommended_action")
        if recommended is None:
            recommended = "review" if threats not in (0, "-", None, "0") else "none"
        summary = {
            "scan": label,
            "target": res.get("target", res.get("file_path", res.get("file", ""))),
            "files_scanned": scanned,
            "threats_detected": threats,
            "suspicious": suspicious,
            "clean": clean,
            "duration_seconds": duration,
            "recommended_action": recommended,
            "status": status,
            "message": res.get("message", ""),
        }
        self.results.append(json.dumps(summary, indent=2, ensure_ascii=False))
        self.results.append("Details:\n" + json.dumps(res, indent=2, ensure_ascii=False)[:6000])

    def quick_scan(self):
        home = os.path.expanduser("~")
        target = os.path.join(home, "Downloads")
        if not os.path.isdir(target):
            target = home
        self._start(target, "folder", "Quick Scan")

    def full_scan(self):
        target = os.path.expanduser("~")
        if QMessageBox.question(self, "Aegis One", f"Full system scan can take a long time.\n\nTarget: {target}\n\nContinue?") != QMessageBox.Yes:
            return
        self._start(target, "folder", "Full System Scan")

    def custom_file_scan(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if path:
            self._start(path, "file", "Custom File Scan")

    def custom_folder_scan(self):
        path = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if path:
            self._start(path, "folder", "Custom Folder Scan")

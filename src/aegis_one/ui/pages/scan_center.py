import os
from PySide6.QtCore import QThread
from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QLabel, QPushButton, QTextEdit, QVBoxLayout, QWidget

from ..components.common import make_card
from ..theme import tokens as T
from ..workers.scan_worker import ScanWorker


class ScanCenterPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._thread = None
        self._worker = None
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        h = QLabel("Scan Center")
        h.setObjectName("H1")
        root.addWidget(h)

        card, lay = make_card()
        lay.addWidget(QLabel("Scan Actions"))
        row = QHBoxLayout()
        self.file_btn = QPushButton("Scan File")
        self.file_btn.setObjectName("Primary")
        self.folder_btn = QPushButton("Scan Folder")
        self.quick_btn = QPushButton("Quick Scan (Downloads)")
        row.addWidget(self.file_btn)
        row.addWidget(self.folder_btn)
        row.addWidget(self.quick_btn)
        row.addStretch(1)
        lay.addLayout(row)
        self.status = QLabel("Idle. Backend: existing ScanOrchestrator (baseline).")
        self.status.setObjectName("Muted")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        root.addWidget(card)

        out_card, ol = make_card()
        ol.addWidget(QLabel("Result"))
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(280)
        ol.addWidget(self.output)
        root.addWidget(out_card)
        root.addStretch(1)

        self.file_btn.clicked.connect(self.scan_file)
        self.folder_btn.clicked.connect(self.scan_folder)
        self.quick_btn.clicked.connect(self.quick_scan)

    def _start_scan(self, target, scan_type="file"):
        if not target:
            return
        if self._thread and self._thread.isRunning():
            self.status.setText("Scan already running...")
            return
        self.status.setText(f"Scanning: {target}")
        self.output.append(f"\n> Scanning {target} ({scan_type})")
        self._thread = QThread(self)
        self._worker = ScanWorker(target, scan_type)
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(lambda m: self.status.setText(m))
        self._worker.failed.connect(self._on_failed)
        self._worker.finished.connect(self._on_finished)
        self._worker.finished.connect(self._thread.quit)
        self._worker.failed.connect(self._thread.quit)
        self._thread.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _on_failed(self, msg):
        self.status.setText(f"Error: {msg}")
        self.output.append(f"ERROR: {msg}")

    def _on_finished(self, result):
        self.status.setText("Scan complete.")
        import json
        self.output.append(json.dumps(result, indent=2, ensure_ascii=False)[:8000])

    def scan_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select file to scan")
        if path:
            self._start_scan(path, "file")

    def scan_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if path:
            self._start_scan(path, "folder")

    def quick_scan(self):
        dl = os.path.join(os.path.expanduser("~"), "Downloads")
        self._start_scan(dl if os.path.isdir(dl) else os.path.expanduser("~"), "folder")

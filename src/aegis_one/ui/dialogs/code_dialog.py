"""CodeDialog — inspect one file with syntax highlighting, from anywhere in the app.

Used by Persistence (the autorun's target script), File Integrity (a changed
file), Quarantine (what was actually isolated) and the Code Inspector page.

The header deliberately leads with the honest facts: language, size, line count
and — the part that matters in an antivirus — which suspicious APIs appear in
the file. If nothing is flagged it says so plainly rather than implying safety.
"""

from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QLineEdit, QPushButton,
    QVBoxLayout,
)

from ..components.common import Pill, label
from ..theme import icons
from ..theme import tokens as T
from ..widgets.codeview import CodeView


class CodeDialog(QDialog):
    def __init__(self, path: str, parent=None, *, title: str = ""):
        super().__init__(parent)
        self.setWindowTitle(title or f"Inspect — {os.path.basename(path) or path}")
        self.resize(1000, 680)
        self._path = path

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        head = QHBoxLayout()
        head.setSpacing(10)
        col = QVBoxLayout()
        col.setSpacing(2)
        col.addWidget(label(os.path.basename(path) or "(no file)", "H3"))
        self.path_label = label(path, "Caption")
        self.path_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        col.addWidget(self.path_label)
        head.addLayout(col, 1)

        self.lang_pill = Pill("detecting…", "neutral", dot=False)
        self.size_pill = Pill("—", "neutral", dot=False)
        head.addWidget(self.lang_pill, 0, Qt.AlignTop)
        head.addWidget(self.size_pill, 0, Qt.AlignTop)
        root.addLayout(head)

        find_row = QHBoxLayout()
        find_row.setSpacing(8)
        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Find in file…")
        self.find_input.returnPressed.connect(self._find)
        find_row.addWidget(self.find_input, 1)
        find_btn = QPushButton("  Find")
        find_btn.setIcon(icons.icon("search", T.TEXT, 14))
        find_btn.clicked.connect(self._find)
        find_row.addWidget(find_btn)
        root.addLayout(find_row)

        self.view = CodeView(self)
        self.view.set_source(path)
        root.addWidget(self.view, 1)

        self.hits_pill = Pill("no suspicious API calls", "success", dot=False)
        hits_row = QHBoxLayout()
        hits_row.addWidget(self.hits_pill, 0, Qt.AlignLeft)
        hits_row.addStretch(1)
        self.stats_label = label("", "Caption")
        hits_row.addWidget(self.stats_label)
        root.addLayout(hits_row)

        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        root.addWidget(buttons)

        self._refresh_header()

    def _refresh_header(self) -> None:
        self.lang_pill.set(self.view.language_label, "info")
        try:
            size = os.path.getsize(self._path)
            self.size_pill.set(f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / 1024 / 1024:.1f} MB",
                               "neutral")
        except OSError:
            self.size_pill.set("unreadable", "warning")
        st = self.view.file_stats()
        self.stats_label.setText(f"{st['lines']} lines · {st['chars']:,} characters")
        hits = self.view.suspicious
        if hits:
            self.hits_pill.set(f"{len(hits)} suspicious API call(s): " + ", ".join(hits[:4]), "warning")
        else:
            self.hits_pill.set("no known-suspicious API calls in this file", "success")

    def _find(self) -> None:
        needle = self.find_input.text()
        if needle and not self.view.find_text(needle):
            self.find_input.setStyleSheet(f"border-color:{T.WARNING};")
        else:
            self.find_input.setStyleSheet("")


def open_code_dialog(parent, path: str, *, title: str = "") -> None:
    """Convenience: show the dialog modally, never raise on a missing file."""
    if not path:
        return
    CodeDialog(path, parent, title=title).exec()

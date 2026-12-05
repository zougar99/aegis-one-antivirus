"""Code Inspector — read and write code with syntax highlighting, honestly scored.

Why this is an antivirus page and not a text editor gimmick: payloads *are*
code. The two things that matter when you are looking at a script you did not
write are

    1. what language is it, and
    2. which API calls in it are the ones malware abuses.

This page answers both, then gets out of the way. It also doubles as the first
open-source-friendly surface in the product: drop a script in, read it in a real
editor view, and run the same heuristic scorer the scanner uses to see exactly
which lines fired.

Scope, stated plainly on the page: it is a viewer plus a heuristic scorer. It
does not execute, compile, lint or debug anything. It does not claim to be an
IDE.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase, QTextCharFormat, QColor, QTextCursor
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QHBoxLayout, QLineEdit, QMessageBox, QPushButton,
    QScrollArea, QSizePolicy, QSplitter, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from ..components.common import (
    EmptyState, PageHeader, Pill, StatTile, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T
from ..theme.syntax import LANGUAGE_LABELS, detect_language, tokenize
from ..widgets.codeview import CodeView


class CodeInspectorPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._path: Optional[str] = None
        self._findings: List[Dict[str, Any]] = []

        # No outer QScrollArea here: the editor is the page, and wrapping it in
        # a scroll area squeezed it to a few visible lines. The whole page is
        # one splitter instead, so the editor and the findings table share the
        # height and the user can drag the divider.
        self.setObjectName("PageBody")
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(12)

        header = PageHeader(
            "Code Inspector",
            "Read a script with syntax highlighting and see which known-abused API calls fire. Heuristic only — nothing is executed.",
        )
        self.open_btn = QPushButton("  Open file")
        self.open_btn.setObjectName("Primary")
        self.open_btn.setIcon(icons.icon("folder", T.ACCENT_FG, 15))
        self.open_btn.clicked.connect(self.open_file)
        header.add_action(self.open_btn)
        root.addWidget(header)

        # ---- path bar
        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Paste a path or use Open file…")
        self.path_input.returnPressed.connect(self.load_path)
        bar.addWidget(self.path_input, 1)
        load_btn = QPushButton("  Load")
        load_btn.setIcon(icons.icon("search", T.TEXT, 15))
        load_btn.clicked.connect(lambda: self.load_path(self.path_input.text()))
        bar.addWidget(load_btn)
        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Find…")
        self.find_input.setMaximumWidth(190)
        self.find_input.returnPressed.connect(self._find)
        bar.addWidget(self.find_input)
        root.addLayout(bar)

        # ---- tiles
        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_lang = StatTile("Language", "—", "detected", tone="info", icon="file")
        self.tile_lines = StatTile("Lines", "0", "in file", tone="neutral", icon="report")
        self.tile_risk = StatTile("Risk", "0", "heuristic score", tone="neutral", icon="pulse")
        self.tile_calls = StatTile("Flagged calls", "0", "known-abused APIs", tone="neutral", icon="threat")
        for t in (self.tile_lang, self.tile_lines, self.tile_risk, self.tile_calls):
            tiles.addWidget(t)
        root.addLayout(tiles)

        # ---- editor (placeholder until a file is loaded)
        self.empty = EmptyState(
            "file", "No file loaded",
            "Open a .py, .ps1, .sh, .js, .json, .yaml, .cs, .java, .go, .rs or .sql file. "
            "Bundled sample scripts are under assets/samples/code.",
            "neutral", compact=True,
        )
        root.addWidget(self.empty)

        self.editor = CodeView(self)
        self.editor.setMinimumHeight(240)
        self.editor.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

        findings_card, findings_body = make_card(
            "What the heuristics flagged", "Same scorer the scanner uses — read the reasons", icon="shield-alert",
        )
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Weight", "Rule", "Why"])
        style_table(self.table)
        self.table.setMinimumHeight(120)
        findings_body.addWidget(self.table)

        split = QSplitter(Qt.Vertical)
        split.setChildrenCollapsible(False)
        split.addWidget(self.editor)
        split.addWidget(findings_card)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([620, 220])
        split.setStyleSheet(f"QSplitter::handle {{ background: {T.BORDER}; height: 1px; }}")
        root.addWidget(split, 1)

        self.footer = label(
            "Aegis One does not execute, compile or debug code. Highlighted calls are known-abused APIs, "
            "not proof of malware — read the reasons and judge.",
            "Caption", True,
        )
        root.addWidget(self.footer)
        self._set_visible_editor(False)

    # ------------------------------------------------------------------ io ---
    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open a file to inspect", "", "Code (*.py *.ps1 *.sh *.js *.ts *.json *.yaml *.yml *.cs *.java *.c *.cpp *.go *.rs *.sql *.bat *.cmd);;All files (*)",
        )
        if path:
            self.load_path(path)

    def load_path(self, path: str) -> None:
        path = (path or "").strip().strip('"')
        if not path:
            return
        if not os.path.isfile(path):
            QMessageBox.warning(self, "Aegis One", f"Not a file:\n{path}")
            return
        self._path = path
        self.path_input.setText(path)
        self.editor.set_source(path)
        self._set_visible_editor(True)
        self._refresh()

    # ------------------------------------------------------------- analysis ---
    def _refresh(self) -> None:
        st = self.editor.file_stats()
        lang = self.editor.language
        self.tile_lang.set_value(LANGUAGE_LABELS.get(lang, lang.title()))
        self.tile_lines.set_value(st["lines"])

        hits = self.editor.suspicious
        self.tile_calls.set_value(len(hits), "warning" if hits else "success")

        risk = self._heuristic_risk()
        self.tile_risk.set_value(risk, "danger" if risk >= 60 else "warning" if risk >= 25 else "success")

        self._findings = self._score_lines()
        why = getattr(self, "_risk_reasons", [])
        lead = ("Why the score: " + "; ".join(why) + ".  ") if why else "No risk combination found.  "
        self.footer.setText(
            lead
            + "Aegis One does not execute, compile or debug code. Highlighted calls are known-abused APIs, "
            "not proof of malware — read the reasons and judge."
        )
        self.table.setRowCount(0)
        for f in self._findings:
            r = self.table.rowCount()
            self.table.insertRow(r)
            self.table.setItem(r, 0, QTableWidgetItem(str(f["weight"])))
            self.table.setItem(r, 1, QTableWidgetItem(f["rule"]))
            self.table.setItem(r, 2, QTableWidgetItem(f["why"]))

    def _heuristic_risk(self) -> int:
        """Small, explainable score built from *combinations*, not single words.

        A lone `curl` or `eval` is ordinary code. What is not ordinary is
        download-then-execute, an encoded blob, a hidden window launch, or a
        network fetch in a file that also writes to a Run key. Scoring single
        tokens is what makes naive scanners cry wolf on every deploy script, so
        the weights below only fire on evidence of composition.
        """
        text = self.editor.toPlainText().lower()
        hits = set(self.editor.suspicious)
        score = 0
        reasons: List[str] = []

        net = bool(hits & {"curl", "wget", "invoke-webrequest", "iwr",
                           "downloadstring", "net.webclient", "fetch"})
        interp = bool(hits & {"iex", "invoke-expression", "eval", "exec",
                              "bash", "sh", "os.system", "start-process",
                              "process.start", "cmd.exe"})
        # 1. download piped into an interpreter — the classic one-liner
        if net and ("| sh" in text or "| bash" in text or "| iex" in text
                    or "invoke-expression" in text or "iex" in text):
            score += 45
            reasons.append("network fetch piped into an interpreter")
        elif net and interp:
            score += 30
            reasons.append("network fetch plus a process/execute call")
        elif net:
            score += 8
            reasons.append("network fetch (common in installers)")

        # 2. encoded payload
        if "-enc" in text or "-encodedcommand" in text or "frombase64string" in text:
            score += 25
            reasons.append("encoded command / base64 decode")
        # 3. hidden execution
        if "-windowstyle hidden" in text or "-w hidden" in text or "hidden']" in text:
            score += 15
            reasons.append("launches hidden")
        # 4. persistence write in the same file as network activity
        if net and ("currentversion\\run" in text or "set-itemproperty" in text
                    or "schtasks" in text or "crontab" in text):
            score += 20
            reasons.append("persistence write alongside network activity")
        # 5. dynamic code loading
        if hits & {"assembly.load", "add-type", "pickle.loads", "marshal.loads", "defineclass"}:
            score += 20
            reasons.append("loads code at runtime")
        # very long single line = obfuscated blob
        longest = max((len(ln) for ln in text.splitlines()), default=0)
        if longest > 700:
            score += 10
            reasons.append("a single line over 700 characters (obfuscation)")

        self._risk_reasons = reasons
        if not reasons:
            score = 0
        return max(0, min(100, score))

    def _score_lines(self) -> List[Dict[str, Any]]:
        text = self.editor.toPlainText()
        lang = self.editor.language
        out: List[Dict[str, Any]] = []
        for i, line in enumerate(text.splitlines(), 1):
            for kind, tok in tokenize(line, lang):
                if kind != "danger":
                    continue
                out.append({
                    "weight": 30,
                    "rule": "Abused API",
                    "why": f"line {i}: {tok}",
                })
            low = line.lower()
            if "-enc" in low or "-encodedcommand" in low:
                out.append({"weight": 25, "rule": "Encoded command", "why": f"line {i}: -enc / -EncodedCommand"})
            if "frombase64string" in low:
                out.append({"weight": 20, "rule": "Base64 decoder", "why": f"line {i}: FromBase64String"})
        # de-duplicate line noise
        seen, uniq = set(), []
        for f in out:
            key = (f["rule"], f["why"])
            if key not in seen:
                seen.add(key)
                uniq.append(f)
        return uniq[:40]

    # --------------------------------------------------------------- helpers ---
    def _set_visible_editor(self, visible: bool) -> None:
        self.editor.setVisible(visible)
        self.table.parentWidget().setVisible(visible)
        self.empty.setVisible(not visible)

    def _find(self) -> None:
        needle = self.find_input.text()
        if needle:
            self.editor.find_text(needle)

    def refresh(self) -> None:
        if self._path:
            self._refresh()

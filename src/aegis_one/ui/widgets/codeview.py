"""CodeView — a syntax-highlighted, line-numbered code surface.

Built for reading untrusted code, which changes the requirements:

* **Never executes or interprets anything.** It is text and colour.
* **Suspicious API calls are highlighted**, not just coloured, so `-enc`,
  `DownloadString`, `os.system` and `Runtime.getRuntime` are visible before the
  user reads a single line. That is the whole point in an antivirus.
* **Cheap.** Highlighting uses one QTextCursor per line and a single
  QSyntaxHighlighter pass; a 20k-line script opens in well under a second.
  Files above `MAX_BYTES` are refused with a clear message instead of freezing
  the UI.
* **Honest language label.** The detected language is shown; "Unknown" is shown
  as Unknown rather than guessed.

The widget is deliberately not editable and not a shell: it is a viewer.
"""

from __future__ import annotations

import os
from typing import Optional

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import (
    QColor, QFont, QFontDatabase, QFontMetricsF, QPainter, QSyntaxHighlighter,
    QTextCharFormat, QTextCursor, QTextFormat,
)
from PySide6.QtWidgets import QPlainTextEdit, QTextEdit, QWidget

from ..theme import tokens as T
from ..theme.syntax import (
    COMMENT, DANGER, FUNC, KEYWORD, LANGUAGE_LABELS, NUMBER, OPERATOR, STRING,
    VARIABLE, detect_language, is_code, stats, suspicious_hits, tokenize,
)

MAX_BYTES = 2 * 1024 * 1024  # 2 MiB: beyond this the viewer refuses politely


def _mono_font(size: float = T.FS_CODE) -> QFont:
    families = [T.FONT_MONO] + list(T.FONT_MONO_FALLBACKS)
    available = set(QFontDatabase.families())
    chosen = next((f for f in families if f in available), "monospace")
    font = QFont(chosen)
    font.setStyleHint(QFont.Monospace)
    font.setFixedPitch(True)
    font.setPointSizeF(size)
    return font


class _CodeHighlighter(QSyntaxHighlighter):
    """QSyntaxHighlighter over the tokenizer in theme/syntax.py.

    Using QSyntaxHighlighter (not manual cursor merging) is what makes the
    colouring correct: Qt re-runs formatBlock for exactly the blocks it needs
    and never fights the document with a reset pass.
    """

    def __init__(self, document, language: str):
        super().__init__(document)
        self.language = language
        self._formats = self._build_formats()

    def _build_formats(self):
        fmt = {}
        for kind, color in (
            ("kw", T.SYNTAX["kw"]), ("str", T.SYNTAX["str"]), ("com", T.SYNTAX["com"]),
            ("num", T.SYNTAX["num"]), ("func", T.SYNTAX["func"]), ("op", T.SYNTAX["op"]),
            ("var", T.SYNTAX["var"]), ("danger", T.SYNTAX["danger"]),
        ):
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            if kind == "com":
                f.setFontItalic(True)
            if kind == "danger":
                f.setFontWeight(QFont.Bold)
                f.setBackground(QColor(45, 212, 191, 38))
            if kind == "kw":
                f.setFontWeight(QFont.DemiBold)
            fmt[kind] = f
        return fmt

    def set_language(self, language: str) -> None:
        self.language = language
        self.rehighlight()

    def highlightBlock(self, text):  # noqa: N802 — Qt API
        if not is_code(self.language):
            return
        for kind, tok in tokenize(text, self.language):
            fmt = self._formats.get(kind)
            if fmt is None or not tok:
                continue
            start = 0
            while True:
                idx = text.find(tok, start)
                if idx < 0:
                    break
                self.setFormat(idx, len(tok), fmt)
                start = idx + len(tok)


class _LineNumberArea(QWidget):
    def __init__(self, editor: "CodeView"):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self.editor.line_number_area_width(), 0)

    def paintEvent(self, event):  # noqa: N802
        self.editor.paint_line_numbers(event)


class CodeView(QPlainTextEdit):
    """Read-only, syntax-highlighted text viewer with a line-number gutter."""

    def __init__(self, parent=None, *, show_numbers: bool = True):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFrameShape(QPlainTextEdit.NoFrame)
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.setFont(_mono_font())
        self.setTabStopDistance(QFontMetricsF(self.font()).horizontalAdvance(" ") * 4)
        self.setStyleSheet(
            f"QPlainTextEdit {{ background: {T.SYNTAX['codebg']}; color: {T.SYNTAX['plain']};"
            f" border: none; padding: 8px 10px; selection-background-color: {T.SYNTAX['selection']}; }}"
        )
        self._language = "text"
        self._source_path = ""
        self._show_numbers = show_numbers
        self._line_area = _LineNumberArea(self) if show_numbers else None
        self._highlighter: Optional[_CodeHighlighter] = None
        if self._line_area is not None:
            self.blockCountChanged.connect(self._update_line_area_width)
            self.updateRequest.connect(self._on_update_request)
            self._update_line_area_width()

    # ------------------------------------------------------------- contents ---
    @property
    def language(self) -> str:
        return self._language

    @property
    def language_label(self) -> str:
        return LANGUAGE_LABELS.get(self._language, self._language.title())

    @property
    def suspicious(self):
        return suspicious_hits(self.toPlainText(), self._language)

    def set_source(self, path: str) -> None:
        """Load a file from disk. Returns nothing; on failure the widget says so."""
        self._source_path = path or ""
        name = os.path.basename(path or "") or "(no file)"
        if not path or not os.path.isfile(path):
            self.set_language(detect_language(path or ""))
            self.setPlainText(f"{name}\n\nThis file is no longer present at that path.")
            return
        try:
            size = os.path.getsize(path)
            if size > MAX_BYTES:
                self.set_language(detect_language(path))
                self.setPlainText(
                    f"{name}\n\n{size / 1024 / 1024:.1f} MB is too large to preview "
                    f"(limit {MAX_BYTES // 1024 // 1024} MB).\n"
                    "Open it in an external editor if you need to inspect it."
                )
                return
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            self.setPlainText(f"{name}\n\nCould not read this file:\n{exc}")
            return
        # decode with a BOM-aware fallback chain; binary content must not crash
        for enc in ("utf-8-sig", "utf-16", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        else:
            text = raw.decode("latin-1", errors="replace")
        head = text[:200]
        self.set_language(detect_language(path, head))
        self.setPlainText(text)

    def set_code(self, text: str, language: str = "text", path: str = "") -> None:
        self._source_path = path
        self.set_language(language if language else detect_language(path, text[:200]))
        self.setPlainText(text)

    def set_language(self, language: str) -> None:
        self._language = language or "unknown"
        if self._highlighter is None:
            self._highlighter = _CodeHighlighter(self.document(), self._language)
        else:
            self._highlighter.set_language(self._language)

    def file_stats(self):
        return stats(self.toPlainText())

    # ---------------------------------------------------------- line gutter ---
    def line_number_area_width(self) -> int:
        digits = max(2, len(str(max(1, self.blockCount()))))
        return 18 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_line_area_width(self) -> None:
        if self._line_area is None:
            return
        self.setViewportMargins(self.line_number_area_width(), 0, 0, 0)
        self._line_area.setGeometry(QRect(0, 0, self.line_number_area_width(), self.height()))

    def _on_update_request(self, rect, dy) -> None:
        if self._line_area is None:
            return
        if dy:
            self._line_area.scroll(0, dy)
        else:
            self._line_area.update(0, rect.y(), self._line_area.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_line_area_width()
        # keep the gutter in sync with the vertical scroll
        self._line_area.update()

    def resizeEvent(self, event):  # noqa: N802
        super().resizeEvent(event)
        if self._line_area is not None:
            self._line_area.setGeometry(QRect(0, 0, self.line_number_area_width(), self.height()))

    def paint_line_numbers(self, event) -> None:
        if self._line_area is None:
            return
        painter = QPainter(self._line_area)
        painter.fillRect(event.rect(), QColor(T.SYNTAX["codebg"]))
        painter.setFont(self.font())
        block = self.firstVisibleBlock()
        number = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        bottom = top + round(self.blockBoundingRect(block).height())
        fm = self.fontMetrics()
        current = self.textCursor().blockNumber()
        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                painter.setPen(QColor(T.ACCENT if number == current else T.SYNTAX["gutter"]))
                painter.drawText(0, top, self._line_area.width() - 8, fm.height(),
                                 Qt.AlignRight, str(number + 1))
            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height())
            number += 1

    # ------------------------------------------------------------- searching ---
    def find_text(self, needle: str) -> bool:
        """Select the next occurrence; wraps to the top. Empty needle = no-op."""
        if not needle:
            return False
        if self.find(needle):
            return True
        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.Start)
        self.setTextCursor(cursor)
        return self.find(needle)


def read_text_safely(path: str, limit: int = MAX_BYTES) -> str:
    """Best-effort text read used by callers that do not own a CodeView."""
    try:
        if os.path.getsize(path) > limit:
            return ""
        with open(path, "rb") as fh:
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""

"""Reusable UI components for Aegis One.

Every widget here is token-driven and composes into the pages:
- Card / make_card          surface with optional header + body layout
- StatTile                  KPI tile (label, value, delta, accent)
- Pill                      status chip (success/warning/danger/info/neutral)
- Badge / Tag               neutral labels
- RingGauge                 circular progress with centre content
- Sparkline                 tiny bar/line chart with real data
- EmptyState                honest empty/loading/error state
- PageHeader                title + subtitle + actions row
- SectionTitle              small eyebrow + title inside a card
- IconButton                square icon-only button
- Divider                   hairline separator
- Toast                     transient in-window notification
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence

from PySide6.QtCore import QEasingCurve, QPointF, QPropertyAnimation, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QLinearGradient, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QFrame, QGraphicsDropShadowEffect, QHBoxLayout, QLabel, QPushButton,
    QSizePolicy, QVBoxLayout, QWidget,
)

from ..theme import icons
from ..theme import tokens as T


# ---------------------------------------------------------------- helpers ---
def repolish(widget: QWidget) -> None:
    """Force a QSS re-evaluation after changing object names/properties."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


def label(text: str = "", name: str = "Body", wrap: bool = False) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName(name)
    lbl.setWordWrap(wrap)
    return lbl


def hline() -> QFrame:
    f = QFrame()
    f.setObjectName("Divider")
    f.setFixedHeight(1)
    return f


# Semantic colour registry used by pills, tiles and tables.
SEMANTIC = {
    "success": (T.SUCCESS, T.SUCCESS_SOFT),
    "warning": (T.WARNING, T.WARNING_SOFT),
    "danger": (T.DANGER, T.DANGER_SOFT),
    "info": (T.ACCENT2, T.ACCENT2_SOFT),
    "accent": (T.ACCENT, T.ACCENT_SOFT),
    "neutral": (T.TEXT2, T.ELEVATED),
}


def semantic_for_severity(sev: str) -> str:
    s = (sev or "").lower()
    if s in ("critical", "high", "threat", "error"):
        return "danger"
    if s in ("medium", "warning", "suspicious", "partial"):
        return "warning"
    if s in ("low", "info"):
        return "info"
    if s in ("clean", "success", "ok", "active", "completed"):
        return "success"
    return "neutral"


# ------------------------------------------------------------------ layout ---
def make_card(
    title: str = "",
    subtitle: str = "",
    *,
    icon: str = "",
    accent: str = "",
    body_spacing: int = 10,
    margins: int = 18,
    object_name: str = "Card",
):
    """Return (frame, body_layout). A header is added only when title/icon set."""
    frame = QFrame()
    frame.setObjectName(object_name)
    outer = QVBoxLayout(frame)
    outer.setContentsMargins(margins, margins - 2, margins, margins)
    outer.setSpacing(12)

    if title or icon:
        head = QHBoxLayout()
        head.setSpacing(9)
        if icon:
            ic = QLabel()
            ic.setPixmap(icons.pixmap(icon, accent or T.TEXT2, 17))
            ic.setFixedSize(18, 18)
            ic.setScaledContents(True)
            head.addWidget(ic, 0, Qt.AlignVCenter)
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        t = QLabel(title)
        t.setObjectName("H3")
        text_col.addWidget(t)
        if subtitle:
            st = QLabel(subtitle)
            st.setObjectName("Caption")
            st.setWordWrap(True)
            text_col.addWidget(st)
        head.addLayout(text_col, 1)
        outer.addLayout(head)

    body = QVBoxLayout()
    body.setSpacing(body_spacing)
    outer.addLayout(body, 1)
    return frame, body


class PageHeader(QWidget):
    """Consistent page title block with optional actions on the right."""

    def __init__(self, title: str, subtitle: str = "", parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(16)
        col = QVBoxLayout()
        col.setSpacing(4)
        self.title = label(title, "Hero")
        col.addWidget(self.title)
        self.subtitle = label(subtitle, "Muted", wrap=True)
        col.addWidget(self.subtitle)
        row.addLayout(col, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        row.addLayout(self.actions, 0)

    def add_action(self, widget: QWidget) -> None:
        self.actions.addWidget(widget)


def section_title(text: str, eyebrow: str = "") -> QWidget:
    w = QWidget()
    col = QVBoxLayout(w)
    col.setContentsMargins(0, 0, 0, 0)
    col.setSpacing(2)
    if eyebrow:
        col.addWidget(label(eyebrow.upper(), "Eyebrow"))
    col.addWidget(label(text, "H2"))
    return w


# ------------------------------------------------------------------- chips ---
class Pill(QLabel):
    """Status chip. `tone` is a SEMANTIC key."""

    def __init__(self, text: str = "", tone: str = "neutral", dot: bool = True, parent=None):
        super().__init__(parent)
        self.setObjectName("Pill")
        self._dot = dot
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        self.set(text, tone)

    def set(self, text: str, tone: str = "neutral") -> None:
        self._tone = tone
        fg, bg = SEMANTIC.get(tone, SEMANTIC["neutral"])
        prefix = "●  " if self._dot else ""
        self.setText(prefix + text)
        self.setStyleSheet(
            f"background:{bg}; color:{fg}; border:1px solid {fg}33;"
            f"border-radius:9px; padding:3px 9px; font-size:{T.FS_TINY}px; font-weight:600;"
        )


class Tag(QLabel):
    def __init__(self, text: str = "", parent=None):
        super().__init__(text, parent)
        self.setObjectName("Tag")
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)


# ------------------------------------------------------------------- tiles ---
class StatTile(QFrame):
    """KPI tile: eyebrow, big value, caption, optional trend line and icon."""

    def __init__(
        self,
        title: str,
        value: str = "0",
        caption: str = "",
        *,
        tone: str = "neutral",
        icon: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumHeight(112)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.title = label(title.upper(), "Eyebrow")
        top.addWidget(self.title, 1)
        self.icon = QLabel()
        self.icon.setFixedSize(30, 30)
        self.icon.setAlignment(Qt.AlignCenter)
        top.addWidget(self.icon, 0, Qt.AlignTop)
        lay.addLayout(top)

        self.value = label(value, "Metric")
        lay.addWidget(self.value)

        self.caption = label(caption, "Caption", wrap=True)
        lay.addWidget(self.caption)
        lay.addStretch(1)

        self.set_tone(tone, icon)

    def set_tone(self, tone: str, icon: str = "") -> None:
        fg, bg = SEMANTIC.get(tone, SEMANTIC["neutral"])
        self.value.setStyleSheet(f"font-size:28px; font-weight:700; color:{fg};")
        ico = icon or "info"
        self.icon.setPixmap(icons.pixmap(ico, fg, 18))
        self.icon.setStyleSheet(f"background:{bg}; border-radius:9px;")

    def set_value(self, value, tone: Optional[str] = None) -> None:
        """Update the metric; optionally recolour it (success/warning/danger/...)."""
        self.value.setText(str(value))
        if tone:
            fg, _ = SEMANTIC.get(tone, SEMANTIC["neutral"])
            self.value.setStyleSheet(f"font-size:28px; font-weight:700; color:{fg};")

    def set_caption(self, text: str) -> None:
        self.caption.setText(text)


class MetricRow(QWidget):
    """Compact label/value row used inside cards."""

    def __init__(self, label_text: str, value_text: str = "", tone: str = "neutral", parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 2, 0, 2)
        row.setSpacing(10)
        self.lbl = label(label_text, "Muted")
        row.addWidget(self.lbl, 1)
        self.val = label(value_text, "Body")
        fg, _ = SEMANTIC.get(tone, SEMANTIC["neutral"])
        self.val.setStyleSheet(f"color:{fg}; font-weight:600; font-size:{T.FS_SMALL}px;")
        row.addWidget(self.val, 0, Qt.AlignRight)
        self.setMinimumHeight(26)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_value(self, text: str, tone: Optional[str] = None) -> None:
        self.val.setText(str(text))
        if tone:
            fg, _ = SEMANTIC.get(tone, SEMANTIC["neutral"])
            self.val.setStyleSheet(f"color:{fg}; font-weight:600; font-size:{T.FS_SMALL}px;")

    def value(self) -> str:
        return self.val.text()


# ------------------------------------------------------------------ gauges ---
class RingGauge(QWidget):
    """Circular gauge drawn with QPainter (no images, resolution independent)."""

    def __init__(
        self,
        size: int = 128,
        thickness: int = 11,
        value: float = 0.0,
        color: str = T.ACCENT,
        track: str = T.BORDER_STRONG,
        center_text: str = "",
        center_caption: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self._size = size
        self._thickness = thickness
        self._value = max(0.0, min(1.0, value))
        self._color = color
        self._track = track
        self._center_text = center_text
        self._center_caption = center_caption
        self.setFixedSize(size, size)

    def set_value(self, value: float, color: Optional[str] = None, center_text: Optional[str] = None,
                  center_caption: Optional[str] = None) -> None:
        self._value = max(0.0, min(1.0, float(value)))
        if color:
            self._color = color
        if center_text is not None:
            self._center_text = center_text
        if center_caption is not None:
            self._center_caption = center_caption
        self.update()

    def paintEvent(self, event):  # noqa: N802 (Qt API)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)

        side = min(self.width(), self.height())
        inset = self._thickness / 2.0 + 1.0
        rect = QRectF(inset, inset, side - 2 * inset, side - 2 * inset)

        # Track: full circle in a low-contrast colour so the ring reads as a ring.
        track_pen = QPen(QColor(self._track))
        track_pen.setWidthF(self._thickness)
        p.setPen(track_pen)
        p.drawEllipse(rect)

        # Value arc: starts at 12 o'clock, sweeps clockwise.
        if self._value > 0:
            value_pen = QPen(QColor(self._color))
            value_pen.setWidthF(self._thickness)
            value_pen.setCapStyle(Qt.RoundCap)
            p.setPen(value_pen)
            span = int(round(-self._value * 360 * 16))
            p.drawArc(rect, 90 * 16, span)

        # Centre text (value then caption), both truly centred in the widget.
        if self._center_text:
            f = QFont(self.font())
            f.setPixelSize(max(12, int(side * 0.21)))
            f.setBold(True)
            p.setFont(f)
            p.setPen(QColor(T.TEXT))
            text_rect = QRectF(0, 0, side, side)
            if self._center_caption:
                # Nudge the value up so value + caption stay visually centred.
                text_rect = QRectF(0, -side * 0.10, side, side)
            p.drawText(text_rect, Qt.AlignCenter, self._center_text)

        if self._center_caption:
            f = QFont(self.font())
            f.setPixelSize(max(9, int(side * 0.088)))
            f.setBold(False)
            p.setFont(f)
            p.setPen(QColor(T.TEXT2))
            cap_rect = QRectF(0, side * 0.50, side, side * 0.34)
            p.drawText(cap_rect, Qt.AlignCenter, self._center_caption)
        p.end()


class Sparkline(QWidget):
    """Minimal bar chart for real series (no smoothing, no fake data)."""

    def __init__(self, values: Optional[Sequence[float]] = None, height: int = 44,
                 color: str = T.ACCENT, parent=None):
        super().__init__(parent)
        self._values: List[float] = list(values or [])
        self._color = color
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_values(self, values: Sequence[float], color: Optional[str] = None) -> None:
        self._values = [float(v) for v in (values or [])]
        if color:
            self._color = color
        self.update()

    def paintEvent(self, event):  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        if not self._values:
            pen = QPen(QColor(T.BORDER))
            pen.setStyle(Qt.DashLine)
            p.setPen(pen)
            p.drawLine(0, h - 2, w, h - 2)
            p.end()
            return
        n = len(self._values)
        vmax = max(self._values) or 1.0
        gap = 3.0
        bw = max(2.0, (w - gap * (n - 1)) / n)
        grad = QLinearGradient(0, 0, 0, h)
        grad.setColorAt(0.0, QColor(self._color))
        grad.setColorAt(1.0, QColor(self._color).darker(220))
        p.setPen(Qt.NoPen)
        p.setBrush(grad)
        for i, v in enumerate(self._values):
            bh = max(2.0, (v / vmax) * (h - 2))
            x = i * (bw + gap)
            p.drawRoundedRect(QRectF(x, h - bh, bw, bh), 2, 2)
        p.end()


# -------------------------------------------------------------- empty state ---
class EmptyState(QWidget):
    """Honest empty / loading / error block. Never fake data behind it."""

    def __init__(self, icon: str = "info", title: str = "Nothing here yet",
                 message: str = "", tone: str = "neutral", compact: bool = False, parent=None):
        super().__init__(parent)
        fg, _ = SEMANTIC.get(tone, SEMANTIC["neutral"])
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 18 if not compact else 10, 12, 18 if not compact else 10)
        lay.setSpacing(6)
        lay.setAlignment(Qt.AlignCenter)
        # Reserve room for icon + title + two wrapped lines. Without an explicit
        # minimum the parent card compresses the block and the explanation clips.
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumHeight(96 if compact else 150)
        ic = QLabel()
        ic.setPixmap(icons.pixmap(icon, fg, 26 if not compact else 20))
        ic.setAlignment(Qt.AlignCenter)
        lay.addWidget(ic)
        t = label(title, "H3" if not compact else "Body")
        t.setAlignment(Qt.AlignCenter)
        lay.addWidget(t)
        self._title_label = t
        self._message_label = None
        if message:
            m = label(message, "Muted", wrap=True)
            self._message_label = m
            m.setAlignment(Qt.AlignCenter)
            m.setWordWrap(True)
            # Fill the container width (capped for readability) so Qt has a real
            # width to wrap against; a narrow label collapses to one line and
            # clips the rest.
            m.setMinimumWidth(320)
            m.setMaximumWidth(560)
            # A wrapping QLabel defaults to a height that fits one line; switch
            # to height-for-width so the block grows instead of clipping the text.
            pol = m.sizePolicy()
            pol.setHeightForWidth(True)
            m.setSizePolicy(pol)
            m.setMinimumHeight(34 if not compact else 0)
            lay.addWidget(m, 0, Qt.AlignHCenter)


    def set_state(self, title: str, message: str = "") -> None:
        """Re-use an existing empty state (e.g. after filtering removes all rows)."""
        self._title_label.setText(title)
        if self._message_label is not None:
            self._message_label.setText(message)
            self._message_label.setVisible(bool(message))


# ---------------------------------------------------------------- controls ---
class IconButton(QPushButton):
    def __init__(self, icon_name: str, tooltip: str = "", size: int = 30,
                 color: str = T.TEXT2, hover_color: str = T.ACCENT, parent=None):
        super().__init__(parent)
        self.setObjectName("IconBtn")
        self._icon_name = icon_name
        self._color = color
        self._hover = hover_color
        self.setFixedSize(size, size)
        self.setIconSize(QSize(16, 16))
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip(tooltip)
        self._apply(color)

    def _apply(self, color: str) -> None:
        self.setIcon(icons.icon(self._icon_name, color, 16))

    def enterEvent(self, event):  # noqa: N802
        self._apply(self._hover)
        super().enterEvent(event)

    def leaveEvent(self, event):  # noqa: N802
        self._apply(self._color)
        super().leaveEvent(event)


class SegmentedControl(QWidget):
    """iOS-style segmented switch backed by checkable buttons."""

    def __init__(self, options: Iterable[str], parent=None):
        super().__init__(parent)
        self.setObjectName("CardFlat")
        row = QHBoxLayout(self)
        row.setContentsMargins(4, 4, 4, 4)
        row.setSpacing(2)
        self._buttons: List[QPushButton] = []
        self.current = options[0] if options else ""
        for opt in options:
            b = QPushButton(opt)
            b.setObjectName("Segment")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.setMinimumWidth(max(96, 34 + 8 * len(opt)))
            b.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
            b.setChecked(opt == self.current)
            b.clicked.connect(lambda _=False, o=opt: self._select(o))
            row.addWidget(b)
            self._buttons.append(b)

    def _select(self, option: str) -> None:
        self.current = option
        for b in self._buttons:
            b.setChecked(b.text() == option)

    def on_change(self, callback) -> None:
        for b in self._buttons:
            b.clicked.connect(lambda _=False, o=b.text(): callback(o))


# ------------------------------------------------------------------- toast ---
class Toast(QFrame):
    """Transient notification pinned to the parent's top-right corner."""

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setVisible(False)
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(10)
        self._icon = QLabel()
        self._icon.setFixedSize(18, 18)
        row.addWidget(self._icon)
        self._text = QLabel("")
        self._text.setObjectName("Body")
        self._text.setWordWrap(True)
        row.addWidget(self._text, 1)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(28)
        shadow.setOffset(0, 8)
        shadow.setColor(QColor(0, 0, 0, 160))
        self.setGraphicsEffect(shadow)

    def show_toast(self, text: str, tone: str = "success", timeout_ms: int = 4200) -> None:
        fg, bg = SEMANTIC.get(tone, SEMANTIC["neutral"])
        icon = {"success": "check", "danger": "shield-alert", "warning": "info", "info": "info"}.get(tone, "info")
        self._icon.setPixmap(icons.pixmap(icon, fg, 18))
        self._text.setText(text)
        self.setStyleSheet(
            f"QFrame#Card {{ background:{T.OVERLAY}; border:1px solid {fg}55;"
            f"border-left:3px solid {fg}; border-radius:{T.RADIUS_SM}px; }}"
        )
        self.adjustSize()
        self.resize(max(300, min(440, self._text.sizeHint().width() + 76)), max(48, self.sizeHint().height()))
        p = self.parentWidget()
        if p:
            panel = p.parentWidget() or p
            self.move(panel.width() - self.width() - 32, T.TOPBAR_HEIGHT + 18)
        self.show()
        self.raise_()
        self._timer.start(timeout_ms)


# --------------------------------------------------------------- animation ---
def slide_in(widget: QWidget, start: QPointF, end: QPointF, duration: int = T.DUR_BASE) -> None:
    anim = QPropertyAnimation(widget, b"pos", widget)
    anim.setDuration(duration)
    anim.setStartValue(start)
    anim.setEndValue(end)
    anim.setEasingCurve(QEasingCurve.OutCubic)
    widget._slide_anim = anim  # keep a reference alive
    anim.start()


def style_table(table) -> None:
    """Column sizing that keeps text readable for paths and names."""
    from PySide6.QtWidgets import QAbstractItemView, QHeaderView

    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeToContents)
    header.setStretchLastSection(True)
    header.setHighlightSections(False)
    table.setShowGrid(False)
    table.setAlternatingRowColors(True)
    table.setWordWrap(False)
    table.setTextElideMode(Qt.ElideMiddle)
    table.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    table.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
    table.verticalHeader().setDefaultSectionSize(34)
    table.verticalHeader().setVisible(False)
    table.setCornerButtonEnabled(False)

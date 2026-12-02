from dataclasses import dataclass

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QPoint, QSize, Qt, Signal
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton,
    QToolButton, QVBoxLayout, QWidget
)

from ..theme import tokens as T


@dataclass
class NavEntry:
    key: str
    label: str
    section: str
    icon: str  # icon key
    status: str = ""  # e.g. "Coming Soon", "Partial"


def _icon_pixmap(kind: str, color: str, size: int = 20) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    pen = QPen(QColor(color))
    pen.setWidthF(1.8)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    m = 3
    # simple vector-style glyphs
    if kind == "shield":
        p.drawRoundedRect(m, m, size-2*m, size-2*m, 4, 4)
        p.drawLine(size//2, m+3, size//2, size-m-3)
    elif kind == "pulse":
        pts = [(m, size//2), (7, size//2), (9, 5), (12, size-5), (14, size//2), (size-m, size//2)]
        for a, b in zip(pts, pts[1:]): p.drawLine(*a, *b)
    elif kind == "scan":
        p.drawEllipse(m, m, size-2*m, size-2*m); p.drawLine(size-6, size-6, size-m, size-m)
    elif kind == "threat":
        p.drawLine(size//2, m, size-m, size-m); p.drawLine(size-m, size-m, m, size-m); p.drawLine(m, size-m, size//2, m)
        p.drawLine(size//2, 7, size//2, 12); p.drawPoint(size//2, 14)
    elif kind == "box":
        p.drawRect(m, m+3, size-2*m, size-2*m-3); p.drawLine(m, m+6, size-m, m+6)
    elif kind == "firewall":
        p.drawRect(m, m, size-2*m, size-2*m); p.drawLine(size//2, m, size//2, size-m); p.drawLine(m, size//2, size-m, size//2)
    elif kind == "network":
        p.drawEllipse(m, m, 5, 5); p.drawEllipse(size-m-5, m, 5, 5); p.drawEllipse(size//2-2, size-m-5, 5, 5)
        p.drawLine(m+4, m+4, size//2, size-m-4); p.drawLine(size-m-4, m+4, size//2, size-m-4)
    elif kind == "privacy":
        p.drawRoundedRect(m+2, 7, size-2*m-4, size-m-9, 2, 2); p.drawArc(m+4, m, size-2*m-8, 10, 0, 180*16)
    elif kind == "health":
        p.drawPolyline([QPoint(m, 12), QPoint(7, 12), QPoint(9, 7), QPoint(12, 14), QPoint(14, 10), QPoint(size-m, 10)])
    elif kind == "calendar":
        p.drawRect(m, m+2, size-2*m, size-2*m-2); p.drawLine(m, m+6, size-m, m+6)
    elif kind == "report":
        p.drawRect(m+1, m, size-2*m-2, size-2*m); p.drawLine(m+4, 7, size-m-4, 7); p.drawLine(m+4, 11, size-m-4, 11)
    elif kind == "bell":
        p.drawRoundedRect(m+3, m+2, size-2*m-6, size-2*m-6, 4, 4); p.drawLine(size//2, size-m-2, size//2, size-m)
    elif kind == "settings":
        p.drawEllipse(size//2-3, size//2-3, 6, 6); p.drawEllipse(m+1, m+1, size-2*m-2, size-2*m-2)
    elif kind == "about":
        p.drawEllipse(m, m, size-2*m, size-2*m); p.drawLine(size//2, 8, size//2, 13); p.drawPoint(size//2, 6)
    else:
        p.drawEllipse(m, m, size-2*m, size-2*m)
    p.end()
    return pm


class Sidebar(QFrame):
    navigate = Signal(str)  # key

    def __init__(self, entries: list[NavEntry], parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self._expanded_width = 260
        self._collapsed_width = 72
        self._expanded = True
        self._entries = entries
        self._buttons: dict[str, QToolButton] = {}

        self.setMinimumWidth(self._collapsed_width)
        self.setMaximumWidth(self._expanded_width)

        root = QVBoxLayout(self)
        root.setContentsMargins(10, 14, 10, 14)
        root.setSpacing(8)

        # Header
        head = QHBoxLayout()
        self.brand_box = QVBoxLayout()
        self.brand = QLabel("AEGIS ONE")
        self.brand.setStyleSheet(f"font-size:18px; font-weight:800; color:{T.ACCENT}; letter-spacing:1px;")
        self.subtitle = QLabel("Antivirus")
        self.subtitle.setObjectName("Muted")
        self.brand_box.addWidget(self.brand)
        self.brand_box.addWidget(self.subtitle)
        head.addLayout(self.brand_box, 1)
        self.toggle_btn = QPushButton("≡")
        self.toggle_btn.setFixedSize(34, 34)
        self.toggle_btn.setToolTip("Collapse/Expand sidebar")
        self.toggle_btn.clicked.connect(self.toggle)
        head.addWidget(self.toggle_btn, 0, Qt.AlignTop)
        root.addLayout(head)

        # Sections + items
        self._section_labels = []
        sections = []
        for e in entries:
            if e.section not in sections:
                sections.append(e.section)
        for sec in sections:
            sec_lbl = QLabel(sec)
            sec_lbl.setStyleSheet(f"color:{T.TEXT2}; font-size:11px; font-weight:600; padding:8px 8px 2px 8px;")
            root.addWidget(sec_lbl)
            self._section_labels.append(sec_lbl)
            for e in [x for x in entries if x.section == sec]:
                btn = QToolButton()
                btn.setObjectName("NavBtn")
                btn.setCheckable(True)
                btn.setAutoExclusive(True)
                btn.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
                btn.setIcon(QIcon(_icon_pixmap(e.icon, T.TEXT2)))
                btn.setIconSize(QSize(20, 20))
                btn.setText(f"  {e.label}")
                btn.setCursor(Qt.PointingHandCursor)
                btn.setMinimumHeight(38)
                btn.setSizePolicy(btn.sizePolicy().horizontalPolicy(), btn.sizePolicy().verticalPolicy())
                btn.setStyleSheet(self._btn_qss(False))
                btn.setToolTip(f"{e.label}" + (f" — {e.status}" if e.status else ""))
                btn.clicked.connect(lambda _=False, k=e.key: self._on_click(k))
                btn.setFocusPolicy(Qt.StrongFocus)
                root.addWidget(btn)
                self._buttons[e.key] = btn

        root.addStretch(1)
        self.footer = QLabel("Honest status only")
        self.footer.setObjectName("Muted")
        self.footer.setWordWrap(True)
        root.addWidget(self.footer)

        self._anim = QPropertyAnimation(self, b"maximumWidth")
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.InOutCubic)
        self._anim_min = QPropertyAnimation(self, b"minimumWidth")
        self._anim_min.setDuration(180)
        self._anim_min.setEasingCurve(QEasingCurve.InOutCubic)

    def _btn_qss(self, active: bool):
        bg = T.ELEVATED if active else "transparent"
        fg = T.ACCENT if active else T.TEXT2
        border = f"1px solid {T.BORDER}" if active else "1px solid transparent"
        return f"""
        QToolButton#NavBtn {{
            background:{bg}; color:{fg}; border:{border}; border-radius:8px;
            padding:6px 10px; text-align:left; font-size:13px;
        }}
        QToolButton#NavBtn:hover {{ background:#182739; color:{T.TEXT}; }}
        QToolButton#NavBtn:focus {{ border:1px solid {T.ACCENT2}; }}
        """

    def _on_click(self, key: str):
        self.set_active(key)
        self.navigate.emit(key)

    def set_active(self, key: str):
        for k, b in self._buttons.items():
            active = k == key
            b.setChecked(active)
            b.setStyleSheet(self._btn_qss(active))
            color = T.ACCENT if active else T.TEXT2
            entry = next((e for e in self._entries if e.key == k), None)
            if entry:
                b.setIcon(QIcon(_icon_pixmap(entry.icon, color)))

    def toggle(self):
        self._expanded = not self._expanded
        target = self._expanded_width if self._expanded else self._collapsed_width
        for a in (self._anim, self._anim_min):
            a.stop()
            a.setStartValue(self.width())
            a.setEndValue(target)
            a.start()
        self.brand.setVisible(self._expanded)
        self.subtitle.setVisible(self._expanded)
        self.footer.setVisible(self._expanded)
        for lbl in self._section_labels:
            lbl.setVisible(self._expanded)
        for k, b in self._buttons.items():
            entry = next((e for e in self._entries if e.key == k), None)
            if self._expanded:
                b.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
                b.setText(f"  {entry.label if entry else k}")
            else:
                b.setToolButtonStyle(Qt.ToolButtonIconOnly)
                b.setText("")
                if entry:
                    b.setToolTip(f"{entry.label}" + (f" — {entry.status}" if entry.status else ""))

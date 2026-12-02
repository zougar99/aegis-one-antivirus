from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ..theme import tokens as T


def make_card(parent=None):
    f = QFrame(parent)
    f.setObjectName("Card")
    lay = QVBoxLayout(f)
    lay.setContentsMargins(16, 16, 16, 16)
    lay.setSpacing(8)
    return f, lay


def stat_card(title: str, value: str, subtitle: str = "", color: str = T.TEXT):
    card, lay = make_card()
    t = QLabel(title)
    t.setObjectName("Muted")
    v = QLabel(value)
    v.setStyleSheet(f"font-size:24px; font-weight:700; color:{color};")
    s = QLabel(subtitle)
    s.setObjectName("Muted")
    s.setWordWrap(True)
    lay.addWidget(t)
    lay.addWidget(v)
    lay.addWidget(s)
    lay.addStretch(1)
    return card


def badge(text: str, color: str = T.ACCENT2):
    lbl = QLabel(text)
    lbl.setStyleSheet(
        f"background:{T.ELEVATED}; color:{color}; border:1px solid {T.BORDER}; border-radius:10px; padding:4px 10px; font-size:11px;"
    )
    return lbl

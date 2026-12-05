"""Placeholder page for capabilities that do not exist yet.

Design intent: a "Coming Soon" page must still look designed and be honest.
It shows a status pill, the exact technical gap, what exists today, and next
steps — instead of an empty screen or a fake demo.
"""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from ..components.common import Pill, label, make_card
from ..theme import icons
from ..theme import tokens as T


class PlaceholderPage(QWidget):
    def __init__(self, title: str, capability: str, detail: str, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 28)
        root.setSpacing(18)

        head = QVBoxLayout()
        head.setSpacing(4)
        head.addWidget(label(title, "Hero"))
        sub = label("Capability status for this build", "Muted")
        head.addWidget(sub)
        root.addLayout(head)

        card, body = make_card()
        body.setSpacing(12)

        row = QHBoxLayout()
        row.setSpacing(10)
        ic = QLabel()
        tone = "warning" if "partial" in capability.lower() else "neutral"
        color = T.WARNING if tone == "warning" else T.TEXT3
        ic.setPixmap(icons.pixmap("info", color, 20))
        ic.setFixedSize(22, 22)
        row.addWidget(ic)
        row.addWidget(label(title, "H2"), 1)
        row.addWidget(Pill(capability, tone, dot=False))
        body.addLayout(row)

        divider = QFrame()
        divider.setObjectName("Divider")
        divider.setFixedHeight(1)
        body.addWidget(divider)

        for line in detail.split("\n\n"):
            body.addWidget(label(line, "Body", wrap=True))

        note = QHBoxLayout()
        n_ic = QLabel()
        n_ic.setPixmap(icons.pixmap("shield-check", T.TEXT3, 14))
        note.addWidget(n_ic)
        note.addWidget(label(
            "Aegis One never renders a feature as active unless its backend exists and is tested.",
            "Caption", True,
        ), 1)
        body.addLayout(note)

        root.addWidget(card)
        root.addStretch(1)

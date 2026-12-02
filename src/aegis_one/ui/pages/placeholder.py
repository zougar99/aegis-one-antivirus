from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from ..components.common import make_card
from ..theme import tokens as T


class PlaceholderPage(QWidget):
    def __init__(self, title: str, capability: str, detail: str, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)
        h = QLabel(title)
        h.setObjectName("H1")
        root.addWidget(h)
        card, lay = make_card()
        status = QLabel(capability)
        status.setStyleSheet(f"color:{T.WARNING}; font-weight:600;")
        body = QLabel(detail)
        body.setObjectName("Muted")
        body.setWordWrap(True)
        lay.addWidget(status)
        lay.addWidget(body)
        root.addWidget(card)
        root.addStretch(1)

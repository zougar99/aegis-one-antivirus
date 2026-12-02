from PySide6.QtCore import Qt
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from ..components.common import badge, make_card, stat_card
from ..theme import tokens as T


def _backend_stats():
    try:
        import database_manager as db
        return db.get_stats(), None
    except Exception as e:
        return {}, str(e)


def _engine_health():
    try:
        from scan_orchestrator import ScanOrchestrator
        h = ScanOrchestrator().get_engine_health().get("engines", {})
        return h, None
    except Exception as e:
        return {}, str(e)


class OverviewPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)

        top = QHBoxLayout()
        title = QLabel("Overview")
        title.setObjectName("H1")
        top.addWidget(title)
        top.addStretch(1)
        self.status_badge = badge("Checking...", T.ACCENT2)
        top.addWidget(self.status_badge)
        root.addLayout(top)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.cards = {}
        for i, (k, t, v, c) in enumerate([
            ("scans", "Scans", "0", T.TEXT),
            ("threats", "Threats Detected", "0", T.DANGER),
            ("quarantined", "Quarantined", "0", T.WARNING),
            ("engines", "Active Engines", "0/0", T.ACCENT),
        ]):
            card = stat_card(t, v, "Real backend data", c)
            self.cards[k] = card
            grid.addWidget(card, 0, i)
        root.addLayout(grid)

        actions_card, al = make_card()
        al.addWidget(QLabel("Quick Actions"))
        ar = QHBoxLayout()
        self.quick_btn = QPushButton("Quick Scan")
        self.quick_btn.setObjectName("Primary")
        self.full_btn = QPushButton("Full Scan")
        self.refresh_btn = QPushButton("Refresh")
        ar.addWidget(self.quick_btn)
        ar.addWidget(self.full_btn)
        ar.addWidget(self.refresh_btn)
        ar.addStretch(1)
        al.addLayout(ar)
        note = QLabel("Scans use existing backend orchestrator. No fake protection status is displayed.")
        note.setObjectName("Muted")
        note.setWordWrap(True)
        al.addWidget(note)
        root.addWidget(actions_card)

        self.info_card, il = make_card()
        il.addWidget(QLabel("Backend Status"))
        self.info = QLabel("")
        self.info.setObjectName("Muted")
        self.info.setWordWrap(True)
        il.addWidget(self.info)
        root.addWidget(self.info_card)
        root.addStretch(1)

        self.refresh_btn.clicked.connect(self.refresh)
        self.refresh()

    def refresh(self):
        stats, err = _backend_stats()
        eng, eng_err = _engine_health()
        total = len(eng)
        active = sum(1 for v in eng.values() if v)
        self.cards["scans"].layout().itemAt(1).widget().setText(str(stats.get("scans", 0)))
        self.cards["threats"].layout().itemAt(1).widget().setText(str(stats.get("threats", 0)))
        self.cards["quarantined"].layout().itemAt(1).widget().setText(str(stats.get("quarantined", 0)))
        self.cards["engines"].layout().itemAt(1).widget().setText(f"{active}/{total}")
        if active > 0:
            self.status_badge.setText(f"Protection Limited ({active}/{total} engines)")
            self.status_badge.setStyleSheet(f"background:{T.ELEVATED}; color:{T.WARNING}; border:1px solid {T.BORDER}; border-radius:10px; padding:4px 10px; font-size:11px;")
        else:
            self.status_badge.setText("Protection Unavailable")
            self.status_badge.setStyleSheet(f"background:{T.ELEVATED}; color:{T.DANGER}; border:1px solid {T.BORDER}; border-radius:10px; padding:4px 10px; font-size:11px;")
        lines = [f"Engines: {eng or {}}"]
        if err: lines.append(f"DB error: {err}")
        if eng_err: lines.append(f"Engine error: {eng_err}")
        lines.append("Realtime: watchdog baseline available when started; path-limited user-mode only.")
        self.info.setText("\n".join(lines))

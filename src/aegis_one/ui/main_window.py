from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QStackedWidget, QVBoxLayout, QWidget
)

from .pages.overview import OverviewPage
from .pages.placeholder import PlaceholderPage
from .pages.scan_center import ScanCenterPage
from .theme import tokens as T
from .theme.qss import APP_QSS


NAV_ITEMS = [
    ("Overview", "overview"),
    ("Protection", "protection"),
    ("Scan Center", "scan"),
    ("Threat Detection", "threats"),
    ("Quarantine", "quarantine"),
    ("Firewall", "firewall"),
    ("Network Security", "network"),
    ("Privacy", "privacy"),
    ("System Health", "health"),
    ("Scheduled Scans", "scheduled"),
    ("Reports & History", "reports"),
    ("Settings", "settings"),
    ("About Aegis One", "about"),
]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Aegis One Antivirus")
        self.resize(1280, 760)
        self.setStyleSheet(APP_QSS)

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        rl = QHBoxLayout(root)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)
        sl = QVBoxLayout(sidebar)
        sl.setContentsMargins(12, 16, 12, 16)
        sl.setSpacing(8)
        brand = QLabel("AEGIS ONE")
        brand.setStyleSheet(f"font-size:20px; font-weight:800; color:{T.ACCENT}; letter-spacing:1px;")
        sub = QLabel("Premium Cybersecurity")
        sub.setObjectName("Muted")
        sl.addWidget(brand)
        sl.addWidget(sub)

        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        for label, _key in NAV_ITEMS:
            QListWidgetItem(label, self.nav)
        self.nav.currentRowChanged.connect(self._on_nav)
        sl.addWidget(self.nav, 1)
        foot = QLabel("No fake protection status.\nWindows baseline.")
        foot.setObjectName("Muted")
        foot.setWordWrap(True)
        sl.addWidget(foot)
        rl.addWidget(sidebar)

        main = QWidget()
        ml = QVBoxLayout(main)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)

        top = QFrame()
        top.setStyleSheet(f"background:{T.SIDEBAR}; border-bottom:1px solid {T.BORDER};")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(20, 12, 20, 12)
        self.page_title = QLabel("Overview")
        self.page_title.setObjectName("H2")
        tl.addWidget(self.page_title)
        tl.addStretch(1)
        self.top_status = QLabel("Backend: local baseline")
        self.top_status.setObjectName("Muted")
        tl.addWidget(self.top_status)
        ml.addWidget(top)

        self.stack = QStackedWidget()
        ml.addWidget(self.stack, 1)
        rl.addWidget(main, 1)

        self._build_pages()
        self.nav.setCurrentRow(0)

    def _build_pages(self):
        self.pages = {}
        def add(key, widget):
            self.pages[key] = widget
            self.stack.addWidget(widget)

        add("overview", OverviewPage())
        add("protection", PlaceholderPage("Protection", "Partial / Coming Soon", "Engine health and realtime status are available in baseline; full protection controls and service isolation are not implemented yet."))
        add("scan", ScanCenterPage())
        add("threats", PlaceholderPage("Threat Detection", "Partial / Coming Soon", "Threat history exists in SQLite. Detailed threat inspection, filtering, and response workflows will be connected to backend contracts."))
        add("quarantine", PlaceholderPage("Quarantine", "Partial", "Quarantine backend exists (hardened baseline). Full PySide6 quarantine table/actions will be wired to QuarantineManager in next increment."))
        add("firewall", PlaceholderPage("Firewall", "Coming Soon", "No firewall/WFP integration in backend. This screen will remain unavailable until real capabilities exist."))
        add("network", PlaceholderPage("Network Security", "Coming Soon", "Read-only network visibility may be added later. No blocking/reputation enforcement is implemented."))
        add("privacy", PlaceholderPage("Privacy", "Coming Soon", "Privacy controls require consent flows, retention management, and secure local-only settings integration."))
        add("health", PlaceholderPage("System Health", "Coming Soon", "System metrics exist in legacy UI; will be migrated with async collectors and charts."))
        add("scheduled", PlaceholderPage("Scheduled Scans", "Coming Soon", "Scheduler backend is not implemented. No fake schedules will be shown."))
        add("reports", PlaceholderPage("Reports & History", "Partial / Coming Soon", "Scan/threat history exists in SQLite. Export and report generation UI will be added incrementally."))
        add("settings", PlaceholderPage("Settings", "Partial / Coming Soon", "Config service exists (load/save/validate). Full settings UI will be wired with safe defaults and validation."))
        add("about", PlaceholderPage("About Aegis One", "Implemented (baseline)", "Aegis One is a Windows cybersecurity prototype baseline. It does not guarantee 100% protection and does not replace Microsoft Defender or mature commercial AV."))

    def _on_nav(self, row):
        if row < 0 or row >= len(NAV_ITEMS):
            return
        label, key = NAV_ITEMS[row]
        self.page_title.setText(label)
        self.stack.setCurrentWidget(self.pages[key])
        if hasattr(self.pages[key], "refresh"):
            try:
                self.pages[key].refresh()
            except Exception:
                pass

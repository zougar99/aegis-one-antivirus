from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QMainWindow, QStackedWidget, QVBoxLayout, QWidget

from .navigation.sidebar import NavEntry, Sidebar
from .pages.notifications import NotificationsPage
from .pages.overview import OverviewPage
from .pages.placeholder import PlaceholderPage
from .pages.quarantine import QuarantinePage
from .pages.reports import ReportsPage
from .pages.scan_center import ScanCenterPage
from .pages.settings_page import SettingsPage
from .pages.threats import ThreatsPage
from .theme import tokens as T
from .theme.qss import APP_QSS


NAV_ENTRIES = [
    NavEntry("overview", "Overview", "PROTECTION", "shield"),
    NavEntry("rtp", "Real-time Protection", "PROTECTION", "pulse", "Partial"),
    NavEntry("scan", "Scan Center", "PROTECTION", "scan"),
    NavEntry("threats", "Threat Detection", "PROTECTION", "threat", "Partial"),
    NavEntry("quarantine", "Quarantine", "PROTECTION", "box", "Partial"),
    NavEntry("firewall", "Firewall", "SECURITY", "firewall", "Coming Soon"),
    NavEntry("network", "Network Security", "SECURITY", "network", "Coming Soon"),
    NavEntry("privacy", "Privacy Protection", "SECURITY", "privacy", "Coming Soon"),
    NavEntry("health", "System Health", "SECURITY", "health", "Coming Soon"),
    NavEntry("scheduled", "Scheduled Scans", "MANAGEMENT", "calendar", "Coming Soon"),
    NavEntry("reports", "Reports & History", "MANAGEMENT", "report", "Partial"),
    NavEntry("notifications", "Notifications", "MANAGEMENT", "bell", "Partial"),
    NavEntry("settings", "Settings", "MANAGEMENT", "settings", "Partial"),
    NavEntry("about", "About Aegis One", "MANAGEMENT", "about"),
]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Aegis One Antivirus")
        self.resize(1320, 780)
        self.setMinimumSize(980, 640)
        self.setStyleSheet(APP_QSS)

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        rl = QHBoxLayout(root)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)

        self.sidebar = Sidebar(NAV_ENTRIES)
        self.sidebar.navigate.connect(self.navigate)
        rl.addWidget(self.sidebar)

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
        self.top_status = QLabel("Backend: local baseline • No fake protection status")
        self.top_status.setObjectName("Muted")
        tl.addWidget(self.top_status)
        ml.addWidget(top)

        self.stack = QStackedWidget()
        ml.addWidget(self.stack, 1)
        rl.addWidget(main, 1)

        self._build_pages()
        self.navigate("overview")
        self.sidebar.set_active("overview")

    def _build_pages(self):
        self.pages = {}

        def add(key, widget):
            self.pages[key] = widget
            self.stack.addWidget(widget)

        add("overview", OverviewPage())
        add("rtp", PlaceholderPage(
            "Real-time Protection",
            "Partial / Limited coverage",
            "Watchdog-based user-mode monitor exists in backend baseline (path-limited, debounce/dedupe, bounded queue). "
            "It is not kernel/EDR/full endpoint protection. Controls and live status wiring will be expanded incrementally."
        ))
        add("scan", ScanCenterPage())
        add("threats", ThreatsPage())
        add("quarantine", QuarantinePage())
        add("firewall", PlaceholderPage("Firewall", "Coming Soon", "No firewall/WFP integration is implemented. This feature will remain unavailable until a real backend exists."))
        add("network", PlaceholderPage("Network Security", "Coming Soon", "No network blocking/reputation enforcement backend is implemented. Read-only visibility may be added later."))
        add("privacy", PlaceholderPage("Privacy Protection", "Coming Soon", "Privacy controls require consent flows, retention cleanup, and secure settings integration. No third-party upload without explicit opt-in."))
        add("health", PlaceholderPage("System Health", "Coming Soon", "System metrics collection exists partially in legacy UI. PySide6 charts and async collectors are planned."))
        add("scheduled", PlaceholderPage("Scheduled Scans", "Coming Soon", "Scheduler backend is not implemented. No fake schedules will be shown."))
        add("reports", ReportsPage())
        add("notifications", NotificationsPage())
        add("settings", SettingsPage())
        add("about", PlaceholderPage(
            "About Aegis One",
            "Baseline / Honest status",
            "Aegis One is a Windows cybersecurity prototype baseline. It does not guarantee 100% protection and does not replace Microsoft Defender or mature commercial antivirus products."
        ))

    def navigate(self, key: str):
        entry = next((e for e in NAV_ENTRIES if e.key == key), None)
        if not entry or key not in self.pages:
            return
        self.page_title.setText(entry.label)
        self.stack.setCurrentWidget(self.pages[key])
        self.sidebar.set_active(key)
        page = self.pages[key]
        if hasattr(page, "refresh"):
            try:
                page.refresh()
            except Exception as e:
                self.statusBar().showMessage(f"Refresh error ({key}): {e}")
                return
        self.statusBar().showMessage(f"Section: {key}")

    def closeEvent(self, event):
        # Best-effort: stop active scan workers to avoid QThread destruction warnings.
        for key in ("scan", "overview"):
            page = self.pages.get(key)
            worker = getattr(page, "worker", None)
            if worker is not None:
                try:
                    if worker.isRunning():
                        worker.requestInterruption()
                        worker.quit()
                        worker.wait(1500)
                except Exception:
                    pass
        super().closeEvent(event)

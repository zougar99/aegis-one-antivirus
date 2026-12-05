"""Aegis One main window (application shell).

Structure:
    ┌ Sidebar ─┬─ TopBar (breadcrumb · status · actions) ─┐
    │          ├─ QStackedWidget (pages, fade on navigate)│
    │          ├─ StatusBar (engine health · db path)     │
    └──────────┴───────────────────────────────────────────┘

Shell responsibilities: navigation, global state propagation (scan running,
protection posture), toasts, and closing workers safely. Pages own their data.
"""

from __future__ import annotations

from typing import Dict, Optional

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QTimer, Signal
from PySide6.QtGui import QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton, QSizePolicy,
    QStackedWidget, QVBoxLayout, QWidget,
)

from .components.common import IconButton, Pill, Toast, label
from .navigation.sidebar import NavEntry, Sidebar
from .pages.notifications import NotificationsPage
from .pages.overview import OverviewPage
from .pages.placeholder import PlaceholderPage
from .pages.about import AboutPage
from .pages.firewall import FirewallPage
from .pages.health import SystemHealthPage
from .pages.intel import ThreatIntelPage
from .pages.persistence import PersistencePage
from .pages.network import NetworkSecurityPage
from .pages.privacy import PrivacyPage
from .pages.scheduled import ScheduledScansPage
from .pages.quarantine import QuarantinePage
from .pages.rtp import RealtimeProtectionPage
from .pages.reports import ReportsPage
from .pages.scan_center import ScanCenterPage
from .pages.code_inspector import CodeInspectorPage
from .pages.integrity import FileIntegrityPage
from .pages.settings_page import SettingsPage
from .pages.vulnerabilities import VulnerabilitiesPage
from .pages.threats import ThreatsPage
from .theme import icons
from .theme import tokens as T
from .theme.qss import APP_QSS, build_qss


NAV_ENTRIES = [
    NavEntry("overview", "Overview", "Protection", "shield", ""),
    NavEntry("scan", "Scan Center", "Protection", "scan", ""),
    NavEntry("rtp", "Real-time Protection", "Protection", "pulse", ""),
    NavEntry("threats", "Threat Detection", "Protection", "threat", ""),
    NavEntry("quarantine", "Quarantine", "Protection", "box", ""),
    NavEntry("firewall", "Firewall", "Security", "firewall", ""),
    NavEntry("network", "Network Security", "Security", "network", ""),
    NavEntry("privacy", "Privacy", "Security", "privacy", ""),
    NavEntry("health", "System Health", "Security", "health", ""),
    NavEntry("scheduled", "Scheduled Scans", "Management", "calendar", ""),
    NavEntry("reports", "Reports & History", "Management", "report", ""),
    NavEntry("notifications", "Notifications", "Management", "bell", ""),
    NavEntry("intel", "Threat Intel", "Management", "database", ""),
    NavEntry("persistence", "Persistence", "Security", "list", ""),
    NavEntry("vulns", "Vulnerabilities", "Security", "shield-alert", ""),
    NavEntry("integrity", "File Integrity", "Security", "lock", ""),
    NavEntry("code", "Code Inspector", "Security", "file", ""),
    NavEntry("settings", "Settings", "Management", "settings", ""),
    NavEntry("about", "About", "Management", "about", ""),
]

_PAGE_CLASSES = {
    "overview": OverviewPage,
    "rtp": RealtimeProtectionPage,
    "health": SystemHealthPage,
    "network": NetworkSecurityPage,
    "firewall": FirewallPage,
    "privacy": PrivacyPage,
    "scheduled": ScheduledScansPage,
    "about": AboutPage,
    "intel": ThreatIntelPage,
    "persistence": PersistencePage,
    "vulns": VulnerabilitiesPage,
    "integrity": FileIntegrityPage,
    "code": CodeInspectorPage,
    "scan": ScanCenterPage,
    "threats": ThreatsPage,
    "quarantine": QuarantinePage,
    "reports": ReportsPage,
    "notifications": NotificationsPage,
    "settings": SettingsPage,
}


class TopBar(QFrame):
    """Breadcrumb + global posture chip + quick actions."""

    new_scan = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("TopBar")
        self.setFixedHeight(T.TOPBAR_HEIGHT)
        row = QHBoxLayout(self)
        row.setContentsMargins(24, 10, 18, 10)
        row.setSpacing(12)

        crumbs = QHBoxLayout()
        crumbs.setSpacing(8)
        crumb_icon = QLabel()
        crumb_icon.setPixmap(icons.pixmap("shield", T.TEXT3, 15))
        crumbs.addWidget(crumb_icon)
        self.root_crumb = label("Aegis One", "Caption")
        crumbs.addWidget(self.root_crumb)
        sep = label("/", "Caption")
        sep.setStyleSheet(f"color:{T.TEXT3};")
        crumbs.addWidget(sep)
        self.page_crumb = label("Overview", "Body")
        self.page_crumb.setStyleSheet(
            f"color:{T.TEXT}; font-weight:600; font-size:{T.FS_BODY}px;"
        )
        crumbs.addWidget(self.page_crumb)
        crumbs.addStretch(0)
        row.addLayout(crumbs, 0)
        row.addStretch(1)

        self.posture = Pill("Checking…", "neutral")
        row.addWidget(self.posture, 0, Qt.AlignVCenter)

        self.engine_chip = QLabel()
        self.engine_chip.setObjectName("Tag")
        row.addWidget(self.engine_chip, 0, Qt.AlignVCenter)

        self.scan_btn = QPushButton("  New Scan")
        self.scan_btn.setObjectName("Primary")
        self.scan_btn.setCursor(Qt.PointingHandCursor)
        self.scan_btn.setIcon(icons.icon("scan", T.ACCENT_FG, 16))
        self.scan_btn.setFixedHeight(34)
        self.scan_btn.clicked.connect(self.new_scan)
        row.addWidget(self.scan_btn, 0, Qt.AlignVCenter)

        self.notif_btn = IconButton("bell", "Notifications", 32)
        row.addWidget(self.notif_btn, 0, Qt.AlignVCenter)

    def set_page(self, name: str) -> None:
        self.page_crumb.setText(name)

    def set_posture(self, text: str, tone: str) -> None:
        self.posture.set(text, tone)

    def set_engines(self, text: str) -> None:
        self.engine_chip.setText(text)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Aegis One Antivirus")
        self.resize(1440, 900)
        self.setMinimumSize(1080, 680)
        self.setStyleSheet(build_qss())

        self._pages: Dict[str, QWidget] = {}
        self._current_key = ""
        self._toast: Optional[Toast] = None

        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        shell = QHBoxLayout(root)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        self.sidebar = Sidebar(NAV_ENTRIES)
        self.sidebar.navigate.connect(self.navigate)
        shell.addWidget(self.sidebar)

        main = QWidget()
        main.setObjectName("PageBody")
        col = QVBoxLayout(main)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(0)
        shell.addWidget(main, 1)

        self.topbar = TopBar()
        self.topbar.new_scan.connect(self._new_scan)
        self.topbar.notif_btn.clicked.connect(lambda: self.navigate("notifications"))
        col.addWidget(self.topbar)

        self.stack = QStackedWidget()
        col.addWidget(self.stack, 1)

        self._build_pages()
        self._build_statusbar()
        QTimer.singleShot(400, self._maybe_welcome)

        self._toast = Toast(root)
        self._rt_monitor = None
        self._scheduler = None
        self._start_realtime_if_enabled()
        self._start_scheduler()
        self.navigate("overview")
        self.sidebar.set_active("overview")
        self._refresh_global_state()

        # Global state poll (engine health + protection posture) every 15s.
        self._state_timer = QTimer(self)
        self._state_timer.timeout.connect(self._refresh_global_state)
        self._state_timer.start(15_000)

        QShortcut(QKeySequence("Ctrl+1"), self, lambda: self.navigate("overview"))
        QShortcut(QKeySequence("Ctrl+2"), self, lambda: self.navigate("scan"))
        QShortcut(QKeySequence("Ctrl+3"), self, lambda: self.navigate("threats"))
        QShortcut(QKeySequence("Ctrl+4"), self, lambda: self.navigate("quarantine"))
        QShortcut(QKeySequence("Ctrl+,"), self, lambda: self.navigate("settings"))
        QShortcut(QKeySequence("F5"), self, self._refresh_current)

    def _maybe_welcome(self) -> None:
        """One-time, honest onboarding message (stored in config)."""
        try:
            import config

            cfg = config.load_config()
            if cfg.get("onboarding_done"):
                return
            cfg["onboarding_done"] = True
            config.save_config(cfg)
        except Exception:
            return
        from PySide6.QtWidgets import QMessageBox

        box = QMessageBox(self)
        box.setWindowTitle("Welcome to Aegis One")
        box.setIcon(QMessageBox.Information)
        box.setText("Aegis One is a local-first antivirus baseline.")
        box.setInformativeText(
            "What works today:\n"
            "  • Signature + heuristic scanning (EICAR test file detected)\n"
            "  • Quarantine with SHA-256 verification and restore\n"
            "  • Local history (scans, findings, events) and JSON/CSV export\n"
            "  • Optional user-mode real-time watchdog (Settings → Protection)\n\n"
            "What does NOT exist: AI/ML engines, firewall, scheduled scans, signed "
            "updates. Their modules were corrupted and are archived — not faked.\n\n"
            "Aegis One does not replace Microsoft Defender."
        )
        box.setStandardButtons(QMessageBox.Ok)
        box.exec()

    # ------------------------------------------------------------- building ---
    def _build_pages(self) -> None:
        """Create only the first page up front; the rest are built on demand.

        Building all pages eagerly cost ~2500 widgets and most of the startup
        time, all of it for screens the user may never open. Pages are pure
        widgets with no cross-page wiring, so deferring them is safe: the shell
        asks for a page in navigate() and caches it here.
        """
        self._page_classes = dict(_PAGE_CLASSES)
        self._ensure_page("overview")

    def _ensure_page(self, key: str) -> Optional[QWidget]:
        page = self._pages.get(key)
        if page is not None:
            return page
        cls = self._page_classes.get(key)
        if cls is None:
            return None
        try:
            page = cls()
        except Exception as exc:  # a broken page must not take the shell down
            page = PlaceholderPage(
                key.title(), "Build error",
                f"This page failed to build and was replaced so the rest of the app keeps working:\n{exc}",
            )
            page.setObjectName("PageBody")
        self._register(key, page)
        return page

    def _register(self, key: str, page: QWidget) -> None:
        self._pages[key] = page
        self.stack.addWidget(page)

    def loaded_page_count(self) -> int:
        """How many pages are actually constructed (used by perf tests)."""
        return len(self._pages)

    def _build_statusbar(self) -> None:
        sb = self.statusBar()
        sb.setSizeGripEnabled(False)
        self.sb_engines = QLabel("Engines: —")
        self.sb_engines.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_TINY}px; padding-left:16px;")
        sb.addWidget(self.sb_engines)
        self.sb_section = QLabel("Section · Overview")
        self.sb_section.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_TINY}px; padding-left:18px;")
        sb.addWidget(self.sb_section)
        self.sb_scan = QLabel("")
        self.sb_scan.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_TINY}px; padding-left:18px;")
        sb.addWidget(self.sb_scan)
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        sb.addWidget(spacer, 1)
        self.sb_db = QLabel("Local database · av_data.db")
        self.sb_db.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_TINY}px; padding-right:16px;")
        sb.addWidget(self.sb_db)

    # ------------------------------------------------------------ navigation ---
    def navigate(self, key: str) -> None:
        page = self._ensure_page(key)
        if page is None:
            return
        entry = next((e for e in NAV_ENTRIES if e.key == key), None)
        if getattr(self, "_toast", None) is not None:
            self._toast.hide()  # stale toasts must not follow the user across pages
        self.topbar.set_page(entry.label if entry else key.title())
        self.stack.setCurrentWidget(page)
        self.sidebar.set_active(key)
        self._current_key = key

        if hasattr(page, "refresh"):
            try:
                page.refresh()
            except Exception as exc:  # keep the shell alive, surface the error
                self.notify(f"Refresh failed on {key}: {exc}", "danger")

        # Status updates go through dedicated labels (QStatusBar.showMessage
        # would overlap the permanent widgets).
        self.sb_section.setText(f"Section · {entry.label if entry else key}")

    def _refresh_current(self) -> None:
        page = self._pages.get(self._current_key)
        if page is not None and hasattr(page, "refresh"):
            page.refresh()

    def _new_scan(self) -> None:
        self.navigate("scan")
        page = self._pages.get("scan")
        if page is not None and hasattr(page, "quick_scan"):
            page.quick_scan()

    # ------------------------------------------------------------ scheduler ---
    def _start_scheduler(self) -> None:
        """Start the background scan scheduler (runs only while the app is open)."""
        try:
            import schedule_runner

            self._scheduler = schedule_runner.ScheduleRunner(on_event=self._on_scheduler_event)
            self._scheduler.start()
        except Exception as exc:  # noqa: BLE001 — never block startup
            self._scheduler = None
            self.statusBar().showMessage(f"Scheduler unavailable: {exc}", 6000)

    def _on_scheduler_event(self, level: str, message: str) -> None:
        """Scheduler runs on a worker thread; marshal UI work back to the GUI."""
        QTimer.singleShot(0, lambda: self._handle_scheduler_event(level, message))

    def _handle_scheduler_event(self, level: str, message: str) -> None:
        self.notify(message, level if level in ("info", "success", "warning", "danger") else "info")
        if level == "success":
            self.on_scan_finished()

    # ------------------------------------------------------------- realtime ---
    def _start_realtime_if_enabled(self) -> None:
        """Start the watchdog at launch only when the user enabled it in Settings."""
        try:
            import config

            cfg = config.load_config()
        except Exception:
            return
        if not (cfg.get("realtime_enabled") or cfg.get("realtime_protection")):
            return
        try:
            import realtime_monitor as rt

            self._rt_monitor = rt.RealTimeMonitor()
            paths = list(cfg.get("realtime_paths") or [])
            self._rt_monitor.start_monitoring(paths or None)
            if hasattr(self, "_toast") and self._toast is not None:
                self._toast.show_toast("Real-time protection started (user-mode watchdog)", "info")
        except Exception as exc:  # noqa: BLE001 — never block app start
            self.statusBar().showMessage(f"Real-time monitor unavailable: {exc}", 6000)

    def stop_realtime(self) -> None:
        if self._rt_monitor is not None:
            try:
                self._rt_monitor.stop_monitoring()
            except Exception:
                pass
            self._rt_monitor = None

    # ---------------------------------------------------------- global state ---
    def _refresh_badges(self) -> None:
        """Live counts in the sidebar: unquarantined findings + quarantine size."""
        try:
            from .services import backend as api

            findings, _ = api.get_findings(500)
            active = [f for f in findings if not f.get("quarantined")]
            self.sidebar.set_badge("threats", len(active))
            quar, _ = api.get_quarantine()
            self.sidebar.set_badge("quarantine", len(quar))
        except Exception:
            pass

    def _refresh_global_state(self) -> None:
        engines_active = 0
        engines_total = 0
        try:
            from scan_orchestrator import ScanOrchestrator

            health = ScanOrchestrator().get_engine_health().get("engines", {})
            engines_total = len(health)
            engines_active = sum(1 for v in health.values() if v)
        except Exception:
            health = {}

        self._refresh_badges()
        self.topbar.set_engines(f"{engines_active}/{engines_total} engines" if engines_total else "engines: —")
        self.sb_engines.setText(f"Engines: {engines_active}/{engines_total} active")

        if engines_active <= 0:
            self.topbar.set_posture("Protection unavailable", "danger")
            self.sidebar.set_status_summary("Unavailable", "danger", "No detection engine loaded. Do not assume protection.")
        elif engines_active < engines_total:
            self.topbar.set_posture(f"Limited protection · {engines_active}/{engines_total}", "warning")
            self.sidebar.set_status_summary(
                "Limited", "warning",
                "Signature baseline active.\nReal-time coverage is partial.",
            )
        else:
            self.topbar.set_posture("Protected", "success")
            self.sidebar.set_status_summary("Protected", "success", "All detection engines active.")

        try:
            import database_manager as db

            self.sb_db.setText(f"Local DB · {db.DB_PATH.rsplit('/', 1)[-1]}")
        except Exception:
            pass

    def notify(self, text: str, tone: str = "success") -> None:
        if self._toast is not None:
            self._toast.show_toast(text, tone)

    def attach_rtp(self, monitor) -> None:
        """Share the shell-level monitor instance with the RTP page."""
        self._rt_monitor = monitor

    def set_scan_status(self, text: str) -> None:
        self.sb_scan.setText(text)

    def on_scan_finished(self) -> None:
        """Refresh cross-page data + posture after any scan completes."""
        self._refresh_global_state()
        self._refresh_badges()
        for key in ("overview", "threats", "quarantine", "reports"):
            page = self._pages.get(key)
            if page is not None and hasattr(page, "refresh"):
                try:
                    page.refresh()
                except Exception:
                    pass

    # --------------------------------------------------------------- closing ---
    def closeEvent(self, event):  # noqa: N802
        self.stop_realtime()
        if getattr(self, "_scheduler", None) is not None:
            try:
                self._scheduler.stop()
            except Exception:
                pass
        for page in self._pages.values():
            for attr in ("worker", "_worker"):
                worker = getattr(page, attr, None)
                if worker is not None and hasattr(worker, "isRunning") and worker.isRunning():
                    try:
                        if hasattr(worker, "cancel"):
                            worker.cancel()
                        worker.requestInterruption()
                        worker.quit()
                        worker.wait(2500)
                    except Exception:
                        pass
        super().closeEvent(event)

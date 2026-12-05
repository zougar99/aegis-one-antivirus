"""Real-time Protection — live control panel for the watchdog monitor.

The backend (`realtime_monitor.RealTimeMonitor`) is a real user-mode watchdog:
it watches folders, debounces events, scans new/changed files and writes
findings. This page starts/stops it for real, shows the true status (including
whether `watchdog` is installed and whether the monitor is in stub mode) and
streams its counters. Nothing here is simulated.
"""

from __future__ import annotations

from typing import Any, Dict

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QMessageBox, QPushButton, QScrollArea,
    QVBoxLayout, QWidget,
)

from ..components.common import (
    MetricRow, PageHeader, Pill, StatTile, hline, label, make_card,
)
from ..components.lifecycle import VisiblePoller
from ..theme import icons
from ..theme import tokens as T


def _monitor():
    """Import the backend monitor lazily (module may warn if watchdog absent)."""
    import realtime_monitor as rt

    return rt


class RealtimeProtectionPage(QWidget, VisiblePoller):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._monitor = None
        self._adopted = False

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        content.setObjectName("PageBody")
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(28, 24, 28, 28)
        root.setSpacing(18)

        root.addWidget(PageHeader(
            "Real-time Protection",
            "User-mode watchdog: watches folders, scans new files and records findings as they arrive.",
        ))

        ctrl_card, ctrl_body = make_card(
            "Monitor control", "Starts and stops the real backend monitor", icon="pulse",
        )
        row = QHBoxLayout()
        row.setSpacing(12)
        self.state_pill = Pill("Stopped", "neutral")
        row.addWidget(self.state_pill)
        self.mode_pill = Pill("mode: unknown", "info", dot=False)
        row.addWidget(self.mode_pill)
        self.watchdog_pill = Pill("watchdog: checking", "info", dot=False)
        row.addWidget(self.watchdog_pill)
        row.addStretch(1)
        self.start_btn = QPushButton("  Start monitoring")
        self.start_btn.setObjectName("Primary")
        self.start_btn.setIcon(icons.icon("play", T.ACCENT_FG, 15))
        self.start_btn.setFixedHeight(36)
        self.start_btn.clicked.connect(self._start)
        row.addWidget(self.start_btn)
        self.stop_btn = QPushButton("  Stop")
        self.stop_btn.setIcon(icons.icon("stop", T.TEXT, 15))
        self.stop_btn.setFixedHeight(36)
        self.stop_btn.clicked.connect(self._stop)
        row.addWidget(self.stop_btn)
        ctrl_body.addLayout(row)
        self.paths_line = label("Watched folders: —", "Muted", wrap=True)
        ctrl_body.addWidget(self.paths_line)
        ctrl_body.addWidget(label(
            "Coverage is limited to the listed folders. This is not kernel/EDR enforcement: "
            "processes outside those folders and already-running malware are not stopped.",
            "Caption", True,
        ))
        root.addWidget(ctrl_card)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_events = StatTile("Filesystem events", "0", "received from watchdog", tone="info", icon="pulse")
        self.tile_scanned = StatTile("Files scanned", "0", "in real time", tone="accent", icon="file")
        self.tile_threats = StatTile("Threats detected", "0", "written to DB", tone="danger", icon="shield-alert")
        self.tile_dropped = StatTile("Dropped / deduped", "0", "bounded queue", tone="neutral", icon="database")
        for t in (self.tile_events, self.tile_scanned, self.tile_threats, self.tile_dropped):
            tiles.addWidget(t)
        root.addLayout(tiles)

        detail_card, detail_body = make_card("Monitor counters", "Live backend metrics", icon="cpu")
        self.row_queue = MetricRow("Queue size", "0")
        self.row_last_event = MetricRow("Last event", "—")
        self.row_last_scan = MetricRow("Last realtime scan", "—")
        self.row_errors = MetricRow("Errors", "0")
        self.row_last_error = MetricRow("Last error", "none")
        for r in (self.row_queue, self.row_last_event, self.row_last_scan, self.row_errors, self.row_last_error):
            detail_body.addWidget(r)
        root.addWidget(detail_card)

        help_card, help_body = make_card("What this does — and does not do", icon="info")
        for line in [
            "Watches the configured folders (defaults: Downloads, Desktop, Documents).",
            "Scans each new or modified file with the signature/heuristic engine.",
            "Writes findings and audit events to the local database.",
            "Does NOT intercept process execution, network traffic or file renames outside the watch list.",
            "Requires the optional `watchdog` package; without it the monitor runs in stub mode (no FS events).",
        ]:
            help_body.addWidget(label("•  " + line, "Muted", wrap=True))
        root.addWidget(help_card)
        root.addStretch(1)

        # Poll only while the page is visible (VisiblePoller stops the timer on
        # hide/minimise). 1.5s is still fresh when the user is looking at it.
        self.setup_poll(1500, self._refresh_status)

    # ------------------------------------------------------------- control ---
    def _start(self) -> None:
        try:
            rt = _monitor()
            if self._monitor is None:
                self._monitor = rt.RealTimeMonitor()
            cfg_paths = []
            try:
                import config

                cfg_paths = list(config.load_config().get("realtime_paths") or [])
            except Exception:
                cfg_paths = []
            self._monitor.start_monitoring(cfg_paths or None)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Aegis One", f"Could not start the monitor:\n{exc}")
            return
        win = self.window()
        if hasattr(win, "attach_rtp"):
            win.attach_rtp(self._monitor)
        if hasattr(win, "notify"):
            win.notify("Real-time monitor started (user-mode watchdog)", "info")
        self._refresh_status()

    def _stop(self) -> None:
        if self._monitor is None:
            return
        try:
            self._monitor.stop_monitoring()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Aegis One", f"Stop failed:\n{exc}")
        win = self.window()
        if hasattr(win, "notify"):
            win.notify("Real-time monitor stopped", "warning")
        self._refresh_status()

    # -------------------------------------------------------------- status ---
    def _adopt_shell_monitor(self) -> None:
        """Reuse the shell's startup monitor instead of spawning a second one."""
        if self._adopted:
            return
        win = self.window()
        existing = getattr(win, "_rt_monitor", None)
        if existing is not None:
            self._monitor = existing
        self._adopted = True

    def _refresh_status(self) -> None:
        self._adopt_shell_monitor()
        try:
            rt = _monitor()
        except Exception as exc:  # noqa: BLE001
            self.state_pill.set(f"Backend error: {exc}", "danger")
            return
        available = bool(getattr(rt, "_WATCHDOG_AVAILABLE", False))
        self.watchdog_pill.set(f"watchdog: {'installed' if available else 'not installed'}", "success" if available else "warning")

        mon = self._monitor
        if mon is None:
            self.state_pill.set("Stopped", "neutral")
            self.mode_pill.set("mode: idle", "info")
            self.start_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.paths_line.setText("Watched folders: — (monitor not started)")
            return

        st: Dict[str, Any] = mon.get_status()
        running = bool(st.get("is_monitoring"))
        stats = st.get("stats") or {}
        self.state_pill.set("Monitoring" if running else "Stopped", "success" if running else "neutral")
        mode = str(st.get("mode") or "unknown")
        self.mode_pill.set(f"mode: {mode}", "success" if mode == "watchdog" else "warning")
        self.start_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        paths = st.get("paths") or []
        self.paths_line.setText("Watched folders: " + (", ".join(paths) if paths else "—"))

        self.tile_events.set_value(int(stats.get("events_received", 0) or 0))
        self.tile_scanned.set_value(int(stats.get("files_scanned", 0) or 0))
        self.tile_threats.set_value(int(stats.get("threats_detected", 0) or 0))
        dropped = int(stats.get("events_dropped", 0) or 0) + int(stats.get("events_deduped", 0) or 0)
        self.tile_dropped.set_value(dropped)
        self.tile_dropped.set_caption("dropped + debounced")

        self.row_queue.set_value(str(st.get("queue_size", 0)))
        self.row_last_event.set_value(self._fmt_ts(stats.get("last_event_ts")))
        self.row_last_scan.set_value(self._fmt_ts(stats.get("last_scan_ts")))
        errors = int(stats.get("errors", 0) or 0)
        self.row_errors.set_value(str(errors), "danger" if errors else "success")
        self.row_last_error.set_value(str(stats.get("last_error") or "none"))

    @staticmethod
    def _fmt_ts(ts) -> str:
        if not ts:
            return "—"
        import time

        try:
            return time.strftime("%H:%M:%S", time.localtime(float(ts)))
        except Exception:
            return str(ts)

    def refresh(self) -> None:
        self._refresh_status()

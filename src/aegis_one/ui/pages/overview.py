"""Overview — security command center.

Layout (top → bottom):
1. Hero row: posture ring + headline + primary actions (Quick / Full / Custom)
2. KPI tiles: threats, quarantined, scans, engines
3. Two-column: protection modules (live engine health) | activity sparkline + health
4. Two-column: recent scans timeline        | latest security events
5. Quick tips / first-run guidance when the database is empty

All values come from the local SQLite database and the real engine health probe.
Nothing is fabricated: when a metric is unknown it renders "—" with a caption.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QMessageBox,
    QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

from ..components.common import (
    EmptyState, MetricRow, PageHeader, Pill, RingGauge, Sparkline, StatTile,
    hline, label, make_card, semantic_for_severity,
)
from ..theme import icons
from ..theme import tokens as T


# ------------------------------------------------------------- data access ---
def _api():
    """Lazy import of the backend adapters (keeps import errors per-call)."""
    from ..services import backend
    return backend


def _fetch_all() -> Dict[str, Any]:
    api = _api()
    stats, err_stats = api.get_stats()
    engines, err_eng = api.get_engine_health()
    scans, _ = api.get_recent_scans(8)
    findings, _ = api.get_findings(6)
    events, _ = api.get_events(8)
    return {
        "stats": stats or {},
        "engines": engines or {},
        "scans": scans or [],
        "findings": findings or [],
        "events": events or [],
        "error": err_stats or err_eng,
    }


class _ScanJob(QThread):
    """Runs a scan off the UI thread; supports cooperative cancellation."""

    finished_ok = Signal(dict)
    failed = Signal(str)
    progress = Signal(int, int, str, int)  # scanned, total, path, threats

    def __init__(self, target: str, mode: str = "folder", profile: str = "balanced"):
        super().__init__()
        self.target = target
        self.mode = mode
        self.profile = profile
        self._orch = None

    def cancel(self) -> None:
        if self._orch is not None:
            self._orch.request_cancel()

    def run(self) -> None:
        try:
            from scan_orchestrator import ScanOrchestrator

            self._orch = ScanOrchestrator(profile=self.profile)
            if self.mode == "file":
                self.finished_ok.emit(self._orch.scan_file(self.target))
                return
            res = self._orch.scan_folder(
                self.target,
                progress_cb=lambda s, t, p, th: self.progress.emit(int(s), int(t), str(p), int(th)),
                should_cancel=self.isInterruptionRequested,
            )
            self.finished_ok.emit(res)
        except Exception as exc:  # noqa: BLE001 — reported to the UI
            self.failed.emit(str(exc))


# ------------------------------------------------------------------- page ---
class OverviewPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._jobs: List[_ScanJob] = []
        self._data: Dict[str, Any] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(self.scroll)

        content = QWidget()
        content.setObjectName("PageBody")
        self.scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(28, 24, 28, 28)
        root.setSpacing(18)

        # ------------------------------------------------------- 1. hero ---
        self.header = PageHeader(
            "Security Command Center",
            "Live posture of Aegis One on this device — every number below is read from the local database.",
        )
        self.refresh_btn = QPushButton("  Refresh")
        self.refresh_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.refresh_btn.clicked.connect(self.refresh)
        self.header.add_action(self.refresh_btn)
        root.addWidget(self.header)

        hero = QFrame()
        hero.setObjectName("CardAccent")
        hero_row = QHBoxLayout(hero)
        hero_row.setContentsMargins(22, 20, 22, 20)
        hero_row.setSpacing(24)

        self.gauge = RingGauge(132, 11, 0.0, color=T.ACCENT, center_text="—", center_caption="posture")
        hero_row.addWidget(self.gauge, 0, Qt.AlignVCenter)

        hero_text = QVBoxLayout()
        hero_text.setSpacing(6)
        self.posture_pill = Pill("Checking…", "neutral")
        hero_text.addWidget(self.posture_pill, 0, Qt.AlignLeft)
        self.posture_title = label("Reading protection state…", "H1")
        hero_text.addWidget(self.posture_title)
        self.posture_detail = label("", "Muted", wrap=True)
        self.posture_detail.setMaximumWidth(620)
        hero_text.addWidget(self.posture_detail)
        hero_row.addLayout(hero_text, 1)

        actions = QVBoxLayout()
        actions.setSpacing(8)
        self.quick_btn = QPushButton("  Quick Scan")
        self.quick_btn.setObjectName("Primary")
        self.quick_btn.setIcon(icons.icon("zap", T.ACCENT_FG, 16))
        self.quick_btn.setFixedHeight(38)
        self.quick_btn.setMinimumWidth(180)
        self.full_btn = QPushButton("  Full Scan")
        self.full_btn.setIcon(icons.icon("scan", T.TEXT, 16))
        self.full_btn.setFixedHeight(38)
        self.full_btn.setMinimumWidth(180)
        self.custom_btn = QPushButton("  Custom…")
        self.custom_btn.setIcon(icons.icon("folder", T.TEXT, 16))
        self.custom_btn.setFixedHeight(38)
        self.custom_btn.setMinimumWidth(180)
        for b in (self.quick_btn, self.full_btn, self.custom_btn):
            b.setCursor(Qt.PointingHandCursor)
            actions.addWidget(b)
        actions.addStretch(1)
        hero_row.addLayout(actions, 0)
        root.addWidget(hero)

        # --------------------------------------------------- 2. KPI tiles ---
        kpis = QHBoxLayout()
        kpis.setSpacing(14)
        self.tile_threats = StatTile("Threats detected", "0", "Findings in local DB", tone="danger", icon="threat")
        self.tile_quarantine = StatTile("Quarantined", "0", "SHA-256 verified files", tone="warning", icon="box")
        self.tile_scans = StatTile("Scans run", "0", "All scan types", tone="info", icon="scan")
        self.tile_engines = StatTile("Detection engines", "—", "Signature baseline", tone="accent", icon="cpu")
        for t in (self.tile_threats, self.tile_quarantine, self.tile_scans, self.tile_engines):
            kpis.addWidget(t)
        root.addLayout(kpis)

        # ------------------------------------------------- 3. mid columns ---
        mid = QHBoxLayout()
        mid.setSpacing(14)

        modules_card, modules_body = make_card(
            "Protection modules", "Live engine health probe", icon="shield-check",
        )
        self.modules_box = QVBoxLayout()
        self.modules_box.setSpacing(2)
        modules_body.addLayout(self.modules_box)
        modules_body.addWidget(hline())
        self.rt_row = MetricRow("Real-time watchdog", "not started")
        modules_body.addWidget(self.rt_row)
        self.db_row = MetricRow("Local database", "ready")
        modules_body.addWidget(self.db_row)
        modules_body.addStretch(1)
        mid.addWidget(modules_card, 3)

        right_col = QVBoxLayout()
        right_col.setSpacing(14)
        activity_card, activity_body = make_card(
            "Scan activity", "Threats found per scan (last 8)", icon="pulse",
        )
        self.spark = Sparkline([], 64, color=T.ACCENT)
        activity_body.addWidget(self.spark)
        self.activity_note = label("No scans yet.", "Caption", wrap=True)
        activity_body.addWidget(self.activity_note)
        right_col.addWidget(activity_card)

        health_card, health_body = make_card(
            "Device health", "Derived from engines + scan recency", icon="health",
        )
        self.health_row = MetricRow("Health score", "—")
        health_body.addWidget(self.health_row)
        self.last_scan_row = MetricRow("Last scan", "never")
        health_body.addWidget(self.last_scan_row)
        self.last_status_row = MetricRow("Last result", "—")
        health_body.addWidget(self.last_status_row)
        health_body.addStretch(1)
        right_col.addWidget(health_card)
        mid.addLayout(right_col, 2)
        root.addLayout(mid)

        # ---------------------------------------------- 4. bottom columns ---
        bottom = QHBoxLayout()
        bottom.setSpacing(14)

        timeline_card, timeline_body = make_card(
            "Recent scans", "Newest first, from SQLite", icon="clock",
        )
        self.timeline_box = QVBoxLayout()
        self.timeline_box.setSpacing(0)
        timeline_body.addLayout(self.timeline_box)
        timeline_body.addStretch(1)
        bottom.addWidget(timeline_card, 1)

        events_card, events_body = make_card(
            "Latest security events", "Audit trail", icon="bell",
        )
        self.events_box = QVBoxLayout()
        self.events_box.setSpacing(0)
        events_body.addLayout(self.events_box)
        events_body.addStretch(1)
        bottom.addWidget(events_card, 1)
        root.addLayout(bottom)

        # ----------------------------------------------------- 5. footer ---
        footer_row = QHBoxLayout()
        footer_row.setSpacing(8)
        note_icon = QLabel()
        note_icon.setPixmap(icons.pixmap("info", T.TEXT3, 14))
        footer_row.addWidget(note_icon)
        self.footer_note = label(
            "Aegis One baseline: signature + heuristic detection, local-only data. "
            "Not a replacement for Microsoft Defender.",
            "Caption", wrap=True,
        )
        footer_row.addWidget(self.footer_note, 1)
        root.addLayout(footer_row)
        root.addStretch(1)

        self.quick_btn.clicked.connect(self._quick_scan)
        self.full_btn.clicked.connect(self._full_scan)
        self.custom_btn.clicked.connect(self._custom_scan)
        self._scanning = False
        self.refresh()

    # --------------------------------------------------------------- data ---
    def refresh(self) -> None:
        # Clear dynamic lists first: refresh() can run before queued deleteLater
        # callbacks execute, which would otherwise stack duplicate rows.
        self._clear(self.modules_box)
        self._clear(self.timeline_box)
        self._clear(self.events_box)
        data = _fetch_all()
        self._data = data
        stats = data["stats"]
        engines: Dict[str, bool] = data["engines"]
        scans: List[Dict[str, Any]] = data["scans"]
        findings: List[Dict[str, Any]] = data["findings"]
        events: List[Dict[str, Any]] = data["events"]

        total_eng = len(engines)
        active_eng = sum(1 for v in engines.values() if v)
        threats = int(stats.get("threats", 0) or 0)
        quarantined = int(stats.get("quarantined", 0) or 0)
        scans_count = int(stats.get("scans", 0) or 0)

        self.tile_threats.set_value(threats)
        self.tile_quarantine.set_value(quarantined)
        self.tile_scans.set_value(scans_count)
        self.tile_engines.set_value(f"{active_eng}/{total_eng}" if total_eng else "—")
        self.tile_engines.set_caption(
            "Signature + heuristics active" if active_eng == 1 else "All engines active"
            if active_eng == total_eng and total_eng else "AI engines unavailable (corrupted)"
        )
        self.tile_quarantine.set_caption(
            "Restore requires integrity check" if quarantined else "No files isolated"
        )

        # ---- posture ----
        if total_eng == 0:
            posture, tone = "Protection unavailable", "danger"
            headline = "No detection engine is running"
            detail = "Do not assume this device is protected. Run the diagnostics and reinstall dependencies."
            ratio, gauge_color = 0.0, T.DANGER
        elif active_eng < total_eng:
            posture, tone = "Limited protection", "warning"
            headline = f"Limited protection · {active_eng} of {total_eng} engines"
            detail = (
                "Signature + heuristic scanning is active. AI/deep-learning engines are unavailable because "
                "their original modules were corrupted. Real-time coverage is a path-limited user-mode watchdog."
            )
            ratio, gauge_color = active_eng / max(1, total_eng), T.WARNING
        else:
            posture, tone = "Protected", "success"
            headline = "All detection engines are active"
            detail = "Signature, AI-risk, deep-learning and advanced-AI engines are loaded and reporting."
            ratio, gauge_color = 1.0, T.SUCCESS

        self.posture_pill.set(posture, tone)
        self.posture_title.setText(headline)
        self.posture_detail.setText(detail)
        self.gauge.set_value(ratio, gauge_color, f"{active_eng}/{total_eng}" if total_eng else "0/0", "engines")

        # ---- modules list ----
        pretty = {
            "signature": ("Signature + heuristics", "shield-check"),
            "ai_risk": ("AI risk engine", "sparkle"),
            "deep_learning": ("Deep learning engine", "cpu"),
            "advanced_ai": ("Advanced AI engine", "zap"),
        }
        for name, ok in engines.items():
            nice, ic = pretty.get(name, (name.replace("_", " ").title(), "cpu"))
            row = QWidget()
            rl = QHBoxLayout(row)
            rl.setContentsMargins(0, 5, 0, 5)
            rl.setSpacing(9)
            ic_lbl = QLabel()
            ic_lbl.setPixmap(icons.pixmap(ic, T.SUCCESS if ok else T.TEXT3, 15))
            ic_lbl.setFixedSize(16, 16)
            rl.addWidget(ic_lbl)
            rl.addWidget(label(nice, "Body"), 1)
            state = Pill("Active" if ok else "Unavailable", "success" if ok else "neutral")
            rl.addWidget(state)
            self.modules_box.addWidget(row)
        if not engines:
            self.modules_box.addWidget(EmptyState(
                "shield-alert", "Engine probe failed",
                "The backend could not report engine health. Check the app log.",
                "danger", compact=True,
            ))

        self.rt_row.set_value("not started", "neutral")
        self.db_row.set_value("ready" if not data["error"] else "error", "success" if not data["error"] else "danger")

        # ---- activity sparkline: threats per scan (chronological) ----
        series = list(reversed(scans))[-8:]
        values = [int(s.get("threats", 0) or 0) for s in series]
        self.spark.set_values(values, T.DANGER if any(v > 0 for v in values) else T.ACCENT)
        if values:
            total = sum(values)
            self.activity_note.setText(
                f"{len(values)} recent scan(s) · {total} threat(s) flagged"
                if total else f"{len(values)} recent scan(s) · no threats flagged"
            )
        else:
            self.activity_note.setText("Run a scan to populate this chart (no fake data).")

        # ---- health ----
        engine_part = (active_eng / total_eng) * 70 if total_eng else 0
        activity_part = 20 if scans_count else 6
        hygiene_part = 10 if quarantined == 0 else 6
        score = int(engine_part + activity_part + hygiene_part)
        tone_h = "success" if score >= 75 else "warning" if score >= 45 else "danger"
        self.health_row.set_value(f"{score}/100", tone_h)
        last = scans[0] if scans else None
        if last:
            self.last_scan_row.set_value(str(last.get("started_at", "—")).replace("T", " "), "neutral")
            st = str(last.get("status", "")).lower()
            self.last_status_row.set_value(
                f"{st or 'unknown'} · {last.get('threats', 0)} threat(s)",
                "success" if st == "completed" and not last.get("threats") else "warning",
            )
        else:
            self.last_scan_row.set_value("never", "warning")
            self.last_status_row.set_value("no scan yet", "neutral")

        # ---- timeline ----
        if scans:
            for s in scans[:6]:
                self.timeline_box.addWidget(self._scan_row(s))
        else:
            self.timeline_box.addWidget(EmptyState(
                "scan", "No scans yet",
                "Use Quick Scan for Downloads/Desktop/Documents, or Full Scan for the whole profile.",
                "info", compact=True,
            ))

        # ---- events ----
        merged: List[Tuple[str, str, str, str]] = []
        for f in findings[:3]:
            merged.append((
                str(f.get("ts", "")),
                "shield-alert",
                f"{f.get('threat_name') or 'Threat'} · score {f.get('score', '?')}",
                "danger",
            ))
        for e in events[:5]:
            sev = str(e.get("level", "")).lower()
            tone_e = semantic_for_severity(sev)
            icon_e = {"danger": "shield-alert", "warning": "info", "info": "info"}.get(tone_e, "info")
            merged.append((str(e.get("ts", "")), icon_e, str(e.get("message", "")), tone_e))
        if merged:
            for ts, ic, msg, tone_e in merged[:6]:
                self.events_box.addWidget(self._event_row(ts, ic, msg, tone_e))
        else:
            self.events_box.addWidget(EmptyState(
                "bell", "No security events",
                "Events are written when scans finish, files are quarantined or monitors start.",
                "neutral", compact=True,
            ))

        if data["error"]:
            self.footer_note.setText(f"Backend warning: {data['error']}")

    def _scan_row(self, s: Dict[str, Any]) -> QWidget:
        w = QWidget()
        row = QHBoxLayout(w)
        row.setContentsMargins(0, 8, 0, 8)
        row.setSpacing(10)
        ico = QLabel()
        threats = int(s.get("threats", 0) or 0)
        tone = "danger" if threats else "success"
        ico.setPixmap(icons.pixmap("shield-alert" if threats else "shield-check",
                                   T.DANGER if threats else T.SUCCESS, 15))
        ico.setFixedSize(16, 16)
        row.addWidget(ico)

        col = QVBoxLayout()
        col.setSpacing(1)
        title = str(s.get("scan_type", "scan")).title()
        when = str(s.get("started_at", "")).replace("T", " ")
        col.addWidget(label(f"{title} · {when}", "Body"))
        meta = f"{s.get('scanned', 0)} files · {threats} threats · {s.get('status', '?')}"
        col.addWidget(label(meta, "Caption"))
        row.addLayout(col, 1)
        row.addWidget(Pill(f"{threats} threat" + ("s" if threats != 1 else ""), tone, dot=False))
        return w

    def _event_row(self, ts: str, icon_name: str, message: str, tone: str) -> QWidget:
        w = QWidget()
        row = QHBoxLayout(w)
        row.setContentsMargins(0, 7, 0, 7)
        row.setSpacing(10)
        color = {"danger": T.DANGER, "warning": T.WARNING, "info": T.ACCENT2,
                 "success": T.SUCCESS}.get(tone, T.TEXT3)
        ico = QLabel()
        ico.setPixmap(icons.pixmap(icon_name, color, 14))
        ico.setFixedSize(15, 15)
        row.addWidget(ico, 0, Qt.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(1)
        msg = message if len(message) < 82 else message[:79] + "…"
        col.addWidget(label(msg, "Body", wrap=True))
        col.addWidget(label(str(ts).replace("T", " "), "Caption"))
        row.addLayout(col, 1)
        return w

    @staticmethod
    def _clear(box) -> None:
        while box.count():
            item = box.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    # -------------------------------------------------------------- scans ---
    def _start_scan(self, target: str, mode: str, label_text: str) -> None:
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, "Aegis One", f"Target not found:\n{target}")
            return
        if self._scanning:
            QMessageBox.information(self, "Aegis One", "A scan is already running.")
            return
        self._scanning = True
        self._set_busy(True, label_text, target)
        job = _ScanJob(target, mode)
        job.progress.connect(self._on_progress)
        job.finished_ok.connect(lambda r, lt=label_text: self._on_done(lt, r))
        job.failed.connect(self._on_failed)
        job.finished.connect(lambda j=job: self._cleanup_job(j))
        self._jobs.append(job)
        job.start()

    def _set_busy(self, busy: bool, label_text: str = "", target: str = "") -> None:
        for b in (self.quick_btn, self.full_btn, self.custom_btn):
            b.setEnabled(not busy)
        if busy:
            self.posture_pill.set(f"{label_text} running…", "info")
            self.posture_detail.setText(f"Scanning: {target}")
            self.gauge.set_value(0.0, T.ACCENT2, "…", "scanning")
        else:
            self.refresh()

    def _on_progress(self, scanned: int, total: int, path: str, threats: int) -> None:
        ratio = (scanned / total) if total else 0.0
        self.gauge.set_value(ratio, T.ACCENT2, f"{int(ratio * 100)}%", f"{scanned}/{total}")
        name = os.path.basename(path) if path else ""
        self.posture_detail.setText(
            f"Scanning {scanned}/{total}" + (f" · {name}" if name else "") + f" · {threats} threat(s)"
        )

    def _on_done(self, label_text: str, result: Dict[str, Any]) -> None:
        self._scanning = False
        self._set_busy(False)
        threats = int(result.get("threats", result.get("threats_detected", 0)) or 0)
        scanned = int(result.get("scanned", result.get("files_scanned", 0)) or 0)
        status = str(result.get("status", "completed"))
        if status == "cancelled":
            QMessageBox.information(self, "Aegis One", f"{label_text} cancelled after {scanned} files.")
        elif threats:
            QMessageBox.warning(
                self, "Aegis One",
                f"{label_text} finished.\n\n{scanned} files scanned\n{threats} threat(s) detected\n\n"
                "Open Threat Detection to review, then quarantine from Quarantine.",
            )
        else:
            QMessageBox.information(
                self, "Aegis One",
                f"{label_text} finished.\n\n{scanned} files scanned · no threats found.",
            )
        win = self.window()
        if hasattr(win, "notify"):
            win.notify(
                f"{label_text}: {scanned} files · {threats} threat(s)",
                "danger" if threats else "success",
            )
        if hasattr(win, "on_scan_finished"):
            win.on_scan_finished()

    def _on_failed(self, message: str) -> None:
        self._scanning = False
        self._set_busy(False)
        QMessageBox.critical(self, "Aegis One", f"Scan failed:\n{message}")

    def _cleanup_job(self, job: _ScanJob) -> None:
        if job in self._jobs:
            self._jobs.remove(job)

    def _quick_scan(self) -> None:
        home = os.path.expanduser("~")
        target = home
        for name in ("Downloads", "Desktop", "Documents"):
            cand = os.path.join(home, name)
            if os.path.isdir(cand):
                target = cand
                break
        self._start_scan(target, "folder", "Quick scan")

    def _full_scan(self) -> None:
        home = os.path.expanduser("~")
        if QMessageBox.question(
            self, "Aegis One",
            f"Full scan walks your entire profile and can take a while.\n\n{home}\n\nContinue?",
        ) != QMessageBox.Yes:
            return
        self._start_scan(home, "folder", "Full scan")

    def _custom_scan(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select a folder to scan")
        if path:
            self._start_scan(path, "folder", "Custom scan")

import json
import os
from datetime import datetime

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QMessageBox,
    QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget
)

from ..components.common import badge, make_card, stat_card
from ..theme import tokens as T


# ---------- backend adapters (safe) ----------
def _db_stats():
    try:
        import database_manager as db
        return db.get_stats() or {}, None
    except Exception as e:
        return {}, str(e)


def _engine_health():
    try:
        from scan_orchestrator import ScanOrchestrator
        return ScanOrchestrator().get_engine_health().get("engines", {}), None
    except Exception as e:
        return {}, str(e)


def _recent_scans(limit=5):
    try:
        import database_manager as db
        return db.get_recent_scans(limit), None
    except Exception as e:
        return [], str(e)


def _recent_findings(limit=6):
    try:
        import database_manager as db
        return db.get_recent_findings(limit), None
    except Exception as e:
        return [], str(e)


def _events(limit=6):
    try:
        import database_manager as db
        return db.get_events(limit), None
    except Exception as e:
        return [], str(e)


class _ScanJob(QThread):
    finished_ok = Signal(dict)
    failed = Signal(str)

    def __init__(self, target, mode="folder"):
        super().__init__()
        self.target = target
        self.mode = mode

    def run(self):
        try:
            from scan_orchestrator import ScanOrchestrator
            orch = ScanOrchestrator()
            if self.mode == "file":
                res = orch.scan_file(self.target)
            else:
                # scan_folder if available, else scan_file for dir fallback
                if hasattr(orch, "scan_folder"):
                    res = orch.scan_folder(self.target)
                else:
                    res = {"status": "unsupported", "message": "Folder scan not implemented in orchestrator", "target": self.target}
            self.finished_ok.emit(res if isinstance(res, dict) else {"result": res})
        except Exception as e:
            self.failed.emit(str(e))


class OverviewPage(QWidget):
    """Premium cybersecurity command-center dashboard. Real backend data only."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._jobs = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(24, 24, 24, 24)
        root.setSpacing(16)

        # Header
        hdr = QHBoxLayout()
        title_col = QVBoxLayout()
        title = QLabel("Security Command Center")
        title.setObjectName("H1")
        sub = QLabel("Real-time overview of Aegis One baseline protection state")
        sub.setObjectName("Muted")
        title_col.addWidget(title)
        title_col.addWidget(sub)
        hdr.addLayout(title_col, 1)
        self.overall_badge = badge("Checking...", T.ACCENT2)
        hdr.addWidget(self.overall_badge, 0, Qt.AlignTop)
        root.addLayout(hdr)

        # Top grid: status + metrics
        top_grid = QGridLayout()
        top_grid.setSpacing(12)

        self.status_card, sl = make_card()
        sl.addWidget(QLabel("Overall Protection Status"))
        self.status_value = QLabel("Unknown")
        self.status_value.setStyleSheet(f"font-size:28px; font-weight:800; color:{T.TEXT};")
        self.status_detail = QLabel("")
        self.status_detail.setObjectName("Muted")
        self.status_detail.setWordWrap(True)
        sl.addWidget(self.status_value)
        sl.addWidget(self.status_detail)
        sl.addStretch(1)
        top_grid.addWidget(self.status_card, 0, 0, 2, 1)

        self.metric_cards = {}
        metrics = [
            ("threats", "Threats Detected", T.DANGER),
            ("quarantined", "Quarantined Files", T.WARNING),
            ("scans", "Total Scans", T.ACCENT2),
            ("engines", "Active Engines", T.ACCENT),
        ]
        for i, (k, label, color) in enumerate(metrics):
            c = stat_card(label, "0", "From local database/backend", color)
            self.metric_cards[k] = c
            top_grid.addWidget(c, i // 2, 1 + (i % 2))
        top_grid.setColumnStretch(0, 2)
        top_grid.setColumnStretch(1, 1)
        top_grid.setColumnStretch(2, 1)
        root.addLayout(top_grid)

        # Scan actions
        action_card, al = make_card()
        al.addWidget(QLabel("Scan Actions"))
        ar = QHBoxLayout()
        self.quick_btn = QPushButton("Quick Scan")
        self.quick_btn.setObjectName("Primary")
        self.full_btn = QPushButton("Full Scan")
        self.custom_btn = QPushButton("Custom Scan")
        self.refresh_btn = QPushButton("Refresh")
        for b in [self.quick_btn, self.full_btn, self.custom_btn, self.refresh_btn]:
            ar.addWidget(b)
        ar.addStretch(1)
        al.addLayout(ar)
        self.scan_status = QLabel("Ready. Scans run in background worker.")
        self.scan_status.setObjectName("Muted")
        self.scan_status.setWordWrap(True)
        al.addWidget(self.scan_status)
        root.addWidget(action_card)

        # Middle grid
        mid = QGridLayout()
        mid.setSpacing(12)

        self.modules_card, ml = make_card()
        ml.addWidget(QLabel("Protection Modules Overview"))
        self.modules_box = QVBoxLayout()
        self.modules_box.setSpacing(6)
        ml.addLayout(self.modules_box)
        ml.addStretch(1)
        mid.addWidget(self.modules_card, 0, 0)

        self.health_card, hl = make_card()
        hl.addWidget(QLabel("System Security Health"))
        self.health_value = QLabel("--")
        self.health_value.setStyleSheet(f"font-size:22px; font-weight:700; color:{T.TEXT};")
        self.health_detail = QLabel("")
        self.health_detail.setObjectName("Muted")
        self.health_detail.setWordWrap(True)
        hl.addWidget(self.health_value)
        hl.addWidget(self.health_detail)
        hl.addStretch(1)
        mid.addWidget(self.health_card, 0, 1)

        self.timeline_card, tl = make_card()
        tl.addWidget(QLabel("Recent Security Activity"))
        self.timeline_box = QVBoxLayout()
        self.timeline_box.setSpacing(6)
        tl.addLayout(self.timeline_box)
        tl.addStretch(1)
        mid.addWidget(self.timeline_card, 1, 0)

        self.events_card, el = make_card()
        el.addWidget(QLabel("Latest Security Events"))
        self.events_box = QVBoxLayout()
        self.events_box.setSpacing(6)
        el.addLayout(self.events_box)
        el.addStretch(1)
        mid.addWidget(self.events_card, 1, 1)
        mid.setColumnStretch(0, 1)
        mid.setColumnStretch(1, 1)
        root.addLayout(mid)
        root.addStretch(1)

        self.quick_btn.clicked.connect(self._quick_scan)
        self.full_btn.clicked.connect(self._full_scan)
        self.custom_btn.clicked.connect(self._custom_scan)
        self.refresh_btn.clicked.connect(self.refresh)
        self.refresh()

    # ---- helpers ----
    def _set_metric(self, key, value):
        card = self.metric_cards.get(key)
        if not card:
            return
        # stat_card structure: title, value, subtitle
        lay = card.layout()
        if lay and lay.count() >= 2:
            w = lay.itemAt(1).widget()
            if isinstance(w, QLabel):
                w.setText(str(value))

    def _clear_box(self, box):
        while box.count():
            item = box.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

    def _row(self, text, color=T.TEXT2):
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        lbl.setStyleSheet(f"color:{color}; font-size:12px; padding:4px 0;")
        return lbl

    # ---- data ----
    def refresh(self):
        stats, err = _db_stats()
        engines, eng_err = _engine_health()
        scans, _ = _recent_scans(5)
        findings, _ = _recent_findings(6)
        events, _ = _events(6)

        total_eng = len(engines)
        active_eng = sum(1 for v in engines.values() if v)
        threats = int(stats.get("threats", 0) or 0)
        quarantined = int(stats.get("quarantined", 0) or 0)
        scans_count = int(stats.get("scans", 0) or 0)

        self._set_metric("threats", threats)
        self._set_metric("quarantined", quarantined)
        self._set_metric("scans", scans_count)
        self._set_metric("engines", f"{active_eng}/{total_eng}")

        # Overall status - honest
        if active_eng <= 0:
            status = "Protection Unavailable"
            color = T.DANGER
            detail = "No detection engines are currently active. Do not assume protection."
        else:
            status = f"Limited Protection ({active_eng}/{total_eng})"
            color = T.WARNING if active_eng < total_eng else T.SUCCESS
            detail = "Baseline signature/heuristic engines active. Real-time coverage is path-limited user-mode only. No 100% guarantee."
        self.status_value.setText(status)
        self.status_value.setStyleSheet(f"font-size:28px; font-weight:800; color:{color};")
        self.status_detail.setText(detail)
        self.overall_badge.setText(status)
        self.overall_badge.setStyleSheet(f"background:{T.ELEVATED}; color:{color}; border:1px solid {T.BORDER}; border-radius:10px; padding:4px 10px; font-size:11px;")

        # Modules
        self._clear_box(self.modules_box)
        if engines:
            for name, ok in engines.items():
                dot = "●" if ok else "○"
                c = T.SUCCESS if ok else T.DANGER
                txt = f"{dot} {name}: {'Active' if ok else 'Unavailable / not loaded'}"
                self.modules_box.addWidget(self._row(txt, c))
        else:
            self.modules_box.addWidget(self._row("No engine health data available.", T.WARNING))
        # Realtime honest status
        self.modules_box.addWidget(self._row("○ Real-time monitor: not running in this UI session (baseline available).", T.WARNING))

        # Health
        score = 0
        if total_eng:
            score += int((active_eng / total_eng) * 60)
        score += 20  # local db available baseline
        score += 20 if scans_count > 0 else 10
        score = min(score, 100)
        hcolor = T.SUCCESS if score >= 80 else T.WARNING if score >= 50 else T.DANGER
        self.health_value.setText(f"{score}/100 (indicative)")
        self.health_value.setStyleSheet(f"font-size:22px; font-weight:700; color:{hcolor};")
        last_scan = scans[0] if scans else None
        last_txt = "No scans yet."
        if last_scan:
            last_txt = f"Last scan: {last_scan.get('started_at','?')} | {last_scan.get('scan_type','?')} | {last_scan.get('status','?')} | threats={last_scan.get('threats',0)}"
        self.health_detail.setText(last_txt + "\nScore is indicative only, based on available engines and local activity.")

        # Timeline
        self._clear_box(self.timeline_box)
        if scans:
            for s in scans:
                txt = f"{s.get('started_at','?')} — {s.get('scan_type','scan')} {s.get('status','')} (threats: {s.get('threats',0)})"
                self.timeline_box.addWidget(self._row(txt, T.TEXT2))
        else:
            self.timeline_box.addWidget(self._row("No scan activity yet.", T.TEXT2))

        # Events
        self._clear_box(self.events_box)
        items = []
        for f in findings[:3]:
            items.append((f.get('ts','?'), f"Threat: {f.get('threat_name') or f.get('path','?')} score={f.get('score',f.get('risk_score','?'))}", T.DANGER))
        for e in events[:3]:
            sev = str(e.get('level', e.get('severity', 'info'))).lower()
            c = T.DANGER if sev in ('critical', 'high', 'error') else T.WARNING if sev in ('warning', 'medium') else T.TEXT2
            etype = e.get('source', e.get('event_type', 'event'))
            items.append((e.get('ts', '?'), f"{etype}: {e.get('message', '')}", c))
        if not items:
            self.events_box.addWidget(self._row("No security events yet.", T.TEXT2))
        else:
            for ts, msg, c in items[:6]:
                self.events_box.addWidget(self._row(f"{ts} — {msg}", c))

        if err or eng_err:
            self.scan_status.setText(f"Refresh warnings: {err or ''} {eng_err or ''}".strip())

    # ---- scans ----
    def _run_scan(self, target, mode="folder", label="Scan"):
        if not target or not os.path.exists(target):
            QMessageBox.warning(self, "Aegis One", f"Target not found: {target}")
            return
        self.scan_status.setText(f"{label} started: {target}")
        job = _ScanJob(target, mode)
        job.finished_ok.connect(lambda r: self._scan_done(label, r))
        job.failed.connect(lambda e: self.scan_status.setText(f"{label} failed: {e}"))
        job.finished.connect(lambda: self._jobs.remove(job) if job in self._jobs else None)
        self._jobs.append(job)
        job.start()

    def _scan_done(self, label, result):
        status = str(result.get("status") or result.get("scan_status") or "completed").lower()
        if status in ("unsupported", "error", "missing"):
            msg = result.get("message") or result.get("error") or status
            self.scan_status.setText(f"{label}: {status} - {msg}")
        else:
            scanned = result.get("files_scanned", result.get("scanned", "?"))
            threats = result.get("threats_detected", result.get("threats", "?"))
            self.scan_status.setText(f"{label} {status}. Files scanned: {scanned}, threats: {threats}.")
        self.refresh()

    def _quick_scan(self):
        home = os.path.expanduser("~")
        target = os.path.join(home, "Downloads")
        if not os.path.isdir(target):
            target = home
        self._run_scan(target, "folder", "Quick Scan")

    def _full_scan(self):
        home = os.path.expanduser("~")
        if not QMessageBox.question(self, "Aegis One", f"Full scan may take long and use resources.\n\nTarget: {home}\n\nContinue?", QMessageBox.Yes | QMessageBox.No) == QMessageBox.Yes:
            return
        self._run_scan(home, "folder", "Full Scan")

    def _custom_scan(self):
        path = QFileDialog.getExistingDirectory(self, "Select folder to scan")
        if path:
            self._run_scan(path, "folder", "Custom Scan")

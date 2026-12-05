"""Network Security — real local network audit (no blocking, no firewall rules).

Runs the project's existing auditors (`cyber_defense_audit`, `surveillance_radar`)
on demand and shows exactly what they found: listening ports, active TCP
sessions, suspicious ports, remote-access tool hints and the hosts file.
Nothing is blocked or modified — this page is observability only.
"""

from __future__ import annotations

import socket
from typing import List, Tuple

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    PageHeader, StatTile, hline, label, make_card, style_table,
)
from ..theme import icons
from ..theme import tokens as T


class NetworkSecurityPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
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

        header = PageHeader(
            "Network Security",
            "Local observability: what is listening, what is connected, what looks suspicious.",
        )
        self.run_btn = QPushButton("  Run audit")
        self.run_btn.setObjectName("Primary")
        self.run_btn.setIcon(icons.icon("play", T.ACCENT_FG, 15))
        self.run_btn.clicked.connect(self.run_audit)
        header.add_action(self.run_btn)
        root.addWidget(header)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_listen = StatTile("Listening sockets", "—", "this device", tone="info", icon="network")
        self.tile_conn = StatTile("Active connections", "—", "ESTABLISHED", tone="accent", icon="pulse")
        self.tile_susp = StatTile("Suspicious ports", "—", "known-bad list", tone="danger", icon="shield-alert")
        self.tile_hosts = StatTile("Hosts entries", "—", "non-comment lines", tone="neutral", icon="file")
        for t in (self.tile_listen, self.tile_conn, self.tile_susp, self.tile_hosts):
            tiles.addWidget(t)
        root.addLayout(tiles)

        notice_card, notice_body = make_card("Scope", icon="info")
        notice_body.addWidget(label(
            "Aegis One does not install firewall rules or intercept packets. This page reports "
            "local socket state and known-bad port matches so you can act (close the app, block "
            "it in Windows Firewall, or investigate the process).",
            "Muted", wrap=True,
        ))
        root.addWidget(notice_card)

        ports_card, ports_body = make_card(
            "Listening & connected sockets", "Loopback and wildcard listeners included", icon="network",
        )
        self.sockets = QTableWidget(0, 5)
        self.sockets.setHorizontalHeaderLabels(["Proto", "Local address", "Remote", "State", "PID"])
        self.sockets.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.sockets.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.sockets.setMinimumHeight(260)
        style_table(self.sockets)
        ports_body.addWidget(self.sockets)
        root.addWidget(ports_card)

        flags_card, flags_body = make_card("Audit findings", "From cyber_defense_audit + surveillance_radar", icon="shield-alert")
        self.flags_box = QVBoxLayout()
        self.flags_box.setSpacing(6)
        flags_body.addLayout(self.flags_box)
        self.placeholder = label("Run the audit to populate this panel.", "Muted")
        flags_body.addWidget(self.placeholder)
        root.addWidget(flags_card)
        root.addStretch(1)

    # --------------------------------------------------------------- audit ---
    def run_audit(self) -> None:
        self.run_btn.setEnabled(False)
        self.run_btn.setText("  Auditing…")
        try:
            self._collect_sockets()
            self._collect_flags()
        finally:
            self.run_btn.setEnabled(True)
            self.run_btn.setText("  Run audit")
        win = self.window()
        if hasattr(win, "notify"):
            win.notify("Network audit complete", "info")

    def _collect_sockets(self) -> None:
        rows: List[Tuple[str, str, str, str, str]] = []
        suspicious: list[str] = []
        try:
            import psutil
        except Exception:
            psutil = None
        if psutil is not None:
            try:
                for c in psutil.net_connections(kind="inet"):
                    laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                    raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                    rows.append((
                        "TCP" if c.type == socket.SOCK_STREAM else "UDP",
                        laddr, raddr or "—", c.status or "—", str(c.pid or "—"),
                    ))
                    if not c.raddr and c.laddr and c.laddr.ip in ("0.0.0.0", "::"):
                        try:
                            from cyber_defense_audit import SUSPICIOUS_PORTS

                            if c.laddr.port in SUSPICIOUS_PORTS:
                                suspicious.append(f"{c.laddr.port} ({SUSPICIOUS_PORTS[c.laddr.port]})")
                        except Exception:
                            pass
            except Exception as exc:  # noqa: BLE001 — permission denied on some OSes
                self.sockets.setRowCount(0)
                i = self.sockets.rowCount()
                self.sockets.insertRow(i)
                self.sockets.setItem(i, 0, QTableWidgetItem("info"))
                self.sockets.setSpan(i, 0, 1, 5)
                self.sockets.setItem(i, 1, QTableWidgetItem(
                    f"Socket table unavailable: {exc}. Install psutil and re-run."
                ))
                return
        rows.sort(key=lambda r: (r[3] != "LISTEN", r[1]))
        self.sockets.setRowCount(0)
        for r in rows[:400]:
            i = self.sockets.rowCount()
            self.sockets.insertRow(i)
            for c, v in enumerate(r):
                self.sockets.setItem(i, c, QTableWidgetItem(v))

        listening = sum(1 for r in rows if r[3] == "LISTEN")
        established = sum(1 for r in rows if r[3] == "ESTABLISHED")
        self.tile_listen.set_value(listening)
        self.tile_conn.set_value(established)
        self.tile_susp.set_value(len(set(suspicious)))
        self.tile_susp.set_tone("danger" if suspicious else "success")

    def _collect_flags(self) -> None:
        while self.flags_box.count():
            w = self.flags_box.takeAt(0).widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self.placeholder.hide()

        lines: List[str] = []
        hosts_count = 0
        try:
            from cyber_defense_audit import run_quick_audit

            findings, _score = run_quick_audit()
            lines.extend(findings or [])
        except Exception as exc:  # noqa: BLE001
            lines.append(f"cyber_defense_audit unavailable: {exc}")
        try:
            from surveillance_radar import run_surveillance_report

            report = run_surveillance_report() or ""
            for raw in report.splitlines():
                s = raw.strip()
                if s and not s.startswith("="):
                    lines.append(s)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"surveillance_radar unavailable: {exc}")

        hosts_path = "/etc/hosts" if not hasattr(__import__("os"), "name") else None
        try:
            import os
            hosts_path = os.path.join(os.environ.get("SystemRoot", r"C:\\Windows"), "System32", "drivers", "etc", "hosts") \
                if os.name == "nt" else "/etc/hosts"
            if os.path.exists(hosts_path):
                with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
                    hosts_count = sum(
                        1 for ln in fh if ln.strip() and not ln.strip().startswith("#")
                    )
        except Exception:
            pass
        self.tile_hosts.set_value(hosts_count)

        if not lines:
            lines = ["No audit findings. Nothing suspicious was reported by the local checks."]
        for text in lines[:80]:
            stripped = text.strip()
            if stripped.startswith("===") or (stripped.endswith(":") and len(stripped) < 64):
                # Section heading from the auditors — render as an eyebrow, not a bullet.
                heading = stripped.strip("= ").strip()
                if heading:
                    lab = label(heading, "Eyebrow")
                    lab.setContentsMargins(0, 10, 0, 2)
                    self.flags_box.addWidget(lab)
                continue
            if stripped in ("-", "") or set(stripped) <= {"-", "=", " "}:
                continue
            self.flags_box.addWidget(label("•  " + stripped, "Body", wrap=True))

    def refresh(self) -> None:
        pass

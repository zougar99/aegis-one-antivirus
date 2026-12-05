"""Firewall — read-only inspection of the OS firewall + guidance.

Aegis One does not implement a packet filter. Claiming otherwise would be
dishonest and unsafe, so this page reports the *real* OS firewall state
(Windows Firewall profiles via `netsh`, or ufw/firewalld/nftables on Linux)
and lets the user open the OS control panel. Nothing is enabled or disabled
from here.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from typing import List, Tuple

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QPushButton, QScrollArea, QVBoxLayout, QWidget,
)

from ..components.common import (
    PageHeader, Pill, StatTile, hline, label, make_card,
)
from ..theme import icons
from ..theme import tokens as T

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _run(cmd: List[str], timeout: int = 8) -> Tuple[int, str]:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as exc:  # noqa: BLE001
        return 127, str(exc)


def detect_firewall() -> List[Tuple[str, str, str]]:
    """Return [(label, state, detail)] for the current OS firewall."""
    out: List[Tuple[str, str, str]] = []
    if os.name == "nt":
        code, text = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if code == 0 and text.strip():
            current = "?"
            for line in text.splitlines():
                s = line.strip()
                low = s.lower()
                if low.startswith("profile settings") or "profile" in low and low.endswith("profile"):
                    current = s.split()[0]
                if low.startswith("state"):
                    val = s.split()[-1].upper()
                    out.append((f"{current} profile", "enabled" if val.startswith("ON") else "disabled", s))
            if not out:
                out.append(("Windows Firewall", "unknown", text.strip()[:200]))
        else:
            out.append(("Windows Firewall", "unavailable", text.strip()[:200]))
    elif platform.system() == "Linux":
        if shutil.which("ufw"):
            code, text = _run(["ufw", "status"])
            state = "enabled" if "active" in text.lower() and "inactive" not in text.lower() else "disabled"
            out.append(("ufw", state, text.strip().splitlines()[0] if text.strip() else ""))
        if shutil.which("firewall-cmd"):
            code, text = _run(["firewall-cmd", "--state"])
            out.append(("firewalld", "enabled" if "running" in text.lower() else "disabled", text.strip()))
        if shutil.which("nft"):
            code, text = _run(["nft", "list", "ruleset"])
            rules = text.count("\n") if code == 0 else 0
            out.append(("nftables", "present" if code == 0 else "unavailable", f"{rules} lines of ruleset"))
        if not out:
            out.append(("Host firewall", "unknown", "No ufw/firewalld/nft front-end detected in PATH."))
    elif platform.system() == "Darwin":
        code, text = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        out.append(("macOS Application Firewall", "enabled" if "enabled" in text.lower() else "disabled", text.strip()))
    else:
        out.append(("Host firewall", "unknown", f"Unsupported platform: {platform.system()}"))
    return out


class FirewallPage(QWidget):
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
            "Firewall",
            "Read-only view of the operating-system firewall. Aegis One installs no rules of its own.",
        )
        self.recheck = QPushButton("  Re-check")
        self.recheck.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.recheck.clicked.connect(self.refresh)
        header.add_action(self.recheck)
        root.addWidget(header)

        self.status_card, self.status_body = make_card("Firewall state", "Queried from the OS", icon="firewall")
        self.state_row = QHBoxLayout()
        self.state_row.setSpacing(8)
        self.status_body.addLayout(self.state_row)
        self.detail_label = label("—", "Muted", wrap=True)
        self.status_body.addWidget(self.detail_label)
        root.addWidget(self.status_card)

        gaps_card, gaps_body = make_card("What Aegis One does not do", icon="info")
        for txt in [
            "No packet filtering, no WFP callouts, no per-application network rules.",
            "No process blocking: a detected threat is quarantined, not terminated.",
            "No DNS filtering or proxy interception.",
            "For enforcement use the OS firewall / Microsoft Defender Firewall; this app stays out of the packet path on purpose.",
        ]:
            gaps_body.addWidget(label("•  " + txt, "Muted", wrap=True))
        root.addWidget(gaps_card)

        act_card, act_body = make_card("Open the OS firewall settings", "The supported way to add or remove rules", icon="settings")
        row = QHBoxLayout()
        row.setSpacing(10)
        open_btn = QPushButton("  Open firewall settings")
        open_btn.setObjectName("Primary")
        open_btn.setIcon(icons.icon("shield", T.ACCENT_FG, 15))
        open_btn.clicked.connect(self._open_panel)
        row.addWidget(open_btn)
        hints = QPushButton("  Show command-line hints")
        hints.setIcon(icons.icon("terminal", T.TEXT, 15))
        hints.clicked.connect(self._show_hints)
        row.addWidget(hints)
        row.addStretch(1)
        act_body.addLayout(row)
        self.hints = label("", "Mono", wrap=True)
        self.hints.hide()
        act_body.addWidget(self.hints)
        root.addWidget(act_card)
        root.addStretch(1)
        self.refresh()

    def refresh(self) -> None:
        while self.state_row.count():
            item = self.state_row.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        rows = detect_firewall()
        details = []
        for name, state, detail in rows:
            tone = "success" if state == "enabled" else "danger" if state == "disabled" else "neutral"
            self.state_row.addWidget(Pill(f"{name}: {state}", tone))
            details.append(f"{name}: {detail}" if detail else name)
        self.state_row.addStretch(1)
        self.detail_label.setText("  ·  ".join(details) or "No firewall detected.")

    def _open_panel(self) -> None:
        import sys

        try:
            if os.name == "nt":
                os.startfile("windowsdefender://network")  # noqa: S606
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "-b", "com.apple.preference.security"], creationflags=_NO_WINDOW)
            elif shutil.which("gnome-control-center"):
                subprocess.Popen(["gnome-control-center", "firewall"], creationflags=_NO_WINDOW)
            else:
                subprocess.Popen(["xdg-open", "https://docs.aegis.local/firewall"], creationflags=_NO_WINDOW)
        except Exception:
            pass

    def _show_hints(self) -> None:
        self.hints.setText(
            "Windows (admin PowerShell):\n"
            "  New-NetFirewallRule -DisplayName \"Block outbound app\" -Direction Outbound \\\n"
            "    -Program \"C:\\path\\app.exe\" -Action Block\n\n"
            "Linux (ufw):\n"
            "  sudo ufw enable && sudo ufw default deny incoming\n"
            "  sudo ufw allow 443/tcp\n"
        )
        self.hints.setVisible(not self.hints.isVisible())

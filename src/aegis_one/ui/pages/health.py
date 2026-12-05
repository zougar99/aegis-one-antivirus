"""System Health — live device telemetry with psutil (read-only).

Shows real CPU / RAM / swap / disk / network numbers. If `psutil` is missing
the page says so instead of inventing values. The top-process list is ordered
by memory and refreshed manually or on a timer while the page is visible.
"""

from __future__ import annotations

import os
import platform
import shutil
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from ..components.common import (
    EmptyState, MetricRow, PageHeader, RingGauge, StatTile, label, make_card,
    style_table,
)
from ..theme import icons
from ..theme import tokens as T


class SystemHealthPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._timer: Optional[QTimer] = None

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
            "System Health",
            "Live CPU, memory, disk and network telemetry from psutil. Read-only — nothing is modified.",
        )
        self.refresh_btn = QPushButton("  Refresh")
        self.refresh_btn.setIcon(icons.icon("refresh", T.TEXT, 15))
        self.refresh_btn.clicked.connect(self.refresh)
        header.add_action(self.refresh_btn)
        root.addWidget(header)

        self._available = self._psutil_available()
        if not self._available:
            warn_card, warn_body = make_card("psutil not installed", icon="info")
            warn_body.addWidget(label(
                "Install it with:  pip install psutil\n\n"
                "Without psutil the app still scans and quarantines; only this telemetry page is unavailable.",
                "Body", wrap=True,
            ))
            root.addWidget(warn_card)
            root.addStretch(1)
            return

        gauges = QHBoxLayout()
        gauges.setSpacing(14)
        cpu_card, cpu_body = make_card("CPU", "Total utilisation", icon="cpu")
        self.cpu_gauge = RingGauge(120, 10, 0, center_text="—", center_caption="cpu")
        cpu_body.addWidget(self.cpu_gauge, 0, Qt.AlignHCenter)
        self.cpu_meta = label("—", "Caption", wrap=True)
        self.cpu_meta.setAlignment(Qt.AlignCenter)
        cpu_body.addWidget(self.cpu_meta)
        gauges.addWidget(cpu_card)

        mem_card, mem_body = make_card("Memory", "Physical RAM", icon="database")
        self.mem_gauge = RingGauge(120, 10, 0, color=T.ACCENT2, center_text="—", center_caption="ram")
        mem_body.addWidget(self.mem_gauge, 0, Qt.AlignHCenter)
        self.mem_meta = label("—", "Caption", wrap=True)
        self.mem_meta.setAlignment(Qt.AlignCenter)
        mem_body.addWidget(self.mem_meta)
        gauges.addWidget(mem_card)

        disk_card, disk_body = make_card("Disk", "System volume", icon="folder")
        self.disk_gauge = RingGauge(120, 10, 0, color=T.WARNING, center_text="—", center_caption="disk")
        disk_body.addWidget(self.disk_gauge, 0, Qt.AlignHCenter)
        self.disk_meta = label("—", "Caption", wrap=True)
        self.disk_meta.setAlignment(Qt.AlignCenter)
        disk_body.addWidget(self.disk_meta)
        gauges.addWidget(disk_card)
        root.addLayout(gauges)

        tiles = QHBoxLayout()
        tiles.setSpacing(12)
        self.tile_uptime = StatTile("Uptime", "—", "since boot", tone="info", icon="clock")
        self.tile_net = StatTile("Network (session)", "—", "sent / received", tone="accent", icon="network")
        self.tile_procs = StatTile("Processes", "—", "visible to user", tone="neutral", icon="cpu")
        tiles.addWidget(self.tile_uptime)
        tiles.addWidget(self.tile_net)
        tiles.addWidget(self.tile_procs)
        root.addLayout(tiles)

        info_card, info_body = make_card("Device", "Identifiers", icon="info")
        self.row_os = MetricRow("Operating system", "—")
        self.row_host = MetricRow("Hostname", "—")
        self.row_python = MetricRow("Python", platform.python_version())
        self.row_cpu = MetricRow("Processor", "—")
        self.row_swap = MetricRow("Swap used", "—")
        for r in (self.row_os, self.row_host, self.row_cpu, self.row_python, self.row_swap):
            info_body.addWidget(r)
        root.addWidget(info_card)

        proc_card, proc_body = make_card("Top processes by memory", "Refresh to update", icon="pulse")
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Process", "PID", "Memory"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setMinimumHeight(240)
        style_table(self.table)
        proc_body.addWidget(self.table)
        root.addWidget(proc_card)
        root.addStretch(1)
        self.refresh()

    @staticmethod
    def _psutil_available() -> bool:
        try:
            import psutil  # noqa: F401
            return True
        except Exception:
            return False

    def refresh(self) -> None:
        if not self._available:
            return
        try:
            import psutil
        except Exception:
            return

        cpu = psutil.cpu_percent(interval=None)
        self.cpu_gauge.set_value(cpu / 100.0, T.SUCCESS if cpu < 70 else T.WARNING if cpu < 90 else T.DANGER,
                                 f"{cpu:.0f}%", "cpu")
        self.cpu_meta.setText(f"{psutil.cpu_count(logical=True)} logical cores")

        vm = psutil.virtual_memory()
        self.mem_gauge.set_value(vm.percent / 100.0,
                                 T.SUCCESS if vm.percent < 70 else T.WARNING if vm.percent < 90 else T.DANGER,
                                 f"{vm.percent:.0f}%", "ram")
        self.mem_meta.setText(f"{vm.used / 2**30:.1f} / {vm.total / 2**30:.1f} GB used")

        try:
            usage = shutil.disk_usage(os.path.abspath(os.sep))
            pct = usage.used / usage.total * 100 if usage.total else 0
            self.disk_gauge.set_value(pct / 100.0, T.SUCCESS if pct < 80 else T.WARNING if pct < 92 else T.DANGER,
                                      f"{pct:.0f}%", "disk")
            self.disk_meta.setText(f"{usage.free / 2**30:.1f} GB free of {usage.total / 2**30:.1f} GB")
        except Exception:
            self.disk_meta.setText("disk information unavailable")

        try:
            boot = psutil.boot_time()
            import time

            up = time.time() - boot
            h, rem = divmod(int(up), 3600)
            m = rem // 60
            self.tile_uptime.set_value(f"{h}h {m}m")
        except Exception:
            self.tile_uptime.set_value("—")

        try:
            n = psutil.net_io_counters()
            self.tile_net.set_value(f"{n.bytes_sent / 2**20:.0f} / {n.bytes_recv / 2**20:.0f} MB")
        except Exception:
            self.tile_net.set_value("—")

        try:
            self.tile_procs.set_value(len(psutil.pids()))
            swap = psutil.swap_memory()
            self.row_swap.set_value(f"{swap.used / 2**20:.0f} MB ({swap.percent:.0f}%)")
        except Exception:
            pass

        self.row_os.set_value(f"{platform.system()} {platform.release()}")
        self.row_host.set_value(platform.node() or "—")
        try:
            self.row_cpu.set_value((platform.processor() or "—")[:48])
        except Exception:
            pass

        rows: List[Dict[str, Any]] = []
        for p in psutil.process_iter(["pid", "name", "memory_info"]):
            try:
                info = p.info
                mem = (info.get("memory_info").rss if info.get("memory_info") else 0) or 0
                rows.append({"name": info.get("name") or "?", "pid": info.get("pid"), "mem": mem})
            except Exception:
                continue
        rows.sort(key=lambda r: r["mem"], reverse=True)
        self.table.setRowCount(0)
        for r in rows[:12]:
            i = self.table.rowCount()
            self.table.insertRow(i)
            self.table.setItem(i, 0, QTableWidgetItem(str(r["name"])))
            self.table.setItem(i, 1, QTableWidgetItem(str(r["pid"])))
            self.table.setItem(i, 2, QTableWidgetItem(f"{r['mem'] / 2**20:.1f} MB"))

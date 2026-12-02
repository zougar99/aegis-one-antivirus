# -*- coding: utf-8 -*-
"""Realtime monitor - rebuilt stub (original corrupted)."""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List


class RealTimeMonitor:
    def __init__(self):
        self.is_monitoring = False
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._watch_paths: List[str] = []

    def start_monitoring(self, paths: List[str] | None = None) -> None:
        if self.is_monitoring:
            return
        if paths:
            self._watch_paths = [p for p in paths if p and os.path.isdir(p)]
        if not self._watch_paths:
            home = os.path.expanduser("~")
            for p in [os.path.join(home, "Downloads"), os.path.join(home, "Desktop")]:
                if os.path.isdir(p):
                    self._watch_paths.append(p)
        self._stop.clear()
        self.is_monitoring = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(2.0):
            pass
        self.is_monitoring = False

    def stop_monitoring(self) -> None:
        self._stop.set()
        self.is_monitoring = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_monitoring": self.is_monitoring,
            "path_count": len(self._watch_paths),
            "paths": list(self._watch_paths),
            "fail_closed": False,
        }

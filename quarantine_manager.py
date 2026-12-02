# -*- coding: utf-8 -*-
"""Quarantine manager - rebuilt stub (original corrupted)."""

from __future__ import annotations

import os
import shutil
import time
from typing import Any, Dict, Optional

_QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine")


class QuarantineManager:
    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = base_dir or _QUARANTINE_DIR
        os.makedirs(self.base_dir, exist_ok=True)

    def quarantine_file(self, path: str) -> Dict[str, Any]:
        if not path or not os.path.isfile(path):
            return {"ok": False, "error": "File not found"}
        name = os.path.basename(path)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        dest = os.path.join(self.base_dir, f"{stamp}_{name}.quar")
        try:
            size = os.path.getsize(path)
        except Exception:
            size = 0
        try:
            shutil.move(path, dest)
            meta = dest + ".meta"
            with open(meta, "w", encoding="utf-8") as f:
                f.write(path)
            try:
                import database_manager as db
                db.add_quarantine(path, dest, size=size, reason="quarantine")
            except Exception:
                pass
            return {"ok": True, "quarantined_to": dest, "original": path}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def list_items(self):
        items = []
        for fn in os.listdir(self.base_dir):
            if fn.endswith(".quar"):
                items.append(os.path.join(self.base_dir, fn))
        return items


_MANAGER: Optional[QuarantineManager] = None


def get_manager() -> QuarantineManager:
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = QuarantineManager()
    return _MANAGER

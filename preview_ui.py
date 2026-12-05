"""Headless UI preview — renders every page to PNG without a display server.

Usage:
    python preview_ui.py [output_dir]

This is a real screenshot pass: it builds the actual MainWindow, navigates to
each page and saves what the user would see. Used for design review and for
regression checks in CI (no display, no X server, no fake mockups).
"""
from __future__ import annotations

import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = os.path.dirname(os.path.abspath(__file__))
for p in (ROOT, os.path.join(ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

PAGES = [
    "overview", "scan", "threats", "quarantine", "rtp",
    "firewall", "network", "privacy", "health", "scheduled",
    "reports", "notifications", "settings", "about",
]


def main(argv: list[str]) -> int:
    out_dir = argv[1] if len(argv) > 1 else os.path.join(ROOT, "ui_preview")
    os.makedirs(out_dir, exist_ok=True)

    from PySide6.QtWidgets import QApplication

    from aegis_one.ui.app import _load_fonts, create_window

    app = QApplication(sys.argv[:1])
    _load_fonts(app)
    win = create_window(app)
    win._maybe_welcome = lambda: None  # no modal dialogs in a screenshot pass
    win.resize(1440, 900)
    win.show()

    for _ in range(3):
        app.processEvents()

    saved = []
    for key in PAGES:
        win.navigate(key)
        for _ in range(6):
            app.processEvents()
        path = os.path.join(out_dir, f"{key}.png")
        win.grab().save(path, "PNG")
        saved.append(path)

    # Collapsed sidebar shot (icon rail) for the design system doc.
    win.navigate("overview")
    win.sidebar.toggle()
    for _ in range(6):
        app.processEvents()
    rail = os.path.join(out_dir, "overview-rail.png")
    win.grab().save(rail, "PNG")
    saved.append(rail)

    print(f"wrote {len(saved)} screenshots to {out_dir}")
    for p in saved:
        print("  -", os.path.basename(p))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

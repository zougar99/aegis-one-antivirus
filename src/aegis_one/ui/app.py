import os
import sys

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from .main_window import MainWindow


def _bootstrap_paths():
    # .../src/aegis_one/ui/app.py -> project root
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    src = os.path.join(root, "src")
    for p in [root, src]:
        if p not in sys.path:
            sys.path.insert(0, p)
    return root


def _resolve_icon(root: str) -> str:
    # Prefer the multi-resolution .ico so Windows picks the right frame for the
    # taskbar (16/20/24) and Alt-Tab (48+) instead of downscaling one bitmap.
    for name in (
        os.path.join("assets", "icons", "aegis-one.ico"),
        "aegis_one.ico",
        os.path.join("assets", "brand", "aegis-one-icon-512.png"),
        os.path.join("assets", "icons", "aegis-one-256.png"),
    ):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return p
    return ""


def _load_fonts(app: QApplication) -> None:
    """Register bundled/system UI fonts when the platform allows it.

    Windows uses Segoe UI natively. On systems whose fontconfig is unavailable
    (some minimal Linux containers) QSS font families silently fall back, so we
    try to register a known-good TTF from common locations.
    """
    try:
        from PySide6.QtGui import QFontDatabase
    except Exception:
        return
    if QFontDatabase.families():
        return
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/Library/Fonts/Arial.ttf",
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                QFontDatabase.addApplicationFont(path)
            except Exception:
                pass


def create_window(app: QApplication) -> MainWindow:
    """Build the main window with icon + stylesheet applied (reused by preview)."""
    root = _bootstrap_paths()
    icon_path = _resolve_icon(root)
    if icon_path:
        app.setWindowIcon(QIcon(icon_path))
    win = MainWindow()
    if icon_path:
        win.setWindowIcon(QIcon(icon_path))
    return win


def main():
    root = _bootstrap_paths()
    app = QApplication(sys.argv)
    app.setApplicationName("Aegis One Antivirus")
    app.setOrganizationName("Aegis One")
    _load_fonts(app)
    win = create_window(app)
    win.show()
    return app.exec()

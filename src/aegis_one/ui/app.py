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
    for name in ("aegis_one.ico", "aegis_one.png", "antivirus_icon_pro.ico"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return p
    return ""


def main():
    root = _bootstrap_paths()
    app = QApplication(sys.argv)
    app.setApplicationName("Aegis One Antivirus")
    icon_path = _resolve_icon(root)
    if icon_path:
        app.setWindowIcon(QIcon(icon_path))
    win = MainWindow()
    if icon_path:
        win.setWindowIcon(QIcon(icon_path))
    win.show()
    return app.exec()

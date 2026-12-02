import os
import sys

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


def main():
    _bootstrap_paths()
    app = QApplication(sys.argv)
    app.setApplicationName("Aegis One Antivirus")
    win = MainWindow()
    win.show()
    return app.exec()

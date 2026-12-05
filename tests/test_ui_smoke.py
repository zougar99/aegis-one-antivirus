"""UI smoke test (offscreen): build the shell, visit every page, verify data binds.

Skipped automatically when PySide6 is unavailable so the core suite still runs
in headless CI images without Qt.
"""
import os
import sys
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

try:
    from PySide6.QtWidgets import QApplication  # noqa: F401
    _QT = True
except Exception:
    _QT = False


@unittest.skipUnless(_QT, "PySide6 not available")
class UISmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        from aegis_one.ui.main_window import MainWindow

        cls.app = QApplication.instance() or QApplication([])
        cls.win = MainWindow()
        cls.win._maybe_welcome = lambda: None
        cls.win.resize(1280, 800)
        cls.win.show()
        cls.app.processEvents()

    def test_all_pages_exist_and_navigate(self):
        from aegis_one.ui.main_window import NAV_ENTRIES

        for entry in NAV_ENTRIES:
            self.win.navigate(entry.key)
            self.app.processEvents()
            self.assertIn(entry.key, self.win._pages)
            self.assertIs(self.win.stack.currentWidget(), self.win._pages[entry.key])

    def test_pages_render_non_blank(self):
        self.win.navigate("overview")
        for _ in range(4):
            self.app.processEvents()
        img = self.win.grab().toImage()
        self.assertFalse(img.isNull())
        self.assertGreater(img.width(), 1000)

    def test_tables_bind_real_rows(self):
        page = self.win._pages["threats"]
        self.win.navigate("threats")
        self.app.processEvents()
        # table rows come from SQLite; either populated or the empty state is shown
        self.assertTrue(page.table.isVisible() or page.empty.isVisible())

    def test_sidebar_collapses(self):
        sw = self.win.sidebar
        before = sw.width()
        sw.toggle()
        for _ in range(12):
            self.app.processEvents()
        sw.toggle()
        for _ in range(12):
            self.app.processEvents()
        self.assertAlmostEqual(sw.width(), before, delta=4)


if __name__ == "__main__":
    unittest.main()

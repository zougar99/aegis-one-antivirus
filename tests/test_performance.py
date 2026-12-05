"""Performance and lifecycle guards.

These are not micro-benchmarks; they assert the *architecture* stays cheap:

* the shell must not build every page at startup (lazy pages)
* icons must be cached, not re-rasterised per request
* polling timers must stop when a page is hidden
* a hidden page must not burn CPU

Thresholds are deliberately loose (3-5x headroom over measured values) so they
catch regressions like "someone moved the build loop back into __init__"
without failing on a slow CI machine.
"""

from __future__ import annotations

import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "src")):
    if p not in sys.path:
        sys.path.insert(0, p)

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def _app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


class LazyPageTests(unittest.TestCase):
    def setUp(self):
        # a fresh window per test: these assertions are about *initial* state and
        # would be order-dependent if tests shared one shell
        self.app = _app()
        from aegis_one.ui.app import _load_fonts, create_window

        _load_fonts(self.app)
        self.win = create_window(self.app)
        self.win._maybe_welcome = lambda: None

    def test_shell_builds_only_one_page(self):
        self.assertEqual(self.win.loaded_page_count(), 1)

    def test_startup_build_is_under_budget(self):
        self.assertLessEqual(self.win.loaded_page_count(), 2)

    def test_navigate_builds_on_demand_and_caches(self):
        from aegis_one.ui.main_window import NAV_ENTRIES

        before = self.win.loaded_page_count()
        self.win.navigate("vulns")
        self.assertEqual(self.win.loaded_page_count(), before + 1)
        first = self.win._pages["vulns"]
        self.win.navigate("overview")
        self.win.navigate("vulns")
        self.assertIs(self.win._pages["vulns"], first, "page must be cached, not rebuilt")

    def test_every_nav_entry_resolves_to_a_page(self):
        from aegis_one.ui.main_window import NAV_ENTRIES

        for entry in NAV_ENTRIES:
            self.win.navigate(entry.key)
            self.assertIsNotNone(self.win._pages.get(entry.key), entry.key)

    def test_widget_count_stays_sane(self):
        for key in ("overview", "vulns"):
            self.win.navigate(key)
        self.assertLess(len(self.win.findChildren(object)), 1500)


class IconCacheTests(unittest.TestCase):
    def test_repeated_requests_hit_the_cache(self):
        from aegis_one.ui.theme import icons

        app = _app()
        icons.clear_cache()
        t0 = time.perf_counter()
        for _ in range(500):
            icons.pixmap("shield-check", "#2DD4BF", 20)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.25, f"500 cached icon requests took {elapsed:.3f}s")

    def test_cache_is_bounded(self):
        from aegis_one.ui.theme import icons

        icons.clear_cache()
        for i in range(icons._CACHE_MAX + 120):
            icons.pixmap("shield", "#2DD4BF", 12 + (i % 9))
        self.assertLessEqual(len(icons._PIXMAP_CACHE), icons._CACHE_MAX)

    def test_all_icons_render_without_error(self):
        from aegis_one.ui.theme import icons

        for name in icons.AVAILABLE:
            pm = icons.pixmap(name, "#F1F5F9", 24)
            self.assertFalse(pm.isNull(), name)


class PollLifecycleTests(unittest.TestCase):
    def test_timer_stops_when_hidden_and_restarts_when_shown(self):
        from aegis_one.ui.pages.rtp import RealtimeProtectionPage

        app = _app()
        page = RealtimeProtectionPage()
        page.show()
        app.processEvents()
        try:
            self.assertTrue(page._poll_timer.isActive(), "timer must run while visible")
        finally:
            page.hide()
        app.processEvents()
        self.assertFalse(page._poll_timer.isActive(), "timer must stop when hidden")

    def test_scheduled_page_polls_only_while_visible(self):
        from aegis_one.ui.pages.scheduled import ScheduledScansPage

        app = _app()
        page = ScheduledScansPage()
        self.assertFalse(page._poll_timer.isActive(), "must not poll before being shown")
        page.show()
        app.processEvents()
        self.assertTrue(page._poll_timer.isActive())
        page.hide()
        app.processEvents()
        self.assertFalse(page._poll_timer.isActive())


class CodeViewPerfTests(unittest.TestCase):
    def test_five_thousand_lines_highlight_quickly(self):
        from aegis_one.ui.widgets.codeview import CodeView

        app = _app()
        view = CodeView()
        text = "\n".join(f'def fn{i}(x): return f(x) + {i}  # note {i}' for i in range(5000))
        t0 = time.perf_counter()
        view.set_code(text, "python")
        app.processEvents()
        elapsed = time.perf_counter() - t0
        self.assertEqual(view.blockCount(), 5000)
        self.assertLess(elapsed, 3.0, f"highlighting 5000 lines took {elapsed:.2f}s")

    def test_large_file_is_refused_not_frozen(self):
        from aegis_one.ui.widgets import codeview

        app = _app()
        view = codeview.CodeView()
        import tempfile

        with tempfile.NamedTemporaryFile("wb", suffix=".ps1", delete=False) as fh:
            fh.write(b"A" * (codeview.MAX_BYTES + 1024))
            name = fh.name
        try:
            view.set_source(name)
            self.assertIn("too large", view.toPlainText().lower())
        finally:
            os.remove(name)


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Visibility-aware polling for pages.

Most pages want to refresh a status pill every second or two. Doing that while
the page is hidden wastes CPU on work nobody can see — and on a laptop that is
battery, on a desktop it is fan noise. The fix is uniform:

    class Foo(QWidget, VisiblePoller):
        def __init__(self):
            ...
            self.setup_poll(interval_ms, self._refresh_status)

    def _refresh_status(self):
        ...                       # only called while the page is visible

VisiblePoller starts the timer on showEvent, stops it on hideEvent, and does one
immediate refresh so a page never appears stale for a full interval. It also
pauses when the top-level window is minimised, because hideEvent does not fire
for that case.
"""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import QTimer


class VisiblePoller:
    """Mixin: poll `callback` only while the widget is actually on screen."""

    _poll_timer: Optional[QTimer] = None
    _poll_callback: Optional[Callable[[], None]] = None
    _poll_interval: int = 2000

    def bind_events(self) -> None:
        """Install visibility hooks on the concrete page class."""
        cls = type(self)
        base_show, base_hide = cls.showEvent, cls.hideEvent
        base_state = cls.changeEvent

        def showEvent(self, event):
            base_show(self, event)
            self._on_show(event)

        def hideEvent(self, event):
            base_hide(self, event)
            self._on_hide(event)

        def changeEvent(self, event):
            base_state(self, event)
            self._on_window_state(event)

        cls.showEvent, cls.hideEvent, cls.changeEvent = showEvent, hideEvent, changeEvent

    def setup_poll(self, interval_ms: int, callback: Callable[[], None],
                   *, immediate: bool = True) -> None:
        self._poll_interval = int(interval_ms)
        self._poll_callback = callback
        self._poll_timer = QTimer(self)  # type: ignore[arg-type]
        self._poll_timer.setInterval(self._poll_interval)
        self._poll_timer.timeout.connect(self._poll_tick)
        self.bind_events()
        if self.isVisible():  # type: ignore[attr-defined]
            self._poll_timer.start()
        if immediate:
            # one refresh even when hidden: a page must never open showing
            # stale values from before it was hidden
            self._poll_tick(force=True)

    def _poll_tick(self, force: bool = False) -> None:
        if not force and not self.isVisible():  # type: ignore[attr-defined]
            self.stop_poll()
            return
        cb = self._poll_callback
        if cb is None:
            return
        try:
            cb()
        except Exception:  # a failing status probe must never kill the timer
            pass

    def stop_poll(self) -> None:
        if self._poll_timer is not None and self._poll_timer.isActive():
            self._poll_timer.stop()

    def start_poll(self) -> None:
        if self._poll_timer is not None and not self._poll_timer.isActive():
            self._poll_timer.start()
            self._poll_tick()

    # -- Qt hooks -----------------------------------------------------------
    # NOTE: these are installed by `bind_events()`, not by relying on mixin
    # method resolution. A QWidget subclass always resolves showEvent on
    # QWidget itself, so a plain mixin method is never called (verified: the
    # timer stayed inactive with a hidden->show transition).
    def _on_show(self, event) -> None:
        if self._poll_timer is not None:
            self.start_poll()

    def _on_hide(self, event) -> None:
        self.stop_poll()

    def _on_window_state(self, event) -> None:
        try:
            from PySide6.QtCore import QEvent

            if event.type() == QEvent.WindowStateChange:
                win = self.window()  # type: ignore[attr-defined]
                if win.isMinimized():
                    self.stop_poll()
                elif self.isVisible():  # type: ignore[attr-defined]
                    self.start_poll()
        except Exception:
            pass

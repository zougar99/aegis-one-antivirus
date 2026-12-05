"""Vector icon engine for Aegis One — duotone, cached, resolution-independent.

Design language
---------------
Every glyph is drawn on a 24-unit grid and composed of two layers:

    fill   a soft accent wash at ~14% alpha under the shapes that read as
           "solid" (shield faces, tiles, discs). It is what makes the set look
           designed rather than merely drawn.
    stroke 1.6-1.75 units, round caps and joins, optical sizes hinted per size
           so 14px icons do not turn into grey mush.

Why not an icon font or PNG set: fonts render as tofu on minimal systems and
PNGs cannot tint. Drawing gives any colour, any size, and a crisp 2x HiDPI
render for free.

Caching
-------
Rendering a pixmap costs a QPainter + path work. A navigation pass used to
re-rasterise the same ~6 icons dozens of times. `_PIXMAP_CACHE` is a bounded
LRU keyed on (kind, colour, size, stroke, dpr); `clear_cache()` exists for the
screenshot harness and tests.

Usage:
    icon("shield", "#2DD4BF", 20)        -> QIcon
    pixmap("scan", T.TEXT, 18)           -> QPixmap
    icon("pulse", T.DANGER, 16, filled=False)   -> stroke-only variant
"""

from __future__ import annotations

import math
from collections import OrderedDict

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

_GRID = 24.0
_CACHE_MAX = 384
_PIXMAP_CACHE: "OrderedDict[tuple, QPixmap]" = OrderedDict()


def clear_cache() -> None:
    _PIXMAP_CACHE.clear()


def _pen(color: QColor, width: float) -> QPen:
    pen = QPen(color)
    pen.setWidthF(width)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    return pen


def _wash(color: QColor, alpha: int = 36) -> QColor:
    c = QColor(color)
    c.setAlpha(alpha)
    return c


class _Ctx:
    """Small drawing helper bound to one painter + scale."""

    __slots__ = ("p", "s", "color", "filled")

    def __init__(self, p: QPainter, s: float, color: QColor, filled: bool):
        self.p, self.s, self.color, self.filled = p, s, color, filled

    def pt(self, x, y) -> QPointF:
        return QPointF(x * self.s, y * self.s)

    def line(self, x1, y1, x2, y2) -> None:
        self.p.drawLine(self.pt(x1, y1), self.pt(x2, y2))

    def rect(self, x, y, w, h, r=0.0) -> None:
        self.p.drawRoundedRect(QRectF(x * self.s, y * self.s, w * self.s, h * self.s), r * self.s, r * self.s)

    def ellipse(self, x, y, w, h) -> None:
        self.p.drawEllipse(QRectF(x * self.s, y * self.s, w * self.s, h * self.s))

    def disc(self, x, y, w, h) -> None:
        """Filled ellipse in the accent wash."""
        self.p.setBrush(_wash(self.color, 44))
        self.p.setPen(Qt.NoPen)
        self.p.drawEllipse(QRectF(x * self.s, y * self.s, w * self.s, h * self.s))
        self.p.setPen(_pen(self.color, 1.6 * self.s))
        self.p.setBrush(Qt.NoBrush)

    def arc(self, x, y, w, h, start, span) -> None:
        self.p.drawArc(QRectF(x * self.s, y * self.s, w * self.s, h * self.s), int(start * 16), int(span * 16))

    def path(self, points, close=False) -> QPainterPath:
        pa = QPainterPath(self.pt(*points[0]))
        for x, y in points[1:]:
            pa.lineTo(self.pt(x, y))
        if close:
            pa.closeSubpath()
        return pa

    def poly(self, points, close=False, fill=False) -> None:
        pa = self.path(points, close)
        if fill and self.filled:
            self.p.fillPath(pa, _wash(self.color, 40))
        self.p.drawPath(pa)

    def dot(self, x, y, r=0.9) -> None:
        self.p.setBrush(self.color)
        self.p.setPen(Qt.NoPen)
        self.p.drawEllipse(self.pt(x, y), r * self.s, r * self.s)
        self.p.setBrush(Qt.NoBrush)
        self.p.setPen(_pen(self.color, 1.6 * self.s))


SHIELD = [(12, 2.4), (20.2, 5.9), (20.2, 12.1), (12, 21.6), (3.8, 12.1), (3.8, 5.9)]


def _draw(kind: str, c: _Ctx) -> None:
    p = c.p

    if kind == "shield":
        c.poly(SHIELD, close=True, fill=True)
    elif kind == "shield-check":
        c.poly(SHIELD, close=True, fill=True)
        c.poly([(8.3, 11.6), (10.9, 14.2), (15.8, 9.3)])
    elif kind == "shield-alert":
        c.poly(SHIELD, close=True, fill=True)
        c.line(12, 7.6, 12, 13.2)
        c.dot(12, 16.4, 0.85)
    elif kind == "scan":
        for a, b, d, e in ((3.2, 8, 3.2, 3.9), (6.9, 3.2, 3.2, 3.2),
                           (15.1, 3.2, 20.8, 3.2), (20.8, 6.9, 20.8, 8),
                           (3.2, 16, 3.2, 20.1), (3.2, 20.1, 6.9, 20.1),
                           (17.1, 20.8, 20.8, 20.8), (20.8, 16, 20.8, 20.1)):
            c.line(a, b, d, e)
        c.disc(8.2, 8.2, 8.6, 8.6)
        c.line(15.9, 15.9, 20.6, 20.6)
    elif kind == "pulse":
        c.poly([(2.2, 12.2), (6.2, 12.2), (8.7, 5.8), (12.4, 18.4), (15, 12.2), (21.8, 12.2)])
    elif kind == "threat":
        c.poly([(12, 3), (21.4, 20), (2.6, 20)], close=True, fill=True)
        c.line(12, 9, 12, 14)
        c.dot(12, 16.9, 0.82)
    elif kind == "box":
        c.poly([(3, 7.2), (12, 2.9), (21, 7.2), (21, 16.8), (12, 21.1), (3, 16.8)], close=True)
        c.line(3, 7.2, 12, 11.4)
        c.line(21, 7.2, 12, 11.4)
        c.line(12, 11.4, 12, 21.1)
    elif kind == "firewall":
        c.rect(3, 3.2, 18, 17.6, 2.4)
        c.line(3, 9.1, 21, 9.1)
        c.line(3, 15, 21, 15)
        c.line(9, 3.2, 9, 9.1)
        c.line(15, 9.1, 15, 15)
        c.line(9, 15, 9, 20.8)
    elif kind == "network":
        c.disc(2.6, 2.6, 5.6, 5.6)
        c.disc(15.8, 2.6, 5.6, 5.6)
        c.disc(9.2, 15.8, 5.6, 5.6)
        c.line(7.6, 6, 10.6, 15.8)
        c.line(16.4, 6, 13.4, 15.8)
    elif kind == "privacy":
        c.rect(4.8, 10.4, 14.4, 10.4, 2.6)
        c.arc(7.4, 3, 9.2, 13, 0, 180)
        c.dot(12, 15.6, 1.0)
        c.line(12, 15.6, 12, 17.8)
    elif kind == "health":
        c.poly([(2, 13), (6, 13), (8.5, 7.2), (12, 18.2), (15, 11.2), (18, 13), (22, 13)])
        c.line(2, 20, 22, 20)
    elif kind == "calendar":
        c.rect(3, 5, 18, 16, 2.6)
        c.line(3, 10, 21, 10)
        c.line(8, 2.6, 8, 6.4)
        c.line(16, 2.6, 16, 6.4)
        for x in (8, 12, 16):
            c.dot(x, 14.2, 0.78)
            c.dot(x, 17.4, 0.78)
    elif kind == "report":
        c.poly([(5.5, 2.8), (18.5, 2.8), (18.5, 21.2), (5.5, 21.2)], close=True)
        c.line(8.6, 13.6, 8.6, 17.4)
        c.line(12, 10.4, 12, 17.4)
        c.line(15.4, 7.2, 15.4, 17.4)
    elif kind == "bell":
        c.poly([(6.2, 16.6), (6.2, 10.2), (17.8, 10.2), (17.8, 16.6)])
        c.arc(6.2, 3.2, 11.6, 14, 0, 180)
        c.line(9.7, 19.6, 14.3, 19.6)
    elif kind == "settings":
        c.ellipse(8.9, 8.9, 6.2, 6.2)
        for a in range(0, 360, 45):
            rad = math.radians(a)
            c.line(12 + 8.3 * math.cos(rad), 12 + 8.3 * math.sin(rad),
                   12 + 11.1 * math.cos(rad), 12 + 11.1 * math.sin(rad))
    elif kind == "about":
        c.disc(3.2, 3.2, 17.6, 17.6)
        c.line(12, 11, 12, 16.6)
        c.dot(12, 7.7, 0.95)
    elif kind == "search":
        c.disc(3.6, 3.6, 12.6, 12.6)
        c.line(16.4, 16.4, 20.9, 20.9)
    elif kind == "refresh":
        c.arc(3.6, 3.6, 16.8, 16.8, 40, 280)
        c.poly([(19.6, 3.4), (20.4, 9.5), (14.7, 8.2)], close=True)
    elif kind == "download":
        c.line(12, 3, 12, 15)
        c.poly([(6.9, 10.4), (12, 15.6), (17.1, 10.4)])
        c.poly([(4, 20.6), (20, 20.6)])
    elif kind == "trash":
        c.line(3.4, 6.5, 20.6, 6.5)
        c.poly([(9, 6.5), (9, 3.4), (15, 3.4), (15, 6.5)])
        c.poly([(5.6, 6.5), (6.8, 20.6), (17.2, 20.6), (18.4, 6.5)])
        c.line(10, 10.2, 10, 17)
        c.line(14, 10.2, 14, 17)
    elif kind == "restore":
        c.arc(3.6, 3.6, 16.8, 16.8, 130, 280)
        c.poly([(20, 3.4), (20.4, 9.6), (14.6, 8.3)], close=True)
    elif kind == "play":
        c.poly([(7.2, 3.9), (19.6, 12), (7.2, 20.1)], close=True, fill=True)
    elif kind == "stop":
        c.rect(6.4, 6.4, 11.2, 11.2, 2.6)
    elif kind == "close":
        c.line(6, 6, 18, 18)
        c.line(18, 6, 6, 18)
    elif kind == "check":
        c.poly([(4.4, 12.4), (9.5, 17.6), (19.6, 6.4)])
    elif kind == "chevron-right":
        c.poly([(9.5, 5), (16.5, 12), (9.5, 19)])
    elif kind == "chevron-down":
        c.poly([(5, 9.5), (12, 16.5), (19, 9.5)])
    elif kind == "chevron-left":
        c.poly([(14.5, 5), (7.5, 12), (14.5, 19)])
    elif kind == "plus":
        c.line(12, 4.5, 12, 19.5)
        c.line(4.5, 12, 19.5, 12)
    elif kind == "menu":
        c.line(4, 7, 20, 7)
        c.line(4, 12, 20, 12)
        c.line(4, 17, 20, 17)
    elif kind == "panel-collapse":
        c.rect(3, 4, 18, 16, 2.6)
        c.line(9.5, 4, 9.5, 20)
        c.poly([(17.4, 9), (14.4, 12), (17.4, 15)])
    elif kind == "file":
        c.poly([(13.4, 2.6), (5.6, 2.6), (5.6, 21.4), (18.4, 21.4), (18.4, 7.6)], close=True)
        c.poly([(13.4, 2.6), (13.4, 7.6), (18.4, 7.6)])
    elif kind == "folder":
        c.poly([(3, 19.6), (3, 5.4), (9.4, 5.4), (11.5, 8), (21, 8), (21, 19.6)], close=True, fill=True)
    elif kind == "cpu":
        c.rect(6.6, 6.6, 10.8, 10.8, 2.2)
        c.rect(9.9, 9.9, 4.2, 4.2, 1.0)
        for o in (9.5, 14.5):
            c.line(o, 2.6, o, 6.6)
            c.line(o, 17.4, o, 21.4)
            c.line(2.6, o, 6.6, o)
            c.line(17.4, o, 21.4, o)
    elif kind == "clock":
        c.disc(3, 3, 18, 18)
        c.poly([(12, 7), (12, 12.2), (15.8, 14.4)])
    elif kind == "zap":
        c.poly([(13.4, 2), (5, 13.4), (11, 13.4), (10, 22), (19, 10.2), (13, 10.2)], close=True, fill=True)
    elif kind == "logout":
        c.poly([(9.5, 3.4), (4, 3.4), (4, 20.6), (9.5, 20.6)])
        c.line(10.5, 12, 21, 12)
        c.poly([(17, 8.2), (20.9, 12), (17, 15.8)])
    elif kind == "info":
        c.disc(3.2, 3.2, 17.6, 17.6)
        c.line(12, 11, 12, 17)
        c.dot(12, 7.6, 0.95)
    elif kind == "sparkle":
        c.poly([(12, 2.6), (14.2, 9.8), (21.4, 12), (14.2, 14.2), (12, 21.4), (9.8, 14.2), (2.6, 12), (9.8, 9.8)], close=True, fill=True)
    elif kind == "globe":
        c.disc(3.2, 3.2, 17.6, 17.6)
        c.line(3.2, 12, 20.8, 12)
        c.arc(7.6, 3.2, 8.8, 17.6, 90, 180)
        c.arc(7.6, 3.2, 8.8, 17.6, 270, 180)
    elif kind == "database":
        c.ellipse(4, 2.6, 16, 5.4)
        c.line(4, 5.3, 4, 18.7)
        c.line(20, 5.3, 20, 18.7)
        c.arc(4, 8.4, 16, 5.4, 180, 180)
        c.arc(4, 15.6, 16, 5.4, 180, 180)
    elif kind == "lock":
        c.rect(4.5, 10.4, 15, 11.2, 2.7)
        c.arc(7.4, 3, 9.2, 14.4, 0, 180)
        c.line(12, 14, 12, 17.8)
    else:
        c.disc(4, 4, 16, 16)


def pixmap(kind: str, color: str, size: int = 20, stroke: float = 1.75) -> QPixmap:
    key = (kind, color, int(size), round(float(stroke), 2))
    hit = _PIXMAP_CACHE.get(key)
    if hit is not None:
        _PIXMAP_CACHE.move_to_end(key)
        return hit

    dpr = 2  # render at 2x for crisp HiDPI output
    pm = QPixmap(int(size * dpr), int(size * dpr))
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing, True)
    p.setRenderHint(QPainter.SmoothPixmapTransform, True)
    # thin the stroke slightly at small optical sizes so glyphs stay open
    optical = stroke * (0.94 if size <= 16 else 1.0)
    p.setPen(_pen(QColor(color), optical * dpr))
    p.setBrush(Qt.NoBrush)
    # geometric icons (chevrons, plus, check) are built from straight segments;
    # the wash would muddy them, so it is suppressed there
    filled = kind not in {"chevron-right", "chevron-down", "chevron-left", "plus",
                          "menu", "close", "check", "refresh", "restore", "download",
                          "trash", "search", "panel-collapse", "logout", "settings"}
    _draw(kind, _Ctx(p, (size * dpr) / _GRID, QColor(color), filled))
    p.end()
    pm.setDevicePixelRatio(dpr)

    _PIXMAP_CACHE[key] = pm
    if len(_PIXMAP_CACHE) > _CACHE_MAX:
        _PIXMAP_CACHE.popitem(last=False)
    return pm


def icon(kind: str, color: str, size: int = 20, stroke: float = 1.75) -> QIcon:
    return QIcon(pixmap(kind, color, size, stroke))


AVAILABLE = [
    "shield", "shield-check", "shield-alert", "scan", "pulse", "threat", "box",
    "firewall", "network", "privacy", "health", "calendar", "report", "bell",
    "settings", "about", "search", "refresh", "download", "trash", "restore",
    "play", "stop", "close", "check", "chevron-right", "chevron-down",
    "chevron-left", "plus", "menu", "panel-collapse", "file", "folder", "cpu",
    "clock", "zap", "logout", "info", "sparkle", "globe", "database", "lock",
]

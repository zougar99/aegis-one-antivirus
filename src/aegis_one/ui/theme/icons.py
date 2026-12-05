"""Vector icon engine for Aegis One.

Why: the previous UI used text glyphs (●/○/≡/🛡) and one-off QPainter hacks,
which rendered as tofu boxes on fonts without those glyphs and looked
inconsistent. This module draws every icon from a small set of strokes on a
24x24 grid, at any size and any colour, so the whole product shares one
icon language (1.75px stroke, round caps).

Usage:
    icon("shield", "#2DD4BF", 20)        -> QIcon
    pixmap("scan", T.TEXT, 18)           -> QPixmap
"""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

_GRID = 24.0


def _pen(color: QColor, width: float) -> QPen:
    pen = QPen(color)
    pen.setWidthF(width)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    return pen


def _draw(kind: str, p: QPainter, s: float) -> None:
    """Draw icon `kind` on a 24-unit grid scaled by `s` (s = size / 24)."""
    def pt(x: float, y: float) -> QPointF:
        return QPointF(x * s, y * s)

    def line(x1, y1, x2, y2):
        p.drawLine(pt(x1, y1), pt(x2, y2))

    def rect(x, y, w, h, r=0.0):
        p.drawRoundedRect(QRectF(x * s, y * s, w * s, h * s), r * s, r * s)

    def ellipse(x, y, w, h):
        p.drawEllipse(QRectF(x * s, y * s, w * s, h * s))

    def arc(x, y, w, h, start, span):
        p.drawArc(QRectF(x * s, y * s, w * s, h * s), int(start * 16), int(span * 16))

    def poly(points, close=False):
        path = QPainterPath(pt(*points[0]))
        for x, y in points[1:]:
            path.lineTo(pt(x, y))
        if close:
            path.closeSubpath()
        p.drawPath(path)

    if kind == "shield":
        poly([(12, 2.5), (20, 6), (20, 12), (12, 21.5), (4, 12), (4, 6)], close=True)
    elif kind == "shield-check":
        poly([(12, 2.5), (20, 6), (20, 12), (12, 21.5), (4, 12), (4, 6)], close=True)
        poly([(8.5, 11.5), (11, 14), (15.5, 9.5)])
    elif kind == "shield-alert":
        poly([(12, 2.5), (20, 6), (20, 12), (12, 21.5), (4, 12), (4, 6)], close=True)
        line(12, 8, 12, 13)
        p.drawPoint(pt(12, 16))
    elif kind == "scan":
        # viewfinder corners + magnifier
        line(3, 8, 3, 4); line(3, 4, 7, 4)
        line(17, 4, 21, 4); line(21, 4, 21, 8)
        line(3, 16, 3, 20); line(3, 20, 7, 20)
        ellipse(13.5, 13.5, 6.5, 6.5)
        line(18.4, 18.4, 21, 21)
    elif kind == "pulse":
        poly([(2, 12), (6, 12), (8.5, 5.5), (12.5, 18.5), (15, 12), (22, 12)])
    elif kind == "threat":
        poly([(12, 3), (21.5, 20), (2.5, 20)], close=True)
        line(12, 9, 12, 14)
        p.drawPoint(pt(12, 17))
    elif kind == "box":
        poly([(3, 7), (12, 3), (21, 7), (21, 17), (12, 21), (3, 17)], close=True)
        line(3, 7, 12, 11); line(21, 7, 12, 11); line(12, 11, 12, 21)
    elif kind == "firewall":
        rect(3, 3, 18, 18, 2)
        line(3, 9, 21, 9); line(3, 15, 21, 15)
        line(9, 3, 9, 9); line(15, 9, 15, 15); line(9, 15, 9, 21)
    elif kind == "network":
        ellipse(2.5, 2.5, 5.5, 5.5)
        ellipse(16, 2.5, 5.5, 5.5)
        ellipse(9.25, 16, 5.5, 5.5)
        line(7.5, 6, 10.5, 16); line(16.5, 6, 13.5, 16)
    elif kind == "privacy":
        rect(5, 10.5, 14, 10.5, 2.5)
        arc(7.5, 3, 9, 13, 0, 180)
        p.drawPoint(pt(12, 15.8))
    elif kind == "health":
        poly([(2, 13), (6, 13), (8.5, 7), (12, 18), (15, 11), (18, 13), (22, 13)])
        line(2, 20, 22, 20)
    elif kind == "calendar":
        rect(3, 5, 18, 16, 2.5)
        line(3, 10, 21, 10)
        line(8, 2.5, 8, 6.5); line(16, 2.5, 16, 6.5)
        p.drawPoint(pt(8, 14)); p.drawPoint(pt(12, 14)); p.drawPoint(pt(16, 14))
    elif kind == "report":
        rect(4, 2.5, 16, 19, 2.5)
        line(8, 8, 16, 8); line(8, 12, 16, 12); line(8, 16, 13, 16)
    elif kind == "bell":
        poly([(6, 16.5), (6, 10), (18, 10), (18, 16.5)])
        arc(6, 3.5, 12, 13, 0, 180)
        line(10, 19.5, 14, 19.5)
    elif kind == "settings":
        ellipse(9, 9, 6, 6)
        for a in range(0, 360, 45):
            import math
            r1, r2 = 8.2, 11.0
            cx = cy = 12
            rad = math.radians(a)
            p.drawLine(
                QPointF(cx + r1 * math.cos(rad), cy + r1 * math.sin(rad)),
                QPointF(cx + r2 * math.cos(rad), cy + r2 * math.sin(rad)),
            )
    elif kind == "about":
        ellipse(3, 3, 18, 18)
        line(12, 11, 12, 16.5)
        p.drawPoint(pt(12, 7.6))
    elif kind == "search":
        ellipse(4, 4, 12, 12)
        line(16.5, 16.5, 21, 21)
    elif kind == "refresh":
        arc(3.5, 3.5, 17, 17, 40, 280)
        poly([(19.5, 3.5), (20.5, 9.5), (14.8, 8.2)])
    elif kind == "download":
        line(12, 3, 12, 15)
        poly([(7, 10.5), (12, 15.5), (17, 10.5)])
        poly([(4, 20.5), (20, 20.5)])
    elif kind == "trash":
        line(3.5, 6.5, 20.5, 6.5)
        poly([(9, 6.5), (9, 3.5), (15, 3.5), (15, 6.5)])
        poly([(5.5, 6.5), (6.7, 20.5), (17.3, 20.5), (18.5, 6.5)])
        line(10, 10, 10, 17); line(14, 10, 14, 17)
    elif kind == "restore":
        arc(3.5, 3.5, 17, 17, 130, 280)
        poly([(20, 3.5), (20.5, 9.6), (14.6, 8.4)])
    elif kind == "play":
        poly([(7, 4), (19.5, 12), (7, 20)], close=True)
    elif kind == "stop":
        rect(6.5, 6.5, 11, 11, 2.5)
    elif kind == "close":
        line(6, 6, 18, 18); line(18, 6, 6, 18)
    elif kind == "check":
        poly([(4.5, 12.5), (9.5, 17.5), (19.5, 6.5)])
    elif kind == "chevron-right":
        poly([(9.5, 5), (16.5, 12), (9.5, 19)])
    elif kind == "chevron-down":
        poly([(5, 9.5), (12, 16.5), (19, 9.5)])
    elif kind == "chevron-left":
        poly([(14.5, 5), (7.5, 12), (14.5, 19)])
    elif kind == "plus":
        line(12, 4.5, 12, 19.5); line(4.5, 12, 19.5, 12)
    elif kind == "menu":
        line(4, 7, 20, 7); line(4, 12, 20, 12); line(4, 17, 20, 17)
    elif kind == "panel-collapse":
        rect(3, 4, 18, 16, 2.5)
        line(9.5, 4, 9.5, 20)
        poly([(17.5, 9), (14.5, 12), (17.5, 15)])
    elif kind == "file":
        poly([(13.5, 2.5), (5.5, 2.5), (5.5, 21.5), (18.5, 21.5), (18.5, 7.5)], close=True)
        poly([(13.5, 2.5), (13.5, 7.5), (18.5, 7.5)])
    elif kind == "folder":
        poly([(3, 19.5), (3, 5.5), (9.5, 5.5), (11.5, 8), (21, 8), (21, 19.5)], close=True)
    elif kind == "cpu":
        rect(6.5, 6.5, 11, 11, 2)
        rect(9.75, 9.75, 4.5, 4.5, 1)
        for o in (9.5, 14.5):
            line(o, 2.5, o, 6.5); line(o, 17.5, o, 21.5)
            line(2.5, o, 6.5, o); line(17.5, o, 21.5, o)
    elif kind == "clock":
        ellipse(3, 3, 18, 18)
        poly([(12, 7), (12, 12.2), (15.8, 14.4)])
    elif kind == "zap":
        poly([(13.5, 2), (5, 13.5), (11, 13.5), (10, 22), (19, 10), (13, 10)], close=True)
    elif kind == "logout":
        poly([(9.5, 3.5), (4, 3.5), (4, 20.5), (9.5, 20.5)])
        line(10.5, 12, 21, 12)
        poly([(17, 8), (21, 12), (17, 16)])
    elif kind == "info":
        ellipse(3, 3, 18, 18)
        line(12, 11, 12, 17)
        p.drawPoint(pt(12, 7.5))
    elif kind == "sparkle":
        poly([(12, 2.5), (14.2, 9.8), (21.5, 12), (14.2, 14.2), (12, 21.5), (9.8, 14.2), (2.5, 12), (9.8, 9.8)], close=True)
    elif kind == "globe":
        ellipse(3, 3, 18, 18)
        line(3, 12, 21, 12)
        arc(8, 3, 8, 18, 90, 180)
        arc(8, 3, 8, 18, 270, 180)
    elif kind == "database":
        ellipse(4, 2.5, 16, 5.5)
        line(4, 5.2, 4, 18.8); line(20, 5.2, 20, 18.8)
        arc(4, 8.5, 16, 5.5, 180, 180)
        arc(4, 15.5, 16, 5.5, 180, 180)
    elif kind == "lock":
        rect(4.5, 10.5, 15, 11, 2.5)
        arc(7.5, 3, 9, 14, 0, 180)
        line(12, 14, 12, 18)
    else:
        ellipse(4, 4, 16, 16)


def pixmap(kind: str, color: str, size: int = 20, stroke: float = 1.75) -> QPixmap:
    dpr = 2  # render at 2x for crisp HiDPI output, then tag the pixmap
    pm = QPixmap(int(size * dpr), int(size * dpr))
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing, True)
    p.setRenderHint(QPainter.SmoothPixmapTransform, True)
    p.setPen(_pen(QColor(color), stroke * dpr))
    p.setBrush(Qt.NoBrush)
    _draw(kind, p, (size * dpr) / _GRID)
    p.end()
    pm.setDevicePixelRatio(dpr)  # set AFTER painting: painter space stays in device px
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

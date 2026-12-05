"""Aegis One app icon — drawn as vector, rendered to a multi-size .ico + PNGs.

Why not a flat PNG: a Windows app icon is judged at 16px in the taskbar and at
256px in Settings. One bitmap scaled down looks like mud. This generator draws
the mark with real gradients and inner shadows at each target size, so every
scale is crisp and the small sizes are hinted (thicker strokes, no hairline
detail that would vanish at 16px).

The mark: a shield built from two offset shells (outer rim + inner face) with a
cut-through check, on a deep navy squircle. The offset shells give it depth
without any drop shadow that would blur at small sizes.

Usage:
    python render_aegis_app_icon.py            # writes assets/brand + assets/icons
    python render_aegis_app_icon.py --preview  # also writes a contact sheet
"""

from __future__ import annotations

import math
import os
import sys

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor, QGuiApplication, QImage, QLinearGradient, QPainter, QPainterPath,
    QPen, QRadialGradient,
)

SIZES = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256, 512, 1024]
ROOT = os.path.dirname(os.path.abspath(__file__))

NAVY_DEEP = QColor("#070D16")
NAVY = QColor("#0B1420")
TEAL = QColor("#2DD4BF")
TEAL_LIGHT = QColor("#5EEAD4")
TEAL_DARK = QColor("#0D9488")
CYAN = QColor("#38BDF8")
WHITE = QColor("#F0FDFA")


def shield_path(cx: float, cy: float, w: float, h: float) -> QPainterPath:
    """Shield outline: flat-ish shoulders, tapered point. Proportions chosen so
    the silhouette still reads at 16px (no narrow tip)."""
    top = cy - h / 2
    left = cx - w / 2
    right = cx + w / 2
    shoulder = top + h * 0.22
    p = QPainterPath()
    p.moveTo(cx, top)
    p.cubicTo(cx + w * 0.26, top + h * 0.10, right - w * 0.02, shoulder - h * 0.06, right, shoulder)
    p.lineTo(right, cy + h * 0.10)
    p.cubicTo(right, cy + h * 0.26, cx + w * 0.30, cy + h * 0.36, cx, cy + h / 2)
    p.cubicTo(cx - w * 0.30, cy + h * 0.36, left, cy + h * 0.26, left, cy + h * 0.10)
    p.lineTo(left, shoulder)
    p.cubicTo(left + w * 0.02, shoulder - h * 0.06, cx - w * 0.26, top + h * 0.10, cx, top)
    p.closeSubpath()
    return p


def check_path(cx: float, cy: float, s: float) -> QPainterPath:
    p = QPainterPath()
    p.moveTo(cx - s * 0.42, cy + s * 0.02)
    p.lineTo(cx - s * 0.10, cy + s * 0.33)
    p.lineTo(cx + s * 0.46, cy - s * 0.34)
    return p


def draw_mark(p: QPainter, size: float, *, with_background: bool = True) -> None:
    """Draw the full app icon into a `size` x `size` square."""
    p.setRenderHint(QPainter.Antialiasing, True)

    # ---- squircle background: deep navy with a soft radial lift -------------
    if with_background:
        bg = QPainterPath()
        r = size * 0.225
        bg.addRoundedRect(QRectF(0, 0, size, size), r, r)
        grad = QLinearGradient(0, 0, 0, size)
        grad.setColorAt(0.0, QColor("#132335"))
        grad.setColorAt(0.55, NAVY)
        grad.setColorAt(1.0, NAVY_DEEP)
        p.fillPath(bg, grad)

        # faint teal bloom from bottom-right, sells "glow" without a shadow
        bloom = QRadialGradient(QPointF(size * 0.78, size * 0.84), size * 0.62)
        bloom.setColorAt(0.0, QColor(45, 212, 191, 46))
        bloom.setColorAt(1.0, QColor(45, 212, 191, 0))
        p.fillPath(bg, bloom)

        # outer hairline: keeps the tile readable on light wallpapers
        p.setPen(QPen(QColor(255, 255, 255, 22), max(1.0, size * 0.006)))
        p.setBrush(Qt.NoBrush)
        p.drawPath(bg)
        p.setPen(Qt.NoPen)

    # ---- shield geometry ----------------------------------------------------
    # leave a margin that scales: small sizes need proportionally less padding
    margin = size * (0.155 if size > 32 else 0.125)
    cx = size / 2
    cy = size / 2 - size * 0.012
    w = size - margin * 2
    h = w * 1.12

    outer = shield_path(cx, cy, w, h)

    # depth: a darker copy offset down 1.5% reads as a bevel at every size
    if size >= 24:
        shadow = shield_path(cx, cy + size * 0.018, w, h)
        p.fillPath(shadow, QColor(0, 0, 0, 90))

    face = QLinearGradient(0, cy - h / 2, 0, cy + h / 2)
    face.setColorAt(0.0, TEAL_LIGHT)
    face.setColorAt(0.42, TEAL)
    face.setColorAt(1.0, TEAL_DARK)
    p.fillPath(outer, face)

    # top-left specular sliver
    if size >= 32:
        spec = shield_path(cx, cy - size * 0.004, w * 0.99, h * 0.99)
        spec_grad = QLinearGradient(0, cy - h / 2, 0, cy + h * 0.1)
        spec_grad.setColorAt(0.0, QColor(255, 255, 255, 70))
        spec_grad.setColorAt(1.0, QColor(255, 255, 255, 0))
        p.fillPath(spec, spec_grad)

    # ---- check: navy cut-out with a white core -----------------------------
    stroke = w * (0.175 if size > 32 else 0.21)
    check = check_path(cx, cy - h * 0.03, w * 0.62)

    p.setPen(QPen(QColor(4, 12, 20, 150), stroke * 1.30, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPath(check)
    p.setPen(QPen(QColor("#0B1A24"), stroke * 1.02, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.drawPath(check)
    if size >= 24:
        p.setPen(QPen(WHITE, stroke * 0.42, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(check)
    p.setPen(Qt.NoPen)

    # ---- accent pip: a small cyan dot top-right = "live protection" --------
    if size >= 48:
        dot_r = size * 0.052
        dcx, dcy = size * 0.775, size * 0.225
        p.setBrush(QColor(56, 189, 248, 60))
        p.drawEllipse(QPointF(dcx, dcy), dot_r * 1.9, dot_r * 1.9)
        p.setBrush(CYAN)
        p.drawEllipse(QPointF(dcx, dcy), dot_r, dot_r)


def render(size: int) -> QImage:
    img = QImage(size, size, QImage.Format_ARGB32_Premultiplied)
    img.fill(Qt.transparent)
    p = QPainter(img)
    draw_mark(p, float(size))
    p.end()
    return img


def write_ico(frames: list, path: str) -> None:
    """Write a real multi-resolution .ico (PNG-compressed entries, Vista+)."""
    import struct

    import io

    blobs = []
    for img in frames:
        buf = io.BytesIO()
        # QImage -> PNG bytes via a temp save
        tmp = path + f".{img.width()}.tmp.png"
        img.save(tmp, "PNG")
        with open(tmp, "rb") as fh:
            blobs.append((img.width(), fh.read()))
        os.remove(tmp)

    with open(path, "wb") as fh:
        fh.write(struct.pack("<HHH", 0, 1, len(blobs)))
        offset = 6 + 16 * len(blobs)
        for size, data in blobs:
            dim = 0 if size >= 256 else size          # 0 means 256
            fh.write(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
            offset += len(data)
        for _size, data in blobs:
            fh.write(data)


def main() -> int:
    app = QGuiApplication(sys.argv)
    brand = os.path.join(ROOT, "assets", "brand")
    icons = os.path.join(ROOT, "assets", "icons")
    for d in (brand, icons):
        os.makedirs(d, exist_ok=True)

    frames = []
    for size in SIZES:
        img = render(size)
        frames.append(img)
        if size in (16, 32, 48, 128, 256):
            img.save(os.path.join(icons, f"aegis-one-{size}.png"), "PNG")
        if size in (128, 512):
            img.save(os.path.join(brand, f"aegis-one-{size}.png"), "PNG")
        if size in (256, 512, 1024):
            img.save(os.path.join(brand, f"aegis-one-icon-{size}.png"), "PNG")

    write_ico(frames, os.path.join(icons, "aegis-one.ico"))
    write_ico(frames, os.path.join(ROOT, "aegis_one.ico"))
    write_ico(frames, os.path.join(ROOT, "assets", "aegis-one.ico"))

    if "--preview" in sys.argv:
        sheet = QImage(1200, 320, QImage.Format_ARGB32_Premultiplied)
        sheet.fill(QColor("#0B111B"))
        p = QPainter(sheet)
        x = 40
        for size in (256, 128, 64, 48, 32, 24, 20, 16):
            img = render(size)
            p.drawImage(x, (320 - size) // 2 - 40, img)
            x += size + 40
        p.setPen(QColor("#94A3B8"))
        p.drawText(40, 300, "16px must still read as a shield — that is the whole test.")
        p.end()
        sheet.save(os.path.join(ROOT, "assets", "brand", "icon-preview.png"), "PNG")
        print("preview: assets/brand/icon-preview.png")

    print(f"wrote {len(SIZES)} sizes; ico = {os.path.getsize(os.path.join(icons, 'aegis-one.ico'))} bytes")
    del app
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

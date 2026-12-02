# -*- coding: utf-8 -*-
"""One-shot: build aegis_one.png / aegis_one.ico (Aegis One shield, matches extension palette)."""
from __future__ import annotations

import os
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.abspath(__file__))


def _sc(size: int, x: float, y: float) -> tuple[int, int]:
    return int(x * size / 128), int(y * size / 128)


def draw_aegis_icon(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(1, int(size * 0.06))
    rad = max(8, int(size * 0.22))
    draw.rounded_rectangle(
        [pad, pad, size - pad - 1, size - pad - 1],
        radius=rad,
        fill=(20, 28, 46, 255),
        outline=(10, 15, 24, 255),
        width=max(1, size // 64),
    )
    shield = [
        _sc(size, 64, 18),
        _sc(size, 104, 36),
        _sc(size, 104, 82),
        _sc(size, 64, 118),
        _sc(size, 24, 82),
        _sc(size, 24, 36),
    ]
    draw.polygon(shield, fill=(26, 196, 173, 255))
    draw.polygon(shield, outline=(6, 61, 54, 180), width=max(1, size // 64))
    lw = max(2, int(size * 0.05))
    p1, p2, p3 = _sc(size, 42, 64), _sc(size, 60, 82), _sc(size, 100, 42)
    draw.line([p1, p2, p3], fill=(255, 255, 255, 255), width=lw, joint="curve")
    draw.line([p1, p2, p3], fill=(6, 61, 54, 100), width=max(1, lw // 3), joint="curve")
    return img


def main() -> None:
    png_path = os.path.join(ROOT, "aegis_one.png")
    ico_path = os.path.join(ROOT, "aegis_one.ico")
    big = draw_aegis_icon(512)
    big.save(png_path, "PNG")
    sizes = [16, 32, 48, 64, 128, 256]
    imgs = [draw_aegis_icon(s) for s in sizes]
    imgs[0].save(
        ico_path,
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=imgs[1:],
    )
    print("Wrote", png_path, "and", ico_path)

    ext_icons = os.path.join(ROOT, "browser_extension", "icons")
    os.makedirs(ext_icons, exist_ok=True)
    for s in (16, 48, 128):
        p = os.path.join(ext_icons, f"icon{s}.png")
        draw_aegis_icon(s).save(p, "PNG")
        print("Wrote", p)


if __name__ == "__main__":
    main()

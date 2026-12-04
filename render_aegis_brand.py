# -*- coding: utf-8 -*-
"""Generate Aegis One premium brand assets: icon, app window icon, and logo."""
from __future__ import annotations

import os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(ROOT, "assets")
BRAND = os.path.join(ASSETS, "brand")
os.makedirs(BRAND, exist_ok=True)

BG = (11, 17, 27, 255)          # #0B111B
CARD = (16, 26, 39, 255)        # #101A27
TEAL = (45, 212, 191, 255)      # #2DD4BF
CYAN = (56, 189, 248, 255)      # #38BDF8
WHITE = (241, 245, 249, 255)
MUTED = (148, 163, 184, 255)
SHIELD_DARK = (9, 48, 56, 255)


def _sc(size: int, x: float, y: float) -> tuple[int, int]:
    return int(x * size / 128), int(y * size / 128)


def _font(size: int, bold: bool = True) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = []
    if bold:
        candidates = [
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arialbd.ttf",
        ]
    else:
        candidates = [
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arial.ttf",
        ]
    for p in candidates:
        if os.path.isfile(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


def draw_icon(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = max(1, int(size * 0.045))
    radius = max(4, int(size * 0.22))
    d.rounded_rectangle(
        [pad, pad, size - pad - 1, size - pad - 1],
        radius=radius,
        fill=BG,
        outline=(31, 45, 66, 255),
        width=max(1, size // 64),
    )
    # subtle cyan glow ring
    d.rounded_rectangle(
        [pad + size // 32, pad + size // 32, size - pad - size // 32 - 1, size - pad - size // 32 - 1],
        radius=max(3, radius - size // 32),
        outline=(56, 189, 248, 55),
        width=max(1, size // 96),
    )
    shield = [
        _sc(size, 64, 15),
        _sc(size, 108, 34),
        _sc(size, 106, 81),
        _sc(size, 64, 119),
        _sc(size, 22, 81),
        _sc(size, 20, 34),
    ]
    d.polygon(shield, fill=TEAL)
    d.polygon(shield, outline=SHIELD_DARK, width=max(1, size // 64))
    # inner shield bevel
    inner = [
        _sc(size, 64, 25),
        _sc(size, 97, 40),
        _sc(size, 95, 77),
        _sc(size, 64, 106),
        _sc(size, 33, 77),
        _sc(size, 31, 40),
    ]
    d.line(inner + [inner[0]], fill=(255, 255, 255, 80), width=max(1, size // 128), joint="curve")
    # check mark
    p1, p2, p3 = _sc(size, 41, 64), _sc(size, 58, 83), _sc(size, 99, 39)
    lw = max(2, int(size * 0.055))
    d.line([p1, p2, p3], fill=WHITE, width=lw, joint="curve")
    d.line([p1, p2, p3], fill=SHIELD_DARK, width=max(1, lw // 4), joint="curve")
    return img


def draw_logo(width: int = 1200, height: int = 300) -> Image.Image:
    img = Image.new("RGBA", (width, height), BG)
    d = ImageDraw.Draw(img)
    # background card + accent line
    d.rounded_rectangle((8, 8, width - 9, height - 9), radius=28, fill=CARD, outline=(31, 45, 66, 255), width=2)
    d.rectangle((8, height - 42, width - 9, height - 9), fill=(45, 212, 191, 45))
    icon_size = int(height * 0.70)
    icon = draw_icon(icon_size)
    ix = int(height * 0.13)
    iy = (height - icon_size) // 2
    img.alpha_composite(icon, (ix, iy))
    tx = ix + icon_size + int(height * 0.16)
    f1 = _font(int(height * 0.31), bold=True)
    f2 = _font(int(height * 0.085), bold=False)
    d.text((tx, int(height * 0.23)), "AEGIS ONE", font=f1, fill=WHITE)
    d.text((tx + 3, int(height * 0.58)), "ANTIVIRUS  •  LOCAL-FIRST SECURITY", font=f2, fill=MUTED)
    # cyan separator dot
    d.ellipse((tx, int(height * 0.58) - 2, tx + 8, int(height * 0.58) + 6), fill=CYAN)
    return img


def write_svg() -> None:
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" role="img" aria-label="Aegis One Antivirus icon">
  <rect x="5" y="5" width="118" height="118" rx="28" fill="#0B111B"/>
  <rect x="10" y="10" width="108" height="108" rx="24" fill="none" stroke="#38BDF8" stroke-opacity=".25" stroke-width="2"/>
  <path d="M64 15 L108 34 L106 81 L64 119 L22 81 L20 34 Z" fill="#2DD4BF" stroke="#093038" stroke-width="3"/>
  <path d="M64 25 L97 40 L95 77 L64 106 L33 77 L31 40 Z" fill="none" stroke="#FFFFFF" stroke-opacity=".35" stroke-width="2"/>
  <path d="M41 64 L58 83 L99 39" fill="none" stroke="#F1F5F9" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""
    with open(os.path.join(ASSETS, "aegis_icon.svg"), "w", encoding="utf-8") as f:
        f.write(svg)
    with open(os.path.join(BRAND, "aegis-one-icon.svg"), "w", encoding="utf-8") as f:
        f.write(svg)
    logo_svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 300" role="img" aria-label="Aegis One Antivirus logo">
  <rect x="8" y="8" width="1184" height="284" rx="28" fill="#101A27" stroke="#1F2D42" stroke-width="2"/>
  <rect x="8" y="258" width="1184" height="34" fill="#2DD4BF" fill-opacity=".18"/>
  <g transform="translate(40,45) scale(1.64)"><use href="aegis-one-icon.svg"/></g>
  <text x="248" y="135" font-family="Segoe UI, Arial, sans-serif" font-size="94" font-weight="700" fill="#F1F5F9">AEGIS ONE</text>
  <circle cx="252" cy="190" r="5" fill="#38BDF8"/>
  <text x="268" y="196" font-family="Segoe UI, Arial, sans-serif" font-size="26" fill="#94A3B8">ANTIVIRUS  •  LOCAL-FIRST SECURITY</text>
</svg>
"""
    with open(os.path.join(BRAND, "aegis-one-logo.svg"), "w", encoding="utf-8") as f:
        f.write(logo_svg)


def main() -> None:
    # canonical app icon files used by brand.py / packaging
    draw_icon(512).save(os.path.join(ROOT, "aegis_one.png"), "PNG")
    sizes = [16, 32, 48, 64, 128, 256]
    imgs = [draw_icon(s) for s in sizes]
    imgs[0].save(os.path.join(ROOT, "aegis_one.ico"), format="ICO", sizes=[(s, s) for s in sizes], append_images=imgs[1:])
    draw_logo().save(os.path.join(BRAND, "aegis-one-logo.png"), "PNG")
    draw_icon(512).save(os.path.join(BRAND, "aegis-one-icon-512.png"), "PNG")
    for s in (16, 48, 128):
        draw_icon(s).save(os.path.join(BRAND, f"aegis-one-{s}.png"), "PNG")
        ext = os.path.join(ROOT, "browser_extension", "icons")
        os.makedirs(ext, exist_ok=True)
        draw_icon(s).save(os.path.join(ext, f"icon{s}.png"), "PNG")
    write_svg()
    print("Brand assets written to assets/brand and aegis_one.png/.ico")


if __name__ == "__main__":
    main()

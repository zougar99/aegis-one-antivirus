"""Aegis One design tokens.

Single source of truth for colour, type, spacing, radius and motion.
The UI is built entirely from these tokens so restyling the product means
editing this file and nothing else.

Design language: premium dark "security command center".
- Deep navy surfaces with subtle elevation steps (no pure black).
- One primary accent (teal) + one informational accent (sky).
- Semantic colours only for status (success / warning / danger).
- 4px spacing grid, generous whitespace, 10-14px radii, 1px hairline borders.
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# Surfaces (low -> high elevation)
# --------------------------------------------------------------------------
BG = "#080D15"          # app canvas
BG2 = "#0C131F"         # inset areas / scroll body
SIDEBAR = "#0A111B"     # navigation rail
CARD = "#111A28"        # default surface
ELEVATED = "#16212F"    # raised surface (hover, inputs)
OVERLAY = "#1B2838"     # menus, tooltips, popovers
BORDER = "#1F2D3F"      # hairline
BORDER_STRONG = "#2B3D53"

# --------------------------------------------------------------------------
# Text
# --------------------------------------------------------------------------
TEXT = "#F1F5F9"       # primary
TEXT2 = "#94A3B8"      # secondary
TEXT3 = "#64748B"      # captions, disabled, axis labels

# --------------------------------------------------------------------------
# Brand + semantic
# --------------------------------------------------------------------------
ACCENT = "#2DD4BF"      # primary teal (actions, active nav, progress)
ACCENT_HOVER = "#5EEAD4"
ACCENT_PRESSED = "#14B8A6"
ACCENT_SOFT = "#123A38"  # tinted background for primary-soft chips
ACCENT_FG = "#04211E"    # text on accent fill

ACCENT2 = "#38BDF8"     # informational sky
ACCENT2_SOFT = "#0F2B3D"

SUCCESS = "#22C55E"
SUCCESS_SOFT = "#0E2A1B"
WARNING = "#F59E0B"
WARNING_SOFT = "#2E2110"
DANGER = "#F43F5E"
DANGER_SOFT = "#33121C"
INFO = ACCENT2

# --------------------------------------------------------------------------
# Typography
# --------------------------------------------------------------------------
FONT_FAMILY = "Segoe UI"
FONT_MONO = "Consolas"
FONT_MONO_FALLBACKS = ["JetBrains Mono", "Cascadia Mono", "Menlo", "DejaVu Sans Mono", "Liberation Mono", "monospace"]
# tabular figures matter for counters/hashes; these are the weights the UI uses
FS_CODE = 12.5
# Platform fallbacks are applied in qss.py and the font loader.
FONT_FALLBACKS = ["Inter", "SF Pro Text", "Ubuntu", "DejaVu Sans", "Noto Sans", "Arial"]

FS_HERO = 30
FS_H1 = 22
FS_H2 = 17
FS_H3 = 14
FS_BODY = 13
FS_SMALL = 12
FS_TINY = 11
FS_MICRO = 10

# --------------------------------------------------------------------------
# Geometry
# --------------------------------------------------------------------------
RADIUS = 12
RADIUS_SM = 8
RADIUS_LG = 16
RADIUS_PILL = 999
SPACING = 12
SPACING_XS = 4
SPACING_SM = 8
SPACING_MD = 12
SPACING_LG = 18
SPACING_XL = 24
CONTENT_MAX_WIDTH = 1440
SIDEBAR_WIDTH = 258
SIDEBAR_COLLAPSED = 76
TOPBAR_HEIGHT = 64

# --------------------------------------------------------------------------
# Motion
# --------------------------------------------------------------------------
DUR_FAST = 120
DUR_BASE = 200
DUR_SLOW = 320

# --------------------------------------------------------------------------
# Chart / data-viz palette (ordered, colour-blind friendly)
# --------------------------------------------------------------------------
CHART = ["#2DD4BF", "#38BDF8", "#818CF8", "#F59E0B", "#F43F5E", "#22C55E"]


def with_alpha(hex_color: str, alpha: int) -> str:
    """Return an rgba() string from a #RRGGBB token + 0-255 alpha."""
    h = hex_color.lstrip("#")
    if len(h) == 8:
        h = h[:6]
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"rgba({r}, {g}, {b}, {alpha})"


# --------------------------------------------------------------------------
# Syntax palette — tuned for the navy surface, checked for AA contrast on CARD
# --------------------------------------------------------------------------
SYNTAX = {
    "kw":     "#7DD3FC",   # keywords: cool blue, reads as structure
    "str":    "#86EFAC",   # strings: green
    "com":    "#5C7186",   # comments: deliberately dim
    "num":    "#FCA5A5",   # numbers: soft red
    "func":   "#C4B5FD",   # functions/methods: violet
    "op":     "#8899AA",   # operators: muted
    "var":    "#E2E8F0",   # variables
    "danger": "#2DD4BF",   # suspicious call: accent, bold (see codeview)
    "plain":  "#D6E2EE",
    "gutter": "#3D5266",
    "linehl": "#16293A",
    "selection": "#1F3D52",
    "codebg": "#0A1420",
}

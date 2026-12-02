# -*- coding: utf-8 -*-
"""
Thème visuel Aegis One — palette moderne sombre, typographie et styles ttk.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk


class AegisTheme:
    """Palette sombre premium avec accent cyan/teal."""

    # Backgrounds
    BG = "#0a0f14"
    BG2 = "#0f1720"
    BG3 = "#151f2b"
    CARD = "#111b24"
    CARD_ELEVATED = "#162330"
    SURFACE = "#1a2836"

    # Borders
    BORDER = "#243b4d"
    BORDER_SUBTLE = "#1b2d3a"
    BORDER_ACCENT = "#1f4a4a"

    # Accent
    ACCENT = "#2dd4bf"
    ACCENT_DIM = "#134e4a"
    ACCENT_DARK = "#0f766e"
    ACCENT_GLOW = "#5eead4"
    ACCENT_SOFT = "#99f6e4"

    # Text
    TEXT = "#f1f5f9"
    TEXT2 = "#94a3b8"
    MUTED = "#64748b"
    DIM = "#475569"

    # Status
    GREEN = "#4ade80"
    GREEN_DIM = "#166534"
    RED = "#fb7185"
    RED_DIM = "#7f1d1d"
    BLUE = "#38bdf8"
    ORANGE = "#fbbf24"
    PURPLE = "#c4b5fd"
    YELLOW = "#fde047"

    # Typography
    FONT_HERO = ("Segoe UI", 22, "bold")
    FONT_TITLE = ("Segoe UI", 13, "bold")
    FONT_SECTION = ("Segoe UI", 11, "bold")
    FONT_UI = ("Segoe UI", 10)
    FONT_UI_BOLD = ("Segoe UI", 10, "bold")
    FONT_SMALL = ("Segoe UI", 9)
    FONT_MICRO = ("Segoe UI", 8)
    FONT_MONO = ("Cascadia Mono", 9)
    FONT_MONO_FALLBACK = ("Consolas", 9)


def mono_font(root: tk.Misc | None) -> tuple:
    """Police monospace disponible sur la machine."""
    import tkinter.font as tkfont

    if root is None:
        return AegisTheme.FONT_MONO_FALLBACK
    try:
        families = tkfont.families(root)
    except tk.TclError:
        return AegisTheme.FONT_MONO_FALLBACK
    for name in ("Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Consolas", "Lucida Console"):
        if name in families:
            return (name, 9)
    return AegisTheme.FONT_MONO_FALLBACK


def apply_ttk_styles(root: tk.Misc) -> ttk.Style:
    """Applique thème sombre aux Notebook / Scrollbar / Treeview."""
    T = AegisTheme
    style = ttk.Style(root)
    try:
        if "clam" in style.theme_names():
            style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(".", background=T.BG, foreground=T.TEXT, fieldbackground=T.BG3,
                    bordercolor=T.BORDER_SUBTLE, darkcolor=T.BG, lightcolor=T.BG,
                    troughcolor=T.BG2, focuscolor=T.ACCENT, selectbackground=T.ACCENT_DIM,
                    selectforeground=T.TEXT)

    # Notebook
    style.configure("TNotebook", background=T.BG, borderwidth=0, tabmargins=[4, 6, 4, 0])
    style.configure("TNotebook.Tab", background=T.BG3, foreground=T.TEXT2,
                    padding=[18, 10], borderwidth=0, font=("Segoe UI", 10))
    style.map(
        "TNotebook.Tab",
        background=[("selected", T.CARD_ELEVATED), ("active", T.SURFACE), ("!selected", T.BG3)],
        foreground=[("selected", T.ACCENT), ("active", T.TEXT), ("!selected", T.TEXT2)],
    )

    # Scrollbar
    style.configure(
        "Vertical.TScrollbar",
        background=T.SURFACE,
        troughcolor=T.BG2,
        bordercolor=T.BG2,
        arrowcolor=T.TEXT2,
        relief="flat",
        width=12,
    )
    style.map(
        "Vertical.TScrollbar",
        background=[("active", T.BORDER), ("pressed", T.ACCENT_DIM), ("!active", T.SURFACE)],
    )

    # Treeview
    style.configure(
        "Treeview",
        background=T.BG2,
        foreground=T.TEXT,
        fieldbackground=T.BG2,
        rowheight=28,
        borderwidth=0,
        font=("Segoe UI", 9),
    )
    style.configure(
        "Treeview.Heading",
        background=T.CARD_ELEVATED,
        foreground=T.ACCENT,
        font=("Segoe UI", 9, "bold"),
        relief="flat",
        padding=(6, 6),
    )
    style.map("Treeview", background=[("selected", T.ACCENT_DIM)], foreground=[("selected", T.TEXT)])
    style.map("Treeview.Heading", background=[("active", T.SURFACE)])

    # Progressbar
    style.configure(
        "Accent.Horizontal.TProgressbar",
        troughcolor=T.BG3,
        background=T.ACCENT,
        bordercolor=T.BG3,
        lightcolor=T.ACCENT,
        darkcolor=T.ACCENT_DARK,
    )

    return style


def make_card(parent: tk.Misc, *, elevated: bool = True) -> tk.Frame:
    """Cadre type carte avec bordure discrète."""
    T = AegisTheme
    bg = T.CARD_ELEVATED if elevated else T.CARD
    return tk.Frame(
        parent,
        bg=bg,
        highlightbackground=T.BORDER,
        highlightthickness=1,
        bd=0,
    )

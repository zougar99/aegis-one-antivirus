# -*- coding: utf-8 -*-
"""
Thème visuel Aegis One — palette moderne sombre, typographie et styles ttk.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk


class AegisTheme:
    """Aegis One design tokens - premium dark cybersecurity theme."""

    # Backgrounds
    BG = "#0B111B"
    BG2 = "#111B28"
    BG3 = "#162231"
    CARD = "#162231"
    CARD_ELEVATED = "#1A2940"
    SURFACE = "#1E3048"

    # Borders
    BORDER = "#243B53"
    BORDER_SUBTLE = "#1D3044"
    BORDER_ACCENT = "#1F4A4A"

    # Accent
    ACCENT = "#2DD4BF"
    ACCENT_DIM = "#134E4A"
    ACCENT_DARK = "#0F766E"
    ACCENT_GLOW = "#5EEAD4"
    ACCENT_SOFT = "#99F6E4"

    # Text
    TEXT = "#F1F5F9"
    TEXT2 = "#94A3B8"
    MUTED = "#7C8CA5"
    DIM = "#5B6B82"

    # Status
    GREEN = "#22C55E"
    GREEN_DIM = "#166534"
    RED = "#EF4444"
    RED_DIM = "#7F1D1D"
    BLUE = "#38BDF8"
    ORANGE = "#F59E0B"
    PURPLE = "#C4B5FD"
    YELLOW = "#FDE047"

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

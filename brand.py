# -*- coding: utf-8 -*-
"""
Antivirus AI Scanner — identité produit centralisée (affichage UI, notifications, raccourcis).
"""

from __future__ import annotations

import os

APP_DISPLAY_NAME = "Antivirus AI Scanner"
APP_FULL_NAME = "Antivirus AI Scanner — Security Scanner"
APP_VERSION_TAG = "2.7.1"
APP_TAGLINE = "Protection Windows · Heuristiques, IA & temps réel"
APP_BROWSER_NAME = "Antivirus AI Scanner — Bouclier navigateur"
APP_REGISTRY_DISPLAY_NAME = APP_FULL_NAME
APP_REGISTRY_COMMENTS = (
    f"{APP_TAGLINE} · Installe aussi l’extension navigateur (Chrome, Brave, Edge, Opera, Firefox) "
    "depuis le dossier browser_extension — voir INSTALL_GUIDE.html."
)
APP_HELP_URL = "https://github.com/werlist99/Aegis-One-Windows/blob/main/README.md"
APP_UPDATE_URL = "https://github.com/werlist99/Aegis-One-Windows/releases/latest"

EXE_STEM = "AI_Antivirus_Pro"

ICO_CANDIDATES = ("antivirus_icon_pro.ico", "aegis_one.ico", "app_icon.ico")
PNG_CANDIDATES = ("antivirus_icon_pro.png", "aegis_one.png", "app_icon.png")


def resolve_app_icon_ico(root: str | None = None) -> str:
    base = root or os.path.dirname(os.path.abspath(__file__))
    for name in ICO_CANDIDATES:
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return ""


def resolve_app_icon_png(root: str | None = None) -> str:
    base = root or os.path.dirname(os.path.abspath(__file__))
    for name in PNG_CANDIDATES:
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return ""

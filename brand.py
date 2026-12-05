# -*- coding: utf-8 -*-
"""
Aegis One Antivirus — centralized product identity (UI, notifications, shortcuts).
"""

from __future__ import annotations

import os

APP_DISPLAY_NAME = "Aegis One Antivirus"
APP_FULL_NAME = "Aegis One Antivirus"
APP_VERSION_TAG = "2.7.1-baseline"
APP_TAGLINE = "Windows security baseline · local scans, quarantine, honest status"
APP_BROWSER_NAME = "Aegis One — Browser Shield (prototype)"
APP_REGISTRY_DISPLAY_NAME = APP_FULL_NAME
APP_REGISTRY_COMMENTS = (
    f"{APP_TAGLINE}. Browser extension files exist but are prototype/incomplete until restored and verified."
)
APP_HELP_URL = "https://github.com/zougar99/aegis-one-antivirus/blob/main/README.md"
APP_UPDATE_URL = "https://github.com/zougar99/aegis-one-antivirus/releases/latest"

EXE_STEM = "Aegis_One"

ICO_CANDIDATES = (
    "assets/icons/aegis-one.ico",
    "aegis_one.ico",
    "app_icon.ico",
)
PNG_CANDIDATES = (
    "assets/brand/aegis-one-logo.png",
    "assets/brand/aegis-one-icon-512.png",
    "aegis_one.png",
)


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

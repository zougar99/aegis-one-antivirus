"""Sidebar navigation for Aegis One.

Design intent:
- Sections keep 14 destinations scannable (Protection / Security / Management).
- Collapsible to an icon rail (76px) with animated width and tooltips.
- Active item gets an accent-tinted pill + 3px accent bar (not colour alone,
  so it survives colour-blindness and low-contrast monitors).
- Each item can surface a status chip ("Partial", "Coming Soon") so the UI is
  honest about capability without opening the page.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QSize, Qt, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QSizePolicy, QToolButton, QVBoxLayout, QWidget,
)

from ..theme import icons
from ..theme import tokens as T


@dataclass
class NavEntry:
    key: str
    label: str
    section: str
    icon: str
    status: str = ""  # "Partial" | "Coming Soon" | ""
    count: int = 0  # live badge count, filled by the shell


class NavItem(QToolButton):
    def __init__(self, entry: NavEntry, parent=None):
        super().__init__(parent)
        self.entry = entry
        self.setObjectName("NavItem")
        self.setCheckable(True)
        self.setAutoExclusive(False)
        self.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(36)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setText("   " + entry.label.replace("&", "&&"))
        self.setToolTip(entry.label + (f" — {entry.status}" if entry.status else ""))
        self.setIcon(QIconCache.get(entry.icon, T.TEXT2, 18))
        self.setIconSize(QSize(18, 18))
        self._active = False
        self.setProperty("itemKey", entry.key)

    def set_active(self, active: bool) -> None:
        if active == self._active:
            return
        self._active = active
        self.setChecked(active)
        self.setIcon(QIconCache.get(self.entry.icon, T.ACCENT if active else T.TEXT2, 18))
        self.setProperty("active", "true" if active else "false")
        self.style().unpolish(self)
        self.style().polish(self)

    def set_badge(self, count: int) -> None:
        """Show a live count next to the label (e.g. findings, quarantined files)."""
        self.entry.count = int(count)
        self._apply_text()

    def _apply_text(self) -> None:
        base = self.entry.label.replace("&", "&&")
        if getattr(self.entry, "count", 0):
            self.setToolTip(f"{self.entry.label} — {self.entry.count} new")
            if not self.property("compact"):
                self.setText(f"   {base}   ({self.entry.count})")
        else:
            self.setToolTip(self.entry.label + (f" — {self.entry.status}" if self.entry.status else ""))
            if not self.property("compact"):
                self.setText("   " + base)

    def set_compact(self, compact: bool) -> None:
        self.setProperty("compact", "true" if compact else "false")
        if compact:
            self.setToolButtonStyle(Qt.ToolButtonIconOnly)
            self.setText("")
            self.setToolTip(self.entry.label + (f" — {self.entry.status}" if self.entry.status else ""))
        else:
            self.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
            self._apply_text()


# Small icon cache: avoids re-rendering the same glyph hundreds of times.
class QIconCache:
    _cache: Dict[tuple, object] = {}

    @classmethod
    def get(cls, kind: str, color: str, size: int = 18):
        key = (kind, color, size)
        if key not in cls._cache:
            cls._cache[key] = icons.icon(kind, color, size)
        return cls._cache[key]


class Sidebar(QFrame):
    navigate = Signal(str)
    toggled = Signal(bool)  # True = expanded

    def __init__(self, entries: List[NavEntry], parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self._entries = entries
        self._items: Dict[str, NavItem] = {}
        self._section_labels: List[QLabel] = []
        self._expanded = True
        self._expanded_width = T.SIDEBAR_WIDTH
        self._collapsed_width = T.SIDEBAR_COLLAPSED

        self.setFixedWidth(self._expanded_width)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 16, 12, 12)
        root.setSpacing(4)

        # ---- brand ----
        brand = QHBoxLayout()
        brand.setSpacing(10)
        self.logo = QLabel()
        self.logo.setPixmap(icons.pixmap("shield-check", T.ACCENT, 24))
        self.logo.setFixedSize(26, 26)
        brand.addWidget(self.logo, 0, Qt.AlignVCenter)
        self.brand_col = QVBoxLayout()
        self.brand_col.setSpacing(0)
        self.brand = QLabel("AEGIS ONE")
        self.brand.setStyleSheet(
            f"color:{T.TEXT}; font-size:15px; font-weight:800; letter-spacing:1.6px;"
        )
        self.brand_sub = QLabel("Endpoint Security")
        self.brand_sub.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_MICRO}px; letter-spacing:.4px;")
        self.brand_col.addWidget(self.brand)
        self.brand_col.addWidget(self.brand_sub)
        brand.addLayout(self.brand_col, 1)
        self.collapse_btn = QToolButton()
        self.collapse_btn.setObjectName("IconBtn")
        self.collapse_btn.setCursor(Qt.PointingHandCursor)
        self.collapse_btn.setIcon(icons.icon("panel-collapse", T.TEXT3, 16))
        self.collapse_btn.setToolTip("Collapse sidebar")
        self.collapse_btn.setFixedSize(26, 26)
        self.collapse_btn.clicked.connect(self.toggle)
        brand.addWidget(self.collapse_btn, 0, Qt.AlignTop)
        root.addLayout(brand)
        root.addSpacing(14)

        # ---- nav sections ----
        nav_host = QWidget()
        nav_lay = QVBoxLayout(nav_host)
        nav_lay.setContentsMargins(0, 0, 0, 0)
        nav_lay.setSpacing(2)

        seen: List[str] = []
        for e in entries:
            if e.section not in seen:
                seen.append(e.section)
        for sec in seen:
            sep = QLabel(sec.upper())
            sep.setStyleSheet(
                f"color:{T.TEXT3}; font-size:{T.FS_MICRO}px; font-weight:700;"
                f"letter-spacing:1.3px; padding:12px 8px 4px 8px;"
            )
            nav_lay.addWidget(sep)
            self._section_labels.append(sep)
            for e in [x for x in entries if x.section == sec]:
                item = NavItem(e)
                item.clicked.connect(lambda _=False, k=e.key: self._on_click(k))
                nav_lay.addWidget(item)
                self._items[e.key] = item
        nav_lay.addStretch(1)
        root.addWidget(nav_host, 1)

        # ---- footer: honest status card ----
        self.footer = QFrame()
        self.footer.setObjectName("CardFlat")
        fl = QVBoxLayout(self.footer)
        fl.setContentsMargins(10, 9, 10, 9)
        fl.setSpacing(4)
        fh = QHBoxLayout()
        fh.setSpacing(6)
        self.footer_pill = QLabel("●  Limited")
        self.footer_pill.setStyleSheet(
            f"color:{T.WARNING}; font-size:{T.FS_TINY}px; font-weight:700;"
        )
        fh.addWidget(self.footer_pill, 1)
        fl.addLayout(fh)
        self.footer_text = QLabel("Signature baseline only.\nNo full endpoint protection.")
        self.footer_text.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_MICRO}px;")
        self.footer_text.setWordWrap(True)
        fl.addWidget(self.footer_text)
        root.addWidget(self.footer)

        self.version = QLabel("v2.7.1  ·  local-first")
        self.version.setStyleSheet(f"color:{T.TEXT3}; font-size:{T.FS_MICRO}px; padding:8px 2px 0 2px;")
        self.version.setAlignment(Qt.AlignCenter)
        root.addWidget(self.version)

        self._anim = QPropertyAnimation(self, b"minimumWidth", self)
        self._anim2 = QPropertyAnimation(self, b"maximumWidth", self)
        for a in (self._anim, self._anim2):
            a.setDuration(T.DUR_BASE)
            a.setEasingCurve(QEasingCurve.InOutCubic)

    # ------------------------------------------------------------------ API ---
    def _on_click(self, key: str) -> None:
        self.navigate.emit(key)

    def set_active(self, key: str) -> None:
        for k, item in self._items.items():
            item.set_active(k == key)

    def set_badge(self, key: str, count: int) -> None:
        item = self._items.get(key)
        if item is not None:
            item.set_badge(count)

    def set_status_summary(self, text: str, tone: str = "warning", detail: str = "") -> None:
        color = {"success": T.SUCCESS, "warning": T.WARNING, "danger": T.DANGER}.get(tone, T.TEXT2)
        self.footer_pill.setText("●  " + text)
        self.footer_pill.setStyleSheet(
            f"color:{color}; font-size:{T.FS_TINY}px; font-weight:700;"
        )
        if detail:
            self.footer_text.setText(detail)

    def toggle(self) -> None:
        self._expanded = not self._expanded
        target = self._expanded_width if self._expanded else self._collapsed_width
        for a in (self._anim, self._anim2):
            a.stop()
            a.setStartValue(self.width())
            a.setEndValue(target)
            a.start()
        self.brand.setVisible(self._expanded)
        self.brand_sub.setVisible(self._expanded)
        self.footer.setVisible(self._expanded)
        self.version.setVisible(self._expanded)
        for lbl in self._section_labels:
            lbl.setVisible(self._expanded)
        for item in self._items.values():
            item.set_compact(not self._expanded)
        self.collapse_btn.setIcon(
            icons.icon("panel-collapse" if self._expanded else "menu", T.TEXT3, 16)
        )
        self.collapse_btn.setToolTip("Collapse sidebar" if self._expanded else "Expand sidebar")
        self.toggled.emit(self._expanded)

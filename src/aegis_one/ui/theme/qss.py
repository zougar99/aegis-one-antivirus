"""Global Qt stylesheet (QSS) generated from design tokens.

Rules of the system:
- Every colour/size comes from tokens.py (never hardcoded hex in widgets).
- Object names are the public API for widgets: #Card, #H1, #Primary, #Pill...
- Focus rings are always visible (accessibility), hover states are subtle.
"""

from __future__ import annotations

from . import tokens as T


import os
import tempfile

_ICON_DIR = os.path.join(tempfile.gettempdir(), "aegis-one-ui-cache")


def _check_icon_path() -> str:
    """Render a small check glyph for QSS checkbox indicators.

    QSS cannot draw vector ticks, so we cache a PNG in the temp dir at runtime.
    Must be called after a QGuiApplication exists; otherwise returns "".
    """
    from PySide6.QtGui import QGuiApplication

    if QGuiApplication.instance() is None:
        return ""
    path = os.path.join(_ICON_DIR, "check-on-accent.png")
    try:
        if not os.path.isfile(path):
            os.makedirs(_ICON_DIR, exist_ok=True)
            from .icons import pixmap
            pm = pixmap("check", "#04211E", 14, stroke=2.6)
            pm.save(path, "PNG")
    except Exception:
        return ""
    return path.replace("\\", "/")


def build_qss() -> str:
    check_icon = _check_icon_path()
    return f"""
/* ---------------------------------------------------------------- base --- */
* {{
    font-family: "{T.FONT_FAMILY}", {", ".join('"' + f + '"' for f in T.FONT_FALLBACKS)};
    font-size: {T.FS_BODY}px;
    color: {T.TEXT};
}}
QWidget {{
    background: transparent;
}}
QMainWindow, QWidget#Root, QWidget#PageBody {{
    background: {T.BG};
}}
QToolTip {{
    background: {T.OVERLAY};
    color: {T.TEXT};
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS_SM}px;
    padding: 6px 10px;
}}

/* ------------------------------------------------------------- typography --- */
QLabel {{ background: transparent; }}
QLabel#Hero   {{ font-size: {T.FS_HERO}px; font-weight: 700; color: {T.TEXT}; }}
QLabel#H1     {{ font-size: {T.FS_H1}px;   font-weight: 700; color: {T.TEXT}; }}
QLabel#H2     {{ font-size: {T.FS_H2}px;   font-weight: 600; color: {T.TEXT}; }}
QLabel#H3     {{ font-size: {T.FS_H3}px;   font-weight: 600; color: {T.TEXT}; }}
QLabel#Body   {{ font-size: {T.FS_BODY}px; color: {T.TEXT}; }}
QLabel#Muted  {{ font-size: {T.FS_SMALL}px; color: {T.TEXT2}; }}
QLabel#Caption{{ font-size: {T.FS_TINY}px;  color: {T.TEXT3}; }}
QLabel#Eyebrow {{
    font-size: {T.FS_MICRO}px; font-weight: 700; color: {T.TEXT3};
    letter-spacing: 1.4px;
}}
QLabel#Mono {{ font-family: "{T.FONT_MONO}", monospace; font-size: {T.FS_SMALL}px; color: {T.TEXT2}; }}
QLabel#Metric {{
    font-size: 28px; font-weight: 700; color: {T.TEXT};
}}
QLabel#MetricSm {{
    font-size: 20px; font-weight: 700; color: {T.TEXT};
}}

/* ---------------------------------------------------------------- shell --- */
QFrame#Sidebar {{
    background: {T.SIDEBAR};
    border-right: 1px solid {T.BORDER};
}}
QFrame#TopBar {{
    background: {T.BG};
    border-bottom: 1px solid {T.BORDER};
}}
QFrame#Card {{
    background: {T.CARD};
    border: 1px solid {T.BORDER};
    border-radius: {T.RADIUS}px;
}}
QFrame#CardFlat {{
    background: {T.BG2};
    border: 1px solid {T.BORDER};
    border-radius: {T.RADIUS}px;
}}
QFrame#CardAccent {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 {T.ELEVATED}, stop:1 {T.CARD});
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS}px;
}}
QFrame#Divider {{ background: {T.BORDER}; max-height: 1px; min-height: 1px; border: none; }}
QFrame#VBar    {{ background: {T.BORDER}; max-width: 1px;  min-width: 1px;  border: none; }}

/* ------------------------------------------------------------ navigation --- */
QToolButton#NavItem {{
    background: transparent;
    border: none;
    border-radius: {T.RADIUS_SM}px;
    color: {T.TEXT2};
    padding: 7px 10px;
    text-align: left;
    font-size: {T.FS_BODY}px;
    font-weight: 500;
}}
QToolButton#NavItem:hover {{
    background: {T.ELEVATED};
    color: {T.TEXT};
}}
QToolButton#NavItem:checked {{
    background: {T.ACCENT_SOFT};
    color: {T.ACCENT};
    font-weight: 600;
}}
QToolButton#NavItem:focus {{ border: 1px solid {T.ACCENT2}; }}

/* --------------------------------------------------------------- buttons --- */
QPushButton {{
    background: {T.ELEVATED};
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS_SM}px;
    padding: 8px 14px;
    color: {T.TEXT};
    font-size: {T.FS_BODY}px;
    font-weight: 500;
    min-height: 20px;
}}
QPushButton:hover  {{ background: {T.OVERLAY}; border-color: {T.ACCENT}; }}
QPushButton:pressed{{ background: {T.CARD}; }}
QPushButton:disabled {{ color: {T.TEXT3}; border-color: {T.BORDER}; background: {T.BG2}; }}
QPushButton:focus  {{ border: 1px solid {T.ACCENT2}; }}

QPushButton#Primary {{
    background: {T.ACCENT};
    border: 1px solid {T.ACCENT};
    color: {T.ACCENT_FG};
    font-weight: 700;
}}
QPushButton#Primary:hover   {{ background: {T.ACCENT_HOVER}; border-color: {T.ACCENT_HOVER}; }}
QPushButton#Primary:pressed {{ background: {T.ACCENT_PRESSED}; }}
QPushButton#Primary:disabled{{ background: {T.ELEVATED}; color: {T.TEXT3}; border-color: {T.BORDER}; }}

QPushButton#Ghost {{
    background: transparent;
    border: 1px solid transparent;
    color: {T.TEXT2};
}}
QPushButton#Ghost:hover {{ background: {T.ELEVATED}; color: {T.TEXT}; border-color: {T.BORDER}; }}

QPushButton#Danger {{
    background: transparent;
    border: 1px solid {T.DANGER};
    color: {T.DANGER};
    font-weight: 600;
}}
QPushButton#Danger:hover {{ background: {T.DANGER_SOFT}; }}

QPushButton#IconBtn {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: {T.RADIUS_SM}px;
    padding: 6px;
    min-width: 22px;
}}
QPushButton#IconBtn:hover {{ background: {T.ELEVATED}; border-color: {T.BORDER}; }}

QPushButton#Segment {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: {T.RADIUS_SM - 2}px;
    padding: 6px 14px;
    color: {T.TEXT2};
    font-weight: 500;
}}
QPushButton#Segment:hover {{ color: {T.TEXT}; }}
QPushButton#Segment:checked {{
    background: {T.ELEVATED};
    color: {T.ACCENT};
    border-color: {T.BORDER_STRONG};
    font-weight: 600;
}}

/* ------------------------------------------------------------------ pills --- */
QLabel#Pill {{
    border-radius: 9px;
    padding: 3px 9px;
    font-size: {T.FS_TINY}px;
    font-weight: 600;
}}
QLabel#Tag {{
    background: {T.ELEVATED};
    border: 1px solid {T.BORDER};
    border-radius: 7px;
    padding: 2px 8px;
    color: {T.TEXT2};
    font-size: {T.FS_TINY}px;
    font-weight: 600;
}}

/* ----------------------------------------------------------------- inputs --- */
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background: {T.BG2};
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS_SM}px;
    padding: 7px 10px;
    color: {T.TEXT};
    selection-background-color: {T.ACCENT_PRESSED};
    selection-color: {T.TEXT};
    min-height: 20px;
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {{
    border-color: {T.ACCENT};
}}
QLineEdit:disabled, QComboBox:disabled {{ color: {T.TEXT3}; background: {T.CARD}; }}
QLineEdit::placeholder {{ color: {T.TEXT3}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{
    background: {T.OVERLAY};
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS_SM}px;
    selection-background-color: {T.ACCENT_SOFT};
    selection-color: {T.ACCENT};
    padding: 4px;
    outline: none;
}}
QSpinBox::up-button, QSpinBox::down-button {{ width: 16px; background: transparent; border: none; }}
QTextEdit#Code {{
    font-family: "{T.FONT_MONO}", monospace;
    font-size: {T.FS_SMALL}px;
    background: #070C13;
    border-color: {T.BORDER};
    color: #C9D6E4;
}}

QCheckBox {{ spacing: 8px; color: {T.TEXT}; }}
QCheckBox::indicator {{
    width: 16px; height: 16px;
    border-radius: 4px;
    border: 1px solid {T.BORDER_STRONG};
    background: {T.BG2};
}}
QCheckBox::indicator:hover {{ border-color: {T.ACCENT}; }}
QCheckBox::indicator:checked {{
    background: {T.ACCENT};
    border-color: {T.ACCENT};
    image: url({check_icon});
}}

/* ----------------------------------------------------------------- tables --- */
QTableWidget, QTableView {{
    background: {T.CARD};
    alternate-background-color: {T.BG2};
    border: 1px solid {T.BORDER};
    border-radius: {T.RADIUS_SM}px;
    gridline-color: transparent;
    selection-background-color: {T.ACCENT_SOFT};
    selection-color: {T.TEXT};
    outline: none;
}}
QTableWidget::item, QTableView::item {{
    padding: 7px 10px;
    border-bottom: 1px solid {T.BORDER};
}}
QTableWidget::item:selected {{ background: {T.ACCENT_SOFT}; color: {T.TEXT}; }}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{
    background: {T.BG2};
    color: {T.TEXT3};
    border: none;
    border-bottom: 1px solid {T.BORDER_STRONG};
    padding: 9px 10px;
    font-size: {T.FS_TINY}px;
    font-weight: 700;
}}
QTableCornerButton::section {{ background: {T.BG2}; border: none; }}

/* ------------------------------------------------------------- scrollbars --- */
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{
    background: transparent; width: 10px; margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: {T.BORDER_STRONG}; border-radius: 4px; min-height: 32px;
}}
QScrollBar::handle:vertical:hover {{ background: {T.TEXT3}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {T.BORDER_STRONG}; border-radius: 4px; min-width: 32px; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{ background: transparent; }}

/* -------------------------------------------------------------- progress --- */
QProgressBar {{
    background: {T.BG2};
    border: 1px solid {T.BORDER};
    border-radius: 5px;
    height: 10px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 {T.ACCENT_PRESSED}, stop:1 {T.ACCENT});
    border-radius: 4px;
}}
QProgressBar#Warning::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #D97706, stop:1 {T.WARNING});
}}
QProgressBar#Danger::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #BE123C, stop:1 {T.DANGER});
}}

/* ------------------------------------------------------------------ tabs --- */
QTabWidget::pane {{ border: 1px solid {T.BORDER}; border-radius: {T.RADIUS_SM}px; top: -1px; background: {T.CARD}; }}
QTabBar::tab {{
    background: transparent;
    color: {T.TEXT2};
    padding: 8px 16px;
    margin-right: 4px;
    border: 1px solid transparent;
    border-top-left-radius: {T.RADIUS_SM}px;
    border-top-right-radius: {T.RADIUS_SM}px;
    font-weight: 500;
}}
QTabBar::tab:hover {{ color: {T.TEXT}; }}
QTabBar::tab:selected {{
    background: {T.CARD};
    color: {T.ACCENT};
    border-color: {T.BORDER};
    border-bottom-color: {T.CARD};
    font-weight: 600;
}}

/* --------------------------------------------------------------- dialogs --- */
QDialog {{ background: {T.BG2}; }}
QMessageBox {{ background: {T.BG2}; }}
QMenu {{
    background: {T.OVERLAY};
    border: 1px solid {T.BORDER_STRONG};
    border-radius: {T.RADIUS_SM}px;
    padding: 6px;
}}
QMenu::item {{ padding: 7px 24px 7px 12px; border-radius: 6px; color: {T.TEXT}; }}
QMenu::item:selected {{ background: {T.ACCENT_SOFT}; color: {T.ACCENT}; }}
QMenu::separator {{ height: 1px; background: {T.BORDER}; margin: 6px 8px; }}

QSplitter::handle {{ background: {T.BORDER}; }}
QStatusBar {{ background: {T.BG}; border-top: 1px solid {T.BORDER}; color: {T.TEXT3}; }}
"""


APP_QSS = build_qss()

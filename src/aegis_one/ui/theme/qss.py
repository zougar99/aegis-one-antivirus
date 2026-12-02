from . import tokens as T

APP_QSS = f"""
* {{ font-family: '{T.FONT_FAMILY}'; color: {T.TEXT}; }}
QMainWindow, QWidget#Root {{ background: {T.BG}; }}
QFrame#Sidebar {{ background: {T.SIDEBAR}; border-right: 1px solid {T.BORDER}; }}
QFrame#Card {{ background: {T.CARD}; border: 1px solid {T.BORDER}; border-radius: {T.RADIUS}px; }}
QLabel#Muted {{ color: {T.TEXT2}; }}
QLabel#H1 {{ font-size: 24px; font-weight: 700; color: {T.TEXT}; }}
QLabel#H2 {{ font-size: 16px; font-weight: 600; color: {T.TEXT}; }}
QPushButton {{
  background: {T.ELEVATED}; border: 1px solid {T.BORDER}; border-radius: 8px;
  padding: 8px 14px; color: {T.TEXT};
}}
QPushButton:hover {{ border-color: {T.ACCENT}; }}
QPushButton#Primary {{ background: {T.ACCENT}; color: #06201D; font-weight: 600; border: none; }}
QPushButton#Danger {{ background: #3A1D23; color: {T.DANGER}; border: 1px solid #5A2A33; }}
QListWidget#Nav {{ background: transparent; border: none; outline: none; }}
QListWidget#Nav::item {{ padding: 10px 12px; border-radius: 8px; color: {T.TEXT2}; margin: 2px 6px; }}
QListWidget#Nav::item:selected {{ background: {T.ELEVATED}; color: {T.ACCENT}; }}
QListWidget#Nav::item:hover {{ background: #182739; color: {T.TEXT}; }}
QTableWidget {{ background: {T.CARD}; border: 1px solid {T.BORDER}; border-radius: 8px; gridline-color: {T.BORDER}; }}
QHeaderView::section {{ background: {T.ELEVATED}; color: {T.TEXT2}; border: none; padding: 8px; }}
QLineEdit, QTextEdit, QPlainTextEdit {{ background: #0F1824; border: 1px solid {T.BORDER}; border-radius: 8px; padding: 8px; }}
QProgressBar {{ background: #0F1824; border: 1px solid {T.BORDER}; border-radius: 6px; text-align: center; }}
QProgressBar::chunk {{ background: {T.ACCENT}; border-radius: 6px; }}
"""

"""Dark purple theme: palette constants and the application stylesheet."""

from __future__ import annotations

BG = "#100D18"
SURFACE = "#171225"
CARD = "#1D1730"
CARD_HOVER = "#241C3B"
BORDER = "#2E2547"
PURPLE = "#9333EA"
PURPLE_DARK = "#7E22CE"
VIOLET = "#A78BFA"
TEXT = "#EDE9F7"
MUTED = "#9B93B5"
SUCCESS = "#34D399"
WARNING = "#FBBF24"
DANGER = "#F87171"

FONT_STACK = '"Inter", "Noto Sans", "Ubuntu", "Segoe UI", "Helvetica Neue", sans-serif'

_QSS = """
QWidget { background-color: @BG; color: @TEXT; font-family: @FONT; font-size: 13px; }
QLabel, QCheckBox, QRadioButton { background: transparent; }
QLabel#PageTitle { font-size: 24px; font-weight: 700; color: white; }
QLabel#CardTitle { font-size: 14px; font-weight: 600; color: @VIOLET; }
QLabel#Muted { color: @MUTED; }
QLabel#StatValue { font-size: 30px; font-weight: 700; color: white; }
QLabel#StatLabel { color: @MUTED; font-size: 12px; }
QLabel#Logo { font-size: 20px; font-weight: 800; color: white; letter-spacing: 1px; }
QLabel#Warning { color: @WARNING; background: #2A2210; border: 1px solid #5B4A14; border-radius: 8px; padding: 8px 12px; }
QLabel#Banner { color: @TEXT; background: #251A3F; border: 1px solid @BORDER; border-radius: 8px; padding: 8px 12px; }

QFrame#Card { background-color: @CARD; border: 1px solid @BORDER; border-radius: 14px; }
QFrame#Card QLabel { background: transparent; }
QFrame#Sidebar { background-color: @SURFACE; border: none; border-right: 1px solid @BORDER; }
QFrame#Sidebar QLabel { background: transparent; }
QScrollArea#NavScroll, QWidget#NavHost { background: transparent; border: none; }

QPushButton { background-color: @PURPLE; color: white; border: none; border-radius: 9px;
              padding: 9px 18px; font-weight: 600; }
QPushButton:hover { background-color: #A855F7; }
QPushButton:pressed { background-color: @PURPLE_DARK; }
QPushButton:disabled { background-color: #3A3150; color: #7C7497; }
QPushButton#Secondary { background-color: transparent; border: 1px solid @BORDER; color: @TEXT; }
QPushButton#Secondary:hover { background-color: @CARD_HOVER; border-color: @VIOLET; }
QPushButton#Danger { background-color: transparent; border: 1px solid #6B2A35; color: @DANGER; }
QPushButton#Danger:hover { background-color: #2B1319; }
QPushButton#Nav { background: transparent; color: @MUTED; text-align: left; padding: 8px 20px;
                  border: none; border-left: 3px solid transparent; border-radius: 0; font-weight: 500; }
QPushButton#Nav:hover { background-color: #1F1833; color: @TEXT; }
QPushButton#Nav:checked { background-color: #2A1F47; color: white; border-left: 3px solid @VIOLET; }

QLineEdit, QPlainTextEdit, QTextEdit, QTextBrowser, QSpinBox, QDoubleSpinBox, QComboBox {
    background-color: @SURFACE; border: 1px solid @BORDER; border-radius: 8px; padding: 7px 10px;
    selection-background-color: @PURPLE; }
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid @VIOLET; }
QPlainTextEdit#Mono, QTextBrowser#Mono { font-family: "JetBrains Mono", "DejaVu Sans Mono", "Ubuntu Mono", monospace; font-size: 12px; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView { background-color: @SURFACE; border: 1px solid @BORDER;
                              selection-background-color: @PURPLE; outline: none; }

QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid @BORDER; border-radius: 4px; background: @SURFACE; }
QCheckBox::indicator:checked { background-color: @PURPLE; border-color: @VIOLET; }

QTableView { background-color: @SURFACE; alternate-background-color: #1B152D; border: 1px solid @BORDER;
             border-radius: 10px; gridline-color: transparent; selection-background-color: #3B2A66;
             selection-color: white; outline: none; }
QTableView::item { padding: 5px 8px; border: none; }
QHeaderView::section { background-color: @CARD; color: @VIOLET; border: none; border-bottom: 1px solid @BORDER;
                       padding: 8px 10px; font-weight: 600; }
QTableCornerButton::section { background-color: @CARD; border: none; }

QTabWidget::pane { border: 1px solid @BORDER; border-radius: 10px; top: -1px; background: @BG; }
QTabBar::tab { background: transparent; color: @MUTED; padding: 9px 18px; border: none;
               border-bottom: 2px solid transparent; margin-right: 4px; font-weight: 600; }
QTabBar::tab:hover { color: @TEXT; }
QTabBar::tab:selected { color: white; border-bottom: 2px solid @PURPLE; }

QProgressBar { background-color: @SURFACE; border: none; border-radius: 2px; max-height: 4px; }
QProgressBar::chunk { background-color: @PURPLE; border-radius: 2px; }

QScrollArea { border: none; background: transparent; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #3B3354; border-radius: 4px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: @PURPLE; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #3B3354; border-radius: 4px; min-width: 30px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }

QSplitter::handle { background: @BORDER; }
QToolTip { background-color: @CARD; color: @TEXT; border: 1px solid @VIOLET; padding: 5px; }
QMessageBox, QDialog { background-color: @BG; }
QGroupBox { border: 1px solid @BORDER; border-radius: 10px; margin-top: 14px; padding-top: 10px; }
QGroupBox::title { subcontrol-origin: margin; left: 12px; color: @VIOLET; font-weight: 600; }
"""


def stylesheet() -> str:
    """Return the full application stylesheet with palette tokens substituted."""
    tokens = {
        "@BG": BG, "@SURFACE": SURFACE, "@CARD_HOVER": CARD_HOVER, "@CARD": CARD, "@BORDER": BORDER,
        "@PURPLE_DARK": PURPLE_DARK, "@PURPLE": PURPLE, "@VIOLET": VIOLET, "@TEXT": TEXT, "@MUTED": MUTED,
        "@WARNING": WARNING, "@DANGER": DANGER, "@FONT": FONT_STACK,
    }
    qss = _QSS
    for token, value in tokens.items():
        qss = qss.replace(token, value)
    return qss

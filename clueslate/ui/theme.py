"""ClueSlate dark theme — professional cybersecurity-UI styling.

Palette: deep navy background, slate panels, cyan/violet accents, severity
colors shared with the timeline canvas and HTML reports.
"""

from __future__ import annotations

SEV_COLORS = {
    "critical": "#ff3b5c",
    "high": "#ff7849",
    "medium": "#ffc857",
    "low": "#5cc8ff",
    "informational": "#8b93a7",
}

_QSS = """
* {{ outline: none; }}
QWidget {{
    background: #0b0e14;
    color: #e6e9f0;
    font-family: "Segoe UI", "Inter", system-ui, sans-serif;
    font-size: 13px;
    selection-background-color: #1d4ed8;
    selection-color: #ffffff;
}}
QMainWindow, QDialog {{ background: #0b0e14; }}

/* ---------------- sidebar ---------------- */
#Sidebar {{
    background: #0d1119;
    border-right: 1px solid #1c2333;
}}
#Logo {{
    color: #e6e9f0;
    font-size: 17px;
    font-weight: 700;
    letter-spacing: 0.4px;
    padding: 18px 16px 4px 16px;
    background: transparent;
}}
#LogoAccent {{ color: #38bdf8; background: transparent; }}
#LogoSub {{
    color: #55607a;
    font-size: 10.5px;
    letter-spacing: 2.2px;
    padding: 0 16px 14px 17px;
    background: transparent;
}}
#NavButton {{
    background: transparent;
    color: #97a0b5;
    border: none;
    border-left: 3px solid transparent;
    padding: 10px 14px 10px 17px;
    text-align: left;
    font-size: 13.5px;
    border-radius: 0;
}}
#NavButton:hover {{ background: #131826; color: #dfe4ee; }}
#NavButton:checked {{
    background: #141b2c;
    color: #ffffff;
    border-left: 3px solid #38bdf8;
    font-weight: 600;
}}

/* ---------------- top bar ---------------- */
#TopBar {{
    background: #0d1119;
    border-bottom: 1px solid #1c2333;
}}
#TopBar QLabel {{ background: transparent; }}
#CaseTitle {{
    font-size: 15px; font-weight: 700; color: #e6e9f0;
    background: transparent;
}}
#CaseMeta {{ color: #6b7590; font-size: 11.5px; background: transparent; }}

QComboBox {{
    background: #141a28;
    border: 1px solid #232b3d;
    border-radius: 8px;
    padding: 6px 12px;
    color: #e6e9f0;
    min-width: 180px;
}}
QComboBox:hover {{ border-color: #38bdf8; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox QAbstractItemView {{
    background: #141a28;
    border: 1px solid #232b3d;
    selection-background-color: #1d4ed8;
    border-radius: 8px;
    padding: 4px;
}}

/* ---------------- buttons ---------------- */
QPushButton {{
    background: #161d2e;
    border: 1px solid #263049;
    border-radius: 8px;
    padding: 7px 16px;
    color: #dfe4ee;
    font-weight: 600;
}}
QPushButton:hover {{ background: #1c2438; border-color: #38bdf8; }}
QPushButton:pressed {{ background: #12182a; }}
QPushButton:disabled {{ color: #55607a; border-color: #1c2333; }}
QPushButton#Accent {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #2563eb, stop:1 #7c3aed);
    border: none; color: #ffffff;
}}
QPushButton#Accent:hover {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #3b76f0, stop:1 #8f4cf6);
}}
QPushButton#Danger {{ border-color: #572231; color: #ff8fa3; }}
QPushButton#Danger:hover {{ background: #2a1420; border-color: #ff3b5c; }}
QPushButton#Ghost {{
    background: transparent; border: 1px solid #232b3d; color: #97a0b5;
}}
QPushButton#Ghost:hover {{ color: #e6e9f0; border-color: #38bdf8; }}

/* ---------------- inputs ---------------- */
QLineEdit, QPlainTextEdit, QTextEdit {{
    background: #10151f;
    border: 1px solid #232b3d;
    border-radius: 8px;
    padding: 8px 10px;
    color: #e6e9f0;
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{ border-color: #38bdf8; }}

/* ---------------- tables ---------------- */
QTableWidget, QTableView {{
    background: #0e121c;
    alternate-background-color: #101522;
    border: 1px solid #1c2333;
    border-radius: 10px;
    gridline-color: #171d2c;
}}
QTableWidget::item, QTableView::item {{ padding: 6px 8px; }}
QTableWidget::item:selected, QTableView::item:selected {{
    background: #16305c; color: #ffffff;
}}
QHeaderView {{ background: transparent; }}
QHeaderView::section {{
    background: #11161f;
    color: #77809a;
    border: none;
    border-bottom: 1px solid #232b3d;
    padding: 8px 10px;
    font-size: 11.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.6px;
}}

/* ---------------- cards / panels ---------------- */
#Card, QFrame#Card {{
    background: #11151f;
    border: 1px solid #1f2739;
    border-radius: 12px;
}}
#Panel {{
    background: #0e121c;
    border: 1px solid #1c2333;
    border-radius: 12px;
}}
#DetailPane {{
    background: #0e121c;
    border: 1px solid #1c2333;
    border-radius: 12px;
}}
QLabel#StatKey {{
    color: #77809a; font-size: 11px; text-transform: uppercase;
    letter-spacing: 1px; background: transparent;
}}
QLabel#StatValue {{
    font-size: 26px; font-weight: 700; color: #ffffff; background: transparent;
}}
QLabel#SectionTitle {{
    font-size: 16px; font-weight: 700; color: #e6e9f0; background: transparent;
}}
QLabel#Muted {{ color: #77809a; background: transparent; }}
QLabel#PageTitle {{
    font-size: 20px; font-weight: 700; background: transparent;
}}

/* ---------------- pills / badges ---------------- */
QLabel#Pill {{
    border: 1px solid #263049; border-radius: 999px;
    padding: 2px 10px; font-size: 11px; background: #141a28;
    color: #aeb6c8;
}}

/* ---------------- tabs ---------------- */
QTabBar::tab {{
    background: transparent; color: #77809a;
    padding: 8px 18px; border-bottom: 2px solid transparent;
    font-weight: 600;
}}
QTabBar::tab:selected {{ color: #38bdf8; border-bottom: 2px solid #38bdf8; }}
QTabWidget::pane {{ border: none; }}

/* ---------------- progress / sliders ---------------- */
QProgressBar {{
    background: #141a28; border: 1px solid #232b3d; border-radius: 6px;
    text-align: center; color: #cdd4e0; height: 18px;
}}
QProgressBar::chunk {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
        stop:0 #2563eb, stop:1 #38bdf8);
    border-radius: 5px;
}}
QSlider::groove:horizontal {{
    background: #1a2130; height: 5px; border-radius: 2px;
}}
QSlider::handle:horizontal {{
    background: #38bdf8; width: 14px; margin: -5px 0; border-radius: 7px;
}}
QSlider::sub-page:horizontal {{ background: #2563eb; border-radius: 2px; }}

/* ---------------- chat ---------------- */
#ChatBubbleUser {{
    background: #16305c; border: 1px solid #274a86; border-radius: 12px;
    padding: 10px 14px; color: #eaf2ff;
}}
#ChatBubbleAI {{
    background: #12182a; border: 1px solid #232b3d; border-radius: 12px;
    padding: 10px 14px; color: #dfe4ee;
}}
#ChatMeta {{ color: #55607a; font-size: 11px; background: transparent; }}

/* ---------------- scrollbars ---------------- */
QScrollBar:vertical {{
    background: transparent; width: 10px; margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: #263049; border-radius: 5px; min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{ background: #38bdf8; }}
QScrollBar:horizontal {{
    background: transparent; height: 10px; margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: #263049; border-radius: 5px; min-width: 30px;
}}
QScrollBar::handle:horizontal:hover {{ background: #38bdf8; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}

/* ---------------- tooltips / menus / status ---------------- */
QToolTip {{
    background: #141a28; color: #e6e9f0;
    border: 1px solid #2c3650; border-radius: 6px; padding: 6px 8px;
}}
QMenu {{
    background: #121724; border: 1px solid #263049; border-radius: 8px;
    padding: 6px;
}}
QMenu::item {{ padding: 7px 22px; border-radius: 6px; }}
QMenu::item:selected {{ background: #1d4ed8; color: #fff; }}
QStatusBar {{
    background: #0d1119; border-top: 1px solid #1c2333; color: #6b7590;
}}
QStatusBar::item {{ border: none; }}
QSplitter::handle {{ background: #1c2333; }}
QSplitter::handle:horizontal {{ width: 3px; }}
"""


def dark_qss() -> str:
    return _QSS


def apply_theme(app) -> None:
    """Install the dark stylesheet on a QApplication."""
    import sys
    from PySide6.QtGui import QFont, QFontDatabase
    app.setStyle("Fusion")
    style = _QSS.format()
    if sys.platform == "darwin":
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.GeneralFont)
        style = style.replace('font-family: "Segoe UI", "Inter", system-ui, sans-serif;', '')
    else:
        font = QFont("Segoe UI", 10)
    app.setStyleSheet(style)
    app.setFont(font)

_QSS = _QSS.replace("#77809a","#a1b2ca").replace("#11151f","#131e2b").replace("#0b0e14","#09111b").replace("#0d1119","#0e1925").replace("#1f2739","#26384a")
_QSS += """
QLabel {{ background:transparent; }}
#CaseBar {{ background:#101b28; border-bottom:1px solid #273647; }}
QPushButton#NavButton {{ border:0; border-radius:8px; padding:8px 13px; color:#b7c6d8; text-align:left; }}
QPushButton#NavButton:checked {{ background:#173938; color:#76f5dc; }}
QPushButton#EngineChip {{ background:#102e2d; color:#74e5c9; border:1px solid #22504a; border-radius:14px; padding:6px 12px; font-size:12px; }}
QPushButton#PrimaryBtn {{ background:#56dec4; color:#072623; border:none; font-weight:700; padding:9px 16px; }}
QPushButton#PrimaryBtn:hover {{ background:#81efd8; }}
QPushButton#PrimaryBtn:disabled {{ background:#293843;color:#acb9cc; }}
QPushButton#ToolBtn {{ padding:7px 10px; background:#192938; border-color:#304257; }}
QPushButton#ToolBtn:hover {{ border-color:#56dec4; }}
QPushButton:focus {{ border:1px solid #7dd9ff; }}
QLabel#PageTitle {{ font-size:24px; font-weight:700; }}
QLabel#SectionTitle {{ font-size:15px; }}
QLabel#StatKey {{ font-size:11px; letter-spacing:0.5px; }}
QTableWidget::item {{ padding:3px 5px; }}
"""

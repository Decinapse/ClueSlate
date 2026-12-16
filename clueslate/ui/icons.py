"""Vector icons rendered locally at double density."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

PATHS = {
    "brand":"M18 5L12 2 3 7v10l9 5 6-3 M15 11a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M14 14l7 6",
    "practice":"M2 8l10-5 10 5-10 5z M6 11v5l6 4 6-4v-5 M22 8v8",
    "files":"M8 3h12v14H8z M4 7v14h12 M11 8h6 M11 12h4",
    "clock":"M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M12 6v6l4 2",
    "table":"M3 4h18v16H3z M3 9h18 M3 14h18 M9 9v11 M15 4v16",
    "wave":"M2 12h3l2-6 3 13 4-16 3 15 2-6h3",
    "split":"M5 4v6l7 7v5 M19 4v6l-7 7 M2 7l3-3 3 3 M16 7l3-3 3 3",
    "dashboard":"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "evidence":"M3 6h7l2 3h9v11H3z M3 9h9",
    "findings":"M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0 M15 15l6 6 M10 7v3 M10 13h.1",
    "timeline":"M3 12h4l3-8 4 16 3-8h4",
    "reports":"M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6 M9 17h5",
    "chat":"M3 4h18v13H9l-6 4z M8 9h8 M8 13h5",
    "settings":"M3 7h4m4 0h10 M3 17h10m4 0h4 M7 5h4v4H7z M13 15h4v4h-4z",
    "volume":"M3 7l9-4 9 4-9 4z M3 12l9 4 9-4 M3 17l9 4 9-4",
}

def icon(name, color="#86ddd1"):
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="{PATHS[name]}"/></svg>'
    pix = QPixmap(80,80)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    QSvgRenderer(svg.encode()).render(painter)
    painter.end()
    return QIcon(pix)

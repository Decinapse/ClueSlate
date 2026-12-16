"""Small reusable widgets: cards, badges, pills, section titles."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget,
)

from clueslate.ui.theme import SEV_COLORS


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("Card")

    def layout_v(self, margins=(18, 16, 18, 16)) -> QVBoxLayout:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(*margins)
        lay.setSpacing(8)
        return lay


class StatCard(Card):
    def __init__(self, key: str, value: str = "0", accent: str = "#38bdf8",
                 parent: QWidget | None = None):
        super().__init__(parent)
        lay = self.layout_v()
        k = QLabel(key.upper())
        k.setObjectName("StatKey")
        v = QLabel(value)
        v.setObjectName("StatValue")
        v.setStyleSheet(f"color: {accent};")
        from clueslate.ui.icons import icon
        symbol=QLabel()
        symbol.setPixmap(icon({"Evidence items":"evidence","Volume":"volume","Findings":"findings"}.get(key,"timeline"),accent).pixmap(22,22))
        row=QHBoxLayout()
        row.addWidget(k)
        row.addStretch()
        row.addWidget(symbol)
        lay.addLayout(row)
        lay.addWidget(v)
        self._value = v

    def set_value(self, value: str) -> None:
        self._value.setText(value)

    def set_accent(self, color: str) -> None:
        self._value.setStyleSheet(f"color: {color};")


class SeverityBadge(QLabel):
    def __init__(self, severity: str, parent: QWidget | None = None):
        super().__init__(severity.upper(), parent)
        self.set_severity(severity)

    def set_severity(self, severity: str) -> None:
        color = SEV_COLORS.get(severity, "#8b93a7")
        self.setText(severity.upper())
        self.setStyleSheet(
            f"background: transparent; color: {color}; font-size: 11px;"
            f" font-weight: 700; letter-spacing: 0.5px;"
        )


class Pill(QLabel):
    def __init__(self, text: str, color: str = "#aeb6c8",
                 parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName("Pill")
        self.setStyleSheet(
            f"#Pill {{ border: 1px solid #263049; border-radius: 999px;"
            f" padding: 2px 10px; font-size: 11px; background: #141a28;"
            f" color: {color}; }}"
        )


class SectionTitle(QLabel):
    def __init__(self, text: str, parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName("SectionTitle")


def hrow(*widgets: QWidget, spacing: int = 8) -> QHBoxLayout:
    row = QHBoxLayout()
    row.setSpacing(spacing)
    for w in widgets:
        row.addWidget(w)
    return row
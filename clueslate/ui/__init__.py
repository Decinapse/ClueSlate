"""PySide6 dark theme + shared widgets for ClueSlate."""

from clueslate.ui.theme import SEV_COLORS, apply_theme, dark_qss
from clueslate.ui.widgets import (
    StatCard, SeverityBadge, SectionTitle, Pill, Card,
)

DARK_QSS = dark_qss  # legacy alias

__all__ = [
    "DARK_QSS", "dark_qss", "apply_theme", "SEV_COLORS",
    "StatCard", "SeverityBadge", "SectionTitle", "Pill", "Card",
]
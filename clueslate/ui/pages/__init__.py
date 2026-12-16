"""Page modules for the ClueSlate main window."""

from clueslate.ui.pages.dashboard import DashboardPage
from clueslate.ui.pages.evidence import EvidencePage
from clueslate.ui.pages.findings import FindingsPage
from clueslate.ui.pages.timeline import TimelinePage
from clueslate.ui.pages.chat import ChatPage
from clueslate.ui.pages.reports import ReportsPage
from clueslate.ui.pages.settings import SettingsPage

__all__ = [
    "DashboardPage", "EvidencePage", "FindingsPage", "TimelinePage",
    "ChatPage", "ReportsPage", "SettingsPage",
]
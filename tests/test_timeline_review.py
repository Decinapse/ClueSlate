import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QObject, Signal
from PySide6.QtWidgets import QApplication
from clueslate.ui.pages.timeline import TimelinePage


class Context(QObject):
    case_changed = Signal(object)
    data_changed = Signal()
    case_id = 1

    def severity_map(self):
        return {12: "high"}

    def list_timeline_events(self, cid, limit):
        return [dict(timestamp_utc=ts, source=source, title=title,
                     finding_id=fid, evidence_id=4, details=details)
                for ts, source, title, fid, details in [
                    ("2026-02-03T14:30:00Z", "Browser", "Visit", 12, '{"url":"Campus"}'),
                    ("2026-02-02T12:00:00Z", "Log", "Login", None, "[]"),
                    ("invalid", "Log", "Unknown", None, "{}")]]


def test_timeline_review():
    app = QApplication.instance() or QApplication([])
    ctx = Context()
    ctx.db = ctx
    page = TimelinePage(ctx)
    page.refresh()
    page.mode.setCurrentIndex(1)
    assert page.model.rowCount() == 2
    assert "Login" in page.model.stringList()[0]
    assert "1 without" in page.summary.text()
    page.search.setText("campus F12")
    page.level.setCurrentIndex(page.level.findData("high"))
    assert page.model.rowCount() == 1
    page.events.setCurrentIndex(page.model.index(0))
    assert page.copy.isEnabled()
    assert "F12 | E4 | Visit" in page._citation(page._chosen)
    page._chips[0].setChecked(False)
    assert not page.copy.isEnabled() and not page.model.rowCount()
    page._reset()
    assert page.model.rowCount() == 2
    page.search.setText("private")
    ctx.case_id = None
    page.refresh()
    assert not page.search.text() and not page.model.rowCount()
    page.close()


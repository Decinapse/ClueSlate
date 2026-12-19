from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QListWidget, QPushButton
from test_core import app, case
from clueslate.ui.pages.practice import PracticePage


def test_timeline_mouse_and_source(app, case):
    page = PracticePage(case)
    page.refresh()
    page.open_lab(1)
    seen = []
    page.view_source = lambda exhibit: seen.append(exhibit.filename)

    def interact():
        dlg = app.activeModalWidget()
        try:
            table = dlg.findChild(QListWidget)
            buttons = {b.text(): b for b in dlg.findChildren(QPushButton)}
            for i in (2, 1, 0, -1):
                if i == -1:
                    buttons["Clear selection"].click()
                    i = table.count() - 1
                item = table.item(i)
                table.scrollToItem(item)
                QTest.mouseClick(table.viewport(), Qt.LeftButton,
                                 pos=table.visualItemRect(item).center())
                seen.append(" ".join(x.text() for x in dlg.findChildren(QLabel)))
            buttons["Open exhibit"].click()
        finally:
            dlg.accept()

    QTimer.singleShot(0, interact)
    page.timeline()
    assert "[B] to [C]" in seen[1] and "45 seconds" in seen[1]
    assert "00h 00m 45s" in seen[1]
    assert "only two" in seen[2] and "unknown" in seen[3]
    assert seen[4] in [f.filename for f in page.lab.files]
    page.close()

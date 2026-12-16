"""Exercise all student screens and a full restart without touching saved work."""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtWidgets import QApplication
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.config import AppConfig
from clueslate.core.database import Database
from clueslate.lab.cases import LABS
from clueslate.ui.app_context import AppContext
from clueslate.ui.main_window import MainWindow
from clueslate.ui.theme import apply_theme


def exercise(app, path, restart):
    cfg = AppConfig.load(path)
    db = Database(cfg.db_path)
    window = MainWindow(AppContext(db, EvidenceStore(db, cfg.evidence_dir), cfg))
    try:
        window.resize(1040, 650)
        window.show()
        app.processEvents()
        page = window._pages_by_key["practice"]
        assert page.isVisible() and len(page.cards) == 5
        page.cards[0].click()
        if restart:
            assert page.attempt.current == 1 and page.note.toPlainText() == "Saved on this device"
            assert page.attempt.answers[0] == [1, "B"] and page.attempt.hints[0] == 1
            page.prev.click()
        else:
            page.note.setPlainText("Saved on this device")
            page.input.setText("What is a hash?")
            page.ask_tutor()
            assert "SHA-256" in page.reply.text()
            page.hint.click()
            page.options[1].click()
            assert not page.next.isEnabled()
            page.citation.setCurrentIndex(2)
            page.next.click()
            return
        for index, lab in enumerate(LABS):
            assert page.active == index
            if lab.key == "relay":
                page.input.setText("How do I convert -05:00 to UTC?")
                page.ask_tutor()
                assert "add 5 hours" in page.reply.text() and "previous day" in page.reply.text()
                assert page.attempt.hints[0] == 0
            for k, f in enumerate(lab.files):
                page.picker.setCurrentIndex(k)
                assert page.content.toPlainText() and f.digest == page.digest.text().replace("\n", "")
            for i, q in enumerate(lab.questions):
                app.processEvents()
                assert page.attempt.current == i
                page.hint.click()
                page.hint.click()
                assert q.hints[-1] in page.reply.text()
                page.options[q.correct].click()
                page.citation.setCurrentIndex(ord(q.cite) - 64)
                assert page.next.isEnabled()
                page.next.click()
            assert page.attempt.submitted and page.attempt.best == 100
            assert page.feedback == [q.reason for q in lab.questions]
            if lab.key == "bib":
                assert "no date" in page.feedback[-1] and "If both events" in page.feedback[-1]
            page.advance.click()
        assert all(card.text() == "Review" for card in page.cards)
        page.cards[0].click()
        page.retry.click()
        assert not page.attempt.submitted and page.attempt.best == 100 and not page.next.isEnabled()
    finally:
        window.close()
        window.deleteLater()
        app.processEvents()
        db.close()


if __name__ == "__main__":
    app = QApplication([])
    apply_theme(app)
    failures = []

    def report_error(*exc):
        failures.append(exc[0])
        sys.__excepthook__(*exc)

    sys.excepthook = report_error
    with TemporaryDirectory() as folder:
        for restart in (False, True):
            exercise(app, Path(folder), restart)
    assert not failures, failures
    print("PASS  5 investigations, 24 exhibits, 20 questions, tutor, resume, scores and retry")

"""Student lab regressions with network calls blocked in the desktop fixtures."""
from datetime import datetime
from hashlib import sha256
from zipfile import ZipFile

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QLabel, QPlainTextEdit
import pytest

from test_core import app, case
from clueslate.lab.cases import LABS
from clueslate.lab.progress import Attempt, load, save
from clueslate.lab.tutor import classify, teach
from clueslate.ui.pages.practice import PracticePage, Compare, write_exhibits, exhibit_text


@pytest.mark.parametrize("lab", LABS, ids=lambda lab: lab.key)
def test_exhibits(tmp_path, lab):
    assert len(lab.questions) == 4
    path = tmp_path / "practice.zip"
    write_exhibits(lab, path)
    with ZipFile(path) as z:
        assert len(z.namelist()) == len(lab.files) == len(set(z.namelist()))
        for f in lab.files:
            assert sha256(z.read(f.filename)).hexdigest() == f.digest
            assert exhibit_text(f).strip()
    with pytest.raises(FileExistsError):
        write_exhibits(lab, path)


def test_independent_facts():
    poster, relay, race, noise, finale = (lab.files for lab in LABS)
    assert poster[0].data == poster[2].data != poster[1].data
    times = [datetime.fromisoformat(f.data.decode().split("   ")[0].replace(" Z", "+00:00")) for f in relay[:3]]
    assert (times[2] - times[1]).total_seconds() == 45
    assert (times[1] - times[0]).total_seconds() == 40
    assert race[3].data.decode().splitlines()[1].endswith(race[2].digest)
    assert sum(line.count(b",") == 2 for line in race[2].data.splitlines()[1:]) == 2
    assert noise[0].digest in noise[2].data.decode() and "Entropy" in exhibit_text(noise[0])
    assert finale[2].data.decode().splitlines()[1].endswith(finale[0].digest)
    assert finale[3].data.decode().splitlines()[1].endswith(finale[1].digest)
    assert finale[0].digest != finale[1].digest


@pytest.mark.parametrize("lab", LABS, ids=lambda lab: lab.key)
def test_scoring(lab):
    a = Attempt.new(lab)
    with pytest.raises(ValueError):
        a.finish(lab)
    for i, q in enumerate(lab.questions):
        assert len(set(q.choices)) == 3 and q.correct in range(3)
        assert len(set(q.hints)) == 2 and q.reason and len(q.cite) == 1
        bad = "A" if q.cite != "A" else "B"
        a.answers[i] = [q.correct, q.cite]
        assert a.points(lab)[i] == 25
        a.answers[i] = [q.correct, bad]
        assert a.points(lab)[i] == 15
        a.answers[i] = [(q.correct+1) % 3, q.cite]
        assert a.points(lab)[i] == 10
        a.answers[i] = [(q.correct+1) % 3, bad]
        assert a.points(lab)[i] == 0
        a.answers[i] = [q.correct, q.cite]
        a.hints[i] = 2
    a.finish(lab)
    assert a.best == 100
    with pytest.raises(ValueError):
        a.finish(lab)
    retry = a.retry(lab)
    retry.answers = [[0, "A"] for q in lab.questions]
    retry.finish(lab)
    assert retry.best == 100 and retry.tries == 2


@pytest.mark.parametrize("question,topic", [
    ("What is a hash?", "hash"), ("Convert time zones", "time"),
    ("Who sent it?", "identity"), ("allowed fields", "policy"), ("receipt", "transfer"),
    ("high entropy", "entropy"), ("Which record do I cite?", "source"),
    ("conflict", "conflict"), ("How is this scored?", "score"), ("I am stuck", "hint"),
    ("", None), ("zzzz", None),
])
def test_local_tutor(question, topic):
    assert classify(question) == topic


def test_spoiler_and_hint_limit():
    for lab in LABS:
        for q in lab.questions:
            message, used = teach("Tell me the answer", q.hints, 0)
            assert "debrief" in message and used == 0
            for expected in (1, 2, 2):
                msg, used = teach("hint", q.hints, used)
                assert expected == used and q.hints[used-1] in msg


def test_compare_copy(case):
    lab = LABS[0]
    dlg = Compare(lab, 0, None)
    dlg.selectors[1].setCurrentIndex(2)
    assert dlg.status.text().startswith("Same bytes")
    dlg.modify.click()
    assert dlg.status.text().startswith("Different bytes")
    assert dlg.values[1].text() == sha256(lab.files[0].data + b" ").hexdigest()
    dlg.modify.click()
    assert dlg.values[0].text() == dlg.values[1].text() == lab.files[2].digest
    dlg.close()


def test_resume_isolation(case):
    lab = LABS[0]
    a = Attempt.new(lab)
    a.notes = "Possible shared account"
    a.hints[1] = 1
    a.current = 1
    a.answers[1] = [1, ""]
    save(case.db, lab, a)
    assert load(case.db, lab) == a
    assert load(case.db, LABS[1]) == Attempt.new(LABS[1])
    assert len(case.db.list_evidence()) == 1 and len(case.db.list_cases()) == 2
    assert not case.db.list_chat_messages(1)


def test_debrief_source_and_retry(case, app):
    page = PracticePage(case)
    page.refresh()
    page.cards[0].click()
    page.note.setPlainText("Check the time")
    for i, q in enumerate(page.lab.questions):
        page.options[q.correct].click()
        assert not page.next.isEnabled()
        page.citation.setCurrentIndex(1 if i == 0 else ord(q.cite)-64)
        page.next.click()
    assert page.attempt.best == 90
    shown = []

    def read_source():
        dialog = app.activeModalWidget()
        shown.append(dialog.findChild(QPlainTextEdit).toPlainText())
        dialog.accept()

    QTimer.singleShot(0, read_source)
    page.sources[0].click()
    assert shown == [LABS[0].files[1].data.decode()]
    page.retry.click()
    assert page.note.toPlainText() == "Check the time"
    assert not page.next.isEnabled() and page.attempt.best == 90
    page.close()


@pytest.mark.parametrize("index", range(len(LABS)), ids=[lab.key for lab in LABS])
def test_alternative_evidence_after_submission(case, app, index):
    lab = LABS[index]
    page = PracticePage(case)
    page.refresh()
    page.cards[index].click()
    for i, q in enumerate(lab.questions):
        alt = q.alternative
        assert alt.choice in range(len(q.choices)) and alt.choice != q.correct
        assert len(alt.cite) == 1 and 0 <= ord(alt.cite) - 65 < len(lab.files)
        assert alt.explanation and alt.explanation != q.reason
        assert alt.explanation not in [w.text() for w in page.findChildren(QLabel)]
        page.options[alt.choice if i % 2 else q.correct].click()
        page.citation.setCurrentIndex(ord(q.cite) - 64)
        page.next.click()
    assert page.attempt.best == 70
    labels = [w.text() for w in page.findChildren(QLabel)]
    assert len(page.alternative_sources) == len(lab.questions)
    seen = []

    def inspect_source():
        dialog = app.activeModalWidget()
        seen.append((dialog.windowTitle(), dialog.findChild(QPlainTextEdit).toPlainText()))
        dialog.accept()

    for q, view in zip(lab.questions, page.alternative_sources):
        alt = q.alternative
        assert q.reason in labels and alt.explanation in labels
        assert f"Alternative to test   {q.choices[alt.choice]}" in labels
        source = lab.files[ord(alt.cite) - 65]
        QTimer.singleShot(0, inspect_source)
        view.click()
        assert seen[-1] == (source.filename, exhibit_text(source))
    page.close()

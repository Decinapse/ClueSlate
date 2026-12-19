import json
import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QComboBox, QPlainTextEdit, QPushButton, QCheckBox, QListWidget
from test_core import app, case
from clueslate.lab.cases import LABS
from clueslate.lab.progress import Attempt, save, load, ensure
from clueslate.lab.training import report, challenge, ruling, events
from clueslate.ui.pages.practice import PracticePage
from clueslate.ui.pages.classroom import Classroom, parse, template


def test_timeline():
    rows = events(LABS[1])
    assert len(rows) == 7 and rows[-1][0] is None
    assert (rows[2][0]-rows[1][0]).total_seconds() == 45
    assert [r[1] for r in rows[:3]] == ["A","B","C"]
    assert all(stamp is None for stamp,_,_ in events(LABS[0]))
    assert (events(LABS[-1])[2][0]-events(LABS[-1])[1][0]).total_seconds() == 40


@pytest.mark.parametrize("lab",LABS)
def test_defend(lab,case):
    a = Attempt.new(lab)
    with pytest.raises(ValueError):
        report(lab,a)
    for i,q in enumerate(lab.questions):
        a.answers[i] = [q.alternative.choice,q.alternative.cite]
        a.confidence[i] = "High"
        assert q.choices[q.correct] in challenge(q,a.answers[i])
        assert q.choices[q.alternative.choice] in challenge(q,[q.correct,q.cite])
        a.defenses[str(i)] = [q.correct,q.cite,"explanation"]
        assert "Revised  /  supported claim  /  direct citation" in ruling(q,a.answers[i],a.defenses[str(i)])
    a.finish(lab)
    a.hypotheses["A"] = "private"
    a.bookmarks.append("A")
    save(case.db,lab,a)
    assert load(case.db,lab) == a
    assert "High confidence with lost points on 1, 2, 3, 4" in report(lab,a)
    assert "private" not in report(lab,a)
    retry = a.retry(lab)
    assert retry.bookmarks == ["A"] and retry.hypotheses == a.hypotheses and not retry.defenses


def test_legacy_state(case):
    lab = LABS[0]
    a = Attempt.new(lab)
    a.notes = "keep"
    ensure(case.db)
    data = vars(a).copy()
    for k in ("confidence","bookmarks","defenses","hypotheses","guided","testimony_drafts"):
        del data[k]
    case.db.execute("INSERT INTO practice_v1(state,lab,updated) VALUES(?,?,0)",(json.dumps(data),lab.key))
    assert load(case.db,lab) == a


def test_builder():
    lab = parse(template())
    assert lab.questions == LABS[0].questions and lab.key != LABS[0].key
    for f in ("../payload.txt","con.txt","a.exe","session.log"):
        obj = json.loads(template())
        obj["files"][0]["filename"] = f
        with pytest.raises(ValueError):
            parse(json.dumps(obj))
    for q in ({"correct":False},{"cite":"F"},{"choices":[]},{"alternative":None}):
        obj = json.loads(template())
        obj["questions"][0].update(q)
        with pytest.raises(ValueError):
            parse(json.dumps(obj))
    for item in LABS:
        assert parse(json.dumps({"builtin":item.key})) == item


def click(dlg,text):
    next(b for b in dlg.findChildren(QPushButton) if b.text()==text).click()


def test_training_flow(app,case):
    page = PracticePage(case)
    page.refresh()
    page.track.click()
    assert not page.cards[1].isEnabled()
    page.cards[0].click()
    page.guide_toggle.click()
    assert not page.guide.text()

    def note():
        dlg = app.activeModalWidget()
        try:
            dlg.findChild(QCheckBox).click()
            dlg.findChild(QPlainTextEdit).setPlainText("Hypothesis")
        finally:
            dlg.accept()
    QTimer.singleShot(0,note)
    page.notebook()
    assert page.attempt.hypotheses["A"] == "Hypothesis"
    for q in page.lab.questions:
        page.confidence.setCurrentIndex(3)
        page.choose(q.alternative.choice)
        page.citation.setCurrentIndex(ord(q.cite)-64)
        page.next.click()
    assert page.attempt.confidence == ["High"]*4
    def defend():
        dlg = app.activeModalWidget()
        try:
            pick,claim,source = dlg.findChildren(QComboBox)
            pick.setCurrentIndex(3)
            claim.setCurrentIndex(1)
            source.setCurrentIndex(3)
            dlg.findChild(QPlainTextEdit).setPlainText("No individual sign-in")
            click(dlg,"Submit testimony")
        finally:
            dlg.accept()
    QTimer.singleShot(0,defend)
    page.court()
    assert load(case.db,LABS[0]).defenses["3"] == [1,"D","No individual sign-in"]
    assert page.attempt.best == 40
    page.home()
    assert page.cards[1].isEnabled()
    dlg = Classroom(page)
    dlg.build(True)
    page.assignment = dlg.assignment
    page.open_lab(5)
    assert page.lab.key.startswith("class-")
    page.close()



def test_classroom_result_roundtrip(app,case,monkeypatch,tmp_path):
    from PySide6.QtWidgets import QFileDialog, QInputDialog
    from clueslate.ui.pages.classroom import export_result
    page = PracticePage(case)
    page.refresh()
    page.open_lab(0)
    page.note.setPlainText("PRIVATE")
    for q in page.lab.questions:
        page.choose(q.correct)
        page.citation.setCurrentIndex(ord(q.cite)-64)
        page.next.click()
    path = str(tmp_path/"result.json")
    monkeypatch.setattr(QInputDialog,"getText",lambda *a: ("Student 7",True))
    monkeypatch.setattr(QFileDialog,"getSaveFileName",lambda *a: (path,""))
    export_result(page)
    data = (tmp_path/"result.json").read_text(encoding="utf8")
    assert "PRIVATE" not in data and json.loads(data)["score"] == 100
    monkeypatch.setattr(QFileDialog,"getOpenFileNames",lambda *a: ([path,path+".missing"],""))
    dlg = Classroom(page)
    seen = []
    def inspect():
        view = app.activeModalWidget()
        try:
            seen.append(view.findChild(QListWidget).item(0).text())
        finally:
            view.accept()
    QTimer.singleShot(0,inspect)
    dlg.dashboard()
    assert seen == ["Student 7   /   The wrong door   /   100/100"]
    page.close()


def test_courtroom_draft_resume_and_privacy(app, case):
    page = PracticePage(case)
    page.refresh()
    page.open_lab(0)
    for q in page.lab.questions:
        page.choose(q.correct)
        page.citation.setCurrentIndex(ord(q.cite)-64)
        page.next.click()

    observed = []

    def write():
        dlg = app.activeModalWidget()
        try:
            pick, claim, source = dlg.findChildren(QComboBox)
            text = dlg.findChild(QPlainTextEdit)
            text.setPlainText("Submitted version")
            click(dlg, "Submit testimony")
            claim.setCurrentIndex(2)
            source.setCurrentIndex(3)
            text.setPlainText("Private revision")
            pick.setCurrentIndex(1)
            observed.append(text.toPlainText())
            pick.setCurrentIndex(0)
            observed.append(text.toPlainText())
        finally:
            dlg.accept()

    QTimer.singleShot(0, write)
    page.court()
    page.home()
    page.open_lab(0)
    a = page.attempt
    assert observed == ["", "Private revision"]
    assert a.testimony_drafts == {"0": [2, "D", "Private revision"]}
    assert "Submitted version" in report(page.lab,a)
    assert "Private revision" not in report(page.lab,a)

    def submit():
        dlg = app.activeModalWidget()
        try:
            click(dlg, "Submit testimony")
        finally:
            dlg.accept()

    QTimer.singleShot(0, submit)
    page.court()
    assert not a.testimony_drafts
    assert a.defenses["0"] == [2,"D","Private revision"]
    assert a.best == 100
    page.close()

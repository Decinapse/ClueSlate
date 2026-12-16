import os
import socket
import pytest
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtWidgets import QApplication
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.core import CoreClient, HELP, NAME, route
from clueslate.ai.client import LLMClient
from clueslate.config import AppConfig
from clueslate.core.database import Database
from clueslate.ui.app_context import AppContext
from clueslate.ui.pages.chat import ChatPage
from clueslate.ui.pages.settings import SettingsPage
from clueslate.ui.workers import BriefWorker, ReportWorker, ModelsWorker

@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])

@pytest.fixture
def case(tmp_path,monkeypatch,app):
    calls=[]
    def reject(*args,**kwargs):
        calls.append(1)
        raise AssertionError("unexpected server access")
    monkeypatch.setattr(socket.socket,"connect",reject)
    monkeypatch.setattr(socket,"getaddrinfo",reject)
    cfg=AppConfig.load(tmp_path/"db")
    db=Database(cfg.db_path)
    ctx=AppContext(db,EvidenceStore(db,cfg.evidence_dir),cfg)
    ctx.set_case(db.create_case("A"))
    folder=tmp_path/"download"
    folder.mkdir()
    (folder/"payload.txt").write_text("sample")
    ev=ctx.store.import_path(1,folder,examiner="Examiner A")
    db.insert_finding(1,"check","Firefox record [F998]","review timestamp",severity="high",evidence_id=ev.evidence_id)
    db.insert_finding(1,"check","Minor notice",severity="low")
    db.insert_timeline_event(1,"check","2026-01-01T00:00:00Z","First entry",evidence_id=1)
    db.insert_timeline_event(1,"check","2026-01-02T00:00:00Z","Last entry",finding_id=1)
    db.create_case("B")
    db.insert_finding(2,"check","SECRET OTHER CASE")
    db.start_run(1,["check"])
    yield ctx
    db.close()
    assert not calls

@pytest.mark.parametrize("q,expected",[
    ("Case summary","2 findings"),("Top findings","[F1]"),("Next steps","Validate"),
    ("Show hashes for E1","payload.txt"),("Chain of custody","Examiner A"),
    ("Analysis runs","Run 1"),("Evidence inventory","download"),("Explain F1","Firefox"),
    ("F3","unavailable"),("E999","unavailable"),("search: fireFOX","[F1]"),
    ("search: secret","No matching"),("Search: abc' OR 1=1","No matching"),
    ("Who is guilty?",HELP),("Write a poem",HELP),("Can you help me cook pasta?",HELP)])
def test_case_answers(case,q,expected):
    answer=case.llm().answer(1,q)
    assert expected in answer
    assert "[F998]" not in answer and "SECRET OTHER CASE" not in answer

def test_timeline(case):
    for q,first,last in [("what happened first","First","Last"),("recent timeline","Last","First")]:
        text=case.llm().answer(1,q)
        assert text.index(first+" entry")<text.index(last+" entry")

def test_filter_and_isolation(case):
    engine=case.llm()
    assert isinstance(engine,CoreClient)
    assert "Minor notice" not in engine.answer(1,"high severity findings")
    assert "Firefox" not in engine.answer(1,"",selected=(2,))
    assert "unavailable" in engine.answer(1,"",selected=(3,))
    assert "unavailable" in engine.answer(2,"F1")

def test_real_core_ui(case,app):
    page=ChatPage(case)
    case.db.insert_finding(1,"check","new item")
    page._quick("F4")
    assert page._worker.wait(3000)
    for _ in range(6):
        app.processEvents()
    replies=case.db.list_chat_messages(1)
    assert len(replies)==2 and replies[-1]["model"]==NAME
    assert "new item" in replies[-1]["content"]
    assert "tm:findings/4" in page._active_bubble.body.text()
    assert page.btn_send.isEnabled()

def test_brief_report(case,app):
    worker=BriefWorker(case.db,case.llm(),1)
    worker.start()
    assert worker.wait(4000)
    assert "Firefox" in case.db.latest_ai_summary(1)["text"]
    worker=ReportWorker(case.db,case.llm(),case.config,1)
    worker.start()
    assert worker.wait(4000)
    html=next(case.config.exports_dir.rglob("*.html")).read_text(encoding="utf8")
    assert 'href="#fn-1"' in html and "SECRET OTHER CASE" not in html

def test_config_engine_switch(case):
    page=SettingsPage(case)
    assert page.engine.currentIndex()==0
    page.engine.setCurrentIndex(1)
    page.save()
    assert isinstance(case.llm(),LLMClient)
    assert not AppConfig.load(case.config.data_dir).llm.builtin
    page.engine.setCurrentIndex(0)
    page.save()
    assert isinstance(case.llm(),CoreClient)
    assert AppConfig.load(case.config.data_dir).llm.builtin

def test_model_listing(case):
    class Fake:
        def list_models(self):
            return ["other","local"]
    worker=ModelsWorker(Fake())
    page=SettingsPage(case)
    worker.finished_ok.connect(page._models_loaded)
    worker.run()
    assert page.e_model.currentText()=="local"

def test_matching_files(case):
    db=case.db
    digest=db.query_one("select sha256 from evidence_files where evidence_id=1")[0]
    for cid in [2,1]:
        eid=db.insert_evidence(cid,"file","item","src","dst")
        db.insert_evidence_file(eid,"other-case" if cid==2 else "copy",sha256=digest)
    text=case.llm().answer(1,"Find duplicate files")
    assert "2 matches" in text and "other-case" not in text and digest in text
    assert "No matching" in case.llm().answer(1,"Duplicates E1")
    assert "unavailable" in case.llm().answer(1,"Duplicates E2")

def test_priority_queue(case):
    case.db.insert_evidence(1,"file","incomplete item","a","b",status="failed")
    case.db.insert_finding(2,"sample","private",severity="critical")
    text=case.llm().answer(1,"Triage")
    assert "incomplete item" in text and "Firefox" in text
    assert "private" not in text and "Minor notice" not in text
    assert "incomplete item" not in case.llm().answer(1,"Triage E1")

def test_hourly(case):
    case.db.insert_timeline_event(1,"sample","2026-01-01T02:15:00+02:00","second")
    case.db.insert_timeline_event(2,"sample","2026-01-01T00:01:00Z","foreign")
    text=case.llm().answer(1,"Reconstruct events")
    assert "2 events" in text and "foreign" not in text
    assert text.index("First entry")<text.index("Last entry")
    assert "Last entry" not in case.llm().answer(1,"Reconstruct events E1")

def test_cache(case):
    from clueslate.core.resources import cache_mib
    assert [cache_mib(x) for x in (0,4,8,16,64)]==[2,2,2,8,16]
    assert case.db.query_one("pragma cache_size")[0]==-case.db.cache_mb*1024

def test_send_keys(case,app):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    page=ChatPage(case)
    page.input.setPlainText("Triage")
    QTest.keyClick(page.input,Qt.Key_Return,Qt.ControlModifier)
    assert page._worker.wait(4000)
    for _ in range(8):
        app.processEvents()
    assert "Firefox" in case.db.list_chat_messages(1)[-1]["content"]

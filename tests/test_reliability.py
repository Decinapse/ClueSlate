import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import httpx
import pytest
from PySide6.QtWidgets import QApplication
from analysis.pipeline import AnalysisPipeline
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.client import LLMClient, LLMReply
from clueslate.ai.context import build_messages
from clueslate.config import AppConfig
from clueslate.core.database import Database
from clueslate.ui.app_context import AppContext
from clueslate.ui.pages.chat import ChatPage
from clueslate.ui.pages.evidence import EvidencePage
from clueslate.ui.pages.settings import SettingsPage

@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])

@pytest.fixture
def ctx(tmp_path,app):
    cfg=AppConfig(data_dir=tmp_path/"data")
    db=Database(cfg.db_path)
    context=AppContext(db,EvidenceStore(db,cfg.evidence_dir),cfg)
    context.set_case(db.create_case("original"))
    yield context
    context.db.close()

def test_no_recursive_store(ctx,tmp_path):
    with pytest.raises(ValueError):
        ctx.store.import_path(ctx.case_id,tmp_path)
    assert not ctx.db.list_evidence()

def test_folder_errors_and_empty_dirs(ctx,tmp_path,monkeypatch):
    source=tmp_path/"files.zip"
    (source/"empty").mkdir(parents=True)
    (source/"file").write_text("sample")
    def fail(*a):
        raise OSError("copy failed")
    monkeypatch.setattr(ctx.store,"_copy_file",fail)
    result=ctx.store.import_path(ctx.case_id,source)
    assert result.kind=="folder" and result.verdict=="copy_mismatch"
    assert (Path(result.stored_path)/"empty").is_dir()
    assert ctx.db.get_evidence(result.evidence_id)["status"]=="copy_mismatch"
    assert "IMPORT_ERROR" in [x["action"] for x in ctx.db.list_custody(result.evidence_id)]
    with pytest.raises(ValueError):
        AnalysisPipeline(ctx.db,ctx.store,ctx.config).run(ctx.case_id)
    with pytest.raises(OSError):
        ctx.store.import_path(ctx.case_id,source/"file")
    assert "import_failed" in {r["status"] for r in ctx.db.list_evidence()}

def test_filtered_action(ctx,tmp_path):
    page=EvidencePage(ctx)
    for name in ("first","second"):
        src=tmp_path/name
        src.write_text(name)
        page._on_imported(ctx.store.import_path(ctx.case_id,src))
    target=page._rows[-1]
    page.search.setText(target["label"])
    page.table.selectRow(0)
    assert [r["id"] for r in page._selected_rows()]==[target["id"]]
    page._detail()
    assert page.custody_table.columnCount()==5
    assert page.custody_table.item(2,1).text()=="HASH_VERIFIED"
    assert page.custody_table.item(2,4).text()
    page.search.setText("nonexistent")
    assert not page.custody_table.rowCount()
    actions=[]
    page.analyze_requested=lambda *args: actions.append(args)
    page._analyze_selected()
    assert not actions

def test_lite_prompt(ctx):
    db=ctx.db
    other=db.create_case("private")
    db.insert_finding(other,"test","unrelated secret")
    for i in range(40):
        db.insert_finding(ctx.case_id,"demo","noise","x"*300,severity="high")
    fid=db.insert_finding(ctx.case_id,"demo","oranges")
    msgs=build_messages(db,ctx.case_id,[dict(role="user",content="a"*800)]*5,
                        "find oranges",lite=True)
    assert len(msgs)==4 and len(msgs[0]["content"])<=4800
    assert f"[F{fid}]" in msgs[0]["content"] and "unrelated secret" not in msgs[0]["content"]
    assert len(msgs[1]["content"])<=450

def test_lite_roundtrip(ctx):
    form=SettingsPage(ctx)
    form.e_lite.setChecked(True)
    form.save()
    assert AppConfig.load(ctx.config.data_dir).llm.lite_mode
    def reply(request):
        assert json.loads(request.content)["max_tokens"]==512
        return httpx.Response(200,json={"choices":[{"message":{"content":"ok"}}]})
    with httpx.Client(base_url="http://localhost/v1",transport=httpx.MockTransport(reply)) as client:
        assert LLMClient(ctx.config.llm,client).chat([]).text=="ok"

def test_threaded_writes(ctx):
    with ThreadPoolExecutor(4) as pool:
        ids=list(pool.map(lambda i:ctx.db.create_case(str(i)),range(80)))
    assert len(set(ids))==80

@pytest.mark.parametrize("cancel",[False,True])
def test_stream_case_switch(ctx,app,cancel):
    first=ctx.case_id
    second=ctx.db.create_case("other")
    go=threading.Event()
    class Fake:
        def chat(self,messages,on_token):
            go.wait(2)
            on_token("original only")
            return LLMReply(text="original only")
    ctx._llm=Fake()
    page=ChatPage(ctx)
    page.input.setPlainText("question")
    page.send()
    ctx.pending_selected_findings=[1]
    if cancel:
        page._stop()
    ctx.set_case(second)
    go.set()
    assert page._worker.wait(4000)
    for i in range(5):
        app.processEvents()
    assert page._worker is None
    assert not ctx.pending_selected_findings
    assert not ctx.db.list_chat_messages(second)
    assert len(ctx.db.list_chat_messages(first))==(0 if cancel else 2)
    assert page.vbox.count()==1

def test_reanalysis_preserves_unselected_timeline(ctx,tmp_path):
    items=[]
    for name in ["a.txt","b.txt"]:
        src=tmp_path/name
        src.write_text("sample")
        items.append(ctx.store.import_path(ctx.case_id,src).evidence_id)
    pipe=AnalysisPipeline(ctx.db,ctx.store,ctx.config)
    pipe.run(ctx.case_id,analyzer_names=["file_meta"])
    def untouched():
        return [dict(r) for r in ctx.db.query("SELECT * FROM timeline_events WHERE evidence_id=? AND source='file'",(items[1],))]
    before=untouched()
    pipe.run(ctx.case_id,evidence_ids=items[:1],analyzer_names=["file_meta"])
    assert before and untouched()==before
    with pytest.raises(ValueError):
        pipe.run(ctx.case_id,evidence_ids=[])
    with pytest.raises(ValueError):
        pipe.run(ctx.case_id,analyzer_names=[])

def test_timeline_filters(ctx):
    from clueslate.ui.pages.timeline import TimelinePage
    page=TimelinePage(ctx)
    ctx.db.insert_timeline_event(ctx.case_id,"test","2026-01-01T00:00:00Z","test")
    page.refresh()
    page._chips[0].setChecked(False)
    page.refresh()
    assert page.chips_row.count()==1 and page.canvas.count()==0
    page._chips[0].setChecked(True)
    assert page.canvas.count()==1

def test_exports_preserve_old_report(ctx):
    from clueslate.reporting.report import generate_report
    old=generate_report(ctx.db,ctx.config,ctx.case_id,ai_narrative="first")
    snapshot=old.path.read_bytes()
    new=generate_report(ctx.db,ctx.config,ctx.case_id,ai_narrative="second")
    assert new.path!=old.path and old.path.read_bytes()==snapshot

def test_startup_folder(tmp_path):
    root=tmp_path/"data"
    cfg=AppConfig(data_dir=tmp_path/"other")
    cfg.save()
    cfg.remember_folder(root)
    assert AppConfig.startup(root).data_dir==cfg.data_dir
    AppConfig(data_dir=root).remember_folder(root)
    assert AppConfig.startup(root).data_dir==root

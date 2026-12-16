"""Offline installation check using only temporary synthetic records."""
import sys, tempfile, os
from contextlib import ExitStack
from struct import pack
from pathlib import Path
if sys.platform != "win32":
    os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication
from clueslate.config import AppConfig
from clueslate.ui.main_window import MainWindow
from clueslate.ui.app_context import AppContext
from clueslate.core.database import Database
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.core import NAME
from analysis.pipeline import AnalysisPipeline
from clueslate.ui.workers import AnalysisWorker, ReportWorker

app=QApplication([])
from clueslate.ui.theme import apply_theme
apply_theme(app)
errors=[]
def capture(kind,value,tb):
    errors.append(str(value))
    sys.__excepthook__(kind,value,tb)
sys.excepthook=capture

def wait(worker):
    assert worker.wait(15000), "Worker timed out"
    for _ in range(8):
        app.processEvents()
    assert not errors, errors

with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
    cfg=AppConfig(data_dir=Path(tmp)/"db")
    db=Database(cfg.db_path)
    # On Windows an open SQLite file prevents TemporaryDirectory cleanup.
    # Close the UI and database even when a later check raises.
    cleanup.callback(db.close)
    store=EvidenceStore(db,cfg.evidence_dir)
    ctx=AppContext(db,store,cfg)
    cid=db.create_case("Installation check")
    ctx.set_case(cid)
    source=Path(tmp)/"example.txt"
    source.write_text("ClueSlate synthetic sample\n2026-01-01T01:00:30Z Job 38 Automated hold: check")
    imported=store.import_path(cid,source)
    assert imported.verdict=="verified"
    stats=AnalysisPipeline(db,store,cfg).run(cid,analyzer_names=["file_meta"])
    assert not stats["errors"]
    db.insert_finding(cid,"check","Synthetic record",evidence_id=imported.evidence_id)
    log=Path(tmp)/"intake.csv"
    log.write_text("job,status,filename,received_local\n38,accepted,example.csv,2026-01-01T01:00:00Z")
    log_item=store.import_path(cid,log)
    assert log_item.verdict=="verified"
    print("PASS  sample acquisition, hashes and analysis")
    win=MainWindow(ctx)
    cleanup.callback(win.close)
    win.show()
    for key in win._pages_by_key:
        win._show(key)
        app.processEvents()
    print("PASS  eight desktop pages")
    win._show("chat")
    chat=win._pages_by_key["chat"]
    shortcuts = chat.shortcuts.layout()
    assert shortcuts.count() == 15
    for i in range(shortcuts.count()):
        button = shortcuts.itemAt(i).widget()
        previous = db.list_chat_messages(cid, limit=1)
        button.click()
        assert chat._worker is not None, f"{button.text()} did not start"
        wait(chat._worker)
        latest = db.list_chat_messages(cid, limit=1)
        assert latest and latest != previous, f"{button.text()} produced no new reply"
        msg = latest[0]
        assert msg["role"] == "assistant" and msg["model"] == NAME and msg["content"].startswith("##"), (
            button.text(), msg["model"], msg["content"][:200]
        )
        if button.text() == "Elapsed time":
            assert "30 seconds" in msg["content"]
    print("PASS  fifteen offline shortcuts including UTC interval")
    chat._quick("Transfer review")
    wait(chat._worker)
    assert "strength of transfer evidence" in db.list_chat_messages(cid)[-1]["content"]
    print("PASS  local transfer assessment")
    chat._quick("docs: synthetic sample")
    wait(chat._worker)
    assert "ClueSlate synthetic sample" in db.list_chat_messages(cid)[-1]["content"]
    assert "tm:document/" in chat._active_bubble.body.text()
    print("PASS  offline document reading and source link")
    win._show("dashboard")
    win._generate_brief()
    wait(win._brief_worker)
    assert db.latest_ai_summary(cid)["model"]==NAME
    worker=ReportWorker(db,ctx.llm(),cfg,cid)
    worker.start()
    wait(worker)
    assert 'href="#fn-' in next(cfg.exports_dir.rglob("*.html")).read_text(encoding="utf8")
    print("PASS  case brief and linked HTML report")
    # The student runtime uses the built-in reader. Even an empty capture
    # used to leave this worker running and prevent a normal window close.
    capture = Path(tmp) / "empty.pcapng"
    capture.write_bytes(
        pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
        + pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    )
    item = store.import_path(cid, capture)
    assert item.verdict == "verified"
    analysis = AnalysisWorker(db, store, cfg, cid, evidence_ids=[item.evidence_id], parent=win)
    results = []
    analysis.finished_run.connect(results.append)
    analysis.failed.connect(errors.append)
    analysis.start()
    wait(analysis)
    assert results and results[0]["errors"] == 0
    findings = db.list_findings(cid, analyzers={"network_scan"})
    assert len(findings) == 1 and findings[0]["category"] == "inventory"
    assert not win.busy()
    closed = win.close()
    assert closed
    print("PASS  empty PCAPNG analysis finished and the desktop closed normally")
    app.processEvents()
    assert not errors,errors
print("Core device check passed.")

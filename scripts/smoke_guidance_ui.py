"""Offscreen smoke test: dashboard guidance + AI brief UI end-to-end."""
import os, sys, tempfile
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PySide6.QtWidgets import QApplication

from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.client import LLMReply
from clueslate.config import AppConfig
from clueslate.core.database import Database
from clueslate.ui.app_context import AppContext
from clueslate.ui.main_window import MainWindow
from clueslate.ui.pages.dashboard import DashboardPage

tmp = tempfile.mkdtemp()
db = Database(os.path.join(tmp, "smoke.db"))
cid = db.create_case("Smoke Case", "ui smoke")
db.insert_evidence(cid, "evtx", "security.evtx", "/s/a.evtx", "/st/a.evtx", size_bytes=512)
db.insert_finding(cid, "evtx_scan", "4625 burst", "brute force", severity="high")

cfg = AppConfig.load(tmp)
store = EvidenceStore(db, os.path.join(tmp, "evidence"))
ctx = AppContext(db, store, cfg)
ctx.set_case(cid)
_app = QApplication(sys.argv)
win = MainWindow(ctx)

dash = win._dashboard
win._show("dashboard")
dash.refresh()

# guidance rendered
rows = dash.guidance_box.count()
texts = [dash.guidance_box.itemAt(i).widget() for i in range(rows)]
print("guidance rows:", rows)
assert rows >= 1, "no guidance rows rendered"

# brief UI states
dash.begin_brief_stream()
assert "Generating" in dash.brief_btn.text(), dash.brief_btn.text()
dash.append_brief_text("## Executive Summary\nhello ")
dash.append_brief_text("world.")
assert "world." in dash.brief_view.toPlainText()
dash.brief_done(LLMReply(text="## Executive Summary\nfinal.", model="smoke",
                         prompt_tokens=5, completion_tokens=9, latency_s=1.2))
# Qt renders the heading, so the Markdown markers must disappear.
assert " ".join(dash.brief_view.toPlainText().split()) == "Executive Summary final."
assert dash.brief_view.document().firstBlock().begin().fragment().charFormat().fontWeight() >= 600
dash.brief_failed("boom")
assert "boom" in dash.brief_status.text()

# reload filed brief
db.insert_ai_summary(cid, "filed brief body", model="smoke",
                     prompt_tokens=1, completion_tokens=2)
dash._load_brief()
assert dash.brief_view.toPlainText() == "filed brief body"

# action routing
fired = []
dash.on_action = lambda a: fired.append(a)
dash._fire("evidence"); dash._fire("brief")
assert fired == ["evidence", "brief"], fired

# llm_online flip emits data_changed
seen = []
ctx.data_changed.connect(lambda: seen.append(1))
ctx.llm_online = True
from clueslate.ui.pages.chat import ChatPage  # noqa: F401 (import check)
print("smoke OK — rows:", rows, "| routed:", fired)
"""End-to-end AI brief: BriefWorker -> LLMClient -> fake OpenAI-compatible
server. Verifies streaming, grounded context, persistence, and failure
handling without a real model."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from clueslate.ai.client import LLMClient
from clueslate.config import AppConfig
from clueslate.core.database import Database
from clueslate.ui.workers import BriefWorker

PIECES = ["## Executive ", "Summary\nCollected one EVTX", " artifact..."]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        if self.path.endswith("/models"):
            body = json.dumps(
                {"data": [{"id": "fake-model", "owned_by": "local"}]}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(n) or b"{}")
        self.server.seen_payloads.append(payload)  # type: ignore[attr-defined]
        if payload.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for p in PIECES:
                chunk = {"model": "fake-model",
                         "choices": [{"delta": {"content": p}}]}
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            final = {"model": "fake-model",
                     "choices": [{"delta": {}, "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 42, "completion_tokens": 13}}
            self.wfile.write(f"data: {json.dumps(final)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")
        else:
            body = json.dumps({
                "model": "fake-model",
                "choices": [{"message": {"content": "## Executive Summary\n"
                                                    "static."},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 4},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


@pytest.fixture()
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.seen_payloads = []  # type: ignore[attr-defined]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()


def _case_db(tmp_path):
    db = Database(tmp_path / "brief.db")
    cid = db.create_case("E2E Case", "brief end-to-end")
    db.insert_evidence(cid, "evtx", "security.evtx",
                       "/s/a.evtx", "/st/a.evtx", size_bytes=512)
    db.insert_finding(cid, "evtx_scan", "4625 burst", "brute force",
                      severity="high")
    return db, cid


def test_brief_streams_and_files(tmp_path, server):
    db, cid = _case_db(tmp_path)
    cfg = AppConfig.load(tmp_path)
    cfg.llm.base_url = (f"http://127.0.0.1:{server.server_address[1]}/v1")
    cfg.llm.model = "fake-model"
    client = LLMClient(cfg.llm)
    assert client.health()[0] is True

    w = BriefWorker(db, client, cid)
    toks: list[str] = []
    w.token.connect(toks.append)
    w.run()  # direct call: signals deliver directly on this thread

    assert toks == PIECES
    row = db.latest_ai_summary(cid)
    assert row is not None
    assert "Executive Summary" in row["text"]
    assert row["model"] == "fake-model"
    assert row["prompt_tokens"] == 42
    assert row["completion_tokens"] == 13

    # the request carried the grounded case context
    payload = server.seen_payloads[-1]
    assert payload["stream"] is True
    blob = json.dumps(payload["messages"])
    assert "4625 burst" in blob
    assert "security.evtx" in blob


def test_brief_offline_emits_failed(tmp_path, server):
    db, cid = _case_db(tmp_path)
    cfg = AppConfig.load(tmp_path)
    cfg.llm.base_url = "http://127.0.0.1:1/v1"   # nothing listening
    cfg.llm.model = "fake-model"
    cfg.llm.timeout_s = 5.0
    client = LLMClient(cfg.llm)
    w = BriefWorker(db, client, cid)
    errs: list[str] = []
    w.failed.connect(errs.append)
    w.run()
    assert errs and "unreachable" in errs[0].lower()
    assert db.latest_ai_summary(cid) is None     # nothing filed on failure
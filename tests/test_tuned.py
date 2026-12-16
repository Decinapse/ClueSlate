"""Tests for the tuned routing path without model downloads."""
from test_core import case,app
from test_incident import seed
from clueslate.ai import local_model,tuned
from clueslate.ui.pages.chat import ChatPage
import pytest
import zipfile

@pytest.fixture
def simulated(monkeypatch,tmp_path):
    marker=tmp_path/"fixture"
    marker.touch()
    monkeypatch.setattr(local_model,"PATH",marker)
    calls=[]
    def route(q):
        calls.append(q)
        return "time"
    monkeypatch.setattr(tuned,"predict",route)
    return calls

def test_payload():
    with zipfile.ZipFile(tuned.WEIGHTS) as package:
        assert package.testzip() is None
        assert tuned.signature().encode("utf-32le") in package.read("signature.npy")
        assert package.getinfo("delta.npy").file_size>=1536*7*4

def test_route(case,tmp_path,simulated):
    seed(case,tmp_path)
    text="Measure the interval in this job"
    result=case.llm().answer(1,"Investigate: "+text)
    assert simulated==[text] and "61 seconds" in result and "tuned Qwen" in result
    assert "61 seconds" not in case.llm().answer(2,"Investigate: "+text)
    assert "61 seconds" not in case.llm().answer(1,"Investigate: Measure interval E1")
    assert "61 seconds" not in case.llm().answer(1,"Investigate: Measure interval job 111")

def test_no_route_for_unsafe_request(case,simulated):
    assert "cannot infer guilt" in case.llm().answer(1,"Investigate: Who is guilty?")
    assert "350" in case.llm().answer(1,"Investigate: "+"x"*400)
    assert not simulated

def test_missing_model(case,tmp_path,monkeypatch):
    monkeypatch.setattr(local_model,"PATH",tmp_path/"missing.gguf")
    seed(case,tmp_path)
    assert "Setup-Local-AI" in case.llm().answer(1,"Investigate: Which version?")
    assert "61 seconds" in case.llm().answer(1,"How many seconds?")

def test_ui(case,tmp_path,simulated,app):
    seed(case,tmp_path)
    page=ChatPage(case)
    page.input.setPlainText("How rapid was the stop?")
    page.btn_tuned.click()
    assert page._worker.wait(5000)
    for _ in range(8):
        app.processEvents()
    assert simulated==["How rapid was the stop?"]
    assert "61 seconds" in page._active_bubble.body.text()
    assert "tm:document" in page._active_bubble.body.text()
    assert page.btn_tuned.isEnabled()
    assert not page._history_for_llm()

def test_unrelated(case,simulated,monkeypatch):
    monkeypatch.setattr(tuned,"predict",lambda q:"other")
    assert "No matching incident task" in case.llm().answer(1,"Investigate: musical instruments")

def test_unchanged_shortcuts(case,simulated):
    for q in ("Case summary","Show hashes for E1","Triage","Explain F1","Reconstruct events","search: File","docs: proof","Reconstruct incident"):
        case.llm().answer(1,q)
    assert not simulated

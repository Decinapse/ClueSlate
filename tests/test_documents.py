import os
from pathlib import Path
import pytest
from clueslate.ai.documents import source
from clueslate.ui.document_view import DocumentView
from test_core import case, app
from clueslate.ui.pages.chat import ChatPage

@pytest.fixture
def files(case,tmp_path):
    folder=tmp_path/"release"
    folder.mkdir()
    (folder/"policy.md").write_text("Submission 85\nApproved fields: Region, Team and Count\nNever share contact details [F999].")
    (folder/"wide.csv").write_text("Region,Team,Count,Phone\nWest,Blue,3,123")
    (folder/"short.tsv").write_bytes("Team\tCount\tRegion\nBlue\t3\tWest".encode("utf-16"))
    return case.store.import_path(1,folder)

def test_different_fields(case,files):
    ans=case.llm().answer(1,"Which fields did the organizer authorize? Which export best fits the ticket?")
    assert "Region, Team, Count" in ans and "short.tsv" in ans and "extra or repeated: Phone" in ans
    assert "West" not in ans and "[F999]" not in ans and "bib" not in ans
    assert "Header match" in case.llm().answer(1,"Which export fits the ticket E2?")
    assert "short.tsv" not in case.llm().answer(2,"Compare exports")

def test_no_policy(case,files):
    assert "No explicit allowed" in case.llm().answer(1,"Which export E1?")
    assert "no verified" in case.llm().answer(1,"Which export E2 E999?")

def test_competing_rules(case,files,tmp_path):
    policy=tmp_path/"second.txt"
    policy.write_text("Only Region and Team may be sent.")
    case.store.import_path(1,policy)
    ans=case.llm().answer(1,"Check allowed fields")
    assert "Different field lists" in ans and "Best header match" not in ans

def test_fail_closed(case,files):
    p=Path(files.stored_path)/"policy.md"
    p.chmod(0o600)
    p.write_text("Allowed fields: Team, Count, Region, Phone")
    text=case.llm().answer(1,"Compare exports")
    assert "Partial review" in text and "No explicit allowed" in text
    assert "Header match" not in text

def test_single_and_source(case,files,app,tmp_path):
    txt=tmp_path/"note.txt"
    txt.write_text("First\nProof deadline 13:00")
    item=case.store.import_path(1,txt)
    fid=case.db.evidence_files(item.evidence_id)[0]["id"]
    txt.write_text("new source value")
    assert f"[D{fid}:2]" in case.llm().answer(1,"What is the deadline?")
    assert "Proof deadline" in case.llm().answer(1,"docs: note.txt")
    assert "Proof deadline" in DocumentView(case,fid,2).body.textCursor().selectedText()
    with pytest.raises(ValueError):
        source(case.db,2,fid)

def test_compare_shortcut(case,files,app):
    page=ChatPage(case)
    page.btn_compare.click()
    assert page._worker.wait(5000)
    for _ in range(8):
        app.processEvents()
    assert "tm:document/" in page._active_bubble.body.text()
    assert "short.tsv" in page._active_bubble.body.text()
    assert not page._history_for_llm()
    case.set_case(2)
    assert page.vbox.count()==1

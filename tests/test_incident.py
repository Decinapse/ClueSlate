from test_core import case,app
from clueslate.ai.incident import focus
import hashlib
import pytest

def seed(case,tmp_path,stamp="2026-05-03T19:01:11Z",conflict=False):
    folder=tmp_path/"inbox"
    folder.mkdir()
    data=b"team,region,budget\nred,east,84\nblue,west,22\n"
    digest=hashlib.sha256(data).hexdigest()
    (folder/"planned.csv").write_text("team,region\nblue,west")
    (folder/"report.csv").write_bytes(data)
    (folder/"converted.csv").write_bytes(data)
    (folder/"ticket.txt").write_text("Ticket 85\nAllowed fields: Team, Region\nA shared login was used.")
    (folder/"out.csv").write_text("job,action,utc,station,local_name,sha256\n85,preview,2026-05-03T18:50:00Z,A1,planned.csv,"+"e"*64+"\n85,queue,2026-05-03T19:00:00Z,A1,converted.csv,"+("f"*64 if conflict else digest))
    (folder/"in.csv").write_text("job,status,received_local,filename,sha256\n85,accepted,2026-05-03T21:00:10+02:00,converted.csv,"+digest)
    (folder/"audit.log").write_text(stamp+" Job 85 Automated hold: review")
    return case.store.import_path(1,folder)

@pytest.mark.parametrize("question,expected",[
    ("Which file was actually sent to the printer?","report.csv"),
    ("Was unauthorized information disclosed?","budget"),
    ("How many seconds elapsed between acceptance and the automated hold?","61 seconds"),
    ("Can you determine who sent the file?","station A1"),
    ("Reconstruct the entire incident and cite supporting evidence.","planned.csv"),
])
def test_new_job(case,tmp_path,question,expected):
    seed(case,tmp_path)
    answer=case.llm().answer(1,question)
    assert expected in answer and "[D" in answer and "741" not in answer
    assert expected not in case.llm().answer(2,question)

@pytest.mark.parametrize("stamp",["2026-05-03T18:00:00Z","2026-05-03T21:02:05","invalid"])
def test_clock_guards(case,tmp_path,stamp):
    seed(case,tmp_path,stamp)
    assert "No reliable" in case.llm().answer(1,"How long between acceptance and hold?")

def test_conflict(case,tmp_path):
    seed(case,tmp_path,conflict=True)
    result=case.llm().answer(1,"Incident review")
    assert "hashes conflict" in result and "share the same SHA" not in result
    assert "Job 85" not in case.llm().answer(1,"Incident job 89")

def test_unknown_binary(case):
    assert "cannot establish" in case.llm().answer(1,"Is the high-entropy file actually malicious?")
    assert "benign" not in case.llm().answer(1,"Is the high-entropy file actually malicious?")

def test_receipt_discrepancy(case,tmp_path):
    seed(case,tmp_path)
    receipt=tmp_path/"receipt.txt"
    receipt.write_text("Shop | job 85 | Received 2026-05-03 19:04:11 UTC")
    case.store.import_path(1,receipt)
    assert "times disagree" in case.llm().answer(1,"Incident job 85")

def test_multiple_jobs(case,tmp_path):
    seed(case,tmp_path)
    file=tmp_path/"second.log"
    file.write_text("2026-05-03T19:05:11Z Job 23 Automated hold: error")
    case.store.import_path(1,file)
    assert "Specify a single" in case.llm().answer(1,"Incident overview")
    assert "61 seconds" in case.llm().answer(1,"Incident job 85")

import sqlite3

from clueslate.core.database import Database


def test_creates_all_tables_with_wal(tmp_path):
    db = Database(tmp_path / "t.db")
    names = {
        r[0]
        for r in db.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    for table in (
        "cases",
        "evidence",
        "evidence_files",
        "custody_log",
        "findings",
        "timeline_events",
        "analysis_runs",
        "chat_messages",
        "reports",
    ):
        assert table in names, table
    mode = db.conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"
    db.close()


def test_case_and_evidence_lifecycle(tmp_path):
    db = Database(tmp_path / "t.db")
    case_id = db.create_case("Operation Blackout", description="test case", examiner="demo")
    assert case_id > 0
    case = db.get_case(case_id)
    assert case["name"] == "Operation Blackout"
    assert case["status"] == "open"

    ev_id = db.insert_evidence(
        case_id=case_id,
        kind="file",
        label="suspect.exe",
        source_path="C:/Users/demo/Downloads/suspect.exe",
        stored_path=str(tmp_path / "store" / "suspect.exe"),
        size_bytes=1234,
        md5="m" * 32,
        sha1="s1" * 20,
        sha256="s2" * 32,
    )
    assert ev_id > 0
    ev = db.get_evidence(ev_id)
    assert ev["label"] == "suspect.exe"
    assert ev["sha256"] == "s2" * 32
    assert ev["case_id"] == case_id

    evidences = db.list_evidence(case_id)
    assert len(evidences) == 1
    assert evidences[0]["id"] == ev_id

    files_id = db.insert_evidence_file(
        evidence_id=ev_id,
        rel_path="suspect.exe",
        size_bytes=1234,
        md5="m" * 32,
        sha1="s1" * 20,
        sha256="s2" * 32,
        modified_utc="2026-12-01T10:00:00Z",
        is_directory=False,
        ext=".exe",
    )
    assert files_id > 0
    assert len(db.list_evidence_files(ev_id)) == 1
    db.close()


def test_findings_and_timeline(tmp_path):
    db = Database(tmp_path / "t.db")
    case_id = db.create_case("C")
    ev_id = db.insert_evidence(case_id, "file", "a.txt", "/src/a.txt", "/store/a.txt", 10)
    f_id = db.insert_finding(
        case_id=case_id,
        evidence_id=ev_id,
        analyzer="file_indicators",
        severity="high",
        category="persistence",
        title="Autorun entry",
        description="Run key pointing at temp",
        source_ref="HKCU\\...\\Run",
        dedupe_key="autorun:runkey:foo",
        extra={"key": "value"},
    )
    assert f_id > 0
    f = db.get_finding(f_id)
    assert f["severity"] == "high"

    db.insert_timeline_event(
        case_id=case_id,
        source="evtx",
        timestamp_utc="2026-12-01T10:00:00Z",
        category="logon",
        title="Logon event 4624",
        evidence_id=ev_id,
        finding_id=f_id,
    )
    events = db.list_timeline_events(case_id)
    assert len(events) == 1
    assert events[0]["title"] == "Logon event 4624"

    filtered = db.list_timeline_events(
        case_id, sources={"evtx"}, start="2026-01-01", end="2027-01-01"
    )
    assert len(filtered) == 1
    none = db.list_timeline_events(case_id, sources={"pcap"})
    assert none == []
    db.close()


def test_custody_chain(tmp_path):
    db = Database(tmp_path / "t.db")
    case_id = db.create_case("C")
    ev_id = db.insert_evidence(case_id, "file", "a.txt", "/src/a.txt", "/store/a.txt", 10)
    db.insert_custody(ev_id, "ACQUIRED", detail="source=C:/a.txt", actor="demo")
    db.insert_custody(ev_id, "COPIED", detail="sha256 match")
    db.insert_custody(ev_id, "ANALYZED", detail="yara, evtx")
    chain = db.list_custody(ev_id)
    assert [c["action"] for c in chain] == ["ACQUIRED", "COPIED", "ANALYZED"]
    assert chain[0]["actor"] == "demo"
    db.close()


def test_chat_messages_and_reports(tmp_path):
    db = Database(tmp_path / "t.db")
    case_id = db.create_case("C")
    db.insert_chat_message(case_id, "user", "summarize the case")
    db.insert_chat_message(
        case_id, "assistant", "Looks suspicious.", model="qwen", completion_tokens=12
    )
    msgs = db.list_chat_messages(case_id)
    assert len(msgs) == 2
    assert msgs[0]["role"] == "user"
    assert msgs[1]["completion_tokens"] == 12

    db.insert_report(case_id, "Case Report", "html", "/exports/r.html", 555)
    reps = db.list_reports(case_id)
    assert reps[0]["format"] == "html"
    db.close()


def test_reopen_persistence(tmp_path):
    path = tmp_path / "t.db"
    db = Database(path)
    db.create_case("Persist")
    db.close()
    db2 = Database(path)
    assert len(db2.list_cases()) == 1
    db2.close()
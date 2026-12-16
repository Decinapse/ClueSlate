"""Analyst guidance engine tests — rule coverage across case states."""

from __future__ import annotations

from clueslate.ai.guidance import evaluate
from clueslate.core.database import Database


def _db(tmp_path):
    return Database(tmp_path / "guidance.db")


def _case(db) -> int:
    return db.create_case("Test Case", "guidance fixtures")


def _keys(items) -> list[str]:
    return [g.key for g in items]


def _add_evtx(db, cid: int) -> int:
    return db.insert_evidence(cid, "evtx", "security.evtx",
                              "/src/security.evtx", "/store/security.evtx",
                              size_bytes=1024)


def _add_hive(db, cid: int) -> int:
    return db.insert_evidence(cid, "registry_hive", "SYSTEM",
                              "/src/SYSTEM", "/store/SYSTEM",
                              size_bytes=2048)


def _add_finding(db, cid: int, sev: str = "high") -> int:
    return db.insert_finding(cid, "evtx_scan", "4625 burst",
                             "Repeated logon failures", severity=sev)


def test_no_case(tmp_path):
    db = _db(tmp_path)
    items = evaluate(db, 0)
    assert _keys(items) == ["no_case"]


def test_fresh_case(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    items = evaluate(db, cid)
    assert _keys(items) == ["no_evidence"]
    assert items[0].priority == 0
    assert items[0].action == "evidence"


def test_evidence_without_runs(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    _add_hive(db, cid)
    items = evaluate(db, cid)
    keys = _keys(items)
    assert keys[0] == "no_runs"            # p1 — pipeline never ran
    assert "kind_evtx_scan" in keys        # p3 — EVTX hint
    assert "kind_registry_scan" in keys    # p3 — registry hint
    # sorted by priority
    assert [g.priority for g in items] == sorted(g.priority for g in items)


def test_coverage_and_correlation(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    _add_hive(db, cid)
    _add_finding(db, cid)
    run = db.start_run(cid, ["evtx_scan", "registry_scan"])
    db.finish_run(run, "completed", stats={"findings_new": 1})
    items = evaluate(db, cid)
    keys = _keys(items)
    assert "no_runs" not in keys
    assert "kind_evtx_scan" not in keys    # analyzer already ran
    assert "kind_registry_scan" not in keys
    assert "no_correlation" in keys        # findings but correlate never ran
    assert "no_brief" in keys              # llm_online unknown -> hint stands
    assert "no_report" in keys


def test_llm_offline_hint(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    items = evaluate(db, cid, llm_online=False)
    keys = _keys(items)
    assert "llm_offline" in keys           # p2
    assert "no_brief" not in keys          # suppressed while offline


def test_timeline_empty_hint(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    _add_finding(db, cid)
    run = db.start_run(cid, ["evtx_scan", "correlate"])
    db.finish_run(run, "completed", stats={"findings_new": 1})
    items = evaluate(db, cid)
    keys = _keys(items)
    assert "no_correlation" not in keys    # correlate ran
    assert "empty_timeline" in keys        # findings, zero timeline events


def test_all_clear(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    _add_finding(db, cid)
    db.insert_timeline_event(cid, "evtx_scan", "2026-01-01T00:00:00Z",
                             "4625 burst", "logon")
    run = db.start_run(cid, ["evtx_scan", "correlate"])
    db.finish_run(run, "completed", stats={"findings_new": 1})
    db.insert_report(cid, "Case Report", "html", "/out/report.html")
    db.insert_ai_summary(cid, "## Executive Summary\nAll good.",
                         model="test-model", prompt_tokens=10,
                         completion_tokens=20)
    items = evaluate(db, cid)
    assert _keys(items) == ["all_clear"]
    assert items[0].action == "chat"


def test_max_items_cap(tmp_path):
    db = _db(tmp_path)
    cid = _case(db)
    _add_evtx(db, cid)
    _add_hive(db, cid)
    _add_finding(db, cid)
    items = evaluate(db, cid, max_items=2)
    assert len(items) == 2
    assert _keys(items)[0] == "no_runs"
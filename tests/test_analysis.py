"""Integration tests for the analysis layer.

Runs synthetic evidence through the public pipeline. Private binary fixtures
are optional and never distributed.
"""

from __future__ import annotations

import os
import struct
import sqlite3
from pathlib import Path

import pytest

from analysis import ANALYZERS, BY_NAME
from analysis.base import normalize_iso
from analysis.pipeline import AnalysisPipeline
from analysis.timeline import build_timeline, merge_events
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.config import AppConfig
from clueslate.core.database import Database

FIX = Path(__file__).parent / "fixtures"
PRIVATE = (FIX / "evtx" / "security.evtx", FIX / "registry" / "default_ntuser.hive")


# ---------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------

def _make_lnk(target: str) -> bytes:
    """Minimal LNK that the file_meta scanner can parse:
    magic + LinkFlags(0x1) at 0x18 + embedded target path."""
    b = bytearray(b"\x4c\x00\x00\x00")
    b += b"\x00" * (0x14 - len(b))
    b += struct.pack("<I", 0)        # 0x14: placeholder
    b += struct.pack("<I", 0x1)      # 0x18: LinkFlags w/ target bit
    b += b"\x00" * (0x4C - len(b))   # pad to 0x4C minimum header
    b += target.encode("ascii") + b"\x00"
    return bytes(b)


B64_PAYLOAD = "SQBFAFgAIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0AA=="


def _build_drop_folder(root: Path) -> Path:
    drop = root / "drop"
    drop.mkdir(parents=True)

    # encoded powershell indicator
    (drop / "notes.txt").write_text(
        "recovered scratch notes:\n"
        f"cmd /c powershell.exe -NoProfile -EncodedCommand {B64_PAYLOAD}\n"
        "then wevtutil cl Security\n",
        encoding="ascii",
    )

    # high-entropy payload (>256 KiB random)
    (drop / "random.bin").write_bytes(os.urandom(1024 * 1024))

    # PE-magic document (weaponized docx)
    (drop / "report.docx").write_bytes(b"MZ" + os.urandom(8192))

    # double extension, no MZ
    (drop / "invoice.pdf.exe").write_text("AAAA" * 1400, encoding="ascii")

    # suspicious LNK -> AppData exe
    (drop / "stage.lnk").write_bytes(_make_lnk(
        r"C:\Users\demo\AppData\Local\Temp\svc_helper.exe"))

    # plain file (control)
    (drop / "readme.txt").write_text("nothing to see here", encoding="ascii")
    history = sqlite3.connect(drop / "History")
    try:
        history.executescript("""
            CREATE TABLE urls(id INTEGER, url TEXT);
            CREATE TABLE visits(id INTEGER, url INTEGER, visit_time INTEGER);
            CREATE TABLE downloads(id INTEGER, current_path TEXT, start_time INTEGER);
        """)
        history.executemany("INSERT INTO downloads VALUES(?,?,?)",
                            [(i, f"Downloads/item-{i}.csv", 13400000000000000 + i*60000000)
                             for i in range(8)])
        history.commit()
    finally:
        history.close()
    return drop


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    """Import one case with evtx + hive + drop folder; return shared state."""
    root = tmp_path_factory.mktemp("tm")
    data = root / "data"
    db = Database(data / "db.sqlite3")
    store = EvidenceStore(db, data / "evidence")
    cfg = AppConfig(data_dir=data)
    case_id = db.create_case("Analysis E2E")

    ev_ids = []
    # Public runs use only synthetic evidence. Optional private fixtures
    # exercise the binary readers in an additional integration test.
    first = root / "copy.txt"
    first.write_text("nothing to see here", encoding="ascii")
    ev_ids.append(store.import_path(case_id, first, examiner="demo").evidence_id)
    r = store.import_path(case_id, _build_drop_folder(root), examiner="demo")
    ev_ids.append(r.evidence_id)
    yield {"db": db, "store": store, "cfg": cfg,
           "case_id": case_id, "ev_ids": ev_ids}
    db.close()


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_normalize_iso_variants():
    assert normalize_iso("2016-07-08T18:12:51.6816408Z UTC") == "2016-07-08T18:12:51Z"
    assert normalize_iso("2024-01-02 03:04:05") == "2024-01-02T03:04:05Z"
    assert normalize_iso("2024-01-02T03:04:05+02:00") == "2024-01-02T01:04:05Z"
    assert normalize_iso("garbage") is None


def test_merge_events_dedupes():
    events = [
        {"timestamp_utc": "2024-01-01T10:00:00Z", "source": "evtx_scan",
         "source_ref": "x@1", "title": "Failed logon", "severity": "medium"},
        {"timestamp_utc": "2024-01-01T10:00:01Z", "source": "evtx_scan",
         "source_ref": "x@1", "title": "Failed logon", "severity": "low"},
        {"timestamp_utc": "2024-01-01T11:00:00Z", "source": "browser_scan",
         "source_ref": "y", "title": "Visit", "severity": "low"},
    ]
    merged = merge_events(events)
    assert len(merged) == 2
    # highest-severity copy kept
    kept = [e for e in merged if e["source_ref"] == "x@1"][0]
    assert kept["severity"] == "medium"


def test_pipeline_end_to_end(case):
    db, store, cfg = case["db"], case["store"], case["cfg"]
    pipe = AnalysisPipeline(db, store, cfg)
    stats = pipe.run(case["case_id"], examiner="demo")

    assert stats["errors"] == 0, stats["errors_detail"]
    assert stats["findings_new"] > 10
    assert stats["duration_s"] >= 0

    rows = db.query("SELECT * FROM findings WHERE case_id=?", (case["case_id"],))
    rows = [dict(r) for r in rows]
    by_analyzer: dict[str, list[dict]] = {}
    for r in rows:
        by_analyzer.setdefault(r["analyzer"], []).append(r)

    assert {"file_meta", "browser_scan", "correlate"} <= set(by_analyzer)
    assert any("Shared file hash" in r["title"] for r in by_analyzer["correlate"])

    # -- file metadata / indicators ---------------------------------------
    fm_f = by_analyzer["file_meta"]
    titles = " ||| ".join(r["title"] for r in fm_f)
    cats = {r["category"] for r in fm_f}
    assert "Encoded PowerShell" in titles
    assert "indicator" in cats
    assert any("High-entropy" in t or "Elevated entropy" in t for t in
               [r["title"] for r in fm_f])
    assert any("Double extension" in t for t in [r["title"] for r in fm_f])
    assert any("Executable content in document" in t for t in [r["title"] for r in fm_f])
    assert any("LNK target" in t for t in [r["title"] for r in fm_f])
    assert any("Suspicious LNK target" in t for t in [r["title"] for r in fm_f])

    # -- correlation --------------------------------------------------------
    corr_f = by_analyzer["correlate"]
    assert corr_f
    for r in corr_f:
        assert r["source_ref"], "correlation findings cite contributors"

    # -- evidence citations -------------------------------------------------
    assert all(r["evidence_id"] in case["ev_ids"] for r in rows)


def test_timeline(case):
    db = case["db"]
    events = build_timeline(db, case["ev_ids"])
    assert len(events) > 5, f"only {len(events)} timeline events"

    real = [e for e in events if e.get("source") != "timeline"]
    stamps = [e["timestamp_utc"] for e in real]
    assert stamps == sorted(stamps), "events must be chronologically sorted"
    assert all(e["source"] and e["title"] for e in real)

    # timeline_events table is populated for timestamped findings
    n_rows = db.query("SELECT COUNT(*) AS c FROM timeline_events WHERE case_id=?",
                      (case["case_id"],))[0]["c"]
    assert n_rows > 0


def test_pipeline_rerun_dedupes(case):
    db, store, cfg = case["db"], case["store"], case["cfg"]
    before = db.query("SELECT COUNT(*) AS c FROM findings WHERE case_id=?",
                      (case["case_id"],))[0]["c"]
    pipe = AnalysisPipeline(db, store, cfg)
    second = pipe.run(case["case_id"], examiner="demo")
    assert second["findings_new"] == 0
    assert second["findings_duplicate"] == before
    assert second["errors"] == 0


def test_case_level_indicator_correlation(tmp_path):
    """IPs/URLs/domains/hashes shared across DIFFERENT evidence items must
    produce case-level correlation findings; single-evidence indicators
    must not."""
    from analysis.correlation import correlate_indicators

    db = Database(tmp_path / "corr.sqlite3")
    case_id = db.create_case("Corr")
    ev_a = db.insert_evidence(case_id, "file", "a.txt", "a.txt", "a.txt")
    ev_b = db.insert_evidence(case_id, "file", "b.txt", "b.txt", "b.txt")
    db.insert_finding(case_id, "file_meta", "IP in a",
                      "Indicator ``10.0.0.7`` at offset 0x10 in a.txt",
                      evidence_id=ev_a)
    db.insert_finding(case_id, "evtx", "C2 contact",
                      "Host contacted 10.0.0.7:443 every 15 minutes",
                      evidence_id=ev_b)
    db.insert_finding(case_id, "file_meta", "one-off domain",
                      "Domain only-a.example.com referenced once",
                      evidence_id=ev_a)
    db.insert_evidence_file(ev_a, "x.bin", sha256="cc" * 32)
    db.insert_evidence_file(ev_b, "y.bin", sha256="cc" * 32)

    findings = correlate_indicators(db, case_id)
    titles = " | ".join(f.title for f in findings)

    assert any("10.0.0.7" in f.title for f in findings), titles   # IP spans both
    assert "only-a.example.com" not in titles                      # single-evidence skipped
    assert any("Shared file hash" in f.title for f in findings)    # identical sha256
    assert all(len(f.extra.get("evidence_ids", [])) >= 2 for f in findings)
    assert all(f.dedupe_key.startswith("corr:case:") for f in findings)


def test_analyzer_registry():
    names = {a.name for a in ANALYZERS}
    assert names == {"file_meta", "evtx_scan", "registry_scan", "browser_scan",
                     "network_scan", "memory_scan", "correlate"}
    assert BY_NAME["correlate"].display_name
    assert BY_NAME["file_meta"].applicable({"kind": "file", "stored_path": "x"})
    assert not BY_NAME["file_meta"].applicable({"kind": "disk_image", "stored_path": "x"})
    assert BY_NAME["evtx_scan"].applicable({"kind": "evtx", "label": "sec.evtx"})
    assert BY_NAME["network_scan"].applicable({"kind": "pcap", "label": "a.pcap"})

@pytest.mark.skipif(not all(path.is_file() for path in PRIVATE),
                    reason="optional private EVTX and hive integration samples")
def test_private_binary_integration(tmp_path):
    db = Database(tmp_path / "case.sqlite3")
    try:
        cid = db.create_case("Private integration")
        store = EvidenceStore(db, tmp_path / "evidence")
        for source in PRIVATE:
            assert store.import_path(cid, source).verdict == "verified"
        stats = AnalysisPipeline(db, store, AppConfig(data_dir=tmp_path)).run(cid)
        assert stats["errors"] == 0
        rows = db.list_findings(cid)
        logs = [r for r in rows if r["analyzer"] == "evtx_scan"]
        assert logs and any(r["timestamp_utc"] for r in logs)
        assert all(r["source_ref"] for r in logs)
        assert any(r["analyzer"] == "registry_scan" for r in rows)
    finally:
        db.close()

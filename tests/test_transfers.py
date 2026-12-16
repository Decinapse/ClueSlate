"""Integration tests for a synthetic sender/recipient case. No external model."""
import hashlib
from pathlib import Path
import pytest

from analysis.pipeline import AnalysisPipeline
from scripts.demo_transfer import build
from test_core import app, case
from clueslate.reporting.report import render_html, render_markdown
from clueslate.ui.pages.chat import ChatPage


def load(case, tmp_path, edit=None):
    a, b = build(tmp_path / "job")
    if edit:
        edit(a, b)
    return [case.store.import_path(1, p) for p in (a, b)]


def test_natural_language_and_reports(case, tmp_path):
    load(case, tmp_path)
    text = case.llm().answer(1, "Did someone transfer confidential documents between these two computers? "
                             "Show me the evidence, explain your reasoning, and identify anything that contradicts your conclusion.")
    for answer in (text, render_html(case.db, 1), render_markdown(case.db, 1)):
        for expected in ("Corroborated", "staff.csv", "batch.csv", "internal_code", "2 data rows",
                         "42 seconds", "12:00:18 UTC", "preview of approved.csv differs",
                         "cannot identify", "Desk7", "Open questions", "[D"):
            assert expected in answer
        assert "1,West,X" not in answer
    assert "href=\"#ev-2\"" in render_html(case.db, 1)


@pytest.mark.parametrize("old,new,expected", [
    ("14:00:18+02:00", "13:59:59+02:00", "Conflicting"),
    ("14:00:18+02:00", "14:00:18", "Unresolved"),
    ("14:00:18+02:00", "14:00:00+02:00", "Unresolved"),
    ("accepted", "rejected", "Unresolved"),
    ("sha256", "unknown", "Unresolved"),
    ("batch.csv,", "batch.csv,extra,", "Unresolved"),
])
def test_inconsistent_log(case, tmp_path, old, new, expected):
    def edit(a, b):
        log = b / "arrival.csv"
        log.write_text(log.read_text().replace(old, new))
    load(case, tmp_path, edit)
    text = case.llm().answer(1, "Transfer review")
    assert expected in text and "Corroborated" not in text


def test_digest_conflict(case, tmp_path):
    def edit(a, b):
        log = b / "arrival.csv"
        log.write_text(log.read_text().rsplit(",", 1)[0] + "," + "0"*64)
    load(case, tmp_path, edit)
    text = case.llm().answer(1, "Transfer review job 52")
    assert "Conflicting" in text and "hashes conflict" in text


@pytest.mark.parametrize("action,level", [("accepted","Unresolved"), ("rejected","Conflicting")])
def test_competing_attempts(case, tmp_path, action, level):
    def edit(a, b):
        log = b / "arrival.csv"
        log.write_text(log.read_text() + log.read_text().splitlines()[1].replace("accepted", action))
    load(case, tmp_path, edit)
    result = case.llm().answer(1, "Transfer review")
    assert level in result and "Corroborated" not in result


def test_tamper(case, tmp_path):
    _, dest = load(case, tmp_path)
    target = Path(dest.stored_path) / "batch.csv"
    target.chmod(0o600)
    target.write_bytes(b"modified")
    response = case.llm().answer(1, "Transfer review")
    assert "Partial review" in response and "Limited" in response
    assert "Corroborated" not in response and "↔" not in response


def test_binary_match_alone(case, tmp_path):
    for name in ("first.dat", "renamed.bin"):
        path = tmp_path / name
        path.write_bytes(b"\0demo")
        case.store.import_path(1, path)
    answer = case.llm().answer(1, "Transfer review")
    assert "first.dat" in answer and "renamed.bin" in answer
    assert "Unresolved" in answer and "Corroborated" not in answer


def test_scope(case, tmp_path):
    load(case, tmp_path)
    q = case.llm().answer
    assert "Corroborated" in q(1, "Transfer review E2 E3")
    assert "arrival.csv" not in q(1, "Transfer review E2")
    assert "unavailable" in q(1, "Transfer review E2 E999")
    assert "staff.csv" not in q(2, "Transfer review")
    assert "staff.csv" not in q(1, "Transfer review job 123")
    assert "staff.csv" not in q(1, "Transfer review job 52 and job 53")


def test_hex_classification_and_offset(case, tmp_path):
    content = b"sample"
    digest = hashlib.sha256(content).hexdigest().upper()
    path = tmp_path / "checks.txt"
    path.write_bytes(("é " + digest + "\n" + "b"*64 + "\n" + "Zm9v"*21).encode())
    case.store.import_path(1, path)
    stats = AnalysisPipeline(case.db, case.store, case.config).run(1)
    assert stats["errors"] == 0
    rows = case.db.list_findings(1)
    matched = next(r for r in rows if "Indexed SHA-256" in r["title"])
    assert "payload.txt" in matched["description"] and "0x3" in matched["source_ref"]
    assert sum("Large base64" in r["title"] for r in rows) == 1
    assert any("64-character hex" in r["title"] for r in rows)


def test_shortcut(case, app, tmp_path):
    load(case, tmp_path)
    page = ChatPage(case)
    layout = page.shortcuts.layout()
    next(layout.itemAt(i).widget() for i in range(layout.count())
         if layout.itemAt(i).widget().text() == "Transfers").click()
    assert page._worker.wait(5000)
    for _ in range(8):
        app.processEvents()
    text = page._active_bubble.body.text()
    assert "Corroborated" in text and "tm:document/" in text


def test_markup_in_evidence(case):
    case.db.insert_finding(1, "test", "<b>label</b> ![image](https://example.invalid/demo)")
    for output in (render_markdown(case.db, 1), render_html(case.db, 1)):
        assert "<b>label</b>" not in output
    assert "![image](" not in render_markdown(case.db, 1)


def test_malformed_log_limits_conclusion(case, tmp_path):
    def edit(a, b):
        with (b / "arrival.csv").open("a") as log:
            log.write("52,rejected\n")
    load(case, tmp_path, edit)
    text = case.llm().answer(1, "Transfer review")
    assert "Malformed" in text and "Limited" in text and "Corroborated" not in text

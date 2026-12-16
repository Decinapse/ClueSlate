"""Forensic investigation report builder.

Renders a professional case report from case records and bounded reads of managed evidence: case header,
evidence inventory with hashes and chain of custody, findings grouped by
analyzer with severity badges, timeline excerpt, AI narrative (optional),
methodology and limitations. HTML output is fully self-contained (inline
CSS) so it can be emailed or archived. Optionally a Markdown twin.
"""

from __future__ import annotations

import html as html_mod
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from clueslate.config import AppConfig
from clueslate.core.database import Database, SEVERITY_ORDER

SEV_COLORS = {
    "critical": "#ff3b5c",
    "high": "#ff7849",
    "medium": "#ffc857",
    "low": "#5cc8ff",
    "informational": "#8b93a7",
}


@dataclass
class ReportResult:
    path: Path
    title: str
    fmt: str
    size_bytes: int
    report_id: int = 0


# ---------------------------------------------------------------------------
# data assembly
# ---------------------------------------------------------------------------

def _collect(db: Database, case_id: int) -> dict[str, Any]:
    case = db.get_case(case_id)
    evidence = db.list_evidence(case_id)
    findings = db.list_findings(case_id)
    events = db.list_timeline_events(case_id, limit=5000)
    stats = db.case_stats(case_id)
    custody: dict[int, list] = {}
    for e in evidence:
        custody[e["id"]] = db.list_custody(e["id"])
    by_analyzer: dict[str, list] = {}
    for f in findings:
        by_analyzer.setdefault(f["analyzer"], []).append(f)
    for lst in by_analyzer.values():
        lst.sort(key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), f["id"]))
    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    return {
        "case": case,
        "evidence": evidence,
        "findings": findings,
        "events": sorted(events, key=lambda e: e["timestamp_utc"]),
        "stats": stats,
        "custody": custody,
        "by_analyzer": by_analyzer,
        "sev_counts": sev_counts,
    }


def _fmt_ts(ts: str | None) -> str:
    if not ts:
        return "—"
    return ts.replace("T", " ").split(".")[0] + ("Z" if "Z" not in ts else "")


def _fmt_bytes(n: int) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:,.1f} TB"


def _title_for(data: dict[str, Any]) -> str:
    case = data["case"] or {"name": f"case {data['case'] and ''}"}
    return f"Forensic Investigation Report — {case.get('name', 'Untitled Case')}"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def render_markdown(db: Database, case_id: int,
                    ai_narrative: str | None = None) -> str:
    d = _collect(db, case_id)
    case = d["case"]
    if case is None:
        return "# Forensic Investigation Report\n\n*Case not found.*\n"
    # Keep data values literal even in Markdown viewers that allow inline HTML.
    def literal(value):
        text = " ".join(str(value or "").splitlines())
        return "".join(f"&#{ord(c)};" if c in "&<>[]|!*_`\\~" else c for c in text)
    out: list[str] = []
    out.append(f"# {literal(case['name'])} — Forensic Investigation Report")
    out.append("")
    out.append(f"**Examiner:** {literal(case['examiner'] or '—')}  ")
    out.append(f"**Status:** {literal(case['status'])}  ")
    out.append(f"**Opened:** {_fmt_ts(case['created_at'])}  ")
    out.append(f"**Generated:** {_fmt_ts(datetime.now(timezone.utc).isoformat())}  ")
    if case["description"]:
        out.append(f"\n> {literal(case['description'])}")
    out.append("\n## 1. Case Overview\n")
    s = d["stats"]
    out.append(f"- Evidence items: **{s['evidence_count']}** ({_fmt_bytes(s['evidence_bytes'])})")
    out.append(f"- Findings: **{s['finding_count']}**")
    out.append(f"- Timeline events: **{s['timeline_count']}**")
    sev = ", ".join(f"{k}: {v}" for k, v in sorted(
        d["sev_counts"].items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0)))
    out.append(f"- Severity spread: {sev or '—'}")

    out.append("\n## 2. Evidence Inventory\n")
    out.append("| # | Label | Type | Size | SHA-256 | Status |")
    out.append("|---|-------|------|------|---------|--------|")
    for e in d["evidence"]:
        sha = (e["sha256"] or "—")
        out.append(f"| {e['id']} | {literal(e['label'])} | {literal(e['kind'])} | "
                   f"{_fmt_bytes(e['size_bytes'])} | `{sha[:16]}…` | {literal(e['status'])} |")

    out.append("\n## 3. Chain of Custody\n")
    for e in d["evidence"]:
        out.append(f"\n### Evidence #{e['id']} — {literal(e['label'])}\n")
        log = d["custody"].get(e["id"]) or []
        if not log:
            out.append("*No custody entries recorded.*")
            continue
        out.append("| Time (UTC) | Action | Actor | Detail |")
        out.append("|------------|--------|-------|--------|")
        for c in log:
            out.append(f"| {_fmt_ts(c['created_at'])} | {literal(c['action'])} | "
                       f"{literal(c['actor'])} | {literal(c['detail'][:100])} |")

    out.append("\n## 4. Findings\n")
    if not d["findings"]:
        out.append("*No findings recorded.*")
    for analyzer, rows in sorted(d["by_analyzer"].items()):
        out.append(f"\n### {literal(analyzer)} ({len(rows)})\n")
        out.append("| ID | Severity | Title | Source |")
        out.append("|----|----------|-------|--------|")
        for f in rows:
            title = f["title"].replace("|", "\\|")
            ref = (f["source_ref"] or "").replace("|", "\\|")[:90]
            out.append(f"| F{f['id']} | {literal(f['severity'])} | {literal(title)} | {literal(ref)} |")

    out.append("\n## 5. Timeline\n")
    events = d["events"]
    if events:
        out.append(f"*{len(events)} events; showing first 25 and last 25.*\n")
        out.append("| Timestamp (UTC) | Source | Event |")
        out.append("|-----------------|--------|-------|")
        shown = events[:25] + events[-25:] if len(events) > 50 else events
        for ev in shown:
            out.append(f"| {_fmt_ts(ev['timestamp_utc'])} | {literal(ev['source'])} | "
                       f"{literal(ev['title'][:110])} |")
    else:
        out.append("*No timeline events.*")

    if ai_narrative:
        out.append("\n## 6. AI Analysis Narrative\n")
        out.append("> Generated by the selected assistant from the evidence "
                   "above; verify before court use.\n")
        out.extend("    " + line for line in ai_narrative.splitlines())

    from clueslate.ai.transfers import review
    out.append("\n## Local transfer review\n")
    out.extend("    " + line for line in review(db, case_id).splitlines())
    out.append("\n## Methodology & Limitations\n")
    out.append("- Evidence is imported **read-only**: originals are hashed "
               "(MD5/SHA-1/SHA-256) at intake and copied into the case store; "
               "analyzers only ever read the copies.")
    out.append("- Findings reference source artifacts via `source_ref` and are "
               "deduplicated per case.")
    out.append("- Parsers are static (EVTX, registry hives, browser stores, "
               "PCAP, PE, OLE); imported files are **never executed**.")
    out.append("- Timeline events correlate timestamps across sources; "
               "cross-source correlation is advisory and examiner-reviewed.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """
:root{--bg:#0b0e14;--panel:#11151f;--panel2:#161b28;--border:#232b3d;
--fg:#e6e9f0;--muted:#8b93a7;--accent:#38bdf8;--accent2:#818cf8;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.55 "Segoe UI",system-ui,-apple-system,sans-serif;}
.wrap{max-width:1100px;margin:0 auto;padding:40px 32px 80px;}
header.rpt{border:1px solid var(--border);border-radius:14px;padding:28px 32px;
background:linear-gradient(135deg,#11151f 0%,#141a2a 60%,#131726 100%);
margin-bottom:28px;}
header.rpt h1{margin:0 0 6px;font-size:26px;letter-spacing:.2px;}
header.rpt .sub{color:var(--muted);font-size:13px;}
.pill{display:inline-block;padding:2px 12px;border-radius:999px;font-size:12px;
border:1px solid var(--border);background:var(--panel2);color:var(--accent);
margin-right:8px;}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:22px 0;}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;
padding:16px 18px;}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;
letter-spacing:.8px;}
.card .v{font-size:24px;font-weight:600;margin-top:4px;}
h2{font-size:19px;margin:38px 0 14px;padding-bottom:8px;
border-bottom:1px solid var(--border);}
h3{font-size:15px;margin:22px 0 8px;color:var(--accent);}
table{width:100%;border-collapse:collapse;font-size:13px;margin:10px 0 18px;}
th{color:var(--muted);text-align:left;font-weight:600;font-size:12px;
text-transform:uppercase;letter-spacing:.6px;padding:8px 10px;
border-bottom:1px solid var(--border);}
td{padding:8px 10px;border-bottom:1px solid #1a2130;vertical-align:top;}
tr:hover td{background:#141927;}
code,.sha{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px;
color:#a5d6ff;word-break:break-all;}
.sev{display:inline-block;padding:1px 10px;border-radius:999px;font-size:11px;
font-weight:600;text-transform:uppercase;letter-spacing:.5px;}
.sev-critical{background:#3a1220;color:#ff3b5c;border:1px solid #ff3b5c55;}
.sev-high{background:#332014;color:#ff7849;border:1px solid #ff784955;}
.sev-medium{background:#33290f;color:#ffc857;border:1px solid #ffc85755;}
.sev-low{background:#0f2733;color:#5cc8ff;border:1px solid #5cc8ff55;}
.sev-informational{background:#1c2130;color:#8b93a7;border:1px solid #8b93a755;}
.muted{color:var(--muted);}
.narrative{background:var(--panel);border:1px solid var(--border);
border-left:3px solid var(--accent2);border-radius:10px;padding:20px 24px;
white-space:pre-wrap;font-size:13.5px;}
.cite{display:inline-block;padding:0 6px;margin:0 1px;
border:1px solid var(--border);border-radius:999px;
background:var(--panel2);color:var(--accent);font-size:11px;
text-decoration:none;white-space:nowrap;}
.cite:hover{border-color:var(--accent);}
tr:target{background:#16324a;}
footer{margin-top:50px;color:var(--muted);font-size:12px;
border-top:1px solid var(--border);padding-top:14px;}
@media print{body{background:#fff;color:#111}}
"""


def _e(t: Any) -> str:
    return html_mod.escape(str(t if t is not None else ""))


def _sev_badge(sev: str) -> str:
    return f'<span class="sev sev-{_e(sev)}">{_e(sev)}</span>'


def render_html(db: Database, case_id: int,
                ai_narrative: str | None = None) -> str:
    d = _collect(db, case_id)
    case = d["case"]
    if case is None:
        return "<html><body><h1>Forensic Investigation Report</h1><p>Case not found.</p></body></html>"
    s = d["stats"]
    p: list[str] = []
    p.append("<!DOCTYPE html><html><head><meta charset='utf-8'>")
    p.append(f"<title>{_e(case['name'])} — Forensic Report</title>")
    p.append(f"<style>{_CSS}</style></head><body><div class='wrap'>")

    p.append("<header class='rpt'>")
    p.append(f"<h1>🧠 {_e(case['name'])}</h1>")
    p.append("<div class='sub'>Forensic Investigation Report · ClueSlate</div>")
    p.append("<div style='margin-top:14px'>")
    p.append(f"<span class='pill'>status: {_e(case['status'])}</span>")
    p.append(f"<span class='pill'>examiner: {_e(case['examiner'] or '—')}</span>")
    p.append(f"<span class='pill'>opened: {_e(_fmt_ts(case['created_at']))}</span>")
    p.append(f"<span class='pill'>generated: {_e(_fmt_ts(datetime.now(timezone.utc).isoformat()))}</span>")
    p.append("</div>")
    if case["description"]:
        p.append(f"<p class='muted' style='margin-top:12px'>{_e(case['description'])}</p>")
    p.append("</header>")

    p.append("<div class='grid'>")
    for k, v in (("Evidence items", s["evidence_count"]),
                 ("Volume", _fmt_bytes(s["evidence_bytes"])),
                 ("Findings", s["finding_count"]),
                 ("Timeline events", s["timeline_count"])):
        p.append(f"<div class='card'><div class='k'>{_e(k)}</div>"
                 f"<div class='v'>{_e(v)}</div></div>")
    p.append("</div>")

    # severity bar
    if d["sev_counts"]:
        p.append("<h2>Severity Distribution</h2><table><tr>")
        order = ["critical", "high", "medium", "low", "informational"]
        for sev in order:
            n = d["sev_counts"].get(sev, 0)
            if n:
                p.append(f"<td>{_sev_badge(sev)} <strong>{n}</strong></td>")
        p.append("</tr></table>")

    p.append("<h2>1 · Evidence Inventory</h2><table>")
    p.append("<tr><th>#</th><th>Label</th><th>Type</th><th>Size</th>"
             "<th>SHA-256</th><th>Status</th></tr>")
    for e in d["evidence"]:
        p.append(f"<tr id='ev-{e['id']}'><td>{e['id']}</td>"
                 f"<td>{_e(e['label'])}</td>"
                 f"<td>{_e(e['kind'])}</td><td>{_e(_fmt_bytes(e['size_bytes']))}</td>"
                 f"<td class='sha'>{_e(e['sha256'] or '—')}</td>"
                 f"<td>{_e(e['status'])}</td></tr>")
    p.append("</table>")

    p.append("<h2>2 · Chain of Custody</h2>")
    for e in d["evidence"]:
        p.append(f"<h3>Evidence #{e['id']} — {_e(e['label'])}</h3>")
        log = d["custody"].get(e["id"]) or []
        if not log:
            p.append("<p class='muted'>No custody entries recorded.</p>")
            continue
        p.append("<table><tr><th>Time (UTC)</th><th>Action</th><th>Actor</th>"
                 "<th>Detail</th></tr>")
        for c in log:
            p.append(f"<tr><td>{_e(_fmt_ts(c['created_at']))}</td>"
                     f"<td>{_e(c['action'])}</td><td>{_e(c['actor'])}</td>"
                     f"<td class='muted'>{_e(c['detail'][:140])}</td></tr>")
        p.append("</table>")

    p.append("<h2>3 · Findings</h2>")
    if not d["findings"]:
        p.append("<p class='muted'>No findings recorded.</p>")
    for analyzer, rows in sorted(d["by_analyzer"].items()):
        p.append(f"<h3>{_e(analyzer)} · {len(rows)} finding(s)</h3>")
        p.append("<table><tr><th>ID</th><th>Severity</th><th>Category</th>"
                 "<th>Title</th><th>Source</th></tr>")
        for f in rows:
            p.append(f"<tr id='fn-{f['id']}'><td>F{f['id']}</td>"
                     f"<td>{_sev_badge(f['severity'])}</td>"
                     f"<td class='muted'>{_e(f['category'])}</td>"
                     f"<td>{_e(f['title'])}<div class='muted' "
                     f"style='font-size:12px'>{_e(f['description'][:220])}</div></td>"
                     f"<td class='sha'>{_e(f['source_ref'][:110])}</td></tr>")
        p.append("</table>")

    p.append("<h2>4 · Timeline</h2>")
    events = d["events"]
    if events:
        shown = events[:50] + events[-50:] if len(events) > 100 else events
        p.append(f"<p class='muted'>{len(events)} events total; "
                 f"showing {len(shown)}.</p>")
        p.append("<table><tr><th>Timestamp (UTC)</th><th>Source</th><th>Event</th></tr>")
        for ev in shown:
            p.append(f"<tr><td>{_e(_fmt_ts(ev['timestamp_utc']))}</td>"
                     f"<td>{_e(ev['source'])}</td><td>{_e(ev['title'][:130])}</td></tr>")
        p.append("</table>")
    else:
        p.append("<p class='muted'>No timeline events.</p>")

    if ai_narrative:
        # [E#]/[F#] tokens render as citation chips that anchor-jump to the
        # matching row of this report's own inventory tables — traceability
        # from AI claim to forensic artifact, in-report.
        narr_html = _e(ai_narrative)
        try:
            from clueslate.ai.citations import (CiteContext,
                                                 render as _render_cites)
            narr_html = _render_cites(
                narr_html, CiteContext(db, case_id).valid)
            narr_html = re.sub(r'href="tm:evidence/(\d+)"',
                               r'href="#ev-\1"', narr_html)
            narr_html = re.sub(r'href="tm:findings/(\d+)"',
                               r'href="#fn-\1"', narr_html)
        except Exception:  # noqa: BLE001
            pass
        p.append("<h2>5 · AI Analysis Narrative</h2>")
        p.append("<div class='narrative'>" + narr_html + "</div>")
        p.append("<p class='muted'>Generated by the selected assistant from "
                 "the evidence above — verify before external use.</p>")

    from clueslate.ai.transfers import review
    from clueslate.ai.citations import CiteContext, render
    valid = CiteContext(db, case_id).valid
    p.append("<section style='overflow-wrap:anywhere'><h2>Local transfer review</h2>")
    for line in review(db, case_id).splitlines()[1:]:
        text = render(_e(line.removeprefix("## ")), valid)
        text = text.replace('href="tm:evidence/', 'href="#ev-').replace('href="tm:findings/', 'href="#fn-')
        if line.startswith("## "):
            p.append(f"<h3>{text}</h3>")
        elif "  ↔  " in text:
            cells = "".join(f"<td>{cell}</td>" for cell in text.removeprefix("- ").split("  ↔  "))
            p.append(f"<table style='table-layout:fixed'><tr>{cells}</tr></table>")
        else:
            p.append(f"<p>{text}</p>")
    p.append("</section>")
    p.append("<h2>Methodology &amp; Limitations</h2>")
    p.append("<table><tr><th>Aspect</th><th>Statement</th></tr>")
    for aspect, stmt in (
        ("Acquisition", "Evidence imported read-only; originals hashed "
         "(MD5/SHA-1/SHA-256) at intake and copied to the case store."),
        ("Analysis", "Static parsers only (EVTX, registry hives, browser "
         "stores, PCAP, PE, OLE). Imported files are never executed."),
        ("Findings", "Each finding carries a source_ref back to the "
         "artifact and a per-case dedupe key."),
        ("Correlation", "Timeline correlates timestamps across sources; "
         "cross-source links are advisory pending examiner review."),
    ):
        p.append(f"<tr><td><strong>{_e(aspect)}</strong></td>"
                 f"<td>{_e(stmt)}</td></tr>")
    p.append("</table>")

    p.append("<footer>ClueSlate · report generated locally · "
             "review AI output against original evidence</footer>")
    p.append("</div></body></html>")
    return "".join(p)


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def generate_report(
    db: Database,
    config: AppConfig,
    case_id: int,
    fmt: str = "html",
    ai_narrative: str | None = None,
    title: str | None = None,
) -> ReportResult:
    """Render and persist a report; records it in the ``reports`` table."""
    case = db.get_case(case_id)
    case_name = case["name"] if case else f"case-{case_id}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", case_name).strip("_")[:60] or f"case{case_id}"
    fmt = fmt.lower() if fmt.lower() in ("html", "md") else "html"
    ext = "html" if fmt == "html" else "md"
    out_dir = config.exports_dir / f"case_{case_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{slug}_{stamp}.{ext}"

    if fmt == "html":
        content = render_html(db, case_id, ai_narrative=ai_narrative)
    else:
        content = render_markdown(db, case_id, ai_narrative=ai_narrative)
    # Same-second exports must never replace another report.
    suffix = 1
    while True:
        try:
            with path.open("x", encoding="utf-8") as f:
                f.write(content)
            break
        except FileExistsError:
            suffix += 1
            path = out_dir / f"{slug}_{stamp}_{suffix}.{ext}"

    report_title = title or f"Forensic Investigation Report — {case_name}"
    report_id = db.insert_report(
        case_id=case_id, title=report_title, fmt=fmt,
        path=str(path), size_bytes=path.stat().st_size,
    )
    return ReportResult(path=path, title=report_title, fmt=fmt,
                        size_bytes=path.stat().st_size, report_id=report_id)
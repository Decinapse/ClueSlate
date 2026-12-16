"""Analyst guidance engine — rule-based next-step recommendations.

Offline-first: needs no LLM. Pure function of case state (evidence kinds,
analyzer coverage from past runs, findings, timeline, reports, optional
LLM reachability), so it is fast, testable, and explainable. Each item
carries an ``action`` key the dashboard maps to a navigation / pipeline /
LLM operation, which lets an inexperienced user be led from evidence
import all the way through to a filed report.

The optional LLM case brief (``ai_summaries``) is an enhancement layered
on top — guidance only suggests it, never requires it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from clueslate.core.database import Database

# evidence kind -> (analyzer name, action label, plain-language reason)
_KIND_HINTS: dict[str, tuple[str, str, str]] = {
    "evtx": (
        "evtx_scan",
        "Run EVTX Scanner",
        "You have Windows event log files (.evtx). The EVTX Scanner parses "
        "logon, process, and service events to surface suspicious activity.",
    ),
    "registry_hive": (
        "registry_scan",
        "Run Registry Scanner",
        "You have registry hives. The Registry Scanner extracts user accounts, "
        "run keys, MRU artifacts, and persistence locations from the offline "
        "hives.",
    ),
    "pcap": (
        "network_scan",
        "Run Network Scanner",
        "You have packet captures (.pcap). The Network Scanner correlates "
        "connections, DNS, and indicators of compromise across the traffic.",
    ),
    "memory": (
        "memory_scan",
        "Run Memory Scanner",
        "You have a memory dump. The Memory Scanner pulls processes, "
        "connections, handles, and injected-code indicators from RAM.",
    ),
}


@dataclass(frozen=True)
class GuidanceItem:
    """One prioritized recommendation rendered on the dashboard."""

    key: str            # stable id (dedupe / future "dismissed" state)
    priority: int       # lower = more urgent; items render sorted
    title: str
    body: str           # plain-language explanation for new examiners
    action: str         # "" | evidence | analyze | timeline | chat | report
                        #  | settings | brief
    action_label: str   # button text


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def ran_analyzers(db: Database, case_id: int) -> set[str]:
    """Union of analyzer names across every run recorded for the case."""
    out: set[str] = set()
    for r in db.list_runs(case_id):
        try:
            names = json.loads(r["analyzers"] or "[]")
        except (TypeError, ValueError):
            names = []
        if isinstance(names, list):
            out.update(str(n) for n in names)
    return out


def _fmt_bytes(n: int) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:,.0f} {u}" if u == "B" else f"{n:,.1f} {u}"
        n /= 1024
    return f"{n:,.1f} TB"


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------

def evaluate(
    db: Database,
    case_id: int,
    llm_online: bool | None = None,
    max_items: int = 6,
) -> list[GuidanceItem]:
    """Return prioritized guidance for the current case state.

    ``llm_online`` is tri-state: True/False when the UI knows the endpoint's
    reachability (probe result), None when unknown (no hint emitted).
    """
    if not case_id:
        return [GuidanceItem(
            key="no_case", priority=0,
            title="Create a case",
            body="Guidance is per-case. Create or select a case to get "
                 "step-by-step recommendations.",
            action="evidence", action_label="Go",
        )]

    stats = db.case_stats(case_id)
    evidence_rows = db.list_evidence(case_id)
    findings = db.query("SELECT DISTINCT severity FROM findings WHERE case_id=?", (case_id,))
    covered = ran_analyzers(db, case_id)
    runs = db.list_runs(case_id)
    items: list[GuidanceItem] = []

    # -- 0. nothing imported yet ------------------------------------------
    if not evidence_rows:
        items.append(GuidanceItem(
            key="no_evidence", priority=0,
            title="Import your first evidence",
            body="Start on the Evidence page: import event logs, registry "
                 "hives, packet captures, memory dumps, or whole folders. "
                 "Files are copied into the case store, hashed (SHA-256), "
                 "and placed under chain of custody automatically.",
            action="evidence", action_label="Open Evidence",
        ))

    # -- 1. evidence but never analyzed ------------------------------------
    if evidence_rows and not runs:
        items.append(GuidanceItem(
            key="no_runs", priority=1,
            title="Run the analysis pipeline",
            body=f"{len(evidence_rows)} evidence item(s) "
                 f"({_fmt_bytes(stats['evidence_bytes'])}) imported but not "
                 "yet analyzed. The pipeline runs every applicable analyzer "
                 "and records findings, severities, and timeline events.",
            action="analyze", action_label="▶ Run Analysis",
        ))

    # -- 2. LLM endpoint known offline (AI features will fail) --------------
    if llm_online is False and evidence_rows:
        items.append(GuidanceItem(
            key="llm_offline", priority=2,
            title="Local model server offline",
            body="Analysis works without the AI engine, but the chat "
                 "assistant and AI case brief need your local model server. "
                 "Start it (e.g. llama-server) or fix the endpoint in "
                 "Settings, then re-check the connection.",
            action="settings", action_label="Open Settings",
        ))

    # -- 3. evidence kinds whose primary analyzer never ran -----------------
    seen_kinds: set[str] = set()
    for ev in evidence_rows:
        kind = ev["kind"]
        hint = _KIND_HINTS.get(kind)
        if not hint or kind in seen_kinds:
            continue
        aname, label, reason = hint
        if aname not in covered:
            seen_kinds.add(kind)
            items.append(GuidanceItem(
                key=f"kind_{aname}", priority=3,
                title=label, body=reason,
                action="analyze", action_label=label,
            ))

    # -- 4. findings exist but correlation never ran ------------------------
    if findings and "correlate" not in covered:
        sev = {f["severity"] for f in findings}
        hot = ", ".join(s for s in ("critical", "high") if s in sev) or "none"
        items.append(GuidanceItem(
            key="no_correlation", priority=4,
            title="Run the Correlation Engine",
            body=f"{stats['finding_count']} finding(s) are on file but cross-evidence "
                 f"correlation has not run. It links related indicators "
                 f"(shared IPs, accounts, processes) across evidence — the "
                 f"step that turns raw findings into a case story. "
                 f"(Critical/high present: {hot}.)",
            action="analyze", action_label="▶ Run Correlation",
        ))

    # -- 5. findings but empty timeline --------------------------------------
    if findings and stats["timeline_count"] == 0:
        items.append(GuidanceItem(
            key="empty_timeline", priority=5,
            title="Timeline is empty",
            body="Findings carry timestamps but no timeline events were "
                 "recorded. Re-running analysis will rebuild the timeline "
                 "used by the Timeline page and the report.",
            action="analyze", action_label="▶ Re-run Analysis",
        ))

    # -- 6. no AI case brief yet (optional enhancement) ----------------------
    if findings and db.latest_ai_summary(case_id) is None and llm_online is not False:
        items.append(GuidanceItem(
            key="no_brief", priority=6,
            title="Generate an AI case brief",
            body="Optional: ask your local model to synthesize the evidence, "
                 "findings, and timeline into a structured examination brief "
                 "you can file with the case or paste into a report.",
            action="brief", action_label="✦ Generate Brief",
        ))

    # -- 7. no report filed yet ----------------------------------------------
    if findings and not db.list_reports(case_id):
        items.append(GuidanceItem(
            key="no_report", priority=7,
            title="Export a case report",
            body="Analysis is done. Export a self-contained HTML report "
                 "(optionally with an AI narrative) from the Reports page to "
                 "file the case.",
            action="report", action_label="Open Reports",
        ))

    # -- 8. everything done ---------------------------------------------------
    if not items:
        items.append(GuidanceItem(
            key="all_clear", priority=9,
            title="Case looks complete",
            body=f"{len(evidence_rows)} evidence items, "
                 f"{stats['finding_count']} finding(s), timeline and report on file. "
                 "Review the findings and timeline for anything worth "
                 "digging into — or ask the AI assistant about a selected "
                 "finding.",
            action="chat", action_label="Open AI Assistant",
        ))

    items.sort(key=lambda g: g.priority)
    return items[:max_items]
"""Forensic timeline builder.

Merges timestamped findings (EVTX, registry, browser, network, memory,
correlation) into one ordered event stream and exposes:

* ``build_timeline(evidence_ids)`` — the merged, deduped, ordered list used by
  the timeline view and the report.
* ``timeline_events(db, evidence_ids, limit)`` — DB-backed query.
* Gap detection: consecutive events separated by > GAP_THRESHOLD get a
  ``timeline_gap`` annotation (useful for "dormant implant" analysis).

Dedupe rule: same (source, source_ref) within 2 seconds collapses to one event,
keeping the highest-severity variant.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional

GAP_THRESHOLD = timedelta(days=2)
SOURCE_ORDER = {"evtx": 0, "registry": 1, "browser": 2, "network": 3,
                "memory": 4, "correlation": 5, "file": 6}


def _parse(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def merge_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort by timestamp, collapse near-duplicates, keep highest severity."""
    ranked = sorted(events, key=lambda e: (_parse(e.get("timestamp_utc") or "") or
                                           datetime.min.replace(tzinfo=timezone.utc)))
    from analysis.base import SEV_RANK
    out: list[dict[str, Any]] = []
    for ev in ranked:
        dt = _parse(ev.get("timestamp_utc") or "")
        if dt is None:
            continue
        dup = False
        if out:
            prev = out[-1]
            pdt = _parse(prev.get("timestamp_utc") or "")
            if (pdt and abs((dt - pdt).total_seconds()) <= 2
                    and prev.get("source") == ev.get("source")
                    and prev.get("source_ref") == ev.get("source_ref")):
                if SEV_RANK.get(ev.get("severity", "informational"), 0) > \
                   SEV_RANK.get(prev.get("severity", "informational"), 0):
                    out[-1] = ev
                dup = True
        if not dup:
            out.append(ev)
    return out


def annotate_gaps(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Insert ``timeline_gap`` pseudo-events after long dormant periods."""
    result: list[dict[str, Any]] = []
    prev_dt: Optional[datetime] = None
    for ev in events:
        dt = _parse(ev.get("timestamp_utc") or "")
        if prev_dt and dt and (dt - prev_dt) > GAP_THRESHOLD:
            result.append({
                "timestamp_utc": _iso(prev_dt),
                "title": "Timeline gap",
                "description": (f"Dormant period of {_fmt_gap(dt - prev_dt)} "
                                f"before the next recorded event."),
                "severity": "informational",
                "category": "gap",
                "source": "timeline",
                "source_ref": "gap",
                "evidence_id": ev.get("evidence_id"),
                "finding_id": None,
            })
        result.append(ev)
        if dt:
            prev_dt = dt
    return result


def timeline_events(db, evidence_ids: list[int], limit: int = 50_000,
                    order: str = "asc") -> list[dict[str, Any]]:
    """Fetch timestamped findings for the given evidence rows (DB query)."""
    qmarks = ",".join("?" * len(evidence_ids)) if evidence_ids else ""
    where = f"timestamp_utc IS NOT NULL"
    if evidence_ids:
        where += f" AND evidence_id IN ({qmarks})"
    direction = "ASC" if order != "desc" else "DESC"
    rows = db.query(
        f"SELECT * FROM findings WHERE {where} ORDER BY timestamp_utc {direction} LIMIT ?",
        (*evidence_ids, limit),
    ) if evidence_ids else db.query(
        f"SELECT * FROM findings WHERE {where} ORDER BY timestamp_utc {direction} LIMIT ?",
        (limit,),
    )
    events = [dict(r) for r in rows]
    # findings rows carry ``analyzer``; timeline events use ``source`` — normalise
    for e in events:
        e.setdefault("source", e.get("analyzer") or e.get("timeline_source") or "finding")
    return events


def build_timeline(db, evidence_ids: list[int], limit: int = 50_000) -> list[dict[str, Any]]:
    """Full pipeline: query -> merge -> gap-annotate -> sort."""
    events = timeline_events(db, evidence_ids, limit=limit)
    events = merge_events(events)
    events = annotate_gaps(events)
    events.sort(key=lambda e: e.get("timestamp_utc") or "")
    return events


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fmt_gap(td: timedelta) -> str:
    secs = td.total_seconds()
    if secs < 3600:
        return f"{secs / 60:.0f} minutes"
    if secs < 86_400:
        return f"{secs / 3600:.1f} hours"
    return f"{secs / 86400:.1f} days"
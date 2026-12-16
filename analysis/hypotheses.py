"""Deterministic investigation-hypothesis seeding (Evidence Intelligence v1).

Hypotheses live in the ``hypotheses`` table and are tiered:

* **fact**       — directly observed in the artifacts (e.g. byte-identical
                   content across two evidence items).
* **inference**  — supported reasoning over findings (shared identity,
                   shared infrastructure, temporal proximity).
* **unverified** — possibilities awaiting evidence (coverage gaps: artifact
                   kinds never imported).

Two origins:

* ``seed``     — derived deterministically from the case's correlation
                  findings and evidence-kind coverage gaps.  Re-seeded on
                  every analysis run via upsert on ``(case_id, dedupe_key)``;
                  examiner status transitions (proposed/supported/confirmed/
                  refuted) survive re-seeding.
* ``examiner`` — created or edited by hand in the UI (dedupe_key NULL);
                  never touched by the seeder.

The seeder only READS findings/evidence — it never writes to either, so
original artifacts and finding records stay immutable (evidence-integrity
guarantee).  Confidence values are fixed per classification rule, never
invented by a model.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

__all__ = ["refresh_seeded_hypotheses", "TIER_ORDER", "STATUS_ORDER"]

TIER_ORDER = ("fact", "inference", "unverified")
STATUS_ORDER = ("proposed", "supported", "confirmed", "refuted")

# fixed confidences per classification rule (deterministic — not model output)
CONF_USER = 0.60
CONF_INDICATOR = 0.55
CONF_HASH = 0.75
CONF_TEMPORAL = 0.45
CONF_BURST = 0.50
CONF_PROCNET = 0.50
CONF_GAP = 0.30

MAX_GAP_SEEDS = 3

_HASH_RE = re.compile(r"sha-?256|shared file hash", re.I)
_BURST_RE = re.compile(r"burst", re.I)
_PROCNET_RE = re.compile(r"process.*network|network.*process|beacon", re.I)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ids(blob: Any) -> list[int]:
    try:
        v = json.loads(blob) if isinstance(blob, str) else (blob or [])
        return [int(x) for x in v]
    except Exception:
        return []


def _fmt_ev(ids: list[int]) -> str:
    return ", ".join(f"E{i}" for i in ids) if ids else "—"


def _fmt_fd(ids: list[int]) -> str:
    return ", ".join(f"F{i}" for i in ids) if ids else "—"


# ---------------------------------------------------------------------------
# seed source 1: correlation findings -> inference hypotheses
# ---------------------------------------------------------------------------

def _classify(f: dict) -> dict | None:
    """Map a correlate finding to a seed spec, or None if not seedable."""
    extra: dict = {}
    try:
        extra = json.loads(f["extra"] or "{}")
    except Exception:
        extra = {}
    title = f["title"] or ""
    desc = f["description"] or ""
    eids = [int(x) for x in (extra.get("evidence_ids") or [])]
    if not eids and f["evidence_id"]:
        eids = [int(f["evidence_id"])]
    fid = int(f["id"])

    cross = extra.get("cross") or ""
    if cross == "username" or (extra.get("user") and len(eids) >= 2):
        user = extra.get("user") or title
        return {
            "key": f"seed:corr:case:user:{str(user).lower()}",
            "statement": (
                f"Activity across evidence items {_fmt_ev(eids)} is attributable"
                f" to a single identity ('{user}')."
            ),
            "rationale": (
                f"Username '{user}' appears in {len(eids)} distinct evidence"
                f" item(s) (deterministic username correlation)."
                " Confirm by inspecting the user-bearing fields of each artifact."
            ),
            "tier": "inference", "confidence": CONF_USER,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    if cross == "temporal" or extra.get("window_min"):
        t0 = extra.get("t0") or "?"
        t1 = extra.get("t1") or "?"
        return {
            "key": f"seed:corr:case:time:{extra.get('window_min')}:{'-'.join(map(str, sorted(eids)))}",
            "statement": (
                f"Evidence items {_fmt_ev(eids)} show activity inside one"
                f" {extra.get('window_min')}-minute window ({t0} → {t1}) —"
                " possibly a single coordinated session."
            ),
            "rationale": (
                f"{extra.get('events', '?')} timestamped events from"
                f" {len(eids)} evidence item(s) fall within a"
                f" {extra.get('window_min')}-minute sliding window. Verify"
                " against the timeline before treating them as one session."
            ),
            "tier": "inference", "confidence": CONF_TEMPORAL,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    if _HASH_RE.search(title) or _HASH_RE.search(desc) or extra.get("sha256"):
        sha = (extra.get("sha256") or "")[:16]
        return {
            "key": f"seed:corr:case:hash:{sha or fid}",
            "statement": (
                f"Evidence items {_fmt_ev(eids)} contain byte-identical content"
                f" (SHA-256 {sha}…) — copying or movement between the artifacts"
                " is directly observed."
            ),
            "rationale": (
                "Two evidence items share the same SHA-256. Content identity is"
                " directly observed; attribution to a subject or transfer"
                " mechanism remains inference."
            ),
            "tier": "fact", "confidence": CONF_HASH,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    if len(eids) >= 2:
        val = extra.get("value") or extra.get("indicator") or title
        return {
            "key": f"seed:corr:case:ind:{str(val).lower()[:80]}",
            "statement": (
                f"The indicator '{val}' observed across evidence items"
                f" {_fmt_ev(eids)} points to shared external infrastructure"
                " (possible C2, staging or exfil destination)."
            ),
            "rationale": (
                f"Indicator '{val}' appears in findings attributed to"
                f" {len(eids)} distinct evidence item(s). Co-occurrence alone"
                " proves neither execution nor intent — confirm per artifact."
            ),
            "tier": "inference", "confidence": CONF_INDICATOR,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    if _BURST_RE.search(title) or _BURST_RE.search(desc):
        return {
            "key": f"seed:corr:evid:{fid}:burst",
            "statement": (
                f"A burst of correlated activity in evidence item(s)"
                f" {_fmt_ev(eids)} suggests automated or coordinated behavior."
            ),
            "rationale": (
                f"Correlate analyzer detected a burst: {desc[:200]}"
                " Burst density alone does not prove automation — check"
                " scheduled-task or scheduler artifacts."
            ),
            "tier": "inference", "confidence": CONF_BURST,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    if _PROCNET_RE.search(title) or _PROCNET_RE.search(desc):
        return {
            "key": f"seed:corr:evid:{fid}:procnet",
            "statement": (
                f"Process/network correlation in evidence item(s)"
                f" {_fmt_ev(eids)} suggests a process reaching the network —"
                " possibly C2 or beaconing."
            ),
            "rationale": (
                f"Correlate analyzer linked process and network activity:"
                f" {desc[:200]} Confirm with packet-capture or logon data."
            ),
            "tier": "inference", "confidence": CONF_PROCNET,
            "evidence_ids": eids, "finding_ids": [fid],
        }
    return None


# ---------------------------------------------------------------------------
# seed source 2: evidence-kind coverage gaps -> unverified hypotheses
# ---------------------------------------------------------------------------

_GAP_SPECS = [
    ("network", "packet capture",
     lambda label, kind: kind == "pcap" or label.lower().endswith((".pcap", ".pcapng", ".cap")),
     "Network activity is unobserved — no packet capture has been imported;"
     " traffic-borne indicators (C2 beacons, exfil, DNS tunnelling) may be"
     " invisible to this analysis."),
    ("evtx", "Windows event logs",
     lambda label, kind: kind == "evtx" or label.lower().endswith(".evtx"),
     "Host logon and service activity is unobserved — no Windows event log"
     " imported; interactive logons, service installs and process creation"
     " may be missed."),
    ("registry", "user registry hives",
     lambda label, kind: kind == "registry_hive"
     or label.lower().endswith((".dat", ".hive", ".bak"))
     or label.lower() in {"software", "system", "sam", "security", "default",
                          "ntuser", "ntuser.dat", "amcache", "usrclass"},
     "Registry persistence and execution traces are unobserved — no user"
     " hive imported; Run keys, UserAssist and AMCache artifacts may be missed."),
    ("browser", "browser artifacts",
     lambda label, kind: label.lower() in {
         "history", "history.sqlite", "places.sqlite", "downloads.sqlite",
         "cookies.sqlite", "index.dat", "favicons.sqlite"}
     or label.lower().endswith(("history", "places.sqlite")),
     "Browser history is unobserved — no browser artifact imported; web-based"
     " access and downloads may be missed."),
    ("memory", "memory image",
     lambda label, kind: kind == "memory_dump"
     or label.lower().endswith((".raw", ".mem", ".vmem", ".memdump")),
     "In-memory artifacts are unobserved — no memory image imported; volatile"
     " process, injection and live-connection artifacts may be missed."),
    ("disk", "disk image",
     lambda label, kind: kind == "disk_image"
     or label.lower().endswith((".e01", ".vhd", ".vhdx", ".vmdk", ".dd")),
     "Filesystem-level artifacts beyond the imported items are unobserved —"
     " no disk image imported."),
]


def _gap_seeds(evidence_rows: list) -> list[dict]:
    present = set()
    for e in evidence_rows:
        label = (e["label"] or "").strip()
        kind = e["kind"] or ""
        for name, _art, pred, _stmt in _GAP_SPECS:
            try:
                if pred(label, kind):
                    present.add(name)
            except Exception:
                pass
    seeds = []
    for name, artifact, _pred, statement in _GAP_SPECS:
        if name in present:
            continue
        seeds.append({
            "key": f"seed:gap:{name}",
            "statement": statement,
            "rationale": (
                f"Deterministic coverage check: no {artifact} evidence item is"
                " present in this case. Import one (or record the limitation)"
                " to move this hypothesis toward confirmed or refuted."
            ),
            "tier": "unverified", "confidence": CONF_GAP,
            "evidence_ids": [], "finding_ids": [],
        })
        if len(seeds) >= MAX_GAP_SEEDS:
            break
    return seeds


# ---------------------------------------------------------------------------
# seeder
# ---------------------------------------------------------------------------

_UPSERT = """
INSERT INTO hypotheses (case_id, statement, rationale, tier, status, confidence,
                        origin, evidence_ids, finding_ids, dedupe_key,
                        created_at, updated_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(case_id, dedupe_key) DO UPDATE SET
    statement    = excluded.statement,
    rationale    = excluded.rationale,
    tier         = excluded.tier,
    confidence   = excluded.confidence,
    evidence_ids = excluded.evidence_ids,
    finding_ids  = excluded.finding_ids,
    updated_at   = excluded.updated_at
"""


def refresh_seeded_hypotheses(db, case_id: int) -> dict:
    """Re-derive every seeded hypothesis for the case. Idempotent.

    Examiner-origin rows (dedupe_key NULL) are never modified. Returns
    ``{created, updated, total}``.
    """
    specs: list[dict] = []
    seen_keys: set[str] = set()

    for f in db.list_findings(case_id):
        if (f["analyzer"] or "") != "correlate":
            continue
        spec = _classify(dict(f))
        if spec and spec["key"] not in seen_keys:
            seen_keys.add(spec["key"])
            specs.append(spec)

    specs.extend(_gap_seeds(list(db.list_evidence(case_id))))

    existing = {
        r["dedupe_key"]: r["id"]
        for r in db.query(
            "SELECT id, dedupe_key FROM hypotheses"
            " WHERE case_id=? AND origin='seed'", (case_id,),
        )
        if r["dedupe_key"]
    }

    now = _now()
    created = updated = 0
    for spec in specs:
        key = spec["key"]
        params = (
            case_id, spec["statement"], spec["rationale"], spec["tier"],
            "proposed", float(spec["confidence"]), "seed",
            json.dumps(spec["evidence_ids"]), json.dumps(spec["finding_ids"]),
            key, now, now,
        )
        if key in existing:
            updated += 1
        else:
            created += 1
        db.execute(_UPSERT, params)
    db.conn.commit()

    total = int(db.query_one(
        "SELECT COUNT(*) AS n FROM hypotheses WHERE case_id=?", (case_id),
    )["n"])
    return {"created": created, "updated": updated, "total": total}
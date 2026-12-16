"""Read-only review of shared content and job records in a single case."""
from collections import defaultdict
from dataclasses import dataclass
import re

from .documents import BUDGET, LIMIT, safe, verified
from .incident import assess, parse, stamp, supporting_events

REQUEST = re.compile(
    r"\b(?:transfers?|transferred|transferring|copied between|file movement|"
    r"shared files?|which files (?:connect|link)|compare (?:the )?(?:two )?sources)\b", re.I
)
MAX_FILES = 256
MAX_GROUPS = 12


@dataclass(frozen=True)
class Decision:
    level: str
    explanation: str


def evaluate(log, verified_by_hash, conflicts, partial):
    """Evaluate only the narrow claim that queue and acceptance are linked."""
    sent = [event for event in log if event.action == "queue"]
    received = [event for event in log if event.action == "accepted"]
    if len(sent) != 1 or len(received) != 1:
        return Decision("Unresolved", "Need one queue record and one acceptance for the same job.")
    a, b = sent[0], received[0]
    if a.digest and b.digest and a.digest != b.digest:
        return Decision("Conflicting", "The recorded digests differ. Check for revisions or separate attempts.")
    if a.time and b.time and a.time > b.time:
        return Decision("Conflicting", "Acceptance predates the queue. Verify clocks and time zones.")
    if conflicts or any(event.action == "rejected" for event in log):
        return Decision("Conflicting", "Resolve the competing records before linking these steps.")
    if not (a.digest and b.digest and a.time and b.time and a.time < b.time):
        return Decision("Unresolved", "Need two full hashes and strictly ordered times with UTC offsets.")
    if partial:
        return Decision("Limited", "Incomplete coverage prevents a firm assessment.")
    if a.source == b.source or not {a.source, b.source} <= verified_by_hash.get(a.digest, set()):
        return Decision("Limited", "The logs agree, but two distinct log sources with matching file copies were not verified.")
    return Decision("Corroborated", f"Queue [E{a.source}] precedes acceptance [E{b.source}]. "
                    "Both logs and both managed copies agree on the content. Verify log authenticity independently.")


def _inventory(db, cid, ids):
    sql = """SELECT f.id, f.evidence_id, f.sha256, f.rel_path, f.size_bytes,
                    e.stored_path, e.case_id, e.kind, e.label, e.status
             FROM evidence e LEFT JOIN evidence_files f
               ON f.evidence_id=e.id AND f.is_directory=0 WHERE e.case_id=?"""
    if ids:
        sql += " AND e.id IN (" + ",".join("?" for _ in ids) + ")"
    return db.query(sql + " ORDER BY e.id,f.id LIMIT ?", (cid, *ids, MAX_FILES + 1))


def review(db, cid, question="Transfer review"):
    requested = set(re.findall(r"\bE(\d+)\b", question, re.I))
    if len(requested) > 12 or any(len(i) > 12 for i in requested):
        return "## Transfer review\nSelect up to 12 evidence IDs."
    ids = sorted(map(int, requested))
    rows = _inventory(db, cid, ids)
    sources = {r["evidence_id"] for r in rows if r["status"] == "ready" and r["id"]}
    if set(ids) - sources:
        return "## Transfer review\nSelected evidence unavailable in this case or outside review limits."
    docs, files = [], defaultdict(list)
    budget = BUDGET
    missed = 0
    for row in rows[:MAX_FILES]:
        size = row["size_bytes"]
        if row["status"] != "ready" or not row["id"] or size is None or not 0 <= size <= min(budget, LIMIT):
            missed += 1
            continue
        budget -= size
        text = row["rel_path"].lower().endswith((".md", ".txt", ".log", ".csv", ".tsv"))
        try:
            value = verified(db, row, binary=not text)
        except (OSError, ValueError, RuntimeError):
            missed += 1
            continue
        if text:
            docs.append((row, value))
        files[row["sha256"]].append(row)

    partial = bool(missed or len(rows) > MAX_FILES)
    out = ["## Transfer review"]
    if partial:
        out.append("Partial review. Some files were unavailable, changed, unreadable or outside the review limits.")
    out.append(f"Rechecked {sum(map(len, files.values()))} managed copies against their intake SHA-256. "
               "Scope is limited to the selected case records and supported log formats.")
    if not files:
        return "\n".join(out + ["Insufficient evidence. No files could be verified."])
    warnings = set()
    events, policies = parse(docs, warnings)
    if warnings:
        partial = True
        out.append("Partial review. Malformed log rows require manual review.")
    jobs = {e.job for e in events}
    asked = set(re.findall(r"\b(?:job|ticket)\s*#?(\d+)\b", question, re.I))
    active = {e.job for e in events if e.action in {"queue", "preview", "hold"}}
    candidates = asked or active or jobs
    job = next(iter(candidates)) if len(candidates) == 1 else None
    matches = {sha: {r["evidence_id"] for r in group} for sha, group in files.items()}
    shared = sorted(sha for sha, owners in matches.items() if len(owners) > 1)
    if asked and (not job or job not in jobs):
        return "\n".join(out + ["Specify one recorded job number. No assessment made."])
    if job:
        parts, log = assess(docs, events, policies, job)
        more, flags = supporting_events(db, cid, docs, log, job)
        issues = parts["overview"] + flags
        holds = [e for e in log if e.action == "hold"]
        receipts = [e for e in log if e.action == "accepted"]
        reversed_hold = len(receipts) == 1 and receipts[0].time is not None and any(
            e.time and e.time < receipts[0].time for e in holds)
        decision = evaluate(log, matches, bool(flags) or reversed_hold, partial)
        out += [f"## Job {job} · strength of transfer evidence", decision.level + " — " + decision.explanation]
        if len(jobs) > 1:
            out.append("Other jobs excluded. Specify a job number to change scope.")
        digests = {e.digest for e in log if e.digest}
        shared = [sha for sha in shared if sha in digests]
        out += ["## Supporting records"] + ["- " + s for s in parts["delivery"] + parts["exposure"]]
        out += ["## Conflicts and alternatives"] + (["- " + s for s in issues] or
                ["No discrepancy detected in the checked records. Separate imports from a common source remain possible."])
        out += ["## Sequence · UTC"]
        ordered = sorted(log + more, key=lambda e: (e.time is None, e.time))
        for e in ordered[:20]:
            out.append(f"- {stamp(e.time)} · {e.action} · {e.filename} {e.citation}")
        if len(ordered) > 20:
            out.append("Only the first 20 entries are displayed.")
        out.extend(parts["time"])
        out.extend(parts["actor"])
    elif jobs:
        out.append("Multiple jobs. Specify a single job number for a conclusion. Recognized jobs: " +
                   ", ".join(sorted(jobs)[:12]))
    else:
        out.append("Unresolved — no supported queue and intake sequence. Copies can also share a common origin.")

    out.append("## Matching files across evidence items")
    for sha in shared[:MAX_GROUPS]:
        group = files[sha]
        # Show one path per distinct source first, even for repeated local copies.
        first = {}
        for row in group:
            first.setdefault(row["evidence_id"], row)
        paths = [f"[E{eid}] {safe(r['label'])} / {safe(r['rel_path'])}" for eid, r in list(first.items())[:6]]
        out.extend(["- " + "  ↔  ".join(paths), "SHA-256 " + sha])
        if len(group) > len(paths):
            out.append(f"{len(group)-len(paths)} additional copies omitted.")
    if not shared:
        out.append("No reverified cross-source match in scope. This cannot rule out a transfer.")
    if len(shared) > MAX_GROUPS:
        out.append(f"{len(shared)-MAX_GROUPS} more groups omitted.")
    out += ["## Open questions and next checks",
            "A hash match alone establishes neither direction nor attribution. Evidence items may represent the same device.",
            "Who had access? Check authenticated sessions and access logs. Was the file opened or released? "
            "Request the destination audit and spool history. A hold cannot establish permanent containment.",
            "Confidentiality depends on the applicable policy. Verify it separately. Strength labels describe the records, not probabilities."]
    return "\n".join(out)

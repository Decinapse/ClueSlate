"""Cross-source correlation engine.

Runs after all analyzers have persisted findings into the case database and
produces the second class of findings — relationships that only become visible
when evidence from several artifacts is joined:

* **Account correlation** — a username seen in event logs AND in UserAssist /
  SAM / browser download refs ties execution traces to logon events.
* **Time-window bursts** — N+ findings of the same category within a sliding
  window indicate an activity spike (e.g. many failed logons in minutes).
* **Host/endpoint correlation** — same computer name across EVTX + registry +
  browser artifacts confirms one host's artifacts.
* **Process ↔ network** — Sysmon process-creation events followed by outbound
  connections from the same image within seconds.

Correlation findings are themselves findings (category ``correlation``) with
``source_ref`` pointing at the contributing records, so they flow into the
timeline, report and chat grounding like everything else.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Optional

from analysis.base import Analyzer, AnalyzerContext, Finding, SEV_RANK

BURST_WINDOW_MIN = 60          # minutes for burst detection
BURST_THRESHOLD = 15           # findings of one category in window => burst
PROCESS_NETWORK_WINDOW_S = 120  # seconds for process -> network correlation

USER_RE = re.compile(r"(?i)(?:[\\/@]|user[=:\s]+|account[=:\s]+|target[=:\s]+)"
                     r"([a-z0-9._-]{2,32})(?:[\\/@'\"\s,;:]|$)")
COMPUTER_RE = re.compile(r"(?i)computer[=:]\s*([a-z0-9._-]{2,32})")

# -- case-level indicator correlation ---------------------------------------
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")
DOMAIN_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|ru|cc|top|xyz|io|co|uk|de|fr|nl|cn|su|me|dev|app"
    r"|gov|mil|edu|local|lan|internal)(?:\.[a-z]{2})?\b")
# values too generic to be worth correlating
_SKIP_INDICATORS = {"127.0.0.1", "0.0.0.0", "255.255.255.255", "localhost"}


def correlate_indicators(db, case_id: int) -> list[Finding]:
    """Case-level cross-evidence joins run once per analysis run.

    Joins indicators (IPs, URLs, domains, file hashes) observed in the
    *findings text* and the evidence-file inventory across **different
    evidence items** — the classic "same C2 IP seen in three artifacts"
    correlation that the per-evidence :class:`Correlate` pass cannot see.

    Returns plain :class:`Finding` objects (dedupe keys are case-stable so
    repeated runs collapse them); the pipeline persists them.
    """
    findings = _indicator_findings(db, case_id)
    findings += _hash_findings(db, case_id)
    return findings


def _indicator_findings(db, case_id: int) -> list[Finding]:
    # indicator -> {evidence_id: set(analyzers)}
    hits: dict[tuple, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
    for row in db.list_findings(case_id):
        r = dict(row)
        text = f"{r.get('title', '')} {r.get('description', '')} {r.get('source_ref', '')}"
        ev_id = r.get("evidence_id") or 0
        analyzer = r.get("analyzer", "")
        # URLs first so their embedded IPs are not double-counted
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;:")
            hits[("url", url.lower())][ev_id].add(analyzer)
        masked = URL_RE.sub(" ", text)
        for m in IP_RE.finditer(masked):
            ip = m.group(0)
            if ip in _SKIP_INDICATORS or any(int(p) > 255 for p in ip.split(".")):
                continue
            hits[("ip", ip)][ev_id].add(analyzer)
        for m in DOMAIN_RE.finditer(masked):
            dom = m.group(0).lower().strip(".")
            if dom in _SKIP_INDICATORS:
                continue
            hits[("domain", dom)][ev_id].add(analyzer)

    out: list[Finding] = []
    for (kind, value), by_ev in sorted(hits.items()):
        real_evs = {k: v for k, v in by_ev.items() if k}
        if len(real_evs) < 2:
            continue  # needs at least two distinct evidence items
        sev = "high" if len(real_evs) >= 3 else "medium"
        label_of = {int(r["id"]): (r["label"] or f"evidence #{r['id']}")
                    for r in db.list_evidence(case_id)}
        where = ", ".join(sorted(label_of.get(e, f"evidence #{e}") for e in real_evs))
        out.append(Finding(
            analyzer="correlate",
            title=f"Indicator correlation: {kind} '{value}'",
            description=(f"Indicator '{value}' ({kind}) appears in findings from "
                         f"{len(real_evs)} evidence items: {where}. "
                         f"Cross-artifact agreement strengthens the indicator."),
            severity=sev, category="correlation",
            source_ref=f"{kind}={value} | evidence: {where}",
            dedupe_key=f"corr:case:{kind}:{value}",
            extra={"indicator_kind": kind, "indicator": value,
                   "evidence_ids": sorted(real_evs),
                   "analyzers": sorted({a for v in real_evs.values() for a in v})},
        ))
    return out


def _hash_findings(db, case_id: int) -> list[Finding]:
    """Identical files (by SHA-256) present in more than one evidence item."""
    by_hash: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for r in db.list_evidence(case_id):
        ev = dict(r)
        if ev["status"] != "ready":
            continue
        from clueslate.ai.documents import safe
        for fr in db.list_evidence_files(ev["id"]):
            sha = dict(fr).get("sha256")
            if sha and re.fullmatch("[a-fA-F0-9]{64}",sha) and not fr["is_directory"]:
                by_hash[sha.lower()].append((ev["id"], f"[E{ev['id']}] {safe(ev['label'])} / {safe(fr['rel_path'])}"))
    out: list[Finding] = []
    for sha, places in sorted(by_hash.items()):
        evs = {e for e, _ in places}
        if len(evs) < 2:
            continue
        where = " ↔ ".join(list(dict(places).values())[:6])
        if len(places) > min(len(evs), 6):
            where += f" (+{len(places)-min(len(evs),6)} other copies)"
        out.append(Finding(
            analyzer="correlate",
            title=f"Shared file hash: {sha[:16]}…",
            description=(f"Identical file (SHA-256 {sha}) found in {len(evs)} evidence "
                         f"items: {where}. Saved hashes alone cannot establish direction or authorship."),
            severity="medium", category="correlation",
            source_ref=f"sha256={sha} | {where}",
            dedupe_key=f"corr:case:hash:{sha}",
            extra={"sha256": sha, "evidence_ids": sorted(evs)},
        ))
    return out


class Correlate(Analyzer):
    name = "correlate"
    display_name = "Correlation Engine"
    description = "Cross-artifact joins, bursts, process↔network"

    def applicable(self, ev: dict[str, Any]) -> bool:
        return True  # case-level, not per-evidence (though it runs per evidence row)

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        findings: list[Finding] = []
        rows = ctx.db.findings(ev["id"])
        if len(rows) < 2:
            return findings
        evidence_id = ev["id"]
        fid = f"corr:{evidence_id}"

        parsed: list[tuple[dict, datetime]] = []
        for r in rows:
            row = dict(r)
            dt = _parse_ts(row.get("timestamp_utc") or "")
            parsed.append((row, dt))

        findings += self._user_correlation(parsed, evidence_id, fid)
        findings += self._computer_correlation(parsed, evidence_id, fid)
        findings += self._bursts(parsed, evidence_id, fid)
        findings += self._process_network(parsed, evidence_id, fid)
        return findings

    # ------------------------------------------------------------------
    def _user_correlation(self, parsed, evidence_id, fid) -> list[Finding]:
        by_user: dict[str, set[str]] = defaultdict(set)
        for r, _ in parsed:
            text = f"{r.get('title', '')} {r.get('description', '')} {r.get('source_ref', '')}"
            for m in USER_RE.finditer(text):
                u = m.group(1).lower().strip(".-_")
                if u in ("?", "-", "0", "none", "null", "localhost", "system",
                          "local", "anonymous", "administrators", "users"):
                    continue
                by_user[u].add(r.get("category", "general"))
        findings: list[Finding] = []
        for user, cats in by_user.items():
            if len(cats) >= 3:  # appears across 3+ artifact categories
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Account correlation: '{user}'",
                    description=(f"Username '{user}' appears across {len(cats)} artifact "
                                 f"categories: {', '.join(sorted(cats))}. Ties execution, "
                                 f"logon and network activity to one identity."),
                    severity="medium", category="correlation",
                    source_ref=f"user={user}",
                    dedupe_key=f"{fid}:user:{user}",
                    extra={"user": user, "categories": sorted(cats)},
                ))
        return findings

    def _computer_correlation(self, parsed, evidence_id, fid) -> list[Finding]:
        by_host: dict[str, set[str]] = defaultdict(set)
        for r, _ in parsed:
            text = f"{r.get('title', '')} {r.get('description', '')} {r.get('source_ref', '')}"
            m = COMPUTER_RE.search(text)
            if m:
                by_host[m.group(1).lower()].add(r.get("analyzer", ""))
        findings: list[Finding] = []
        for host, analyzers in by_host.items():
            if len(analyzers) >= 2:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Endpoint correlation: {host}",
                    description=(f"Computer name '{host}' appears in artifacts from "
                                 f"{len(analyzers)} analyzers: {', '.join(sorted(analyzers))}."),
                    severity="low", category="correlation",
                    source_ref=f"computer={host}",
                    dedupe_key=f"{fid}:host:{host}",
                    extra={"computer": host, "analyzers": sorted(analyzers)},
                ))
        return findings

    def _bursts(self, parsed, evidence_id, fid) -> list[Finding]:
        by_cat: dict[str, list[datetime]] = defaultdict(list)
        for r, dt in parsed:
            if dt and r.get("category") not in (None, "correlation", "inventory", "error"):
                by_cat[r.get("category")].append(dt)
        findings: list[Finding] = []
        for cat, dts in by_cat.items():
            if len(dts) < BURST_THRESHOLD:
                continue
            dts.sort()
            # sliding window
            best: Optional[tuple[int, datetime, datetime]] = None
            j = 0
            for i in range(len(dts)):
                while dts[i] - dts[j] > _td(minutes=BURST_WINDOW_MIN):
                    j += 1
                count = i - j + 1
                if count >= BURST_THRESHOLD and (best is None or count > best[0]):
                    best = (count, dts[j], dts[i])
            if best:
                count, start, end = best
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Activity burst: {count} '{cat}' findings in {BURST_WINDOW_MIN} min",
                    description=(f"{count} correlated '{cat}' findings between "
                                 f"{_iso(start)} and {_iso(end)} — a sustained activity "
                                 f"window rather than isolated events."),
                    severity="medium" if count < BURST_THRESHOLD * 3 else "high",
                    category="correlation",
                    source_ref=f"category={cat} count={count}",
                    dedupe_key=f"{fid}:burst:{cat}:{start:%Y%m%d%H%M}",
                    timestamp_utc=_iso(start), timeline_source="correlation",
                    extra={"category": cat, "count": count,
                           "window": [_iso(start), _iso(end)]},
                ))
        return findings

    def _process_network(self, parsed, evidence_id, fid) -> list[Finding]:
        """Sysmon/Suspicious process creation followed by network findings from
        the same image within PROCESS_NETWORK_WINDOW_S."""
        procs: list[tuple[datetime, str, dict]] = []
        nets: list[tuple[datetime, str, dict]] = []
        for r, dt in parsed:
            if not dt:
                continue
            text = f"{r.get('title', '')} {r.get('description', '')}"
            if r.get("category") == "process":
                procs.append((dt, text.lower(), r))
            elif r.get("category") == "network":
                nets.append((dt, text.lower(), r))
        findings: list[Finding] = []
        if not procs or not nets:
            return findings
        procs.sort(key=lambda x: x[0])
        matched = 0
        for p_dt, p_text, p_row in procs[:2000]:
            # extract image name from the process finding
            m = re.search(r"[\\/]?([a-z0-9._-]{3,40}\.exe)", p_text)
            if not m:
                continue
            image = m.group(1)
            for n_dt, n_text, n_row in nets:
                if 0 <= (n_dt - p_dt).total_seconds() <= PROCESS_NETWORK_WINDOW_S:
                    if image.split(".")[0] in n_text or image in n_text:
                        matched += 1
                        findings.append(Finding(
                            analyzer=self.name,
                            title=f"Process→network: {image} within {PROCESS_NETWORK_WINDOW_S}s",
                            description=(f"'{image}' created at {_iso(p_dt)} and network "
                                         f"activity referencing it at {_iso(n_dt)} — "
                                         f"{n_row.get('title', '')[:100]}"),
                            severity="high", category="correlation",
                            source_ref=f"proc={image} net={n_row.get('source_ref', '')[:80]}",
                            dedupe_key=f"{fid}:pn:{image}:{_iso(n_dt)}",
                            timestamp_utc=_iso(p_dt), timeline_source="correlation",
                            extra={"image": image,
                                   "process": p_row.get("title", "")[:160],
                                   "network": n_row.get("title", "")[:160]},
                        ))
                        if matched >= 50:
                            return findings
        return findings


# ---------------------------------------------------------------------------
def _parse_ts(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _td(minutes: int = 0, seconds: int = 0):
    from datetime import timedelta
    return timedelta(minutes=minutes, seconds=seconds)
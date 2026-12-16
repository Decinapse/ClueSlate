"""Windows EVTX event log analyzer.

Parses .evtx files with the Rust-backed ``evtx`` crate (python-evtx 0.17) and
applies a forensic rule table over the System/Security/Sysmon event families.
Records are read as XML through ``PyEvtxParser.records()`` (dicts with an
``event_record_id``, ``timestamp`` and ``data`` XML string), parsed with
ElementTree, and every rule match becomes a :class:`Finding` that cites the
record id, event id, provider and computer — and (when it has a timestamp)
also lands on the case timeline.

Correlation passes (run after the per-record pass, bounded):
* repeated failed logons per target account  -> brute force
* suspicious process-creation command lines  -> loader/obfuscation indicators
* log clearing (1102/104)                    -> anti-forensics
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any, Iterable, Optional

from analysis.base import Analyzer, AnalyzerContext, Finding, normalize_iso

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

DEFAULT_MAX_RECORDS = 500_000
BRUTE_FORCE_THRESHOLD = 8          # failed 4625s per target account
BEACON_MIN_PACKETS = 8             # (used by pcap; kept here for docs)

# ---------------------------------------------------------------------------
# rule table: eid -> rule spec
# ---------------------------------------------------------------------------

# severity levels: informational / low / medium / high / critical
RULES: dict[int, dict[str, Any]] = {
    # -- security logon family ------------------------------------------
    4624: dict(sev="low", cat="logon", title="Successful logon ({logon_type})",
               desc="Logon type {logon_type}: {target_user} on {computer}.",
               ts_field="TimeCreated", per_record=True),
    4625: dict(sev="medium", cat="logon", title="Failed logon ({target_user})",
               desc="Failed logon for {target_user} from {ip} on {computer}.",
               ts_field="TimeCreated", per_record=True),
    4648: dict(sev="high", cat="logon", title="Explicit credential logon (runas)",
               desc="{target_user} used explicit credentials (runas/netonly) to {ip}.",
               ts_field="TimeCreated", per_record=True),
    4672: dict(sev="high", cat="logon", title="Special privileges assigned ({target_user})",
               desc="Admin-level privileges assigned to {target_user}.",
               ts_field="TimeCreated", per_record=True),
    4720: dict(sev="high", cat="account", title="User account created ({target_user})",
               desc="New local account created by {subject_user}.",
               ts_field="TimeCreated", per_record=True),
    4732: dict(sev="high", cat="account", title="Member added to privileged group",
               desc="{member_sid} added to group in {group_name}.",
               ts_field="TimeCreated", per_record=True),
    4728: dict(sev="high", cat="account", title="Member added to global security group",
               desc="Privileged group membership change.", ts_field="TimeCreated", per_record=True),
    4756: dict(sev="high", cat="account", title="Member added to local security group",
               desc="Privileged group membership change.", ts_field="TimeCreated", per_record=True),
    4697: dict(sev="high", cat="persistence", title="Service installed",
               desc="New service {service_name} ({service_path}) installed.",
               ts_field="TimeCreated", per_record=True),
    7045: dict(sev="high", cat="persistence", title="New service installed (SCM)",
               desc="Service {service_name} installed: {image_path} (start={start_type}).",
               ts_field="TimeCreated", per_record=True),
    1102: dict(sev="critical", cat="anti-forensics", title="Security audit log cleared",
               desc="The Security log was cleared — anti-forensics indicator.",
               ts_field="TimeCreated", per_record=True),
    104: dict(sev="high", cat="anti-forensics", title="Event log cleared",
               desc="Channel cleared (channel={channel}).",
               ts_field="TimeCreated", per_record=True),
    4616: dict(sev="medium", cat="anti-forensics", title="System time changed",
               desc="System time changed by {subject_user}.", ts_field="TimeCreated", per_record=True),
    4778: dict(sev="medium", cat="remote", title="RDP session reconnected",
               desc="{target_user} reconnected an RDP session from {ip}.",
               ts_field="TimeCreated", per_record=True),
    4779: dict(sev="low", cat="remote", title="RDP session disconnected",
               desc="{target_user} disconnected an RDP session from {ip}.",
               ts_field="TimeCreated", per_record=True),
    4608: dict(sev="low", cat="system", title="Windows started",
               desc="Windows startup recorded.", ts_field="TimeCreated", per_record=True),
    4621: dict(sev="low", cat="system", title="Administrator共享? ",
               desc="", ts_field="TimeCreated", per_record=True),
    # -- Sysmon -----------------------------------------------------------
    1: dict(sev="low", cat="process", title="Process created (Sysmon): {image}",
            desc="{image} ({pid}) by {user}: {cmdline}",
            ts_field="TimeCreated", per_record=True),
    3: dict(sev="informational", cat="network", title="Network connection (Sysmon)",
           desc="{image} -> {dst_ip}:{dst_port} ({protocol})",
           ts_field="TimeCreated", per_record=True),
    11: dict(sev="low", cat="file", title="File created (Sysmon): {target}",
             desc="{image} created {target}", ts_field="TimeCreated", per_record=True),
    13: dict(sev="low", cat="registry", title="Registry value set (Sysmon)",
             desc="{event_type} {target_object} by {image}",
             ts_field="TimeCreated", per_record=True),
    7: dict(sev="low", cat="process", title="Image loaded (Sysmon): {image}",
            desc="{image_loaded} loaded into {image} ({pid})",
            ts_field="TimeCreated", per_record=True),
    15: dict(sev="low", cat="file", title="FileStream created (Sysmon)",
             desc="{image} wrote stream {name} to {target}",
             ts_field="TimeCreated", per_record=True),
    # -- misc ---------------------------------------------------------------
    1100: dict(sev="medium", cat="anti-forensics", title="Event logging service shut down",
               desc="Event logging shutdown.", ts_field="TimeCreated", per_record=True),
    4657: dict(sev="medium", cat="registry", title="Registry value modified",
               desc="{object_name} modified by {handle_id}.",
               ts_field="TimeCreated", per_record=True),
}
# drop the accidental placeholder entry
RULES.pop(4621, None)

SUSPICIOUS_PROCESS_NAMES = {
    "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "cmd", "wmic", "msiexec", "installutil", "bash", "python", "perl", "syncappvpublishingr",
}
SUSPICIOUS_CMDLINE_MARKERS = (
    "-enc", "-encodedcommand", "-nop", "-noninteractive", "-w hidden", "-windowstyle hidden",
    "-ep bypass", "-executionpolicy bypass", "-stream", "frombase64", "downloadstring",
    "iex(", "invoke-expression", "sekurlsa", "comsvcs", "minidump", "lsadump", "samlib",
    "vssadmin", "wmic shadowcopy", "net group \"domain admins\"", "net localgroup administrators",
    "schtasks /create", "bitsadmin /addfile", "certutil -urlcache", "mshta http",
    "rundll32 url.dll", "regsvr32 /i:url.dll", "scrip", "postee",
)

FIELD_ALIASES = {
    "target_user": ("TargetUserName",),
    "subject_user": ("SubjectUserName",),
    "service_name": ("ServiceName",),
    "image_path": ("ImageName", "ServiceFileName"),
    "service_path": ("ServiceFileName",),
    "image": ("ImageName", "Image"),
    "pid": ("ProcessId", "NewProcessId"),
    "cmdline": ("CommandLine",),
    "user": ("TargetUserName", "SubjectUserName"),
    "computer": ("Computer",),
    "ip": ("IpAddress",),
    "dst_ip": ("DestinationIp",),
    "dst_port": ("DestinationPort",),
    "protocol": ("Protocol",),
    "target": ("TargetFilename",),
    "target_object": ("TargetObject",),
    "event_type": ("EventType",),
    "group_name": ("MemberSid",),
    "member_sid": ("MemberSid",),
    "channel": ("Channel",),
    "logon_type": ("LogonType",),
    "service": ("ServiceName",),
    "start_type": ("ServiceStartType",),
    "subject_sid": ("SubjectUserSid",),
}


def _text(node: Optional[ET.Element]) -> str:
    return (node.text or "").strip() if node is not None else ""


def _time_created(system: ET.Element) -> str:
    """TimeCreated carries its value in the SystemTime attribute, not text."""
    tc = system.find(f"{NS}TimeCreated")
    if tc is None:
        return ""
    txt = (tc.text or "").strip()
    if txt:
        return txt
    return (tc.get("SystemTime") or "").strip()


def parse_event_xml(data: str) -> Optional[dict[str, Any]]:
    """Parse one EVTX record ``data`` XML string into a flat dict."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    system = root.find(f"{NS}System")
    if system is None:
        return None
    provider_el = system.find(f"{NS}Provider")
    out: dict[str, Any] = {
        "provider": (_text(provider_el)
                     or (provider_el.get("Name", "") if provider_el is not None else "")),
        "eid": _text(system.find(f"{NS}EventID")),
        "level": _text(system.find(f"{NS}Level")),
        "computer": _text(system.find(f"{NS}Computer")),
        "time": _time_created(system),
        "event_data": {},
    }
    for attr in ("ProcessID", "ThreadID"):
        v = system.get(attr)
        if v:
            out["event_data"][f"Event#{attr}"] = v
    ed = root.find(f"{NS}EventData")
    if ed is not None:
        for item in ed.findall(f"{NS}Data"):
            name = item.get("Name")
            if name:
                out["event_data"][name] = _text(item)
    return out


def _lookup(fields: dict[str, Any], ev: dict[str, Any], canonical: str) -> str:
    for alias in FIELD_ALIASES.get(canonical, (canonical,)):
        v = ev.get(alias)
        if v:
            return str(v)
        v = ev.get("event_data", {}).get(alias)
        if v:
            return str(v)
    return ""


def _render(template: str, ev: dict[str, Any], record: dict[str, Any]) -> str:
    placeholders = set(re.findall(r"\{(\w+)\}", template))
    vals: dict[str, str] = {}
    for p in placeholders:
        v = _lookup(ev, ev, p)
        if not v:
            # TimeCreated attribute lives on the node
            tc = ev.get("time")
            if isinstance(tc, dict):
                v = str(tc.get("SystemTime", ""))
        vals[p] = v or "?"
    try:
        return template.format(**vals)
    except (KeyError, IndexError):
        return template


def analyze_records(records: Iterable[dict[str, Any]], ev_row: dict[str, Any],
                    max_records: int = DEFAULT_MAX_RECORDS) -> tuple[list[Finding], int]:
    """Pure core: feed record dicts, get findings + record count."""
    findings: list[Finding] = []
    evidence_id = ev_row.get("id")
    failed_by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    proc_events: list[dict[str, Any]] = []
    count = 0

    for rec in records:
        if count >= max_records:
            break
        count += 1
        data = rec.get("data") if isinstance(rec, dict) else None
        if not data:
            continue
        ev = parse_event_xml(data if isinstance(data, str) else str(data))
        if not ev or not ev["eid"]:
            continue
        try:
            eid = int(ev["eid"])
        except ValueError:
            continue
        rule = RULES.get(eid)
        ev["eid"] = eid
        ts = None
        tc = ev.get("time")
        if isinstance(tc, dict):
            ts = normalize_iso(tc.get("SystemTime", ""))
        if not ts:
            ts = normalize_iso(str(rec.get("timestamp", "")))

        if eid == 4625:
            tgt = _lookup(ev, ev, "target_user") or "?"
            failed_by_target[tgt].append({"rec": rec, "ev": ev, "ts": ts})
        if eid in (1, 4688):
            proc_events.append({"rec": rec, "ev": ev, "ts": ts})

        if rule and rule.get("per_record"):
            title = _render(rule["title"], ev, rec)
            desc = _render(rule["desc"], ev, rec) if rule["desc"] else ""
            findings.append(Finding(
                analyzer="evtx_scan",
                title=title,
                description=desc,
                severity=rule["sev"],
                category=rule["cat"],
                source_ref=f"record={rec.get('event_record_id', '?')} eid={eid} "
                           f"provider={ev['provider'] or '?'} computer={ev['computer'] or '?'}",
                dedupe_key=f"evtx:{evidence_id}:{rec.get('event_record_id', count)}:{eid}:{rule['cat']}",
                timestamp_utc=ts,
                timeline_source="evtx",
                extra={"eid": eid, "record_id": rec.get("event_record_id"),
                       "provider": ev["provider"], "computer": ev["computer"]},
            ))

    # -- correlation passes ------------------------------------------------
    # brute force: >= threshold failed logons per target account
    for target, hits in failed_by_target.items():
        if len(hits) >= BRUTE_FORCE_THRESHOLD:
            first, last = hits[0], hits[-1]
            findings.append(Finding(
                analyzer="evtx_scan",
                title=f"Possible password brute force against '{target}'",
                description=(f"{len(hits)} failed logons (4625) against account '{target}' "
                             f"between {first['ts'] or '?'} and {last['ts'] or '?'}. "
                             f"Sample source IPs: {_distinct_ips(hits)}."),
                severity="high",
                category="logon",
                source_ref=f"eids=4625 target={target} count={len(hits)}",
                dedupe_key=f"evtx:{evidence_id}:bruteforce:{target}",
                timestamp_utc=first["ts"],
                timeline_source="evtx",
                extra={"count": len(hits), "target": target,
                       "ips": _distinct_ips(hits)[:10]},
            ))

    # suspicious process creation command lines
    for item in proc_events[:5000]:
        ev, rec, ts = item["ev"], item["rec"], item["ts"]
        cmdline = (_lookup(ev, ev, "cmdline") or "").lower()
        image = (_lookup(ev, ev, "image") or "").lower()
        base = image.rsplit("\\", 1)[-1] if image else ""
        if not cmdline and not base:
            continue
        name_ok = base.split(".")[0] in SUSPICIOUS_PROCESS_NAMES if base else False
        markers = [m for m in SUSPICIOUS_CMDLINE_MARKERS if m in cmdline]
        if name_ok and markers:
            sev = "high" if len(markers) >= 2 else "medium"
            findings.append(Finding(
                analyzer="evtx_scan",
                title=f"Suspicious process command line: {base}",
                description=(f"{'/'.join(markers)} on {image or '?'}. "
                             f"CommandLine: {_lookup(ev, ev, 'cmdline')[:300]}"),
                severity=sev,
                category="process",
                source_ref=f"eid={ev['eid']} record={rec.get('event_record_id', '?')}",
                dedupe_key=f"evtx:{evidence_id}:{rec.get('event_record_id', '?')}:cmdline",
                timestamp_utc=ts,
                timeline_source="evtx",
                extra={"markers": markers, "image": image,
                       "cmdline": _lookup(ev, ev, "cmdline")[:500]},
            ))

    return findings, count


def _distinct_ips(hits: list[dict[str, Any]]) -> list[str]:
    seen: list[str] = []
    for h in hits:
        ip = _lookup(h["ev"], h["ev"], "ip")
        if ip and ip not in seen and ip not in ("-", "::1", "127.0.0.1"):
            seen.append(ip)
    return seen


class EvtxScan(Analyzer):
    name = "evtx_scan"
    display_name = "Windows Event Logs"
    description = "EVTX rule table + logon/process correlation"

    def applicable(self, ev: dict[str, Any]) -> bool:
        if ev.get("kind") == "evtx":
            return True
        label = (ev.get("label") or "").lower()
        path = (ev.get("stored_path") or "").lower()
        return label.endswith((".evtx", ".etl")) or path.endswith((".evtx", ".etl"))

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        import evtx

        max_records = int(ctx.options.get("evtx_max_records", DEFAULT_MAX_RECORDS))
        from pathlib import Path
        candidates: list[Path] = []
        kind = ev.get("kind")
        if kind in ("evtx", "file", "folder"):
            stored = Path(ev.get("stored_path") or "")
            if stored.is_file():
                candidates = [stored]
            elif stored.is_dir():
                candidates = sorted(p for p in stored.rglob("*")
                                    if p.suffix.lower() in (".evtx", ".etl"))
            else:
                # single-file evidence rows
                rows = ctx.db.evidence_files(ev["id"])
                candidates = [stored.parent / r["rel_path"] for r in rows
                              if r["rel_path"].lower().endswith((".evtx", ".etl"))]
        findings: list[Finding] = []
        for path in candidates:
            self._progress(ctx, 0.0, f"parsing {path.name}")
            recs, err = _records_tolerant(path, max_records)
            if err and not recs:
                findings.append(Finding(
                    analyzer=self.name, title=f"Unreadable EVTX: {path.name}",
                    description=err[:300], severity="medium", category="error",
                    source_ref=str(path), dedupe_key=f"evtx:{ev['id']}:err:{path.name}",
                    extra={"path": str(path)},
                ))
                continue
            sub, n = analyze_records(iter(recs), ev, max_records)
            findings.extend(sub)
            note = f"{path.name}: {n} records"
            if err and recs:
                note += " (truncated file — records before corruption kept)"
                findings.append(Finding(
                    analyzer=self.name, title=f"Truncated EVTX: {path.name}",
                    description=(f"Parser stopped at a corrupt/incomplete chunk after "
                                 f"{n} readable records: {err[:200]}"),
                    severity="low", category="error",
                    source_ref=str(path), dedupe_key=f"evtx:{ev['id']}:trunc:{path.name}",
                    extra={"path": str(path)},
                ))
            self._progress(ctx, 1.0, note)
        return findings


def _records_tolerant(path: "Path", max_records: int) -> "tuple[list[dict], str]":
    """Parse EVTX records incrementally so a corrupt mid-file chunk does not
    discard everything that parsed before it."""
    import evtx
    out: list[dict] = []
    err = ""
    try:
        with open(path, "rb") as fh:
            parser = evtx.PyEvtxParser(fh)
            it = parser.records()
            while len(out) < max_records:
                try:
                    out.append(next(it))
                except StopIteration:
                    break
                except RuntimeError as exc:
                    err = str(exc)
                    break
    except Exception as exc:  # whole-file failure
        err = str(exc)
    return out, err
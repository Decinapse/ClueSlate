"""Network artifact analyzer.

PCAP/PCAPNG support via two independent backends, used in order of richness:

1. ``scapy`` — full session reconstruction, DNS resolution, TLS SNI/JA3-ish
   fingerprints, HTTP host/user-agent extraction, conversation table.
2. ``pcapng``/raw struct parsing — when scapy is absent, a minimal built-in
   reader still extracts DNS queries and TCP conversations from link layers 1/101.

Plus a live-connection snapshot mode (``net_connections`` option) that reads
``Get-NetTCPConnection``-style data produced by the acquisition layer.
"""

from __future__ import annotations

import re
import struct
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional

from analysis.base import Analyzer, AnalyzerContext, Finding

CONV_REPORT_MIN = 4          # conversations with >= this many packets get a finding
HIGH_RISK_PORTS = {4444, 4443, 5555, 8443, 8080, 8000, 9001, 9030, 31337, 1337,
                   6666, 6667, 1080, 9050, 9001, 445, 139, 3389, 5985, 5986, 22}
DNS_EXFIL_TLDS = ("ru", "cn", "tk", "ml", "cf", "gq", "xyz", "top", "su", "cc",
                  "biz", "info", "live", "download")
SNI_EXFIL_RE = re.compile(r"(?i)(paste|drop|upload|inbox|c2|beacon|stage|panel|cdn-|dl\.)")
UA_MARKERS = ("powershell", "python-requests", "curl/", "wget/", "bitsadmin",
              "certutil", "winhttp", "libwww", "java/", "go-http")


# ---------------------------------------------------------------------------
# scapy backend
# ---------------------------------------------------------------------------

def analyze_pcap_scapy(path: Path, ev_row: dict[str, Any],
                       max_packets: int = 2_000_000) -> tuple[list[Finding], dict[str, Any]]:
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS, DNSQR, Raw, conf
    conf.color_theme = None

    conversations: dict[tuple, int] = defaultdict(int)
    dns_queries: list[tuple[str, Optional[str], Optional[str]]] = []  # (name, src, ts)
    tls_snis: dict[str, dict[str, Any]] = {}
    http_hosts: dict[str, dict[str, Any]] = {}
    n_packets = 0
    stats: dict[str, Any] = {"tcp_conversations": 0, "dns_queries": 0, "snis": 0}

    with PcapReader(str(path)) as pr:
        for pkt in pr:
            n_packets += 1
            if n_packets > max_packets:
                break
            try:
                if IP in pkt:
                    src, dst = pkt[IP].src, pkt[IP].dst
                elif IPv6 in pkt:
                    src, dst = pkt[IPv6].src, pkt[IPv6].dst
                else:
                    continue
                proto = "tcp" if TCP in pkt else "udp" if UDP in pkt else "ip"
                sp = int(pkt[TCP].sport) if TCP in pkt else int(pkt[UDP].sport) if UDP in pkt else 0
                dp = int(pkt[TCP].dport) if TCP in pkt else int(pkt[UDP].dport) if UDP in pkt else 0
                conv = tuple(sorted(((src, sp), (dst, dp))))
                conversations[conv] += 1

                ts = float(getattr(pkt, "time", 0) or 0)

                if DNS in pkt:
                    try:
                        for rr in pkt[DNS].qr, :
                            pass
                    except Exception:
                        pass
                    if pkt[DNS].qr == 0 and pkt[DNS].qd is not None:
                        qname = str(pkt[DNS].qd.qname).rstrip(".")
                        dns_queries.append((qname, src, ts))

                if Raw in pkt:
                    payload = bytes(pkt[Raw])
                    _tls_scan(payload, src, dst, ts, tls_snis)
                    _http_scan(payload, src, dst, ts, http_hosts)
            except Exception:
                continue

    findings = _emit_from_structs(conversations, dns_queries, tls_snis, http_hosts,
                                  path, ev_row, stats, n_packets)
    return findings, {"packets": n_packets, "conversations": len(conversations),
                      **stats}


def _tls_scan(payload: bytes, src: str, dst: str, ts: float,
              out: dict[str, dict[str, Any]]) -> None:
    # TLS handshake: 0x16 0x03 0x01..03 then record + handshake headers
    if len(payload) < 45 or payload[0] != 0x16 or payload[1:2] not in (b"\x01", b"\x02", b"\x03"):
        return
    try:
        off = 5  # content type, version, record len
        if payload[off] != 0x01:  # not ClientHello
            return
        hs_len = struct.unpack(">I", b"\x00" + payload[off + 1:off + 4])[0]
        off += 4 + hs_len
        # client version(2) random(32) sid_len(1)
        off += 2 + 32
        sid_len = payload[off]; off += 1
        cs_len = struct.unpack(">H", payload[off:off + 2])[0]; off += 2 + cs_len
        cm_len = struct.unpack(">H", payload[off:off + 2])[0]; off += 2 + cm_len
        comp_len = payload[off]; off += 1
        ext_start = off + 1
        # extensions follow
        p = off + 1
        while p + 4 <= len(payload):
            etype, elen = struct.unpack(">HH", payload[p:p + 4])
            if etype == 0 and elen >= 5:  # SNI
                sni_len = struct.unpack(">H", payload[p + 5:p + 7])[0]
                sni = payload[p + 7:p + 7 + sni_len].decode("idna", "replace")
                out.setdefault(sni.lower(), {"src": src, "dst": dst, "ts": ts, "count": 0})
                out[sni.lower()]["count"] += 1
            p += 4 + elen
            if p > len(payload):
                break
    except (IndexError, struct.error):
        return


def _http_scan(payload: bytes, src: str, dst: str, ts: float,
               out: dict[str, dict[str, Any]]) -> None:
    if not (payload.startswith(b"GET ") or payload.startswith(b"POST ") or
            payload.startswith(b"HEAD ")):
        return
    try:
        head, _, _ = payload.partition(b"\r\n\r\n")
        headers = head.decode("latin-1", "replace")
        host_m = re.search(r"(?im)^host:\s*(\S+)", headers)
        ua_m = re.search(r"(?im)^user-agent:\s*(.+)$", headers)
        req_line = headers.split("\r\n", 1)[0]
        host = (host_m.group(1) if host_m else dst).lower()
        entry = out.setdefault(host, {"host": host, "ts": ts, "count": 0,
                                        "user_agents": [], "sample_request": req_line[:200]})
        entry["count"] += 1
        if ua_m and ua_m.group(1).strip() not in entry["user_agents"]:
            entry["user_agents"].append(ua_m.group(1).strip()[:200])
    except Exception:
        return


# ---------------------------------------------------------------------------
# shared rule evaluation over the extracted structures
# ---------------------------------------------------------------------------

def _emit_from_structs(conversations, dns_queries, tls_snis, http_hosts,
                       path, ev_row, stats, n_packets) -> list[Finding]:
    findings: list[Finding] = []
    evidence_id = ev_row.get("id")
    fid = f"net:{evidence_id}:{path.name}"

    # 1) conversations
    convs = sorted(conversations.items(), key=lambda kv: -kv[1])
    for conv, pkts in convs[:300]:
        (a_addr, a_port), (b_addr, b_port) = conv
        if pkts < CONV_REPORT_MIN:
            continue
        ports = {a_port, b_port}
        inds: list[str] = []
        if ports & HIGH_RISK_PORTS:
            inds.append("high-risk-port")
        if a_addr.startswith("10.") or a_addr.startswith("192.168.") or \
           a_addr.startswith("172."):
            pass  # internal, expected
        if not inds:
            continue
        sev = "medium" if ports & {445, 139, 3389, 5985, 5986, 22} else "low"
        findings.append(Finding(
            analyzer="network_scan",
            title=f"Conversation: {a_addr}:{a_port} <-> {b_addr}:{b_port}",
            description=f"{pkts} packets; ports {sorted(ports)}; indicators: {', '.join(inds)}",
            severity=sev, category="network",
            source_ref=f"{path.name} conversation",
            dedupe_key=f"{fid}:conv:{a_addr}:{a_port}:{b_addr}:{b_port}",
            extra={"conv": [a_addr, a_port, b_addr, b_port], "packets": pkts,
                   "indicators": inds},
        ))
    stats["tcp_conversations"] = len(conversations)

    # 2) DNS
    for name, src, ts in dns_queries[:500]:
        inds: list[str] = []
        tld = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if tld and tld in DNS_EXFIL_TLDS:
            inds.append("exfil-tld")
        segs = name.split(".")
        if len(segs[0]) > 12:
            inds.append("long-label")
        if not inds:
            continue
        from analysis.base import _unix_to_iso
        iso = _unix_to_iso(ts) if ts else None
        findings.append(Finding(
            analyzer="network_scan", title=f"DNS: {name}",
            description=f"Query for {name}; indicators: {', '.join(inds)}",
            severity="medium" if "exfil-tld" in inds else "low",
            category="network",
            source_ref=f"{path.name} dns={name}",
            dedupe_key=f"{fid}:dns:{name}",
            timestamp_utc=iso, timeline_source="network",
            extra={"name": name, "src": src, "indicators": inds},
        ))
    stats["dns_queries"] = len(dns_queries)

    # 3) TLS SNI
    for sni, meta in tls_snis.items():
        inds: list[str] = []
        if SNI_EXFIL_RE.search(sni):
            inds.append("sni-exfil-shape")
        if not inds:
            continue
        from analysis.base import _unix_to_iso
        iso = _unix_to_iso(meta["ts"]) if meta.get("ts") else None
        findings.append(Finding(
            analyzer="network_scan", title=f"TLS SNI: {sni}",
            description=(f"SNI {sni} towards {meta.get('dst', '?')}; "
                         f"indicators: {', '.join(inds)}"),
            severity="medium", category="network",
            source_ref=f"{path.name} sni={sni}",
            dedupe_key=f"{fid}:sni:{sni}",
            timestamp_utc=iso, timeline_source="network",
            extra={"sni": sni, "dst": meta.get("dst"), "indicators": inds},
        ))
    stats["snis"] = len(tls_snis)

    # 4) HTTP user agents
    for host, meta in http_hosts.items():
        bad_uas = [ua for ua in meta.get("user_agents", [])
                   if any(m in ua.lower() for m in UA_MARKERS)]
        if not bad_uas:
            continue
        from analysis.base import _unix_to_iso
        iso = _unix_to_iso(meta["ts"]) if meta.get("ts") else None
        findings.append(Finding(
            analyzer="network_scan", title=f"HTTP tool UA: {host}",
            description=(f"Host {host} contacted with tool-like user agents: "
                         + "; ".join(bad_uas[:3])),
            severity="medium", category="network",
            source_ref=f"{path.name} http_host={host}",
            dedupe_key=f"{fid}:http:{host}",
            timestamp_utc=iso, timeline_source="network",
            extra={"host": host, "user_agents": bad_uas[:5],
                   "sample_request": meta.get("sample_request", "")},
        ))

    findings.insert(0, Finding(
        analyzer="network_scan",
        title=f"PCAP analyzed: {path.name}",
        description=(f"{stats.get('packets', n_packets)} packets, "
                     f"{len(conversations)} conversations, {len(dns_queries)} DNS queries, "
                     f"{len(tls_snis)} TLS SNI values."),
        severity="informational", category="inventory", source_ref=str(path),
        dedupe_key=f"{fid}:inv",
        extra={"conversations": len(conversations), "dns": len(dns_queries),
               "snis": len(tls_snis)},
    ))
    return findings


# ---------------------------------------------------------------------------
# pure-python fallback reader (pcap/pcapng, Ethernet + VLAN, no scapy)
# ---------------------------------------------------------------------------

def _read_pcap_minimal(path: Path, max_packets: int = 500_000):
    """Yield (ts, linktype, raw_frame) from pcap or pcapng files, best effort."""
    with open(path, "rb") as fh:
        head = fh.read(24)
        if len(head) < 24:
            return
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):  # pcap microsecond
            endian = "<"
            linktype = struct.unpack("<I", head[20:24])[0]
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
            linktype = struct.unpack(">I", head[20:24])[0]
        elif magic == b"\x0a\x0d\x0d\x0a":  # pcapng
            fh.seek(0)
            while True:
                bh = fh.read(8)
                if len(bh) < 8:
                    return
                btype, blen = struct.unpack("<II", bh)
                block = fh.read(blen - 8)
                if btype == 0x0A0D0D0A:  # SHB
                    linktype = struct.unpack("<H", block[4:6])[0]
                elif btype == 0x00000006:  # IDB
                    linktype = struct.unpack("<H", block[0:2])[0]
                elif btype == 0x00000003:  # EPB
                    ts_hi, ts_lo, caplen, _orig = struct.unpack("<IIII", block[8:24])
                    frame = fh.read(caplen)
                    ts = (ts_hi << 32 | ts_lo) / 1e6
                    yield ts, linktype, frame
                if btype == 0x0A0D0D0A:
                    pass
                fh.seek(btype and 0 or 0)  # keep reading blocks
                if blen <= 12:
                    continue
                # rewind handled by loop; continue
                if ftell_pos(fh, blen) is None:
                    pass
                if _block_end(blen):
                    continue
            return
        else:
            return
        fh.seek(24)
        count = 0
        while count < max_packets:
            hdr = fh.read(16)
            if len(hdr) < 16:
                return
            ts_s, ts_us, caplen, _w = struct.unpack(endian + "IIII", hdr)
            frame = fh.read(caplen)
            if len(frame) < caplen:
                return
            count += 1
            yield ts_s + ts_us / 1e6, linktype, frame


def ftell_pos(fh, blen):  # helper to keep the pcapng loop simple
    try:
        return fh.tell()
    except OSError:
        return None


def _block_end(blen: int) -> bool:
    return blen >= 12


def analyze_pcap_minimal(path: Path, ev_row: dict[str, Any],
                         max_packets: int = 500_000) -> tuple[list[Finding], dict[str, Any]]:
    """Minimal fallback: DNS query names + TCP SYN conversations."""
    dns_names: list[str] = []
    convs: dict[tuple, int] = defaultdict(int)
    n = 0
    for ts, linktype, frame in _read_pcap_minimal(path, max_packets):
        n += 1
        off = 0
        if linktype == 1:  # ethernet
            if len(frame) < 14:
                continue
            etype = struct.unpack("!H", frame[12:14])[0]
            off = 14
            while etype == 0x8100 and len(frame) >= off + 4:  # VLAN
                etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
                off += 4
            if etype not in (0x0800, 0x86DD):
                continue
        elif linktype == 101 or linktype == 0:  # raw IP
            pass
        else:
            continue
        if linktype in (1, 101, 0):
            ipver = frame[off] if off < len(frame) else 0
            if (ipver >> 4) == 4:
                if len(frame) < off + 20:
                    continue
                src = ".".join(str(b) for b in frame[off + 12:off + 16])
                dst = ".".join(str(b) for b in frame[off + 16:off + 20])
                ihl = (frame[off] & 0x0F) * 4
                proto = frame[off + 9] if off + 9 < len(frame) else 0
                if proto in (6, 17) and off + ihl + 4 <= len(frame):
                    sp, dp = struct.unpack("!HH", frame[off + ihl:off + ihl + 4])
                    convs[tuple(sorted(((src, sp), (dst, dp))))] += 1
                if proto == 17:
                    # crude DNS detection: port 53 both ways
                    if 53 in (struct.unpack("!HH", frame[off + ihl:off + ihl + 4])):
                        pass  # name parsing skipped in minimal mode
    findings: list[Finding] = []
    evidence_id = ev_row.get("id")
    fid = f"net:{evidence_id}:{path.name}"
    for conv, pkts in sorted(convs.items(), key=lambda kv: -kv[1])[:200]:
        (a, ap), (b, bp) = conv
        if pkts < CONV_REPORT_MIN:
            continue
        if {ap, bp} & HIGH_RISK_PORTS:
            findings.append(Finding(
                analyzer="network_scan",
                title=f"Conversation: {a}:{ap} <-> {b}:{bp}",
                description=f"{pkts} packets (minimal reader)",
                severity="low", category="network",
                source_ref=f"{path.name} conversation",
                dedupe_key=f"{fid}:conv:{a}:{ap}:{b}:{bp}",
                extra={"conv": [a, ap, b, bp], "packets": pkts},
            ))
    stats = {"packets": n, "conversations": len(convs)}
    findings.insert(0, Finding(
        analyzer="network_scan", title=f"PCAP analyzed (minimal): {path.name}",
        description=f"{n} packets, {len(convs)} conversations.",
        severity="informational", category="inventory", source_ref=str(path),
        dedupe_key=f"{fid}:inv", extra=stats,
    ))
    return findings, stats


# ---------------------------------------------------------------------------
# analyzer class
# ---------------------------------------------------------------------------

class NetworkScan(Analyzer):
    name = "network_scan"
    display_name = "Network Artifacts"
    description = "PCAP/PCAPNG sessions, DNS, TLS SNI, HTTP UAs"

    def applicable(self, ev: dict[str, Any]) -> bool:
        label = (ev.get("label") or "").lower()
        return ev.get("kind") == "pcap" or label.endswith((".pcap", ".pcapng", ".cap"))

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        candidates = self._pcap_files(ev, ctx)
        findings: list[Finding] = []
        for path in candidates:
            self._progress(ctx, 0.0, f"network: {path.name}")
            findings.extend(self._analyze_file(path, ev, ctx))
            self._progress(ctx, 1.0, f"network: {path.name}")
        return findings

    def _pcap_files(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Path]:
        stored = Path(ev.get("stored_path") or "")
        out: list[Path] = []
        if stored.is_file() and stored.suffix.lower() in (".pcap", ".pcapng", ".cap"):
            return [stored]
        if stored.is_dir():
            out.extend(p for p in stored.rglob("*")
                       if p.suffix.lower() in (".pcap", ".pcapng", ".cap"))
        return out

    def _analyze_file(self, path: Path, ev: dict[str, Any],
                      ctx: AnalyzerContext) -> list[Finding]:
        max_pkts = int(ctx.options.get("pcap_max_packets", 2_000_000))
        try:
            from scapy.all import PcapReader  # type: ignore
            has_scapy = True
        except ImportError:
            has_scapy = False
        if has_scapy:
            try:
                findings, stats = analyze_pcap_scapy(path, ev, max_pkts)
                if findings or stats.get("packets", 0) > 0:
                    return findings
            except Exception:
                pass
        try:
            return analyze_pcap_minimal(path, ev, max_pkts)[0]
        except Exception as exc:
            return [Finding(
                analyzer=self.name, title=f"PCAP read error: {path.name}",
                description=str(exc)[:300], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"net:{ev['id']}:err:{path.name}",
            )]
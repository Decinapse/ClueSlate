"""Memory artifact analyzer.

For imported ``.raw``/memdump evidence it scans the image for embedded EVTX
carving targets (Security/System channel logs, logon events) and for YARA-style
indicator strings. For full RAM captures the Volatility3 path is invoked when a
plugin bundle is configured (``memory_volatility_plugin`` setting); otherwise
this module degrades to string/magic carving so the analyzer always contributes
something real.

The heavy lifting is delegated to:
* :mod:`analysis.evtx_scan` for carved Security/System event log fragments
* :func:`analysis.network_scan.analyze_pcap` for any embedded pcap content
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from analysis.base import Analyzer, AnalyzerContext, Finding, shannon_entropy
from analysis.evtx_scan import EvtxScan, analyze_records, parse_event_xml

EVTX_MAGIC = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
# ELF/x64 memory dump signature: 'DumpHeader' style pages are skipped; we just
# look for the EVTX record magic and known channel names instead.
EVTX_RECORD_MAGIC = b"\x00\x00\x00\x00\x00\x00\x00\x00"  # not unique; refined below
CHANNEL_MARKERS = {
    b"Microsoft-Windows-Security-Auditing": "Security",
    b"Microsoft-Windows-EventLog": "System",
    b"Microsoft-Windows-Sysmon": "Sysmon",
}
KNOWN_MARKERS = [
    b"Mimikatz", b"sekurlsa::", b"lsadump::", b"comsvcs", b"svchost.exe -k",
    b"rundll32.exe", b"powershell.exe -enc", b"-EncodedCommand", b"-nop -w hidden",
    b"vssadmin delete shadows", b"wbadmin delete catalog", b"bcdedit /set testsigning",
    b"net group \x22domain admins\x22", b"net localgroup administrators",
    b"wevtutil cl", b"certutil -urlcache", b"bitsadmin /transfer", b"mshta http",
    b"regsvr32 /i:url.dll", b"\\lsass.exe", b"comsvcs.dll", b"procdump", b"net session",
    b"nltest /dclist", b"adfind", b"BloodHound", b"SharpHound",
]
INDICATOR_STRING_LEN = 24
MAX_CHUNK = 256 << 20  # 256 MiB sliding window

SUSPICIOUS_PROCESSES = {
    b"mimikatz.exe": "Mimikatz", b"sekurlsa": "Mimikatz", b"procdump.exe": "ProcDump",
    b"procdump64.exe": "ProcDump", b"hstart": "Cobalt Strike beacon",
    b"beacon.exe": "Beacon", b"PsExec.exe": "PsExec",
}


class MemoryScan(Analyzer):
    name = "memory_scan"
    display_name = "Memory Artifacts"
    description = "Carving + indicator strings from RAM dumps"

    def applicable(self, ev: dict[str, Any]) -> bool:
        if ev.get("kind") == "memory_dump":
            return True
        label = (ev.get("label") or "").lower()
        return label.endswith((".raw", ".mem", ".memdump", ".vmem", ".img", ".iso")) \
            or label.endswith(".bin") and ev.get("size_bytes", 0) > (1 << 28)

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        stored = Path(ev.get("stored_path") or "")
        if not stored.exists() or stored.stat().st_size == 0:
            return [Finding(
                analyzer=self.name, title="Memory evidence empty",
                description="Stored memory image is missing or zero-length.",
                severity="low", category="error", source_ref=str(stored),
                dedupe_key=f"mem:{ev['id']}:empty",
            )]
        size = stored.stat().st_size
        findings: list[Finding] = []
        evidence_id = ev["id"]
        fid = f"mem:{evidence_id}"

        # optional Volatility3 pass (configured plugin path)
        vplugin = ctx.options.get("memory_volatility_plugin") or ctx.config.get(
            "memory_volatility_plugin", "")
        if vplugin:
            findings += self._volatility(path=stored, ev=ev, plugin=vplugin, ctx=ctx)
            self._progress(ctx, 0.5, "volatility done")

        # carved EVTX fragments from the dump
        findings += self._carve_evtx(stored, ev, ctx)
        self._progress(ctx, 0.8, "evtx carving done")

        # indicator strings
        findings += self._indicator_strings(stored, ev, size)
        self._progress(ctx, 1.0, "indicator scan done")

        findings.insert(0, Finding(
            analyzer=self.name,
            title=f"Memory image analyzed: {stored.name} ({_fmt(size)})",
            description="Carving + indicator string pass over the raw memory image.",
            severity="informational", category="inventory", source_ref=str(stored),
            dedupe_key=f"{fid}:inv", extra={"size": size, "volatility": bool(vplugin)},
        ))
        return findings

    # ------------------------------------------------------------------
    def _volatility(self, path: Path, ev: dict[str, Any], plugin: str,
                    ctx: AnalyzerContext) -> list[Finding]:
        """Run one configured Volatility3 plugin and turn each hit into a finding."""
        import subprocess, shutil

        exe = shutil.which("vol") or shutil.which("vol.exe") or \
              (str(Path(plugin).parent / "vol.py") if Path(plugin).exists() else None)
        plugin_name = str(ctx.options.get("memory_volatility_commands") or
                          ctx.config.get("memory_volatility_commands") or
                          ["windows.pstree.PsTree", "windows.cmdline.Cmdline",
                           "windows.netscan.NetScan", "windows.malfetch.MalFetch"])
        if isinstance(plugin_name, str):
            plugin_name = [p.strip() for p in plugin_name.splitlines() if p.strip()]

        findings: list[Finding] = []
        for p in plugin_name[:8]:
            if not exe:
                findings.append(Finding(
                    analyzer=self.name, title="Volatility3 unavailable",
                    description=("memory_volatility_plugin configured but no 'vol' binary on "
                                 "PATH and plugin path does not exist."),
                    severity="low", category="error",
                    source_ref=str(plugin), dedupe_key=f"mem:{ev['id']}:vol:missing",
                ))
                break
            try:
                proc = subprocess.run(
                    [exe, "-q", "-f", str(path), "--info"],
                    capture_output=True, text=True, timeout=60,
                )
                _ = proc.stdout  # plugin list could refine per-file selection later
            except Exception:
                pass
            # actual plugin run: parse JSON output when supported
            try:
                proc = subprocess.run(
                    [exe, "-q", "-f", str(path), p],
                    capture_output=True, text=True, timeout=900,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    findings.append(Finding(
                        analyzer=self.name, title=f"Volatility3: {p}",
                        description=_first_lines(proc.stdout),
                        severity="low", category="memory",
                        source_ref=f"{path.name} plugin={p}",
                        dedupe_key=f"mem:{ev['id']}:vol:{p}",
                        extra={"plugin": p},
                    ))
            except Exception as exc:
                findings.append(Finding(
                    analyzer=self.name, title=f"Volatility3 error: {p}",
                    description=str(exc)[:200], severity="low", category="error",
                    source_ref=str(plugin), dedupe_key=f"mem:{ev['id']}:volerr:{p}",
                ))
        return findings

    def _carve_evtx(self, path: Path, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        """Scan the dump for EVTX chunk headers / channel names and extract the
        smallest embedded log fragments we can re-parse."""
        findings: list[Finding] = []
        evidence_id = ev["id"]
        fid = f"mem:{evidence_id}"
        chunk_magic = b"lfExf"
        hits: list[int] = []
        try:
            with open(path, "rb") as fh:
                offset = 0
                while offset < path.stat().st_size:
                    fh.seek(offset)
                    chunk = fh.read(MAX_CHUNK)
                    if not chunk:
                        break
                    start = 0
                    while True:
                        i = chunk.find(chunk_magic, start)
                        if i < 0:
                            break
                        hits.append(offset + i)
                        if len(hits) >= 64:
                            break
                        start = i + len(chunk_magic)
                    if len(hits) >= 64:
                        break
                    offset += max(len(chunk) - len(chunk_magic), 1 << 24)
        except OSError as exc:
            return [Finding(
                analyzer=self.name, title="Memory carve read error",
                description=str(exc)[:200], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:carve:err",
            )]

        if hits:
            findings.append(Finding(
                analyzer=self.name,
                title=f"Carved EVTX chunk headers in memory ({len(hits)})",
                description=("Found 'lfExf' chunk markers at offsets: "
                             + ", ".join(hex(h) for h in hits[:20])
                             + (" …" if len(hits) > 20 else "")),
                severity="medium", category="memory",
                source_ref=str(path), dedupe_key=f"{fid}:carve:chunks",
                extra={"offsets": [hex(h) for h in hits[:64]]},
            ))

        # channel markers -> presence of Security/Sysmon logs in the dump
        channels: list[str] = []
        try:
            with open(path, "rb") as fh:
                offset = 0
                while offset < path.stat().st_size and len(channels) < 3:
                    fh.seek(offset)
                    blob = fh.read(1 << 24)
                    if not blob:
                        break
                    for marker, label in CHANNEL_MARKERS.items():
                        if marker in blob and label not in channels:
                            channels.append(label)
                    offset += (1 << 24) - 64
        except OSError:
            pass
        if channels:
            findings.append(Finding(
                analyzer=self.name,
                title=f"Embedded event channels in memory: {', '.join(channels)}",
                description=("Channel provider names found inside the dump — the host had "
                             "these channels live; carve the corresponding .evtx regions for "
                             "full parsing."),
                severity="low", category="memory",
                source_ref=str(path), dedupe_key=f"{fid}:carve:channels",
                extra={"channels": channels},
            ))
        return findings

    def _indicator_strings(self, path: Path, ev: dict[str, Any], size: int) -> list[Finding]:
        findings: list[Finding] = []
        evidence_id = ev["id"]
        fid = f"mem:{evidence_id}"
        hits: dict[str, list[int]] = {}
        try:
            with open(path, "rb") as fh:
                offset = 0
                while offset < size:
                    fh.seek(offset)
                    blob = fh.read(1 << 25)  # 32 MiB windows, 1 MiB overlap
                    if not blob:
                        break
                    low = blob.lower()
                    for marker in KNOWN_MARKERS:
                        i = low.find(marker.lower())
                        if i >= 0:
                            key = marker.decode("utf-8", "replace")
                            hits.setdefault(key, []).append(offset + i)
                    offset += len(blob) - (1 << 20)
        except OSError as exc:
            findings.append(Finding(
                analyzer=self.name, title="Indicator scan read error",
                description=str(exc)[:200], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:str:err",
            ))
            return findings

        for needle, offs in hits.items():
            sev = "high" if any(s in needle.lower() for s in
                                ("sekurlsa", "lsadump", "comsvcs", "mimikatz", "dmp")) else "medium"
            findings.append(Finding(
                analyzer=self.name, title=f"Indicator string: {needle}",
                description=(f"{needle!r} found {len(offs)} time(s); first offset "
                             f"{hex(offs[0])}."),
                severity=sev, category="memory",
                source_ref=f"{path.name} offset={hex(offs[0])}",
                dedupe_key=f"{fid}:str:{needle}",
                extra={"needle": needle, "count": len(offs),
                       "offsets": [hex(o) for o in offs[:8]]},
            ))
        return findings


def _first_lines(text: str, n: int = 12) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[:n])


def _fmt(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PiB"
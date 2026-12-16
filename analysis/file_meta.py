"""File metadata / indicator analyzer.

Runs over every evidence item that has stored bytes (single files and
folder imports). For each file it derives:

* size + timestamp metadata (from the evidence_files rows),
* Shannon entropy — high entropy suggests packing/encryption,
* extension / magic-byte coherence (double extensions, ``.docx`` that is
  really a PE, weaponized documents, renamed binaries),
* LNK target paths (parsed from the shell link),
* PE structure when ``pefile`` is present: link date, sections, entropy
  per section, suspicious imports,
* indicator strings across the whole file (bounded read): encoded-PowerShell,
  credential dumping, log wiping, defense evasion, base64 blobs, C2-like
  URLs, UNC paths.

Every finding cites ``<stored path> @ offset`` and carries the file sha256
in ``extra`` so AI reports can point at real evidence. Nothing is executed —
files are only read, sampled and never run.
"""

from __future__ import annotations

import json
import os
import re
import struct
from pathlib import Path
from typing import Any, Iterator, Optional

from analysis.base import Analyzer, AnalyzerContext, Finding, shannon_entropy

SAMPLE_BYTES = 4 * 1024 * 1024        # entropy/PE parse window
STRING_SCAN_BYTES = 32 * 1024 * 1024  # indicator-string window
MAX_FILES = 5_000                     # per evidence item

EXEC_EXTS = {".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl", ".gadget", ".msi"}
DOC_EXTS = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".csv", ".txt"}
SCRIPT_EXTS = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".wsh",
               ".hta", ".vba", ".lnk", ".url", ".reg", ".sh", ".py"}
SUSPICIOUS_SECTION_NAMES = {
    "upx0", "upx1", ".upx", "upx!", "aspack", ".adata", "pec1", "pec2", ".nrs",
    "themida", ".vmp0", ".vmp1", "neolx", "mpress", ".petite", "kkrunchy",
}
SUSPICIOUS_IMPORTS = {
    # process injection / manipulation
    "virtualallocex", "virtualprotectex", "writeprocessmemory", "createreamotethread",
    "createreamotethreadex", "ntcreatethreadex", "queueuserapcthread", "setwindowshookexa",
    "setwindowshookexw", "getthreadcontext", "setthreadcontext",
    # loader / execution
    "loadlibrarya", "loadlibraryw", "getprocaddress", "winexec",
    "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
    "urldownloadtofile", "urldownloadtostream", "winhttpopen", "internetopena",
    "internetopenw", "cryptacryptex", "cryptprotectdata", "cryptdecrypt",
    # recon / anti-analysis
    "isdebuggerpresent", "checkremotedebuggerpresent", "getsystemlastinputinfo",
    "gettickcount", "queryperformancecounter", "isvirtualkeypressed",
    "getkeyboardstate", "getkeyboardlayout", "getlocaleinfoa",
    # credential handling
    "openproctoken", "duphandletoken",
}
# only flagged when combined with credential-dump context strings
_AMBIGUOUS = {"openproctoken", "duphandletoken"}

INDICATOR_PATTERNS: list[tuple[str, str, int]] = [
    # (category, regex, severity-rank)  — rank: 2 high, 1 medium, 0 low
    ("encoded_powershell",
     r"(?i)powershell(\.exe)?\s+.*-(enc|encodedcommand|en)\s+[A-Za-z0-9+/=]{24,}", 2),
    ("powershell_evasion",
     r"(?i)powershell(\.exe)?\s+.*-(nop|noni|noprofile|w\s+hidden|windowstyle\s+hidden|ep\s+bypass|executionpolicy)", 1),
    ("credential_dumping",
     r"(?i)(mimikatz|sekurlsa::|lsass(\.exe)?\s+.*dump|comsvcs\.dll.*(minidump|MiniDump)|"
     r"procdump.*(lsass|-ma\s)|vssadmin\s+.*shadowcopy|ntdsutil|samdump)", 2),
    ("log_wiping", r"(?i)(wevtutil\s+(cl|gl)|\.evtx|clearlogs?|Remove-EventLog|vssadmin\s+delete\s+shadows)", 2),
    ("defense_evasion",
     r"(?i)(bcdedit\s+/set|bcdedit\s+/bootems|schtasks\s+/create|rundll32\s+\S+,\s*#?\d|"
     r"mshta(\.exe)?\s+(https?://|javascript:|vbscript:)|certutil\s+-(urlcache|decode|encodehash)|"
     r"bitsadmin\s+/transfer|reg\s+(add|svr32?).*(\\Run|\\RunOnce|Winlogon))", 1),
    ("persistence_registry",
     r"(?i)(CurrentVersion\\+Run(Once)?|\\+RunMRU|Winlogon[\\/](Shell|Userinit)|"
     r"ImageFileExecutionOption|bootexecute|safeboot|service dll)", 1),
    ("base64_blob", r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/=])", 0),
    ("suspicious_url", r"(?i)\b(?:https?://)(?!schemas\.microsoft|www\.w3\.org|crystalsfx|"
     r"nsis\.sourceforge|java\.sun|www\.oracle|microsoft\.com|help\.desk)[^\s\"'<>]{12,}", 0),
    ("ipv4_address",
     r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", 0),
    ("unc_path", r"\\\\[a-zA-Z0-9._-]+\\[a-zA-Z0-9._-]+\\", 0),
    ("smb_named_pipe", r"(?i)\\\\\.\\pipe\\|\\pipe\\psse|atsvc|atsd|lsass", 0),
    ("looback_account", r"(?i)\bNT AUTHORITY\\(SYSTEM|SERVICE|LOCAL SERVICE|NETWORK SERVICE)\b", 0),
    ("suspicious_user_agent", r"(?i)\b(Mimikatz|Powershell-Empire|BloodHound|SharpHound|"
     r"CobaltStrike|Metasploit|Beacon|Impacket|CrackMapExec|NetExec)\b", 1),
    ("script_loader", r"(?i)(IEX\s*\(?(New-Object|.*Net\.WebClient|.*DownloadString|.*DownloadFile)|"
     r"\bInvoke-Expression\b|\bIWR\b|\biwr\b)", 1),
]
INDICATOR_COMPILED = [(cat, re.compile(pat), rank) for cat, pat, rank in INDICATOR_PATTERNS]
SEV_BY_RANK = {2: "high", 1: "medium", 0: "low"}

LNK_MAGIC = b"\x4c\x00\x00\x00"


class FileMetaScan(Analyzer):
    name = "file_meta"
    display_name = "File Metadata & Indicators"
    description = "Per-file entropy, PE structure, LNK targets, indicator strings"

    def applicable(self, ev: dict[str, Any]) -> bool:
        if ev.get("kind") == "disk_image":
            return False
        if not (ev.get("stored_path") or ""):
            return False
        return True

    # ---------------------------------------------------------------------

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        targets = self._target_files(ev, ctx)
        findings: list[Finding] = []
        for i, (rel, path) in enumerate(targets):
            self._progress(ctx, i / max(len(targets), 1), f"scanning {rel}")
            try:
                findings.extend(self._scan_file(rel, path, ev, ctx))
            except OSError as exc:
                findings.append(Finding(
                    analyzer=self.name, title=f"Unreadable file: {rel}",
                    description=str(exc)[:300], severity="low", category="error",
                    source_ref=str(path), dedupe_key=f"filemeta:{ev['id']}:err:{rel}",
                ))
        self._progress(ctx, 1.0, f"{len(targets)} files")
        return findings

    # ---------------------------------------------------------------------

    def _target_files(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[tuple[str, Path]]:
        stored = Path(ev.get("stored_path") or "")
        kind = ev.get("kind")
        out: list[tuple[str, Path]] = []
        if stored.is_file():
            return [(stored.name, stored)]
        if kind == "folder" or stored.is_dir():
            rows = ctx.db.evidence_files(ev["id"])
            for r in rows:
                if r["is_directory"]:
                    continue
                p = stored / r["rel_path"]
                if p.is_file():
                    out.append((r["rel_path"], p))
                if len(out) >= MAX_FILES:
                    break
            return out
        # single-file evidence row whose stored_path is the file itself
        rows = ctx.db.evidence_files(ev["id"])
        if rows:
            for r in rows:
                if not r["is_directory"]:
                    p = stored / r["rel_path"] if stored.is_dir() else Path(r["rel_path"])
                    if p.is_file():
                        out.append((r["rel_path"], p))
        elif stored.parent and (stored.parent / stored.name).is_file():
            out.append((stored.name, stored))
        return out[:MAX_FILES]

    # ---------------------------------------------------------------------

    def _scan_file(self, rel: str, path: Path, ev: dict[str, Any],
                   ctx: AnalyzerContext) -> list[Finding]:
        findings: list[Finding] = []
        size = path.stat().st_size
        row_sha = _row_sha(ctx, ev, rel)
        src_ref = f"{rel} (sha256:{row_sha[:16]}…)" if row_sha else rel
        extra_base = {"path": str(path), "rel_path": rel, "sha256": row_sha, "size": size}

        sample = _read(path, SAMPLE_BYTES)
        ext = path.suffix.lower()

        # -- entropy --------------------------------------------------------
        if size >= 65_536:
            ent = shannon_entropy(sample)
            if ent >= 7.5 and size > 262_144:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"High-entropy content ({ent:.2f} bits/byte): {path.name}",
                    description=(f"{path.name} ({size:,} bytes) scores {ent:.2f} bits/byte — "
                                 f"consistent with packing, encryption or compressed payloads. "
                                 f"Entropy alone is not proof; combine with section/import analysis."),
                    severity="high" if ent >= 7.8 else "medium",
                    category="entropy", source_ref=src_ref,
                    dedupe_key=f"filemeta:{ev['id']}:ent:{rel}",
                    timestamp_utc=None, extra={**extra_base, "entropy": ent},
                ))
            elif ent >= 7.2 and size > 1_048_576:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Elevated entropy ({ent:.2f}): {path.name}",
                    description=f"{path.name} scores {ent:.2f} bits/byte (elevated; typical of "
                                f"compressed/obfuscated content).",
                    severity="low", category="entropy", source_ref=src_ref,
                    dedupe_key=f"filemeta:{ev['id']}:ent:{rel}",
                    extra={**extra_base, "entropy": ent},
                ))

        head = sample[:8192]

        # -- LNK --------------------------------------------------------------
        if head.startswith(LNK_MAGIC) or ext == ".lnk":
            findings.extend(self._scan_lnk(rel, head, path, ev, extra_base))

        # -- extension / magic coherence ---------------------------------------
        is_mz = head[:2] == b"MZ"
        if is_mz:
            findings.extend(self._scan_pe(rel, head, sample, path, ev, extra_base))
            if ext in DOC_EXTS:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Executable content in document file: {path.name}",
                    description=(f"{path.name} carries extension ``{ext}`` but starts with an "
                                 f"``MZ``/PE header — a weaponized or mislabeled document "
                                 f"(dropper, macro host, or rename)."),
                    severity="medium", category="file_anomaly", source_ref=src_ref,
                    dedupe_key=f"filemeta:{ev['id']}:mzdoc:{rel}",
                    timestamp_utc=None, extra={**extra_base, "mz_in_doc": True},
                ))
            elif ext in SCRIPT_EXTS:
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Executable content in script/shortcut file: {path.name}",
                    description=f"{path.name} ({ext}) contains a PE image header.",
                    severity="medium", category="file_anomaly", source_ref=src_ref,
                    dedupe_key=f"filemeta:{ev['id']}:mzscr:{rel}",
                    extra={**extra_base, "mz_in_script": True},
                ))
        elif ext in EXEC_EXTS and size > 4096:
            findings.append(Finding(
                analyzer=self.name,
                title=f"Executable extension without PE header: {path.name}",
                description=(f"{path.name} ({ext}) has no ``MZ`` header — either corrupted, "
                             f"encrypted, or a renamed container (zip-in-disguise, .NET stub "
                             f"stripped, etc.)."),
                severity="medium", category="file_anomaly", source_ref=src_ref,
                dedupe_key=f"filemeta:{ev['id']}:nomz:{rel}",
                extra={**extra_base, "exec_ext_no_mz": True},
            ))

        # -- double extensions ---------------------------------------------------
        parts = path.name.lower().split(".")
        last = "." + parts[-1] if len(parts) >= 2 else ""
        if len(parts) >= 3 and last in (EXEC_EXTS | SCRIPT_EXTS | DOC_EXTS):
            findings.append(Finding(
                analyzer=self.name,
                title=f"Double extension: {path.name}",
                description=(f"Filename ends ``.{parts[-2]}.{parts[-1]}`` — a classic "
                             f"social-engineering trick (e.g. invoice.pdf.exe)."),
                severity="medium" if last in EXEC_EXTS else "low",
                category="file_anomaly", source_ref=src_ref,
                dedupe_key=f"filemeta:{ev['id']}:dblex:{rel}",
                extra={**extra_base, "double_ext": ".".join(parts[-2:])},
            ))

        # -- indicator strings ------------------------------------------------------
        findings.extend(self._scan_strings(rel, path, size, ev, extra_base, src_ref, ctx.db))
        return findings

    # ---------------------------------------------------------------------

    def _scan_pe(self, rel: str, head: bytes, sample: bytes, path: Path,
                 ev: dict[str, Any], extra_base: dict) -> list[Finding]:
        findings: list[Finding] = []
        try:
            import pefile  # type: ignore
        except ImportError:
            return findings
        try:
            pe = pefile.PE(data=head, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
        except Exception:
            return findings

        info: dict[str, Any] = {}
        try:
            if hasattr(pe, "FILEHEADER"):
                link = pe.FILEHEADER.TimeDateStamp
                info["link_date"] = link
                if link in (0, 0x5077_4B00) or link < 946_684_800:  # pre-2000 / bogus
                    findings.append(Finding(
                        analyzer=self.name,
                        title=f"PE with null/suspicious link timestamp: {path.name}",
                        description=(f"TimeDateStamp={link} (0x{link:08X}) — stripped or "
                                     f"deliberately forged, common in loaders and implant "
                                     f"stubs."),
                        severity="low", category="pe", source_ref=rel,
                        dedupe_key=f"filemeta:{ev['id']}:petimestamp:{rel}",
                        extra={**extra_base, **info},
                    ))
        except Exception:
            pass

        sections = []
        try:
            for sec in pe.sections:
                name = sec.Name.decode("utf-8", "replace").rstrip("\x00").lower()
                ent = sec.get_entropy()
                sections.append({"name": name, "entropy": round(ent, 2),
                                 "vsize": sec.Misc_VirtualSize, "rawsize": sec.SizeOfRawData})
                if name in SUSPICIOUS_SECTION_NAMES:
                    findings.append(Finding(
                        analyzer=self.name,
                        title=f"Packer section ``{name}`` in {path.name}",
                        description=(f"Section ``{name}`` matches a known packer/protector "
                                     f"naming scheme — the binary is likely packed."),
                        severity="high", category="pe", source_ref=rel,
                        dedupe_key=f"filemeta:{ev['id']}:packer:{rel}:{name}",
                        extra={**extra_base, "section": name},
                    ))
                elif ent >= 7.3 and sec.SizeOfRawData > 4096:
                    findings.append(Finding(
                        analyzer=self.name,
                        title=f"High-entropy section ``{name}`` in {path.name}",
                        description=(f"Section entropy {ent:.2f} bits/byte over "
                                     f"{sec.SizeOfRawData:,} raw bytes — compressed or "
                                     f"encrypted payload region."),
                        severity="medium", category="pe", source_ref=rel,
                        dedupe_key=f"filemeta:{ev['id']}:sectionent:{rel}:{name}",
                        extra={**extra_base, "section": name, "entropy": round(ent, 2)},
                    ))
        except Exception:
            pass
        info["sections"] = sections[:24]

        imports: list[str] = []
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode("utf-8", "replace").lower()
                    for imp in entry.imports:
                        if imp.name:
                            imports.append(f"{dll}!{imp.name.decode('utf-8', 'replace').lower()}")
        except Exception:
            pass
        imp_set = {i.split("!")[1] for i in imports if "!" in i}
        hits = sorted(i for i in imp_set if i in SUSPICIOUS_IMPORTS and i not in _AMBIGUOUS)
        if hits:
            findings.append(Finding(
                analyzer=self.name,
                title=f"Suspicious API imports in {path.name}",
                description=(f"{len(hits)} injection/execution/recon APIs imported: "
                             f"{', '.join(hits[:12])}{' …' if len(hits) > 12 else ''}. "
                             f"Context: see full import list in extra."),
                severity="medium", category="pe", source_ref=rel,
                dedupe_key=f"filemeta:{ev['id']}:imports:{rel}",
                extra={**extra_base, "imports": hits[:40], "import_count": len(hits)},
            ))
        try:
            pe.close()
        except Exception:
            pass
        return findings

    # ---------------------------------------------------------------------

    def _scan_lnk(self, rel: str, head: bytes, path: Path, ev: dict[str, Any],
                  extra_base: dict) -> list[Finding]:
        findings: list[Finding] = []
        target = _lnk_target(head)
        if not target:
            return findings
        findings.append(Finding(
            analyzer=self.name,
            title=f"LNK target: {path.name} -> {target}",
            description=(f"Shell link points at ``{target}``."),
            severity="low", category="lnk", source_ref=rel,
            dedupe_key=f"filemeta:{ev['id']}:lnk:{rel}",
            extra={**extra_base, "lnk_target": target},
        ))
        # interesting targets
        tl = target.lower()
        sev = "low"
        why = ""
        if tl.startswith("\\\\"):
            sev, why = "medium", "remote/UNC target — possible lateral movement artifact"
        elif "appdata" in tl and (tl.endswith((".exe", ".dll", ".scr", ".vbs", ".js", ".ps1"))):
            sev, why = "high", "executable in a per-user AppData path — classic user-writable " \
                               "persistence/staging location"
        elif "programdata" in tl and tl.endswith((".exe", ".dll", ".scr")):
            sev, why = "medium", "executable staged in ProgramData"
        elif tl.startswith(("c:\\windows\\temp", "c:\\users\\public")) and tl.endswith((".exe", ".dll", ".scr", ".vbs", ".ps1")):
            sev, why = "high", "executable in Temp/Public — staging or dropper location"
        elif any(w in tl for w in ("powershell", "cmd.exe", "wscript", "mshta", "rundll32", "certutil")):
            sev, why = "high", "link launches an interpreter — possible execution chain"
        if why:
            findings.append(Finding(
                analyzer=self.name,
                title=f"Suspicious LNK target: {path.name}",
                description=f"{path.name} -> ``{target}``: {why}.",
                severity=sev, category="lnk", source_ref=rel,
                dedupe_key=f"filemeta:{ev['id']}:lnksusp:{rel}",
                extra={**extra_base, "lnk_target": target, "reason": why},
            ))
        return findings

    # ---------------------------------------------------------------------

    def _scan_strings(self, rel: str, path: Path, size: int, ev: dict[str, Any],
                      extra_base: dict, src_ref: str, db) -> list[Finding]:
        from clueslate.ai.documents import safe
        findings: list[Finding] = []
        scan_len = min(size, STRING_SCAN_BYTES)
        counts: dict[str, set[int]] = {}
        shown: dict[str, int] = {cat: 0 for cat, _p, _r in INDICATOR_COMPILED}
        MAX_PER_PATTERN = 3

        with open(path, "rb") as fh:
            off = 0
            while off < scan_len:
                chunk = fh.read(min(4 * 1024 * 1024, scan_len - off))
                if not chunk:
                    break
                # indicators are ASCII patterns; decode once per chunk
                text = chunk.decode("latin-1")  # one character per byte for accurate offsets
                for cat, rx, rank in INDICATOR_COMPILED:
                    if shown.get(cat, 0) >= MAX_PER_PATTERN:
                        continue
                    for m in rx.finditer(text):
                        abs_off = off + m.start()
                        if cat == "base64_blob" and re.fullmatch(r"[a-fA-F0-9]{64}", m[0]):
                            # A 64-character hexadecimal value is ambiguous. Only identify
                            # a file reference if the digest belongs to this case.
                            digest = m[0].lower()
                            if shown.get("hex64", 0) >= MAX_PER_PATTERN:
                                continue
                            shown["hex64"] = shown.get("hex64", 0) + 1
                            references = db.query("""
                                SELECT e.id, f.rel_path FROM evidence_files f JOIN evidence e
                                ON e.id=f.evidence_id WHERE e.case_id=? AND e.status='ready'
                                AND f.is_directory=0 AND f.sha256=? ORDER BY e.id,f.id LIMIT 6
                            """, (ev["case_id"], digest))
                            names = " | ".join(f"[E{r['id']}] {safe(r['rel_path'])}" for r in references)
                            findings.append(Finding(
                                analyzer=self.name, severity="informational", category="reference",
                                title=("Indexed SHA-256 reference" if names else "64-character hex value") + f" in {path.name}",
                                description=f"{digest} at 0x{abs_off:X}. " + (
                                    "Indexed paths (up to six): " + names + ". A reference alone cannot prove transfer."
                                    if names else "No indexed match. Verify the format in context."),
                                source_ref=f"{rel} @ 0x{abs_off:X}",
                                dedupe_key=f"filemeta:{ev['id']}:hex64:{rel}:{abs_off}",
                                extra={**extra_base, "indicator": "hex64", "offset": abs_off, "match": digest}
                            ))
                            continue
                        counts.setdefault(cat, set()).add(abs_off)
                        shown[cat] += 1
                        if shown[cat] <= MAX_PER_PATTERN:
                            findings.append(Finding(
                                analyzer=self.name,
                                title=f"{_HUMAN.get(cat, cat)} in {path.name}",
                                description=(f"Indicator ``{m.group(0)[:120]}`` at offset "
                                             f"0x{abs_off:X} in {rel}."),
                                severity=SEV_BY_RANK[rank], category="indicator",
                                source_ref=f"{rel} @ 0x{abs_off:X}",
                                dedupe_key=f"filemeta:{ev['id']}:ind:{rel}:{cat}:{abs_off}",
                                extra={**extra_base, "indicator": cat, "offset": abs_off,
                                       "match": m.group(0)[:200]},
                            ))
                        else:
                            break
                off += len(chunk)
        return findings


_HUMAN = {
    "encoded_powershell": "Encoded PowerShell",
    "powershell_evasion": "PowerShell evasion flags",
    "credential_dumping": "Credential dumping indicator",
    "log_wiping": "Log wiping indicator",
    "defense_evasion": "Defense-evasion command",
    "persistence_registry": "Persistence/Run-key reference",
    "base64_blob": "Large base64 blob",
    "suspicious_url": "External URL",
    "ipv4_address": "IPv4 address reference",
    "unc_path": "UNC path",
    "smb_named_pipe": "SMB/named-pipe reference",
    "looback_account": "Service-account reference",
    "suspicious_user_agent": "Attack-tool user agent",
    "script_loader": "In-memory loader",
}


def _lnk_target(head: bytes) -> str:
    """Best-effort LNK target extraction (ascii + unicode strings)."""
    if len(head) < 0x4C:
        return ""
    try:
        flags = struct.unpack("<I", head[0x14:0x18])[0]
        link_flags = struct.unpack("<I", head[0x18:0x1C])[0]
        if not link_flags & 0x1:  # has link target
            return ""
        # common: search for drive-letter paths in the tail
        best = ""
        for enc in ("ascii", "utf-16-le"):
            try:
                text = head.decode(enc, "ignore")
            except Exception:
                continue
            for m in re.finditer(r"[A-Za-z]:\\[^\x00<>\"|]{3,200}", text):
                cand = m.group(0)
                if len(cand) > len(best):
                    best = cand
            for m in re.finditer(r"\\\\[^\x00<>\"|]{3,200}", text):
                cand = m.group(0)
                if len(cand) > len(best):
                    best = cand
        return best[:260]
    except Exception:
        return ""


def _row_sha(ctx: AnalyzerContext, ev: dict[str, Any], rel: str) -> str:
    for r in ctx.db.evidence_files(ev["id"]):
        if r["rel_path"] == rel:
            return r["sha256"] or ""
    return ""


def _read(path: Path, n: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(n)
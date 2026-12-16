"""Browser history analyzer (Chromium + Firefox).

Reads ``History`` / ``places.sqlite`` files from imported evidence **read-only**
(``file:...?mode=ro&immutable=1``) and surfaces:

* Chromium ``urls`` + ``visits`` + ``downloads`` (Chrome/Edge/Brave dialect)
* Firefox ``moz_places`` + ``moz_historyvisits`` + ``moz_downloads``

Rules flag IP-literal hosts, pastebin/raw-paste exfil endpoints, C2-shaped paths,
script/PE downloads, and downloads landing in user-writable directories. Every
suspicious visit and download also becomes a timeline event.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from analysis.base import Analyzer, AnalyzerContext, Finding, _unix_to_iso, shannon_entropy

CHROME_EPOCH_OFFSET = 11_644_473_600_000_000  # 1601->1970 in microseconds

SUSPICIOUS_TLDS = ("ru", "cn", "tk", "ml", "cf", "gq", "xyz", "top", ".click",
                   ".su", "cc", "biz", "info", "live", "download", "zip", "review")
PASTEBIN_RE = re.compile(r"(?i)(pastebin|paste\.ee|hastebin|paste2|justpaste|ghostbin|sprunge|ix\.io|controlc)")
C2_PATH_RE = re.compile(r"(?i)(/c2/|/gate\.php|/index\.php\?(cmd|gate)|/panel/|/admin/queries|"
                        r"/beacon|/gate|/checkin|/stager|/stage2|/inject\.php)")
EXFIL_HOST_RE = re.compile(r"(?i)(file-upload|upload|transfer|drop\.|inbox)")
SCRIPT_EXT_RE = re.compile(r"(?i)\.(exe|scr|ps1|vbs|js|jar|msi|hta|dll|bat|cmd|iso|img|lnk)(\?|#|$)")
RANDOM_PATH_RE = re.compile(r"/[A-Za-z0-9+%/=_-]{24,}(\?|#|$)")  # base64-ish long path segments

USER_WRITABLE_DOWNLOAD_RE = re.compile(
    r"(?i)(appdata|temp|downloads|public|programdata|desktop|onedrive|recycle)")

MAX_VISITS_PER_BROWSER = 5000
MAX_DOWNLOADS = 2000
MAX_URL_LEN = 400


def _open_ro(path: Path) -> sqlite3.Connection:
    uri = path.absolute().as_uri() + "?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    con.text_factory = str
    return con


def _tables(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _cols(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})")}


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _url_indicators(url: str) -> list[str]:
    inds: list[str] = []
    host = _host_of(url)
    if not host:
        return inds
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) or ":" in host:
        inds.append("ip-literal-host")
    low = url.lower()
    if PASTEBIN_RE.search(low):
        inds.append("pastebin")
    if C2_PATH_RE.search(low):
        inds.append("c2-path")
    if EXFIL_HOST_RE.search(low):
        inds.append("upload-endpoint")
    if RANDOM_PATH_RE.search(low):
        inds.append("encoded-path")
    path = urlsplit(url).path.lower()
    if SCRIPT_EXT_RE.search(path):
        inds.append("script-or-pe-extension")
    tld = "." + host.rsplit(".", 1)[-1] if "." in host else ""
    if tld and tld in SUSPICIOUS_TLDS:
        inds.append(f"suspicious-tld{tld}")
    if len(host) > 30:
        segs = host.split(".")
        if len(segs[0]) > 16 and shannon_entropy(segs[0].encode()) > 3.5:
            inds.append("dga-like-host")
    return inds


def _chrome_ts(us: int) -> Optional[str]:
    if us <= 0:
        return None
    return _unix_to_iso((us - CHROME_EPOCH_OFFSET) / 1_000_000)


class BrowserScan(Analyzer):
    name = "browser_scan"
    display_name = "Browser Artifacts"
    description = "Chromium + Firefox history, visits and downloads"

    def applicable(self, ev: dict[str, Any]) -> bool:
        return ev.get("kind") in ("file", "folder", "archive", "registry_hive")

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        candidates = self._candidate_files(ev, ctx)
        findings: list[Finding] = []
        for path in candidates:
            self._progress(ctx, 0.0, f"browser: {path.name}")
            findings.extend(self._analyze_file(path, ev, ctx))
            self._progress(ctx, 1.0, f"browser: {path.name}")
        return findings

    # ------------------------------------------------------------------
    def _candidate_files(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Path]:
        stored = Path(ev.get("stored_path") or "")
        kind = ev.get("kind")
        out: list[Path] = []
        names = {"history", "history.sqlite", "history-journal", "places.sqlite",
                 "places.sqlite-journal"}
        if stored.is_file() and stored.name.lower() in names:
            return [stored]
        if stored.is_dir():
            for p in stored.rglob("*"):
                if p.is_file() and p.name.lower() in names:
                    out.append(p)
        if kind in ("file",) and stored.is_file():
            rows = ctx.db.evidence_files(ev["id"])
            for r in rows:
                rp = Path(r["rel_path"])
                if rp.name.lower() in names:
                    out.append(stored.parent / rp)
        # dedupe, preserve order
        seen: set[str] = set()
        uniq: list[Path] = []
        for p in out:
            k = str(p).lower()
            if k not in seen:
                seen.add(k)
                uniq.append(p)
        return uniq

    # ------------------------------------------------------------------
    def _analyze_file(self, path: Path, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        evidence_id = ev.get("id")
        fid = f"br:{evidence_id}:{path.name}"
        try:
            con = _open_ro(path)
        except sqlite3.Error as exc:
            return [Finding(
                analyzer=self.name, title=f"Browser DB unreadable: {path.name}",
                description=str(exc)[:200], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:open",
            )]
        try:
            tables = _tables(con)
            if {"urls", "visits"} <= tables:
                findings = self._analyze_chromium(con, path, evidence_id, fid)
            elif {"moz_places", "moz_historyvisits"} <= tables:
                findings = self._analyze_firefox(con, path, evidence_id, fid)
            else:
                con.close()
                return []  # not a browser history DB (or unknown dialect)
            con.close()
            return findings
        except Exception as exc:
            try:
                con.close()
            except Exception:
                pass
            return [Finding(
                analyzer=self.name, title=f"Browser DB parse error: {path.name}",
                description=str(exc)[:300], severity="low", category="error",
                source_ref=str(path), dedupe_key=f"{fid}:parse",
            )]

    # -- Chromium -----------------------------------------------------------
    def _analyze_chromium(self, con: sqlite3.Connection, path: Path,
                          evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        url_cols = _cols(con, "urls")
        visit_cols = _cols(con, "visits")
        dl_cols = _cols(con, "downloads") if "downloads" in _tables(con) else set()

        id_col = "id" if "id" in url_cols else next(iter(url_cols), None)
        url_col = "url" if "url" in url_cols else next(iter(url_cols), None)
        if not id_col or not url_col:
            return findings

        # suspicious URL index
        susp_urls: dict[int, tuple[str, list[str]]] = {}
        total_urls = 0
        for uid, url in con.execute(f"SELECT {id_col}, {url_col} FROM urls LIMIT 200000"):
            total_urls += 1
            if not url:
                continue
            inds = _url_indicators(url)
            if inds:
                susp_urls[uid] = (url, inds)
            if len(susp_urls) >= 4000:
                break

        # visits joined to suspicious urls
        v_url = "url" if "url" in visit_cols else None
        v_ts = "visit_time" if "visit_time" in visit_cols else None
        v_id = "id" if "id" in visit_cols else None
        visits_seen = 0
        timeline: list[tuple[str, str, dict]] = []
        if v_url and v_ts:
            for ts, url, cnt in con.execute(
                f"SELECT {v_ts}, {v_url}, COUNT(*) FROM visits "
                f"GROUP BY {v_url} ORDER BY {v_ts} DESC LIMIT {MAX_VISITS_PER_BROWSER}"
            ):
                visits_seen += 1
                inds = _url_indicators(url or "")
                if not inds:
                    continue
                iso = _chrome_ts(int(ts or 0))
                timeline.append((url, iso or "", {"visits": cnt}))
                for ind in inds:
                    findings.append(Finding(
                        analyzer=self.name, title=f"Visit: {ind} — {_short(url)}",
                        description=f"{cnt} visit(s) at {iso or '?'}; indicators: {', '.join(inds)}",
                        severity="medium" if ind in ("c2-path", "pastebin", "encoded-path",
                                                      "ip-literal-host") else "low",
                        category="browser",
                        source_ref=f"{path.name} urls/{v_url}={url[:120]}",
                        dedupe_key=f"{fid}:visit:{url[:120]}:{ind}",
                        timestamp_utc=iso,
                        timeline_source="browser",
                        extra={"url": url[:MAX_URL_LEN], "indicators": inds, "visits": cnt},
                    ))
        else:
            # no usable time column: still report URL-level findings
            for uid, (url, inds) in list(susp_urls.items())[:500]:
                for ind in inds:
                    findings.append(Finding(
                        analyzer=self.name, title=f"History: {ind} — {_short(url)}",
                        description=f"Indicators: {', '.join(inds)}",
                        severity="low", category="browser",
                        source_ref=f"{path.name} urls.id={uid}",
                        dedupe_key=f"{fid}:hist:{uid}:{ind}",
                        extra={"url": url[:MAX_URL_LEN], "indicators": inds},
                    ))

        # downloads
        dl_rows: list[tuple] = []
        if dl_cols and "downloads" in _tables(con):
            sel = [c for c in ("id", "current_path", "current_target_path", "tab_url",
                                "url_chain", "start_time", "end_time", "received_bytes",
                                "total_bytes", "state", "opened") if c in dl_cols]
            try:
                dl_rows = list(con.execute(
                    f"SELECT {', '.join(sel)} FROM downloads "
                    f"ORDER BY start_time DESC LIMIT {MAX_DOWNLOADS}"))
            except sqlite3.Error:
                dl_rows = []
        for row in dl_rows:
            d = dict(zip(sel, row))
            target = d.get("current_target_path") or d.get("current_path") or ""
            ref = d.get("tab_url") or ""
            if not target and ref:
                target = ref
            inds: list[str] = []
            if SCRIPT_EXT_RE.search(target.lower()):
                inds.append("script-or-pe-extension")
            if USER_WRITABLE_DOWNLOAD_RE.search(target):
                inds.append("user-writable-dir")
            if not inds and ref:
                inds = _url_indicators(ref)
            if not inds:
                continue
            iso = _chrome_ts(int(d.get("end_time") or d.get("start_time") or 0))
            sev = "medium" if "script-or-pe-extension" in inds else "low"
            findings.append(Finding(
                analyzer=self.name,
                title=f"Download: {_short(target or ref)}",
                description=f"target={target[:200] or '?'} ref={ref[:120] or '?'} "
                            f"indicators: {', '.join(inds)}",
                severity=sev, category="browser",
                source_ref=f"{path.name} downloads",
                dedupe_key=f"{fid}:dl:{d.get('id', target[:60])}",
                timestamp_utc=iso, timeline_source="browser",
                extra={"target": target[:300], "ref_url": ref[:300], "indicators": inds},
            ))

        findings.insert(0, Finding(
            analyzer=self.name,
            title=f"Browser history analyzed: {path.name}",
            description=(f"Chromium dialect: {total_urls} URLs, {visits_seen} visit groups, "
                         f"{len(dl_rows)} downloads."),
            severity="informational", category="inventory", source_ref=str(path),
            dedupe_key=f"{fid}:inv",
            extra={"urls": total_urls, "visit_groups": visits_seen, "downloads": len(dl_rows)},
        ))
        return findings

    # -- Firefox --------------------------------------------------------------
    def _analyze_firefox(self, con: sqlite3.Connection, path: Path,
                         evidence_id: Any, fid: str) -> list[Finding]:
        findings: list[Finding] = []
        p_tables = _tables(con)
        p_cols = _cols(con, "moz_places")
        v_cols = _cols(con, "moz_historyvisits")
        d_cols = _cols(con, "moz_downloads") if "moz_downloads" in p_tables else set()

        url_col = "url" if "url" in p_cols else next(iter(p_cols), None)
        id_col = "id" if "id" in p_cols else next(iter(p_cols), None)
        if not url_col or not id_col:
            return findings
        total = 0
        susp: dict[int, tuple[str, list[str]]] = {}
        for pid, url in con.execute(f"SELECT {id_col}, {url_col} FROM moz_places LIMIT 200000"):
            total += 1
            if url:
                inds = _url_indicators(url)
                if inds:
                    susp[pid] = (url, inds)
                if len(susp) >= 4000:
                    break

        h_id = "place_id" if "place_id" in v_cols else ("id" if "id" in v_cols else None)
        h_ts = "visit_date" if "visit_date" in v_cols else None
        if h_id and h_ts:
            placeholders = ",".join("?" * min(len(susp), 2000)) if susp else ""
            rows: list[tuple] = []
            if susp:
                ids = list(susp.keys())[:2000]
                q = (f"SELECT {h_id}, {h_ts} FROM moz_historyvisits "
                     f"WHERE {h_id} IN ({placeholders}) ORDER BY {h_ts} DESC "
                     f"LIMIT {MAX_VISITS_PER_BROWSER}")
                try:
                    rows = list(con.execute(q, ids))
                except sqlite3.Error:
                    rows = []
            for hid, ts in rows:
                url, inds = susp.get(hid, ("", []))
                iso = _unix_to_iso(int(ts or 0) / 1000) if ts else None
                for ind in inds:
                    findings.append(Finding(
                        analyzer=self.name, title=f"Visit: {ind} — {_short(url)}",
                        description=f"Firefox visit at {iso or '?'}; indicators: {', '.join(inds)}",
                        severity="medium" if ind in ("c2-path", "pastebin", "encoded-path",
                                                      "ip-literal-host") else "low",
                        category="browser",
                        source_ref=f"{path.name} moz_places.id={hid}",
                        dedupe_key=f"{fid}:visit:{hid}:{ind}",
                        timestamp_utc=iso, timeline_source="browser",
                        extra={"url": url[:MAX_URL_LEN], "indicators": inds},
                    ))

        if d_cols and "moz_downloads" in p_tables:
            sel = [c for c in ("id", "name", "source", "target", "end_time",
                                "place_id", "host") if c in d_cols]
            try:
                rows = list(con.execute(
                    f"SELECT {', '.join(sel)} FROM moz_downloads "
                    f"ORDER BY end_time DESC LIMIT {MAX_DOWNLOADS}"))
            except sqlite3.Error:
                rows = []
            for row in rows:
                d = dict(zip(sel, row))
                target = d.get("target") or ""
                src = d.get("source") or ""
                inds: list[str] = []
                if SCRIPT_EXT_RE.search((target or src).lower()):
                    inds.append("script-or-pe-extension")
                if USER_WRITABLE_DOWNLOAD_RE.search(target):
                    inds.append("user-writable-dir")
                if src and not inds:
                    inds = _url_indicators(src)
                if not inds:
                    continue
                iso = _unix_to_iso(int(d.get("end_time") or 0) / 1000) if d.get("end_time") else None
                findings.append(Finding(
                    analyzer=self.name,
                    title=f"Download: {d.get('name') or _short(target or src)}",
                    description=f"target={target[:200]} source={src[:120]}",
                    severity="medium" if "script-or-pe-extension" in inds else "low",
                    category="browser",
                    source_ref=f"{path.name} moz_downloads.id={d.get('id')}",
                    dedupe_key=f"{fid}:dl:{d.get('id', target[:60])}",
                    timestamp_utc=iso, timeline_source="browser",
                    extra={"target": target[:300], "source": src[:300], "indicators": inds},
                ))

        findings.insert(0, Finding(
            analyzer=self.name,
            title=f"Browser history analyzed: {path.name}",
            description=f"Firefox dialect: {total} places, {len(susp)} suspicious URLs.",
            severity="informational", category="inventory", source_ref=str(path),
            dedupe_key=f"{fid}:inv",
            extra={"places": total, "suspicious": len(susp)},
        ))
        return findings


def _short(url: str, n: int = 90) -> str:
    url = url or "?"
    return url if len(url) <= n else url[:n] + "…"
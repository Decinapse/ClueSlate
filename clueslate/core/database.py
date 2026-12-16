"""SQLite persistence layer for ClueSlate.

Single ``Database`` facade over ``sqlite3`` with WAL journaling (concurrent
reader threads for analysis workers), row factories, and typed helpers for
every table. All timestamps are ISO-8601 UTC strings.
"""

from __future__ import annotations

import json
import sqlite3
from threading import RLock
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    examiner    TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  TEXT NOT NULL,
    closed_at   TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL REFERENCES cases(id),
    kind         TEXT NOT NULL,
    label        TEXT NOT NULL,
    source_path  TEXT NOT NULL,
    stored_path  TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    md5          TEXT,
    sha1         TEXT,
    sha256       TEXT,
    imported_at  TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'ready',
    notes        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);

CREATE TABLE IF NOT EXISTS evidence_files (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id  INTEGER NOT NULL REFERENCES evidence(id),
    rel_path     TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    md5          TEXT,
    sha1         TEXT,
    sha256       TEXT,
    created_utc  TEXT,
    modified_utc TEXT,
    accessed_utc TEXT,
    is_directory INTEGER NOT NULL DEFAULT 0,
    ext          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ef_files ON evidence_files(evidence_id);
CREATE INDEX IF NOT EXISTS idx_ef_sha ON evidence_files(sha256);

CREATE TABLE IF NOT EXISTS custody_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id),
    action      TEXT NOT NULL,
    actor       TEXT NOT NULL DEFAULT 'ClueSlate',
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custody_ev ON custody_log(evidence_id);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id),
    evidence_id INTEGER REFERENCES evidence(id),
    analyzer    TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'informational',
    category    TEXT NOT NULL DEFAULT 'general',
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source_ref  TEXT NOT NULL DEFAULT '',
    dedupe_key  TEXT NOT NULL DEFAULT '',
    extra       TEXT NOT NULL DEFAULT '{}',
    timestamp_utc TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_dedupe_case
    ON findings(case_id, dedupe_key) WHERE dedupe_key <> '';
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_dedupe ON findings(dedupe_key);

CREATE TABLE IF NOT EXISTS timeline_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      INTEGER NOT NULL REFERENCES cases(id),
    source       TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    category     TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL,
    details      TEXT NOT NULL DEFAULT '{}',
    evidence_id  INTEGER REFERENCES evidence(id),
    finding_id   INTEGER REFERENCES findings(id)
);
CREATE INDEX IF NOT EXISTS idx_tl_case_ts ON timeline_events(case_id, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_tl_source ON timeline_events(source);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id),
    started_at  TEXT,
    finished_at TEXT,
    status      TEXT NOT NULL DEFAULT 'running',
    progress    REAL NOT NULL DEFAULT 0,
    label       TEXT NOT NULL DEFAULT '',
    analyzers   TEXT NOT NULL DEFAULT '[]',
    stats       TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id),
    role        TEXT NOT NULL,
    content     TEXT NOT NULL,
    model       TEXT NOT NULL DEFAULT '',
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_case ON chat_messages(case_id);

CREATE TABLE IF NOT EXISTS reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id),
    title       TEXT NOT NULL DEFAULT '',
    format      TEXT NOT NULL DEFAULT 'html',
    path        TEXT NOT NULL DEFAULT '',
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id);

CREATE TABLE IF NOT EXISTS ai_summaries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     INTEGER NOT NULL REFERENCES cases(id),
    text        TEXT NOT NULL,
    model       TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_summaries_case ON ai_summaries(case_id);

CREATE TABLE IF NOT EXISTS hypotheses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       INTEGER NOT NULL REFERENCES cases(id),
    statement     TEXT NOT NULL,
    rationale     TEXT NOT NULL DEFAULT '',
    tier          TEXT NOT NULL DEFAULT 'unverified',
    status        TEXT NOT NULL DEFAULT 'proposed',
    confidence    REAL NOT NULL DEFAULT 0.5,
    origin        TEXT NOT NULL DEFAULT 'examiner',
    evidence_ids  TEXT NOT NULL DEFAULT '[]',
    finding_ids   TEXT NOT NULL DEFAULT '[]',
    dedupe_key    TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_case ON hypotheses(case_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hypotheses_dedupe
    ON hypotheses(case_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
"""

SEVERITY_ORDER = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Database:
    """Thin, typed facade over the ClueSlate SQLite schema."""

    def __init__(self, path: str | Path):
        self._lock = RLock()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        from .resources import cache_mib, memory_gib
        self.cache_mb = cache_mib(memory_gib())
        self.conn.execute(f"PRAGMA cache_size=-{1024*self.cache_mb}")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(SCHEMA)
        self._migrate()
        self.conn.commit()

    def _migrate(self) -> None:
        """Additive schema migrations for pre-existing case databases."""
        def _cols(table: str) -> set[str]:
            return {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}

        if "timestamp_utc" not in _cols("findings"):
            self.conn.execute("ALTER TABLE findings ADD COLUMN timestamp_utc TEXT")
        run_cols = _cols("analysis_runs")
        if "progress" not in run_cols:
            self.conn.execute("ALTER TABLE analysis_runs ADD COLUMN progress REAL NOT NULL DEFAULT 0")
        if "label" not in run_cols:
            self.conn.execute("ALTER TABLE analysis_runs ADD COLUMN label TEXT NOT NULL DEFAULT ''")

    # -- analysis runs ------------------------------------------------------
    def start_run(self, case_id: int, analyzers: list[str]) -> int:
        cur = self.execute(
            "INSERT INTO analysis_runs(case_id, started_at, status, progress, label, analyzers, stats)"
            " VALUES (?,?,?,0,'',?,?)",
            (case_id, utcnow(), "running", json.dumps(analyzers), json.dumps({})),
        )
        return int(cur.lastrowid)

    def update_run_progress(self, run_id: int, progress: float, label: str) -> None:
        self.execute(
            "UPDATE analysis_runs SET progress=?, label=? WHERE id=?",
            (max(0.0, min(1.0, progress)), label[:300], run_id),
        )

    def finish_run(self, run_id: int, status: str = "completed",
                   stats: dict | None = None) -> None:
        self.execute(
            "UPDATE analysis_runs SET finished_at=?, status=?, stats=? WHERE id=?",
            (utcnow(), status, json.dumps(stats or {}, default=str), run_id),
        )

    def list_runs(self, case_id: int | None = None) -> list[sqlite3.Row]:
        if case_id is not None:
            return self.query(
                "SELECT * FROM analysis_runs WHERE case_id=? ORDER BY id DESC", (case_id,))
        return self.query("SELECT * FROM analysis_runs ORDER BY id DESC")

    # -- plumbing -------------------------------------------------------
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock, self.conn:
            return self.conn.execute(sql, tuple(params))

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchone()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- cases ------------------------------------------------------------
    def create_case(
        self,
        name: str,
        description: str = "",
        examiner: str = "",
        created_at: str | None = None,
    ) -> int:
        cur = self.execute(
            "INSERT INTO cases(name, description, examiner, created_at) VALUES (?,?,?,?)",
            (name, description, examiner, created_at or utcnow()),
        )
        return int(cur.lastrowid)

    def get_case(self, case_id: int) -> sqlite3.Row | None:
        rows = self.query("SELECT * FROM cases WHERE id=?", (case_id,))
        return rows[0] if rows else None

    def list_cases(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM cases ORDER BY created_at DESC")

    def update_case(self, case_id: int, **fields: Any) -> None:
        allowed = {"name", "description", "examiner", "status", "closed_at"}
        cols = {k: v for k, v in fields.items() if k in allowed}
        if not cols:
            return
        sets = ", ".join(f"{k}=?" for k in cols)
        self.execute(f"UPDATE cases SET {sets} WHERE id=?", [*cols.values(), case_id])

    # -- evidence -----------------------------------------------------------
    def insert_evidence(
        self,
        case_id: int,
        kind: str,
        label: str,
        source_path: str,
        stored_path: str,
        size_bytes: int = 0,
        md5: str | None = None,
        sha1: str | None = None,
        sha256: str | None = None,
        imported_at: str | None = None,
        status: str = "ready",
        notes: str = "",
    ) -> int:
        cur = self.execute(
            """INSERT INTO evidence(case_id, kind, label, source_path, stored_path,
                    size_bytes, md5, sha1, sha256, imported_at, status, notes)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                case_id, kind, label, source_path, stored_path,
                size_bytes, md5, sha1, sha256,
                imported_at or utcnow(), status, notes,
            ),
        )
        return int(cur.lastrowid)

    def get_evidence(self, evidence_id: int) -> sqlite3.Row | None:
        rows = self.query("SELECT * FROM evidence WHERE id=?", (evidence_id,))
        return rows[0] if rows else None

    def list_evidence(self, case_id: int | None = None) -> list[sqlite3.Row]:
        if case_id is None:
            return self.query("SELECT * FROM evidence ORDER BY imported_at")
        return self.query(
            "SELECT * FROM evidence WHERE case_id=? ORDER BY imported_at", (case_id,)
        )

    def set_evidence_status(self, evidence_id: int, status: str) -> None:
        self.execute("UPDATE evidence SET status=? WHERE id=?", (status, evidence_id))

    # -- evidence files ------------------------------------------------------
    def insert_evidence_file(
        self,
        evidence_id: int,
        rel_path: str,
        size_bytes: int = 0,
        md5: str | None = None,
        sha1: str | None = None,
        sha256: str | None = None,
        created_utc: str | None = None,
        modified_utc: str | None = None,
        accessed_utc: str | None = None,
        is_directory: bool = False,
        ext: str = "",
    ) -> int:
        cur = self.execute(
            """INSERT INTO evidence_files(evidence_id, rel_path, size_bytes, md5, sha1,
                    sha256, created_utc, modified_utc, accessed_utc, is_directory, ext)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                evidence_id, rel_path, size_bytes, md5, sha1, sha256,
                created_utc, modified_utc, accessed_utc,
                1 if is_directory else 0, ext,
            ),
        )
        return int(cur.lastrowid)

    def list_evidence_files(self, evidence_id: int) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM evidence_files WHERE evidence_id=? ORDER BY rel_path",
            (evidence_id,),
        )

    def evidence_files(self, evidence_id: int) -> list[sqlite3.Row]:
        """Alias used by analyzers (mirrors list_evidence_files)."""
        return self.list_evidence_files(evidence_id)

    # -- custody ---------------------------------------------------------------
    def insert_custody(
        self,
        evidence_id: int,
        action: str,
        detail: str = "",
        actor: str = "ClueSlate",
        created_at: str | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO custody_log(evidence_id, action, actor, detail, created_at)
               VALUES (?,?,?,?,?)""",
            (evidence_id, action, actor, detail, created_at or utcnow()),
        )
        return int(cur.lastrowid)

    def list_custody(self, evidence_id: int) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM custody_log WHERE evidence_id=? ORDER BY id", (evidence_id,)
        )

    # -- findings -----------------------------------------------------------------
    def insert_finding(
        self,
        case_id: int,
        analyzer: str,
        title: str,
        description: str = "",
        severity: str = "informational",
        category: str = "general",
        evidence_id: int | None = None,
        source_ref: str = "",
        dedupe_key: str = "",
        extra: dict | None = None,
        created_at: str | None = None,
        timestamp_utc: str | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO findings(case_id, evidence_id, analyzer, severity, category,
                    title, description, source_ref, dedupe_key, extra, timestamp_utc,
                    created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                case_id, evidence_id, analyzer, severity, category,
                title, description, source_ref, dedupe_key,
                json.dumps(extra or {}, default=str),
                timestamp_utc,
                created_at or utcnow(),
            ),
        )
        return int(cur.lastrowid)

    def get_finding(self, finding_id: int) -> sqlite3.Row | None:
        rows = self.query("SELECT * FROM findings WHERE id=?", (finding_id,))
        return rows[0] if rows else None

    def list_findings(
        self,
        case_id: int,
        severities: set[str] | None = None,
        analyzers: set[str] | None = None,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM findings WHERE case_id=?"
        params: list[Any] = [case_id]
        if severities:
            ph = ",".join("?" for _ in severities)
            sql += f" AND severity IN ({ph})"
            params.extend(severities)
        if analyzers:
            ph = ",".join("?" for _ in analyzers)
            sql += f" AND analyzer IN ({ph})"
            params.extend(analyzers)
        sql += " ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 " \
               "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, created_at"
        return self.query(sql, params)

    def delete_findings(self, case_id: int, analyzer: str | None = None) -> int:
        if analyzer:
            cur = self.execute(
                "DELETE FROM findings WHERE case_id=? AND analyzer=?", (case_id, analyzer)
            )
        else:
            cur = self.execute("DELETE FROM findings WHERE case_id=?", (case_id,))
        return cur.rowcount

    def findings(self, evidence_id: int) -> list[sqlite3.Row]:
        """All findings attached to one evidence item (severity-ranked)."""
        return self.query(
            """SELECT * FROM findings WHERE evidence_id=?
               ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, created_at""",
            (evidence_id,),
        )

    def finding_counts(self, case_id: int) -> dict[str, int]:
        rows = self.query(
            "SELECT severity, COUNT(*) c FROM findings WHERE case_id=? GROUP BY severity",
            (case_id,),
        )
        return {r["severity"]: r["c"] for r in rows}

    # -- timeline ------------------------------------------------------------------
    def refresh_file_events(self, case_id: int, evidence_id: int) -> None:
        """Replace only this item's file times, including rollback on errors."""
        with self._lock, self.conn:
            self.conn.execute(
                "DELETE FROM timeline_events WHERE case_id=? AND source='file' AND evidence_id=?",
                (case_id, evidence_id))
            rows = self.conn.execute(
                "SELECT * FROM evidence_files WHERE evidence_id=? ORDER BY id", (evidence_id,))
            def values():
                for row in rows:
                    details = json.dumps({"path": row["rel_path"], "size_bytes": row["size_bytes"],
                                          "sha256": row["sha256"]})
                    for field, label in (("modified_utc","Modified"), ("created_utc","Created"),
                                         ("accessed_utc","Accessed")):
                        if row[field]:
                            yield (case_id, row[field], f"{label}: {row['rel_path']}", details, evidence_id)
            self.conn.executemany(
                """INSERT INTO timeline_events(case_id,source,timestamp_utc,category,title,details,evidence_id)
                   VALUES (?,'file',?,'file',?,?,?)""", values())

    def insert_timeline_event(
        self,
        case_id: int,
        source: str,
        timestamp_utc: str,
        title: str,
        category: str = "",
        details: dict | None = None,
        evidence_id: int | None = None,
        finding_id: int | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO timeline_events(case_id, source, timestamp_utc, category,
                    title, details, evidence_id, finding_id)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                case_id, source, timestamp_utc, category, title,
                json.dumps(details or {}, default=str), evidence_id, finding_id,
            ),
        )
        return int(cur.lastrowid)

    def list_timeline_events(
        self,
        case_id: int,
        sources: set[str] | None = None,
        start: str | None = None,
        end: str | None = None,
        limit: int = 5000,
    ) -> list[sqlite3.Row]:
        sql = "SELECT * FROM timeline_events WHERE case_id=?"
        params: list[Any] = [case_id]
        if sources:
            ph = ",".join("?" for _ in sources)
            sql += f" AND source IN ({ph})"
            params.extend(sorted(sources))
        if start:
            sql += " AND timestamp_utc >= ?"
            params.append(start)
        if end:
            sql += " AND timestamp_utc <= ?"
            params.append(end)
        sql += " ORDER BY timestamp_utc LIMIT ?"
        params.append(limit)
        return self.query(sql, params)

    def delete_timeline_events(self, case_id: int, source: str | None = None) -> int:
        if source:
            cur = self.execute(
                "DELETE FROM timeline_events WHERE case_id=? AND source=?",
                (case_id, source),
            )
        else:
            cur = self.execute("DELETE FROM timeline_events WHERE case_id=?", (case_id,))
        return cur.rowcount

    # -- analysis runs -----------------------------------------------------------------
    def start_analysis_run(self, case_id: int, analyzers: list[str]) -> int:
        cur = self.execute(
            """INSERT INTO analysis_runs(case_id, started_at, status, analyzers)
               VALUES (?,?,?,?)""",
            (case_id, utcnow(), "running", json.dumps(analyzers)),
        )
        return int(cur.lastrowid)

    def finish_analysis_run(self, run_id: int, status: str, stats: dict) -> None:
        self.execute(
            "UPDATE analysis_runs SET finished_at=?, status=?, stats=? WHERE id=?",
            (utcnow(), status, json.dumps(stats, default=str), run_id),
        )

    # -- chat -------------------------------------------------------------------------
    def insert_chat_message(
        self,
        case_id: int,
        role: str,
        content: str,
        model: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        created_at: str | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO chat_messages(case_id, role, content, model,
                    prompt_tokens, completion_tokens, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (
                case_id, role, content, model,
                prompt_tokens, completion_tokens, created_at or utcnow(),
            ),
        )
        return int(cur.lastrowid)

    def list_chat_messages(self, case_id: int, limit: int = 200) -> list[sqlite3.Row]:
        rows = self.query(
            """SELECT * FROM chat_messages WHERE case_id=? ORDER BY id DESC LIMIT ?""",
            (case_id, limit),
        )
        return list(reversed(rows))

    def clear_chat(self, case_id: int) -> None:
        self.execute("DELETE FROM chat_messages WHERE case_id=?", (case_id,))

    # -- reports ----------------------------------------------------------------------------
    def insert_report(
        self,
        case_id: int,
        title: str,
        fmt: str,
        path: str,
        size_bytes: int = 0,
        created_at: str | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO reports(case_id, title, format, path, size_bytes, created_at)
               VALUES (?,?,?,?,?,?)""",
            (case_id, title, fmt, path, size_bytes, created_at or utcnow()),
        )
        return int(cur.lastrowid)

    def list_reports(self, case_id: int) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM reports WHERE case_id=? ORDER BY id DESC", (case_id,)
        )

    # -- ai summaries -----------------------------------------------------------------
    def insert_ai_summary(
        self,
        case_id: int,
        text: str,
        model: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        created_at: str | None = None,
    ) -> int:
        cur = self.execute(
            """INSERT INTO ai_summaries(case_id, text, model, prompt_tokens,
                    completion_tokens, created_at)
               VALUES (?,?,?,?,?,?)""",
            (case_id, text, model, prompt_tokens, completion_tokens,
             created_at or utcnow()),
        )
        return int(cur.lastrowid)

    def latest_ai_summary(self, case_id: int) -> sqlite3.Row | None:
        return self.query_one(
            "SELECT * FROM ai_summaries WHERE case_id=? "
            "ORDER BY id DESC LIMIT 1",
            (case_id,),
        )

    def list_ai_summaries(self, case_id: int, limit: int = 10) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM ai_summaries WHERE case_id=? ORDER BY id DESC LIMIT ?",
            (case_id, limit),
        )

    # -- aggregates -------------------------------------------------------------------------
    def case_stats(self, case_id: int) -> dict[str, int]:
        ev = self.query(
            "SELECT COUNT(*) c, COALESCE(SUM(size_bytes),0) b FROM evidence WHERE case_id=?",
            (case_id,),
        )[0]
        fl = self.query(
            "SELECT COUNT(*) c FROM findings WHERE case_id=?", (case_id,)
        )[0]
        tl = self.query(
            "SELECT COUNT(*) c FROM timeline_events WHERE case_id=?", (case_id,)
        )[0]
        return {
            "evidence_count": ev["c"],
            "evidence_bytes": ev["b"],
            "finding_count": fl["c"],
            "timeline_count": tl["c"],
        }

    # -- hypotheses -------------------------------------------------------------------------
    _HYP_FIELDS = {
        "statement", "rationale", "tier", "status", "confidence",
        "origin", "evidence_ids", "finding_ids", "dedupe_key",
    }

    def add_hypothesis(
        self,
        case_id: int,
        statement: str,
        rationale: str = "",
        tier: str = "unverified",
        status: str = "proposed",
        confidence: float = 0.5,
        origin: str = "examiner",
        evidence_ids: Iterable[int] | None = None,
        finding_ids: Iterable[int] | None = None,
        dedupe_key: str | None = None,
    ) -> int:
        """Insert a hypothesis row; returns its id (examiner-origin by default)."""
        now = utcnow()
        cur = self.execute(
            "INSERT INTO hypotheses (case_id, statement, rationale, tier, status,"
            " confidence, origin, evidence_ids, finding_ids, dedupe_key,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                case_id, statement, rationale, tier, status, float(confidence),
                origin, json.dumps(list(evidence_ids or [])),
                json.dumps(list(finding_ids or [])), dedupe_key, now, now,
            ),
        )
        return int(cur.lastrowid or 0)

    def list_hypotheses(self, case_id: int) -> list[sqlite3.Row]:
        """All hypotheses for a case, most-investigative first."""
        return self.query(
            "SELECT * FROM hypotheses WHERE case_id=?"
            " ORDER BY CASE tier WHEN 'fact' THEN 0 WHEN 'inference' THEN 1"
            " ELSE 2 END, confidence DESC, id",
            (case_id,),
        )

    def get_hypothesis(self, hid: int) -> sqlite3.Row | None:
        return self.query_one("SELECT * FROM hypotheses WHERE id=?", (hid,))

    def update_hypothesis(self, hid: int, **fields) -> bool:
        """Whitelisted partial update; bumps updated_at."""
        sets: list[str] = []
        args: list[Any] = []
        for k, v in fields.items():
            if k in self._HYP_FIELDS:
                sets.append(f"{k}=?")
                args.append(v)
        if not sets:
            return False
        sets.append("updated_at=?")
        args.append(utcnow())
        args.append(hid)
        self.execute(
            f"UPDATE hypotheses SET {', '.join(sets)} WHERE id=?", args
        )
        return True

    def set_hypothesis_status(self, hid: int, status: str) -> bool:
        return self.update_hypothesis(hid, status=status)

    def delete_hypothesis(self, hid: int) -> bool:
        cur = self.execute("DELETE FROM hypotheses WHERE id=?", (hid,))
        return cur.rowcount > 0

    def hypothesis_counts(self, case_id: int) -> dict:
        """Tier/status/origin tallies for dashboard cards and chips."""
        out: dict = {"total": 0, "by_tier": {}, "by_status": {}, "by_origin": {}}
        for r in self.query(
            "SELECT tier, status, origin, COUNT(*) AS n FROM hypotheses"
            " WHERE case_id=? GROUP BY tier, status, origin",
            (case_id,),
        ):
            out["total"] += r["n"]
            out["by_tier"][r["tier"]] = out["by_tier"].get(r["tier"], 0) + r["n"]
            out["by_status"][r["status"]] = out["by_status"].get(r["status"], 0) + r["n"]
            out["by_origin"][r["origin"]] = out["by_origin"].get(r["origin"], 0) + r["n"]
        return out
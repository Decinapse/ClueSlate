"""Analysis pipeline orchestration.

Walks every evidence item in a case through the applicable analyzers,
persists findings (deduplicated per case), records timeline events for
anything with a timestamp, and finishes with the cross-artifact
correlation pass per evidence item. Progress is reported both to an
optional callback (for the UI) and to the ``analysis_runs`` row.

Usage::

    pipeline = AnalysisPipeline(db, store, config)
    summary = pipeline.run(case_id, evidence_ids=[1, 2],
                           progress_cb=lambda frac, label: ...)
"""

from __future__ import annotations

import json
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Optional

from analysis import ANALYZERS, BY_NAME
from analysis.base import Analyzer, AnalyzerContext, Finding
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.config import AppConfig
from clueslate.core.database import Database

ProgressCb = Callable[[float, str], None]


class AnalysisPipeline:
    def __init__(self, db: Database, store: EvidenceStore, config: AppConfig):
        self.db = db
        self.store = store
        self.config = config

    # ------------------------------------------------------------------

    def run(
        self,
        case_id: int,
        evidence_ids: Optional[list[int]] = None,
        analyzer_names: Optional[list[str]] = None,
        examiner: str = "ClueSlate",
        options: Optional[dict[str, Any]] = None,
        progress_cb: Optional[ProgressCb] = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        names = [a.name for a in ANALYZERS] if analyzer_names is None else analyzer_names
        analyzers = [a for a in ANALYZERS if a.name in names]
        if not analyzers:
            raise ValueError(f"No analyzers matched: {analyzer_names}")

        ev_rows = [dict(r) for r in self.db.list_evidence(case_id)]
        if evidence_ids is not None:
            wanted = set(evidence_ids)
            ev_rows = [e for e in ev_rows if e["id"] in wanted]
        if not ev_rows:
            raise ValueError("No evidence to analyze (import items or select some)")

        for ev in ev_rows:
            if ev["status"] in {"importing", "import_failed", "copy_mismatch"} or not ev["stored_path"] or not Path(ev["stored_path"]).exists():
                raise ValueError(f"Evidence E{ev['id']} unavailable or incomplete. Select verified items only.")
        run_id = self.db.start_run(case_id, [a.name for a in analyzers])

        try:
            # per-run state -------------------------------------------------
            existing_keys = {
                r["dedupe_key"] for r in self.db.query(
                    "SELECT dedupe_key FROM findings WHERE case_id=? AND dedupe_key<>''",
                    (case_id,))
            }
            stats: dict[str, Any] = {
                "run_id": run_id,
                "case_id": case_id,
                "analyzers": [a.name for a in analyzers],
                "evidence_count": len(ev_rows),
                "findings_total": 0,
                "findings_new": 0,
                "findings_duplicate": 0,
                "errors": 0,
                "per_analyzer": {a.name: {"findings": 0, "errors": 0} for a in analyzers},
                "per_evidence": {},
            }
            errors: list[dict[str, str]] = []

            def report(frac: float, label: str) -> None:
                self.db.update_run_progress(run_id, frac, label)
                if progress_cb:
                    try:
                        progress_cb(frac, label)
                    except Exception:
                        pass

            ctx_opts = dict(options or {})
            n_ev = len(ev_rows)
            ctx = AnalyzerContext(db=self.db, store=self.store, config=self.config,
                                  case_id=case_id, options=ctx_opts, progress=report)
            for ev_i, ev in enumerate(ev_rows):
                ev_findings = 0
                ev_errors = 0
                applicable = [a for a in analyzers if a.applicable(ev)]
                for a_i, analyzer in enumerate(applicable):
                    inner = (a_i + 1) / max(len(applicable), 1)
                    report((ev_i + inner) / max(n_ev, 1),
                           f"{analyzer.display_name}: {ev.get('label') or ev['id']}")

                    # map analyzer-internal 0..1 progress onto the global run
                    def _progress(inner_frac: float, label: str,
                                  _ev_i=ev_i, _a=analyzer, _n=n_ev) -> None:
                        inner_frac = max(0.0, min(1.0, inner_frac))
                        report(_ev_i / max(_n, 1) + inner_frac / max(_n, 1), label)

                    ctx.progress = _progress
                    try:
                        findings = analyzer.analyze(ev, ctx)
                    except Exception:
                        ev_errors += 1
                        stats["errors"] += 1
                        stats["per_analyzer"][analyzer.name]["errors"] += 1
                        errors.append({"analyzer": analyzer.name,
                                       "evidence_id": ev["id"],
                                       "trace": traceback.format_exc(limit=3)[-800:]})
                        findings = []
                    # persist + timeline
                    for f in findings:
                        ev_findings += 1
                        stats["per_analyzer"][analyzer.name]["findings"] += 1
                        stats["findings_total"] += 1
                        fid = self._persist_finding(case_id, ev["id"], analyzer, f,
                                                    existing_keys, stats)
                        if fid and f.timestamp_utc:
                            self.db.insert_timeline_event(
                                case_id, source=f.timeline_source or analyzer.name,
                                timestamp_utc=f.timestamp_utc, title=f.title,
                                category=f.category or analyzer.name,
                                details={"description": f.description,
                                         "source_ref": f.source_ref,
                                         "analyzer": analyzer.name},
                                evidence_id=ev["id"], finding_id=fid,
                            )
                stats["per_evidence"][str(ev["id"])] = {
                    "label": ev.get("label"), "kind": ev.get("kind"),
                    "findings": ev_findings, "errors": ev_errors,
                }

            # case-level indicator correlation ------------------------------------
            # joins IPs/URLs/domains/hashes across DIFFERENT evidence items
            if any(a.name == "correlate" for a in analyzers):
                report(0.96, "Correlation Engine: case-level indicators")
                from analysis.correlation import correlate_indicators
                corr = BY_NAME["correlate"]
                try:
                    cf_findings = correlate_indicators(self.db, case_id)
                except Exception:
                    cf_findings = []
                    stats["errors"] += 1
                    stats["per_analyzer"]["correlate"]["errors"] += 1
                    errors.append({"analyzer": "correlate", "evidence_id": None,
                                   "trace": traceback.format_exc(limit=3)[-800:]})
                for cf in cf_findings:
                    ev_first = (cf.extra or {}).get("evidence_ids") or [None]
                    stats["per_analyzer"]["correlate"]["findings"] += 1
                    stats["findings_total"] += 1
                    fid = self._persist_finding(case_id, ev_first[0], corr, cf,
                                                existing_keys, stats)
                    if fid and cf.timestamp_utc:
                        self.db.insert_timeline_event(
                            case_id, source="correlation",
                            timestamp_utc=cf.timestamp_utc, title=cf.title,
                            category="correlation",
                            details={"description": cf.description,
                                     "source_ref": cf.source_ref,
                                     "analyzer": "correlate"},
                            evidence_id=ev_first[0], finding_id=fid,
                        )

            # file MAC-bone timeline: seed one event per file timestamp ---------
            # (idempotent: 'file' rows are re-seeded on every run)
            for ev in ev_rows:
                self.db.refresh_file_events(case_id, ev["id"])

            # deterministic hypothesis seeding (upsert; examiner status
            # transitions survive re-seeding; originals never rewritten) -----
            try:
                from analysis.hypotheses import refresh_seeded_hypotheses
                stats["hypotheses_seeded"] = refresh_seeded_hypotheses(
                    self.db, case_id)
            except Exception:
                stats["hypotheses_seeded"] = {"created": 0, "updated": 0,
                                              "total": 0}

            stats["duration_s"] = round(time.monotonic() - started, 2)
            stats["errors_detail"] = errors[:20]
            self.db.finish_run(run_id, "completed", stats)
            report(1.0, "done")
            return stats
        except Exception as exc:
            self.db.finish_run(run_id, "failed", {"error": str(exc)})
            raise

    # ------------------------------------------------------------------

    def _persist_finding(self, case_id: int, evidence_id: int, analyzer: Analyzer,
                         f: Finding, existing_keys: set[str],
                         stats: dict[str, Any]) -> Optional[int]:
        if f.dedupe_key and f.dedupe_key in existing_keys:
            stats["findings_duplicate"] += 1
            return None
        fid = self.db.insert_finding(
            case_id=case_id,
            evidence_id=evidence_id,
            analyzer=analyzer.name,
            title=f.title,
            description=f.description,
            severity=f.severity,
            category=f.category or analyzer.name,
            source_ref=f.source_ref,
            dedupe_key=f.dedupe_key,
            extra=f.extra,
            timestamp_utc=f.timestamp_utc,
        )
        if f.dedupe_key:
            existing_keys.add(f.dedupe_key)
        stats["findings_new"] += 1
        return fid
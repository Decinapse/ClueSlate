"""QThread workers: evidence import, analysis pipeline, LLM chat streaming."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from PySide6.QtCore import QThread, Signal
from clueslate.ai.core import CoreClient

from clueslate.acquisition.evidence import EvidenceStore, ImportResult
from clueslate.ai.client import LLMClient, LLMError, LLMReply
from clueslate.config import AppConfig
from clueslate.core.database import Database
from analysis.pipeline import AnalysisPipeline


class ImportWorker(QThread):
    """Imports each path through EvidenceStore (copy + hash + custody)."""

    progress = Signal(int, int, str)      # index, total, label
    item_imported = Signal(object)        # ImportResult
    failed = Signal(str, str)             # path, error
    finished_all = Signal(int, int)       # imported, failed

    def __init__(self, store: EvidenceStore, case_id: int,
                 paths: list[Path], examiner: str = "ClueSlate",
                 parent=None):
        super().__init__(parent)
        self._store = store
        self._case_id = case_id
        self._paths = paths
        self._examiner = examiner

    def run(self) -> None:
        imported = failed = 0
        total = len(self._paths)
        for i, path in enumerate(self._paths):
            if self.isInterruptionRequested():
                break
            self.progress.emit(i, total, path.name)
            try:
                result = self._store.import_path(
                    self._case_id, path, examiner=self._examiner)
                self.item_imported.emit(result)
                if result.verdict == "verified":
                    imported += 1
                else:
                    failed += 1
            except Exception as exc:  # noqa: BLE001
                self.failed.emit(str(path), str(exc))
                failed += 1
        self.finished_all.emit(imported, failed)


class AnalysisWorker(QThread):
    progress = Signal(float, str)         # fraction 0..1, label
    finished_run = Signal(dict)           # pipeline summary
    failed = Signal(str)

    def __init__(self, db: Database, store: EvidenceStore, config: AppConfig,
                 case_id: int, evidence_ids: list[int] | None = None,
                 analyzer_names: list[str] | None = None,
                 examiner: str = "ClueSlate", parent=None):
        super().__init__(parent)
        self._db = db
        self._store = store
        self._config = config
        self._case_id = case_id
        self._evidence_ids = evidence_ids
        self._analyzer_names = analyzer_names
        self._examiner = examiner

    def run(self) -> None:
        pipeline = AnalysisPipeline(self._db, self._store, self._config)
        opts: dict = {}
        for key in ("evtx_max_records", "pcap_max_packets",
                    "memory_volatility_plugin", "memory_volatility_commands"):
            try:
                v = self._config.get(key)
            except Exception:  # noqa: BLE001
                v = None
            if v not in (None, "", []):
                opts[key] = v
        try:
            summary = pipeline.run(
                self._case_id,
                evidence_ids=self._evidence_ids,
                analyzer_names=self._analyzer_names,
                examiner=self._examiner,
                options=opts or None,
                progress_cb=lambda frac, label: self.progress.emit(frac, label),
            )
            self.finished_run.emit(summary)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class ChatWorker(QThread):
    token = Signal(str)                   # streamed fragment
    finished_reply = Signal(object)       # LLMReply
    failed = Signal(str)

    def __init__(self, client: LLMClient,
                 messages: list[dict[str, str]],
                 on_token: Callable[[str], None] | None = None,
                 parent=None):
        super().__init__(parent)
        self._client = client
        self._messages = messages
        self._cb = on_token

    def run(self) -> None:
        def _tok(piece: str) -> None:
            if self.isInterruptionRequested():
                raise LLMError("Cancelled")
            self.token.emit(piece)
            if self._cb:
                self._cb(piece)

        try:
            reply = self._client.chat(self._messages, on_token=_tok)
            if self.isInterruptionRequested():
                raise LLMError("Cancelled")
            self.finished_reply.emit(reply)
        except LLMError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class BriefWorker(QThread):
    """Streams a grounded AI case brief off the UI thread and persists it
    to ``ai_summaries`` so the dashboard can show it without regenerating."""

    token = Signal(str)                   # streamed fragment
    finished_brief = Signal(object)       # LLMReply
    failed = Signal(str)

    BRIEF_REQUEST = (
        "Using ONLY the case brief above, write the AI case brief — a "
        "structured examination summary an examiner would file with the "
        "case. Use exactly these markdown sections:\n\n"
        "## Executive Summary\n3-5 sentences: what was collected and what "
        "the analysis shows overall.\n\n"
        "## Key Indicators\nThe most significant findings grouped by theme. "
        "Cite finding IDs (F123) and evidence labels. Note severity.\n\n"
        "## Evidence Assessment\nQuality and completeness of the evidence "
        "(gaps, unreadable items, custody notes) in 2-4 sentences.\n\n"
        "## Suggested Next Steps\nPrioritized follow-up actions for the "
        "investigator.\n\n"
        "Be concrete — no filler, no preamble. If the data is thin, say so."
    )

    def __init__(self, db: Database, client: LLMClient, case_id: int,
                 parent=None):
        super().__init__(parent)
        self._db = db
        self._client = client
        self._case_id = case_id

    def run(self) -> None:
        from clueslate.ai.context import build_messages
        try:
            if isinstance(self._client, CoreClient):
                messages = (self._case_id, "", (), "brief")
            else:
                messages = build_messages(
                    self._db, self._case_id, history=None,
                    user_message=self.BRIEF_REQUEST, lite=self._client.settings.lite_mode)
            reply = self._client.chat(messages, on_token=self.token.emit)
            text = (reply.text or "").strip()
            if text:
                self._db.insert_ai_summary(
                    self._case_id, text,
                    model=reply.model or self._client.settings.model,
                    prompt_tokens=reply.prompt_tokens,
                    completion_tokens=reply.completion_tokens,
                )
            self.finished_brief.emit(reply)
        except LLMError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class NarrativeWorker(QThread):
    """Asks the local model for a case-analysis narrative for the report."""

    finished_narrative = Signal(str)
    failed = Signal(str)

    def __init__(self, client: LLMClient, prompt: str, parent=None):
        super().__init__(parent)
        self._client = client
        self._prompt = prompt

    def run(self) -> None:
        try:
            reply = self._client.chat(
                [{"role": "system", "content":
                  "You are a senior digital forensics examiner writing the "
                  "analysis-narrative section of an investigation report. "
                  "Synthesize the case brief: what was collected, what the "
                  "findings show, the most significant correlations and "
                  "indicators, and recommended next steps. Reference finding "
                  "ids (F123) and evidence labels. Use concise professional "
                  "prose with short section headings. No preamble."},
                 {"role": "user", "content": self._prompt}],
                on_token=None, stream=False,
            )
            self.finished_narrative.emit(reply.text)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))

class ReportWorker(QThread):
    """Renders a report (optionally with an AI narrative) off the UI thread."""

    finished_ok = Signal(object)  # clueslate.reporting.report.ReportResult
    failed = Signal(str)

    def __init__(self, db, llm, config, case_id: int,
                 fmt: str = "html", with_narrative: bool = True,
                 parent=None):
        super().__init__(parent)
        self._db = db
        self._llm = llm
        self._config = config
        self._case_id = case_id
        self._fmt = fmt
        self._with_narrative = with_narrative

    def run(self) -> None:
        from clueslate.ai.context import build_messages
        from clueslate.reporting.report import generate_report

        narrative = None
        if self._with_narrative and self._llm is not None:
            try:
                if isinstance(self._llm, CoreClient):
                    msgs = (self._case_id, "", (), "brief")
                else:
                    msgs = build_messages(
                        self._db, self._case_id, history=None,
                        user_message=(
                            "Write the executive AI narrative for a professional "
                            "forensic investigation report on this case. Summarise "
                            "the evidence imported, the most significant findings "
                            "and their severities, notable timeline activity, and "
                            "recommended follow-up actions. Cite finding IDs (F123) "
                            "and evidence labels. 300-500 words, professional prose, "
                            "short headings, no preamble."),
                        extra_block="", lite=self._llm.settings.lite_mode,
                    )
                reply = self._llm.chat(msgs, stream=False)
                narrative = reply.text.strip() or None
            except Exception as exc:
                self.failed.emit(f"Assistant unavailable ({exc}). Uncheck AI narrative to export without it.")
                return

        try:
            result = generate_report(
                self._db, self._config, self._case_id,
                fmt=self._fmt, ai_narrative=narrative)
            self.finished_ok.emit(result)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class ModelsWorker(QThread):
    """Lists the models the local engine exposes (Settings ▸ Test Connection)."""

    finished_ok = Signal(list)   # list of model IDs
    failed = Signal(str)

    def __init__(self, llm, parent=None):
        super().__init__(parent)
        self._llm = llm

    def run(self) -> None:
        try:
            models = self._llm.list_models()
            rows: list[tuple[str, bool]] = []
            for m in models:
                if isinstance(m, dict):
                    mid = str(m.get("id", ""))
                    owned = bool(m.get("owned_by"))
                else:
                    mid = str(getattr(m, "id", m))
                    owned = True
                if mid:
                    rows.append((mid, owned))
            rows.sort(key=lambda r: (not r[1], r[0].lower()))
            self.finished_ok.emit([name for name, _ in rows])
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class LLMTestWorker(QThread):
    """Connection test: lists models, then asks for a one-word reply."""

    finished_ok = Signal(str)
    failed = Signal(str)

    def __init__(self, llm, parent=None):
        super().__init__(parent)
        self._llm = llm

    def run(self) -> None:
        try:
            reply = self._llm.chat(
                [{"role": "user",
                  "content": "Reply with the single word: READY"}],
                stream=False, max_tokens=16)
            self.finished_ok.emit(
                f"Model replied: \u201c{reply.text.strip()[:60]}\u201d "
                f"in {reply.latency_s:.1f}s")
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))

"""Shared application context: db + store + config + current case, with
change signals every page subscribes to."""

from __future__ import annotations

from typing import Optional

from PySide6.QtCore import QObject, Signal

from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.client import LLMClient
from clueslate.ai.core import CoreClient
from clueslate.config import AppConfig
from clueslate.core.database import Database


class AppContext(QObject):
    case_changed = Signal(int)     # new current case id (0 = none)
    data_changed = Signal()        # evidence / findings / timeline mutated
    config_changed = Signal()      # LLM settings saved
    status = Signal(str)           # transient status-bar message
    # tm: citation link fired from chat/brief — ("E"|"F", row id): the main
    # window routes to the cited evidence/finding and opens its detail.
    citation_requested = Signal(str, int)

    def __init__(self, db: Database, store: EvidenceStore, config: AppConfig,
                 parent: QObject | None = None):
        super().__init__(parent)
        self.db = db
        self.store = store
        self.config = config
        self.case_id: int = 0
        self.pending_selected_findings: list | None = None
        # reachability of the local LLM endpoint as last probed by the chat
        # page: True/False once probed, None when unknown (guidance hint)
        self.llm_online: bool | None = None
        self._llm: LLMClient | CoreClient | None = None
        self.config_changed.connect(self._reset_llm)

    # -- case handling ------------------------------------------------------

    @property
    def case(self):
        return self.db.get_case(self.case_id) if self.case_id else None

    def set_case(self, case_id: int) -> None:
        if case_id == self.case_id:
            return
        self.pending_selected_findings = None
        self.case_id = case_id
        self.case_changed.emit(case_id)

    def reload_cases(self) -> None:
        """Re-emit if the current case vanished or the list changed shape."""
        cases = self.db.list_cases()
        if cases and not any(c["id"] == self.case_id for c in cases):
            self.set_case(cases[0]["id"])

    # -- LLM ------------------------------------------------------------------

    def llm(self) -> LLMClient | CoreClient:
        if self._llm is None:
            cfg = self.config.llm
            self._llm = CoreClient(self.db, cfg) if cfg.builtin else LLMClient(cfg)
        return self._llm

    def _reset_llm(self) -> None:
        if self._llm is not None:
            self._llm.close()
        self._llm = None
        self.llm_online = None

    # -- config ---------------------------------------------------------------

    def reload_config(self) -> None:
        """Re-read config.json after a settings save (possibly a new data
        directory) and reopen the database / evidence store against it."""
        current = self.config.llm
        self.config = AppConfig.load(self.config.data_dir)
        if self.config.llm.base_url == current.base_url:
            self.config.llm.api_key = current.api_key
        self.config.ensure_dirs()
        if self.db.path.resolve() != self.config.db_path.resolve():
            previous = self.db
            self.db = Database(self.config.db_path)
            self.store = EvidenceStore(self.db, self.config.evidence_dir)
            self.set_case(0)
            previous.close()
        self.config_changed.emit()   # resets the LLM client + refreshes pages

    # -- convenience -----------------------------------------------------------

    def severity_map(self) -> dict[int, str]:
        """finding_id -> severity for timeline marker coloring."""
        if not self.case_id:
            return {}
        return {r["id"]: r["severity"]
                for r in self.db.list_findings(self.case_id)}
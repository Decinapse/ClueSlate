"""Application configuration: paths, analysis limits, LLM connection settings.

Persisted as JSON at ``<data_dir>/config.json`` so the desktop app carries its
own settings independently of the project checkout.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

DEFAULT_LLM_BASE_URL = "http://127.0.0.1:10100/inference/v1"
DEFAULT_LLM_API_KEY = "local"
DEFAULT_LLM_MODEL = "local-model"

HASH_CHUNK_BYTES = 4 * 1024 * 1024
MAX_FILE_SCAN_BYTES = 1024 * 1024 * 1024  # skip single-file deep scans above 1 GiB


@dataclass
class LLMSettings:
    base_url: str = DEFAULT_LLM_BASE_URL
    api_key: str = field(default=DEFAULT_LLM_API_KEY, repr=False)
    model: str = DEFAULT_LLM_MODEL
    temperature: float = 0.2
    max_tokens: int = 4096
    timeout_s: float = 900.0
    builtin: bool = True
    lite_mode: bool = False
    context_messages: int = 12  # chat history turns fed back to the model

    def to_dict(self) -> dict[str, Any]:
        values = asdict(self)
        values.pop("api_key", None)
        return values

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LLMSettings":
        known = set(cls.__dataclass_fields__) - {"api_key"}
        return cls(**{k: v for k, v in data.items() if k in known})


def default_data_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ClueSlate"
    return Path("data")


@dataclass
class AppConfig:
    data_dir: Path = field(default_factory=default_data_dir)
    llm: LLMSettings = field(default_factory=LLMSettings)
    settings: dict[str, Any] = field(default_factory=dict)

    # -- derived paths -------------------------------------------------
    @property
    def db_path(self) -> Path:
        return self.data_dir / "clueslate.db"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def rules_dir(self) -> Path:
        return self.data_dir / "rules"

    @property
    def config_path(self) -> Path:
        return self.data_dir / "config.json"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.evidence_dir, self.exports_dir, self.rules_dir):
            d.mkdir(parents=True, exist_ok=True)

    # -- persistence ----------------------------------------------------
    @classmethod
    def startup(cls, root=None):
        root = default_data_dir() if root is None else Path(root)
        marker = root / "active-folder.txt"
        if marker.is_file():
            target = Path(marker.read_text(encoding="utf-8").strip())
            if not target.is_absolute() or not target.is_dir():
                raise OSError("Saved data folder unavailable. Check " + str(marker))
            return cls.load(target)
        return cls.load(root)

    def remember_folder(self, root=None):
        root = default_data_dir() if root is None else Path(root)
        marker = root / "active-folder.txt"
        if self.data_dir.resolve() == root.resolve():
            marker.unlink(missing_ok=True)
            return
        marker.parent.mkdir(parents=True, exist_ok=True)
        tmp = marker.with_suffix(".tmp")
        tmp.write_text(str(self.data_dir.resolve()), encoding="utf-8")
        tmp.replace(marker)

    def save(self) -> None:
        self.ensure_dirs()
        payload = {
            "data_dir": str(self.data_dir),
            "llm": self.llm.to_dict(),
            "settings": self.settings,
        }
        from tempfile import NamedTemporaryFile
        with NamedTemporaryFile("w", dir=self.config_path.parent, delete=False, encoding="utf-8") as f:
            tmp = Path(f.name)
            json.dump(payload, f, indent=2)
        try:
            tmp.replace(self.config_path)
        finally:
            tmp.unlink(missing_ok=True)

    @classmethod
    def load(cls, data_dir: str | Path | None = None) -> "AppConfig":
        data_dir = default_data_dir() if data_dir is None else Path(data_dir)
        cfg = cls(data_dir=data_dir)
        path = data_dir / "config.json"
        if path.exists():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(payload, dict) or not isinstance(payload.get("llm", {}), dict):
                    return cfg
                cfg.llm = LLMSettings.from_dict(payload.get("llm", {}))
                cfg.settings = dict(payload.get("settings", {}))
            except (ValueError, OSError, TypeError):
                pass  # corrupt config -> defaults
        return cfg
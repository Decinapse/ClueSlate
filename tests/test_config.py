import sys
from pathlib import Path

from clueslate.config import AppConfig, LLMSettings


def test_defaults_keep_core_enabled(tmp_path: Path):
    cfg = AppConfig(data_dir=tmp_path)
    assert cfg.llm.base_url == "http://127.0.0.1:10100/inference/v1"
    assert cfg.llm.api_key == "local"
    assert cfg.llm.builtin and cfg.llm.model == "local-model"


def test_paths_are_derived_from_data_dir(tmp_path: Path):
    cfg = AppConfig(data_dir=tmp_path)
    assert cfg.db_path == tmp_path / "clueslate.db"
    assert cfg.evidence_dir == tmp_path / "evidence"
    assert cfg.exports_dir == tmp_path / "exports"
    assert cfg.rules_dir.exists() or cfg.rules_dir is not None


def test_save_and_load_roundtrip(tmp_path: Path):
    cfg = AppConfig(data_dir=tmp_path)
    cfg.llm.temperature = 0.35
    cfg.llm.max_tokens = 2048
    cfg.settings["max_file_scan_mb"] = 256
    cfg.save()

    loaded = AppConfig.load(tmp_path)
    assert loaded.llm.temperature == 0.35
    assert loaded.llm.max_tokens == 2048
    assert loaded.settings["max_file_scan_mb"] == 256


def test_load_missing_file_yields_defaults(tmp_path: Path):
    loaded = AppConfig.load(tmp_path / "nowhere")
    assert loaded.llm.base_url.startswith("http://127.0.0.1")
    assert loaded.llm.api_key == "local"


def test_load_no_args_uses_platform_storage(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    expected = Path("data")
    if sys.platform == "darwin":
        expected = tmp_path / "Library" / "Application Support" / "ClueSlate"
    loaded = AppConfig.load()
    assert loaded.data_dir == expected
    assert loaded.db_path == expected / "clueslate.db"


def test_server_key_stays_in_memory(tmp_path):
    cfg = AppConfig(data_dir=tmp_path)
    cfg.llm.api_key = "demo-session-token"
    cfg.save()
    assert "demo-session-token" not in cfg.config_path.read_text(encoding="utf8")
    assert "demo-session-token" not in repr(cfg.llm)
    assert AppConfig.load(tmp_path).llm.api_key == "local"

from pathlib import Path

from clueslate import config
from clueslate.config import AppConfig


def test_mac_storage_survives_relaunch(tmp_path, monkeypatch):
    monkeypatch.setattr(config.sys, "platform", "darwin")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    root = tmp_path / "Library" / "Application Support" / "ClueSlate"
    assert AppConfig().data_dir == AppConfig.load().data_dir == root
    cfg = AppConfig.startup()
    cfg.settings["sample"] = 7
    cfg.save()
    other = tmp_path / "Case work"
    other.mkdir()
    AppConfig(data_dir=other).remember_folder()
    monkeypatch.chdir(other)
    assert AppConfig.startup().data_dir == other
    cfg.remember_folder()
    assert AppConfig.startup().settings["sample"] == 7
    assert not (other / "data").exists()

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


def test_mac_system_alias_does_not_permit_redirected_evidence(monkeypatch):
    from clueslate.ai.documents import _matches_managed_path

    if config.sys.platform == "win32":
        import pytest
        pytest.skip("POSIX paths only")
    monkeypatch.setattr(config.sys, "platform", "darwin")
    for prefix in ("var", "tmp"):
        path = Path("/") / prefix / "case" / "evidence" / "a.txt"
        target = Path("/private") / prefix / "case" / "evidence" / "a.txt"
        monkeypatch.setattr(Path, "resolve", lambda self, strict: target)
        assert _matches_managed_path(path)
        assert not _matches_managed_path(path.with_name("other.txt"))
        assert not _matches_managed_path(Path("/Users/case/evidence/a.txt"))

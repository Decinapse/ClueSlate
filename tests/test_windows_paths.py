"""Document checks for Windows short paths and ordinary names."""
from contextlib import closing
from pathlib import Path
import sys

import pytest

from clueslate.acquisition.evidence import EvidenceStore
from clueslate.ai.documents import source
from clueslate.core.database import Database


def _check_document(data_dir, sample):
    sample.write_text("Synthetic example", encoding="utf-8")
    with closing(Database(data_dir / "clueslate.db")) as db:
        cid = db.create_case("Windows path check")
        item = EvidenceStore(db, data_dir / "evidence").import_path(cid, sample)
        stored = Path(item.stored_path)
        try:
            fid = db.evidence_files(item.evidence_id)[0]["id"]
            assert source(db, cid, fid)[1] == ["Synthetic example"]
            stored.chmod(0o600)
            stored.write_text("Synthetic Example", encoding="utf-8")
            with pytest.raises(ValueError, match="Digest mismatch"):
                source(db, cid, fid)
        finally:
            stored.chmod(0o600)


def test_normal_path_with_spaces_and_unicode(tmp_path):
    _check_document(tmp_path / "Student Files – é", tmp_path / "note 1.txt")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows 8.3 file names")
def test_windows_short_directory_alias(tmp_path):
    import ctypes
    from ctypes import wintypes

    folder = tmp_path / "Student Files For ClueSlate"
    folder.mkdir()
    shorten = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
    shorten.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    shorten.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    count = shorten(str(folder), buf, len(buf))
    assert 0 < count < len(buf)
    alias = Path(buf.value)
    if alias == folder.resolve():
        pytest.skip("Volume does not provide short file names")
    assert alias.resolve() == folder.resolve()
    _check_document(alias, tmp_path / "note.txt")

import hashlib
import os
import stat
from pathlib import Path

from clueslate.acquisition.hashing import hash_file, sha256_of_bytes
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.core.database import Database


def test_sha256_of_bytes_known_vectors():
    assert sha256_of_bytes(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_of_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_hash_file_matches_hashlib(tmp_path):
    payload = os.urandom(3 * 1024 * 1024 + 7)
    p = tmp_path / "blob.bin"
    p.write_bytes(payload)
    digests = hash_file(p, chunk_size=64 * 1024)
    assert digests["sha256"] == hashlib.sha256(payload).hexdigest()
    assert digests["md5"] == hashlib.md5(payload).hexdigest()
    assert digests["sha1"] == hashlib.sha1(payload).hexdigest()
    assert digests["size"] == len(payload)


def test_evidence_import_file_copies_hashes_and_verifies(tmp_path):
    db = Database(tmp_path / "db.sqlite3")
    store = EvidenceStore(db, tmp_path / "evidence")
    case_id = db.create_case("Import Test")

    src = tmp_path / "source" / "payload.exe"
    src.parent.mkdir()
    src.write_bytes(b"MZ" + os.urandom(5000))

    result = store.import_path(case_id, src, examiner="demo")
    assert result.evidence_id > 0
    assert result.verdict == "verified"
    assert result.copy_sha256 == hashlib.sha256(src.read_bytes()).hexdigest()

    ev = db.get_evidence(result.evidence_id)
    expected = hashlib.sha256(src.read_bytes()).hexdigest()
    assert ev["sha256"] == expected
    assert ev["md5"] == hashlib.md5(src.read_bytes()).hexdigest()

    stored = Path(ev["stored_path"])
    assert stored.exists()
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == expected

    chain = [c["action"] for c in db.list_custody(result.evidence_id)]
    assert chain[0] == "ACQUIRED"
    assert "COPIED" in chain
    assert "HASH_VERIFIED" in chain

    files = db.list_evidence_files(result.evidence_id)
    assert len(files) == 1
    assert files[0]["rel_path"] == "payload.exe"
    db.close()


def test_evidence_import_folder_walks_recursively(tmp_path):
    db = Database(tmp_path / "db.sqlite3")
    store = EvidenceStore(db, tmp_path / "evidence")
    case_id = db.create_case("Folder Test")

    root = tmp_path / "folder"
    (root / "sub" / "deep").mkdir(parents=True)
    (root / "a.txt").write_bytes(b"aaa")
    (root / "sub" / "b.txt").write_bytes(b"bbb")
    (root / "sub" / "deep" / "c.txt").write_bytes(b"ccc")

    result = store.import_path(case_id, root, examiner="demo")
    ev_files = db.list_evidence_files(result.evidence_id)
    rels = {f["rel_path"] for f in ev_files}
    assert {"a.txt", os.path.join("sub", "b.txt"), os.path.join("sub", "deep", "c.txt")} <= rels
    assert result.file_count == 3

    stored_root = Path(db.get_evidence(result.evidence_id)["stored_path"])
    assert (stored_root / "sub" / "deep" / "c.txt").read_bytes() == b"ccc"
    db.close()


def test_duplicate_hash_detection(tmp_path):
    db = Database(tmp_path / "db.sqlite3")
    store = EvidenceStore(db, tmp_path / "evidence")
    case_id = db.create_case("Dedupe")
    src = tmp_path / "x.bin"
    src.write_bytes(b"same-content")
    r1 = store.import_path(case_id, src)
    r2 = store.import_path(case_id, src)
    dupes = store.find_duplicate_hashes(r1.copy_sha256)
    assert len(dupes) >= 2
    db.close()
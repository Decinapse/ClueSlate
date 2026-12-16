"""Evidence acquisition store.

Import semantics
----------------
* Every imported item is **copied** into the evidence store
  (``<evidence_dir>/<case_id>/<evidence_id>/...``); the original source is
  never modified and never opened for writing.
* Both the source and the copy are hashed (MD5/SHA-1/SHA-256) and compared.
  A matching pair yields verdict ``verified``; a mismatch is recorded as
  ``copy_mismatch`` in the custody log (originals may be mid-write or the
  copy may have failed — the analyst is told).
* Copies are marked read-only.
* Single files import as kind ``file``; directories walk recursively and
  import as kind ``folder`` with per-file rows in ``evidence_files``.
* Well-known single-file kinds are detected by extension: ``.evtx``,
  ``.pcap``/``.pcapng``, ``.vhdx``/``.img``/``.raw``, ``.hive``/``.dat``
  registry hives, ``.zip``/``.rar``/``.7z`` archives.
* Duplicate detection: any evidence already in the DB sharing the same
  SHA-256 is returned by :meth:`find_duplicate_hashes`.
"""

from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

from clueslate.acquisition.hashing import hash_file
from clueslate.acquisition.metadata import extract_metadata
from clueslate.core.database import Database

KIND_BY_EXT = {
    ".evtx": "evtx",
    ".etl": "evtx",
    ".pcap": "pcap",
    ".pcapng": "pcap",
    ".cap": "pcap",
    ".vhdx": "disk_image",
    ".vhd": "disk_image",
    ".vmdk": "disk_image",
    ".img": "disk_image",
    ".raw": "disk_image",
    ".dd": "disk_image",
    ".zip": "archive",
    ".rar": "archive",
    ".7z": "archive",
    ".gz": "archive",
    ".tgz": "archive",
}

REGISTRY_HIVE_NAMES = {"system", "software", "sam", "security", "default", "ntuser.dat"}


@dataclass
class ImportResult:
    evidence_id: int
    case_id: int
    kind: str
    label: str
    source_path: str
    stored_path: str
    size: int
    copy_sha256: str
    file_count: int = 1
    verdict: str = "verified"  # verified | copy_mismatch | hash_error
    duplicate_of: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _detect_kind(path: Path) -> str:
    if path.is_dir():
        return "folder"
    if path.suffix.lower() == ".hive":
        return "registry_hive"
    ext = path.suffix.lower()
    if ext in KIND_BY_EXT:
        return KIND_BY_EXT[ext]
    if path.name.lower() in REGISTRY_HIVE_NAMES:
        return "registry_hive"
    return "file"


def _set_readonly(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IREAD)
    except OSError:
        pass


class EvidenceStore:
    def __init__(self, db: Database, evidence_root: str | Path):
        self.db = db
        self.root = Path(evidence_root)

    # -- public API ------------------------------------------------------------
    def import_path(
        self,
        case_id: int,
        source: str | Path,
        examiner: str = "ClueSlate",
        label: str | None = None,
    ) -> ImportResult:
        source = Path(source)
        if source.is_symlink() or getattr(source, "is_junction", lambda: False)():
            raise ValueError("Select the original evidence, not a link")
        source = source.resolve()
        if not source.exists():
            raise FileNotFoundError(f"Evidence source not found: {source}")

        if not source.is_file() and not source.is_dir():
            raise ValueError("Expected a regular file or directory")
        if source.is_dir() and (self.root.resolve().is_relative_to(source)
                                or self.db.path.resolve().is_relative_to(source)):
            raise ValueError("Select a folder outside the evidence store and active database")
        kind = _detect_kind(source)
        label = label or source.name
        size = source.stat().st_size if source.is_file() else _dir_size(source)

        evidence_id = self.db.insert_evidence(
            case_id=case_id,
            kind=kind,
            label=label,
            source_path=str(source),
            stored_path="", status="importing",
            size_bytes=size,
            md5="",
            sha1="",
            sha256="",
        )
        self.db.insert_custody(
            evidence_id,
            "ACQUIRED",
            detail=f"source={source} kind={kind} size={size}",
            actor=examiner,
        )

        try:
            ev_dir = self.root / str(case_id) / str(evidence_id)
            ev_dir.mkdir(parents=True, exist_ok=False)

            errors: list[str] = []
            src_digests: dict = {}
            copy_digests: dict = {}

            if source.is_file():
                src_digests = hash_file(source)
                stored = ev_dir / source.name
                self._copy_file(source, stored)
                _set_readonly(stored)
                copy_digests = hash_file(stored)
                self.db.insert_evidence_file(
                    evidence_id,
                    rel_path=source.name,
                    size_bytes=src_digests["size"],
                    md5=src_digests["md5"],
                    sha1=src_digests["sha1"],
                    sha256=src_digests["sha256"],
                    **_ts_fields(source),
                    is_directory=False,
                    ext=source.suffix.lower(),
                )
                self.db.execute(
                    "UPDATE evidence SET stored_path=?, size_bytes=?, md5=?, sha1=?, sha256=? "
                    "WHERE id=?",
                    (
                        str(stored), src_digests["size"], src_digests["md5"],
                        src_digests["sha1"], src_digests["sha256"], evidence_id,
                    ),
                )
                file_count = 1
            else:
                stored_root = ev_dir / source.name
                stored_root.mkdir(exist_ok=True)
                file_count = 0
                total = 0
                for dirpath, dirnames, filenames in os.walk(source, onerror=lambda e: errors.append(str(e))):
                    for entries in (dirnames, filenames):
                        for name in entries.copy():
                            entry = Path(dirpath) / name
                            if (entry.is_symlink() or getattr(entry, "is_junction", lambda: False)()
                                    or not (entry.is_dir() if entries is dirnames else entry.is_file())):
                                errors.append(f"Skipped link or special entry: {entry.relative_to(source)}")
                                entries.remove(name)
                    rel_dir = Path(dirpath).relative_to(source)
                    for name in sorted(dirnames):
                        (stored_root / rel_dir / name).mkdir(parents=True, exist_ok=True)
                        self.db.insert_evidence_file(
                            evidence_id,
                            rel_path=str(rel_dir / name),
                            is_directory=True,
                            **_ts_fields(Path(dirpath) / name),
                        )
                    for name in sorted(filenames):
                        src_file = Path(dirpath) / name
                        dst_file = stored_root / rel_dir / name
                        dst_file.parent.mkdir(parents=True, exist_ok=True)
                        try:
                            digests = hash_file(src_file)
                            self._copy_file(src_file, dst_file)
                            _set_readonly(dst_file)
                            cd = hash_file(dst_file)
                            if cd["sha256"] != digests["sha256"]:
                                errors.append(f"copy mismatch: {rel_dir / name}")
                            total += digests["size"]
                            file_count += 1
                            self.db.insert_evidence_file(
                                evidence_id,
                                rel_path=str(rel_dir / name),
                                size_bytes=digests["size"],
                                md5=digests["md5"],
                                sha1=digests["sha1"],
                                sha256=digests["sha256"],
                                **_ts_fields(src_file),
                                is_directory=False,
                                ext=src_file.suffix.lower(),
                            )
                        except OSError as exc:
                            errors.append(f"{rel_dir / name}: {exc}")
                self.db.execute(
                    "UPDATE evidence SET stored_path=?, size_bytes=? WHERE id=?",
                    (str(stored_root), total, evidence_id),
                )
                size = total
                copy_digests = {}

            # -- integrity verdict + custody -------------------------------------------
            verdict = "copy_mismatch" if errors else "verified"
            if source.is_file():
                if src_digests["sha256"] != copy_digests.get("sha256"):
                    verdict = "copy_mismatch"
                self.db.insert_custody(
                    evidence_id,
                    "COPIED",
                    detail=f"stored={stored} bytes={copy_digests.get('size', size)}",
                    actor=examiner,
                )
                self.db.insert_custody(
                    evidence_id,
                    "HASH_VERIFIED" if verdict == "verified" else "COPY_MISMATCH",
                    detail=(
                        f"sha256={src_digests['sha256']} "
                        f"md5={src_digests['md5']} sha1={src_digests['sha1']}"
                    ),
                    actor=examiner,
                )
            else:
                self.db.insert_custody(
                    evidence_id,
                    "COPIED",
                    detail=f"stored={stored_root} files={file_count} errors={len(errors)}",
                    actor=examiner,
                )
                self.db.insert_custody(
                    evidence_id,
                    "HASH_VERIFIED" if not errors else "COPY_MISMATCH",
                    detail=f"files={file_count} bytes={total if source.is_dir() else size}",
                    actor=examiner,
                )

            for err in errors:
                self.db.insert_custody(evidence_id, "IMPORT_ERROR", detail=err, actor=examiner)

            self.db.set_evidence_status(evidence_id, "ready" if verdict == "verified" else verdict)
            dupes = self.find_duplicate_hashes(
                copy_digests.get("sha256") or (src_digests.get("sha256") if source.is_file() else "")
            )
            dupes = [d for d in dupes if d != evidence_id]

            return ImportResult(
                evidence_id=evidence_id,
                case_id=case_id,
                kind=kind,
                label=label,
                source_path=str(source),
                stored_path=str(source.is_file() and (ev_dir / source.name) or stored_root),
                size=size,
                copy_sha256=copy_digests.get("sha256", ""),
                file_count=file_count,
                verdict=verdict,
                duplicate_of=dupes,
                errors=errors,
            )
        except Exception as exc:
            self.db.set_evidence_status(evidence_id, "import_failed")
            self.db.insert_custody(evidence_id, "IMPORT_ERROR", detail=str(exc), actor=examiner)
            raise

    # -- helpers ------------------------------------------------------------------
    def _copy_file(self, src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)  # copyfileobj preserves mtime; content verified by hash

    def find_duplicate_hashes(self, sha256: str) -> list[int]:
        if not sha256:
            return []
        rows = self.db.query(
            "SELECT DISTINCT e.id FROM evidence e "
            "JOIN evidence_files f ON f.evidence_id = e.id WHERE f.sha256=?",
            (sha256,),
        )
        rows += self.db.query("SELECT id FROM evidence WHERE sha256=?", (sha256,))
        return sorted({r["id"] for r in rows})


def _dir_size(root: Path) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                pass
    return total


def _ts_fields(path: Path) -> dict:
    md = extract_metadata(path)
    return {
        "created_utc": md["created_utc"],
        "modified_utc": md["modified_utc"],
        "accessed_utc": md["accessed_utc"],
    }
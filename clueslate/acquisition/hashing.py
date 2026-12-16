"""Streaming multi-algorithm file hashing.

Evidence integrity rests on these digests: originals are hashed at import,
the working copies are re-hashed and compared, and every later analyzer
references files by hash. Files are opened read-only and streamed in fixed
chunks so multi-gigabyte acquisitions never load into memory.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO

DEFAULT_CHUNK = 4 * 1024 * 1024  # 4 MiB


def sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _open_readonly(path: Path) -> BinaryIO:
    # O_RDONLY only — never write/execute imported evidence.
    return open(path, "rb")


def hash_file(path: str | Path, chunk_size: int = DEFAULT_CHUNK) -> dict:
    """Return {md5, sha1, sha256, size} for a file, streaming in chunks."""
    path = Path(path)
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    with _open_readonly(path) as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": size,
    }


def hash_stream(fh: BinaryIO, chunk_size: int = DEFAULT_CHUNK) -> dict:
    """Hash an already-open binary stream (does not consume the handle)."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    pos = fh.tell()
    fh.seek(0)
    while True:
        chunk = fh.read(chunk_size)
        if not chunk:
            break
        size += len(chunk)
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
    fh.seek(pos)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": size,
    }
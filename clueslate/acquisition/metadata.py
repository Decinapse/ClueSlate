"""Filesystem metadata extraction.

Captures MAC times, NTFS attributes, reparse points and extension-derived MIME
types for every file an evidence item contains. Used by the metadata scanner
and the timeline builder.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path

FILETIME_EPOCH_OFFSET = 116444736000000000  # 1601-01-01 in 100ns ticks

# Curated extension -> MIME map (forensics-relevant subset; mimetypes module
# is consulted as a fallback).
MIME_MAP = {
    ".exe": "application/x-msdownload",
    ".dll": "application/x-msdownload",
    ".sys": "application/x-msdownload",
    ".scr": "application/x-msdownload",
    ".msi": "application/x-msi",
    ".ps1": "application/x-powershell",
    ".psm1": "application/x-powershell",
    ".ps1xml": "application/xml",
    ".bat": "application/x-bat",
    ".cmd": "application/x-bat",
    ".vbs": "application/x-vbscript",
    ".js": "application/x-javascript",
    ".jse": "application/x-javascript",
    ".wsf": "application/x-wsf",
    ".hta": "application/x-HTA",
    ".lnk": "application/x-ms-shortcut",
    ".url": "application/x-url",
    ".reg": "application/x-registry-file",
    ".evtx": "application/x-evtx",
    ".etl": "application/x-etl",
    ".cab": "application/vnd.ms-cab-compressed",
    ".zip": "application/zip",
    ".rar": "application/x-rar",
    ".7z": "application/x-7z-compressed",
    ".doc": "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xls": "application/vnd.ms-excel",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pdf": "application/pdf",
    ".sqlite": "application/x-sqlite3",
    ".db": "application/x-sqlite3",
    ".pcap": "application/vnd.tcpdump.pcap",
    ".pcapng": "application/x-pcapng",
    ".img": "application/x-raw-disk-image",
    ".E01": "application/x-ewf",
    ".vhdx": "application/x-vhdx",
    ".vmdk": "application/x-vmdk",
    ".memdump": "application/x-memory-dump",
    ".raw": "application/x-raw-disk-image",
    ".dat": "application/octet-stream",
    ".ini": "text/plain",
    ".xml": "application/xml",
    ".json": "application/json",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".cfg": "text/plain",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
    ".dll.mui": "application/x-mui",
}

FILE_ATTRIBUTE_REPARSE = 0x400
FILE_ATTRIBUTE_READONLY = 0x1
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4
FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_ARCHIVE = 0x20
FILE_ATTRIBUTE_COMPRESSED = 0x800
FILE_ATTRIBUTE_ENCRYPTED = 0x4000


def _iso(epoch_seconds: float | None) -> str | None:
    if epoch_seconds is None:
        return None
    try:
        return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return None


def mime_for(path: str | Path) -> str:
    import mimetypes

    p = Path(path)
    ext = p.suffix.lower()
    if ext in MIME_MAP:
        return MIME_MAP[ext]
    # dual extensions like .dll.mui
    if len(p.suffixes) >= 2:
        dual = "".join(p.suffixes[-2:]).lower()
        if dual in MIME_MAP:
            return MIME_MAP[dual]
    guessed, _ = mimetypes.guess_type(str(p))
    return guessed or "application/octet-stream"


def extract_metadata(path: str | Path) -> dict:
    """Extract forensic metadata for one path (file or directory)."""
    path = Path(path)
    st = os.stat(path)
    attrs = getattr(st, "st_file_attributes", 0)
    result = {
        "path": str(path),
        "name": path.name,
        "size": st.st_size,
        "is_directory": stat.S_ISDIR(st.st_mode),
        "created_utc": _iso(st.st_ctime),
        "modified_utc": _iso(st.st_mtime),
        "accessed_utc": _iso(st.st_atime),
        "ext": path.suffix.lower(),
        "mime": "inode/directory" if stat.S_ISDIR(st.st_mode) else mime_for(path),
        "ntfs_attributes": attrs,
        "read_only": bool(attrs & FILE_ATTRIBUTE_READONLY),
        "hidden": bool(attrs & FILE_ATTRIBUTE_HIDDEN),
        "system": bool(attrs & FILE_ATTRIBUTE_SYSTEM),
        "compressed": bool(attrs & FILE_ATTRIBUTE_COMPRESSED),
        "encrypted": bool(attrs & FILE_ATTRIBUTE_ENCRYPTED),
        "reparse_point": bool(attrs & FILE_ATTRIBUTE_REPARSE),
        "dos_attributes": st.st_mode,
    }
    if result["reparse_point"]:
        try:
            result["reparse_target"] = os.readlink(path)
        except OSError:
            pass
    return result
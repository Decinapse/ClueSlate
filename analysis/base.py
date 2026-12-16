"""Shared analysis primitives: findings, analyzer contract, helpers."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from clueslate.core.database import Database
from clueslate.acquisition.evidence import EvidenceStore
from clueslate.config import AppConfig

SEVERITIES = ("informational", "low", "medium", "high", "critical")
SEV_RANK = {name: i for i, name in enumerate(SEVERITIES)}


@dataclass
class Finding:
    """One suspicious/interesting observation referencing real evidence.

    ``source_ref`` and ``extra`` keep the pointer to the underlying record
    (event id, key path, packet tuple, file hash) so AI-generated reports can
    cite evidence instead of inventing it.
    """

    analyzer: str
    title: str
    description: str = ""
    severity: str = "informational"
    category: str = "general"
    source_ref: str = ""
    dedupe_key: str = ""
    timestamp_utc: Optional[str] = None  # ISO-8601 -> also a timeline event
    timeline_source: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEV_RANK:
            self.severity = "informational"
        if not self.dedupe_key:
            self.dedupe_key = f"{self.analyzer}:{self.category}:{self.title}"
        if self.timestamp_utc:
            norm = normalize_iso(self.timestamp_utc)
            if norm:
                self.timestamp_utc = norm


@dataclass
class AnalyzerContext:
    db: Database
    store: EvidenceStore
    config: AppConfig
    case_id: int
    options: dict[str, Any] = field(default_factory=dict)
    progress: Optional[Callable[[float, str], None]] = None  # (0..1, label)


class Analyzer:
    """Contract implemented by every evidence analyzer."""

    name: str = "base"
    description: str = ""
    #: human label for UI run listings
    display_name: str = ""

    def applicable(self, ev: dict[str, Any]) -> bool:
        return True

    def analyze(self, ev: dict[str, Any], ctx: AnalyzerContext) -> list[Finding]:
        raise NotImplementedError

    # helpers available to analyzers -------------------------------------
    def _progress(self, ctx: AnalyzerContext, frac: float, label: str) -> None:
        if ctx.progress is not None:
            try:
                ctx.progress(max(0.0, min(1.0, frac)), label)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_iso(value: str) -> Optional[str]:
    """Best-effort normalization of assorted timestamp formats to
    ``YYYY-MM-DDTHH:MM:SSZ``. Returns None when unparseable."""
    if not value:
        return None
    v = str(value).strip()
    # EVTX style: "2016-07-08T18:12:51.6816408Z UTC"
    if " UTC" in v:
        v = v.replace(" UTC", "")
    # drop fractional seconds
    if "." in v:
        head, _, tail = v.partition(".")
        rest = tail.rstrip("Zz")
        if rest.isdigit():
            v = head + ("Z" if tail.endswith("Z") else "")
    v = v.replace("Z", "").replace("z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            dt = datetime.strptime(v, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def filetime_to_iso(ft: int) -> Optional[str]:
    """Windows FILETIME (100ns since 1601-01-01) -> ISO."""
    if ft <= 0:
        return None
    try:
        secs = ft / 10_000_000 - 11_644_473_600
        return datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def chrome_ts_to_iso(us: int) -> Optional[str]:
    """Chrome SQLite timestamp: microseconds since 1601-01-01."""
    if us <= 0:
        return None
    return filetime_to_iso(int(us / 10) + 11_644_473_600 * 10_000_000 // 10_000_000 * 10_000_000) \
        if False else _unix_to_iso((us - 11_644_473_600_000_000) / 1_000_000)


def _unix_to_iso(secs: float) -> Optional[str]:
    try:
        return datetime.fromtimestamp(secs, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def shannon_entropy(data: bytes, sample: int = 1 << 20) -> float:
    """Shannon entropy in bits/byte over at most ``sample`` bytes."""
    if not data:
        return 0.0
    if len(data) > sample:
        step = len(data) // sample
        data = data[::step][:sample]
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = sum(counts)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 3)


def max_severity(findings: list[Finding]) -> str:
    best = "informational"
    for f in findings:
        if SEV_RANK[f.severity] > SEV_RANK[best]:
            best = f.severity
    return best
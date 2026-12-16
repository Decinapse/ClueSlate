"""Clickable evidence citations: [E<id>] / [F<id>] tokens.

The AI (deterministic brief or LLM narrative) cites evidence items and
findings inline as ``[E3]`` / ``[F12]`` tokens.  This module:

* extracts tokens from generated text,
* validates them against the case's evidence/finding ids (no fabrication:
  a token that does not resolve to a real row is *dangling*),
* renders them as clickable anchors (``tm:evidence/3``, ``tm:findings/12``)
  inside escaped HTML so Qt link activation can navigate to the source
  artifact, and
* computes coverage stats (cited / unresolved) for the UI chips.

Dangling tokens are never hidden — they render dimmed with a tooltip so the
examiner sees the model overclaimed.  Original stored text is never
rewritten; rendering is display-layer only.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:  # pragma: no cover
    from clueslate.core.database import Database

__all__ = [
    "TOKEN_RE", "extract", "valid_ids", "render", "coverage",
    "parse_link", "link_href", "CiteContext",
]

TOKEN_RE = re.compile(r"\[(?P<kind>[EeFf])(?P<num>\d{1,18})\]")

_LINK_PREFIX = "tm:"
_KIND_SCHEME = {"E": "evidence", "F": "findings"}

LINK_STYLE = (
    "color:#7aa2f7;text-decoration:none;font-weight:600;"
    "border-bottom:1px dotted #7aa2f7;"
)
DIM_STYLE = "color:#8a919e;"


def link_href(kind: str, num: int) -> str:
    return f"{_LINK_PREFIX}{_KIND_SCHEME[kind.upper()]}/{int(num)}"


def parse_link(qualified: str):
    """Parse a ``tm:evidence/3`` href back into (kind, id)."""
    if not qualified or not qualified.startswith(_LINK_PREFIX):
        return None
    tail = qualified[len(_LINK_PREFIX):]
    kind, _, num = tail.partition("/")
    scheme = {v: k for k, v in _KIND_SCHEME.items()}
    k = scheme.get(kind)
    if k and num.isdigit():
        return k, int(num)
    return None


def extract(text: str) -> list[tuple[str, int]]:
    """Ordered, de-duplicated citation tokens found in ``text``."""
    seen: set[tuple[str, int]] = set()
    out: list[tuple[str, int]] = []
    for m in TOKEN_RE.finditer(text or ""):
        tok = (m.group("kind").upper(), int(m.group("num")))
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def valid_ids(db: "Database", case_id: int) -> set[tuple[str, int]]:
    """All (kind, id) pairs that exist in the case — the resolution table."""
    valid: set[tuple[str, int]] = set()
    for r in db.query("SELECT id FROM evidence WHERE case_id=?", (case_id,)):
        valid.add(("E", int(r["id"])))
    for r in db.query("SELECT id FROM findings WHERE case_id=?", (case_id,)):
        valid.add(("F", int(r["id"])))
    return valid


class CiteContext:
    """Per-page resolution cache: which [E#]/[F#] tokens resolve."""

    def __init__(self, db: "Database", case_id: int):
        self.db = db
        self.case_id = case_id
        self.valid: set[tuple[str, int]] = set()
        self.refresh()

    def refresh(self) -> None:
        try:
            self.valid = valid_ids(self.db, self.case_id)
        except Exception:
            self.valid = set()

    def resolve(self, text: str) -> dict:
        tokens = extract(text)
        resolved = [t for t in tokens if t in self.valid]
        dangling = [t for t in tokens if t not in self.valid]
        return {"tokens": tokens, "resolved": resolved, "dangling": dangling}

    def coverage(self, text: str) -> dict:
        r = self.resolve(text)
        return {
            "total": len(r["tokens"]),
            "unique": len({t for t in r["tokens"]}),
            "resolved": len(r["resolved"]),
            "unresolved": len(r["dangling"]),
            "dangling_tokens": sorted(
                {f"[{k.lower()}{n}]" for k, n in r["dangling"]}
            ),
        }


def render(html: str, valid: Iterable[tuple[str, int]]) -> str:
    """Rewrite citation tokens inside ESCAPED html into links / dim spans.

    Tokens are ASCII (``[E3]``) so they survive HTML escaping intact; run
    this AFTER the markdown-to-html conversion, on the html string.
    Valid tokens become anchors the UI routes through its navigate handler;
    unresolved tokens render dimmed with a tooltip (never removed).
    """
    valid = set(valid)

    def _sub(m: "re.Match[str]") -> str:
        kind = m.group("kind").upper()
        num = int(m.group("num"))
        token = m.group(0)
        if (kind, num) in valid:
            return (
                f'<a href="{link_href(kind, num)}" '
                f'style="{LINK_STYLE}" '
                f'title="Open evidence #{num if kind == "E" else ""}'
                f'{"item" if kind == "E" else "finding"}">'
                f"{token}</a>"
            )
        return (
            f'<span style="{DIM_STYLE}" '
            f'title="Citation does not resolve to a known '
            f'evidence item or finding (model overclaim)">'
            f"{token}</span>"
        )

    return TOKEN_RE.sub(_sub, html)


def coverage(text: str, valid: Iterable[tuple[str, int]]) -> dict:
    return _coverage(text, valid)


def _coverage(text: str, valid: Iterable[tuple[str, int]]) -> dict:
    valid = set(valid)
    tokens = extract(text)
    resolved = sum(1 for t in tokens if t in valid)
    return {
        "total": len(tokens),
        "unique": len(set(tokens)),
        "resolved": resolved,
        "unresolved": len(tokens) - resolved,
    }
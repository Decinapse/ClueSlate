"""Interactive forensic timeline canvas.

A custom-painted QWidget rendering thousands of timestamped events across
one or more sources:

* time axis with adaptive tick spacing (years → minutes)
* lane rows per source with colored event markers (severity palette)
* hover tooltip + click → ``event_selected`` signal
* wheel zoom around cursor, drag pan, keyboard ‹/› page
* density-aware marker sizing so 100k events stay readable
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QColor, QFont, QPainter, QPainterPath, QPen,
)
from PySide6.QtWidgets import QToolTip, QWidget

from clueslate.ui.theme import SEV_COLORS

AXIS_H = 34          # top time axis strip
LANE_H = 30          # per-source lane height
PAD_L = 130          # left gutter (source names)
PAD_R = 18
PAD_B = 14


def _parse_ts(s: str) -> Optional[datetime]:
    if not s:
        return None
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return t.astimezone(timezone.utc)
    except ValueError:
        return None


@dataclass
class _Event:
    ts: datetime
    source: str
    title: str
    category: str
    details: dict = field(default_factory=dict)
    finding_id: int | None = None
    evidence_id: int | None = None
    severity: str = "informational"


_TICK_STEPS = [  # (seconds, format)
    (60, "%H:%M:%S"), (300, "%H:%M"), (900, "%H:%M"), (1800, "%H:%M"),
    (3600, "%H:%M"), (7200, "%H:%M"), (21600, "%H:%M"), (43200, "%H:%M"),
    (86400, "%b %d"), (172800, "%b %d"), (604800, "%b %d"),
    (2629800, "%b %d"), (7776000, "%b %Y"), (31536000, "%Y"),
    (63072000, "%Y"), (315360000, "%Y"),
]


class TimelineCanvas(QWidget):
    event_selected = Signal(object)   # _Event
    range_changed = Signal(float, float)  # t0, t1 (epoch seconds)

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setMinimumHeight(220)
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.StrongFocus)
        self._index = []
        self._events: list[_Event] = []
        self._lanes: list[str] = []            # source order
        self._lane_of: dict[str, int] = {}
        self._t0: float = 0.0                  # view window (epoch s)
        self._t1: float = 1.0
        self._hover: Optional[_Event] = None
        self._dragging = False
        self._drag_x0 = 0.0
        self._drag_t0 = 0.0
        self._drag_t1 = 0.0
        self._has_data = False
        self._y_jitter: dict[int, float] = {}  # finding-ish y offsets

    # -- data ------------------------------------------------------------------

    def set_events(self, rows: list, severity_of: dict[int, str] | None = None):
        """Accept sqlite3.Row / dicts with timestamp_utc, source, title, …"""
        self._hover = None
        self._events = []
        self._y_jitter = {}
        for r in rows:
            if not isinstance(r, dict):          # sqlite3.Row has no .get()
                r = {k: r[k] for k in r.keys()}
            ts = _parse_ts(r["timestamp_utc"])
            if ts is None:
                continue
            details = r["details"] if isinstance(r["details"], dict) else {}
            if isinstance(r["details"], str):
                try:
                    details = json.loads(r["details"] or "{}")
                except Exception:
                    details = {}
            if not isinstance(details, dict):
                details = {}
            sev = "informational"
            if severity_of and r.get("finding_id") in severity_of:
                sev = severity_of[r["finding_id"]]
            elif details.get("severity"):
                sev = str(details["severity"])
            self._events.append(_Event(
                ts=ts, source=r["source"], title=r["title"],
                category=r.get("category", "") or "",
                details=details,
                finding_id=r.get("finding_id"), evidence_id=r.get("evidence_id"),
                severity=sev,
            ))
        self._events.sort(key=lambda e: e.ts)
        self._loaded = self._events
        self._index = [(e, " ".join((e.title, e.source, e.category,
                       e.ts.isoformat(), f"F{e.finding_id}" if e.finding_id else "",
                       f"E{e.evidence_id}" if e.evidence_id else "",
                       json.dumps(e.details, ensure_ascii=False, default=str))).casefold())
                       for e in self._loaded]
        self.filter_events(set(e.source for e in self._loaded), "", "")

    def filter_events(self, sources, query, severity):
        terms = query.casefold().split()
        self._hover = None
        self._y_jitter.clear()
        self._events = [e for e, text in self._index if e.source in sources
                        and (not severity or e.severity.casefold() == severity)
                        and all(t in text for t in terms)]
        self._layout_events()
        return self._events

    def _layout_events(self):
        sources = sorted({e.source for e in self._events})
        self._lanes = sources
        self._lane_of = {s: i for i, s in enumerate(sources)}
        self._has_data = bool(self._events)
        if self._events:
            self.fit_all()
        else:
            self._t0, self._t1 = 0.0, 1.0
        self.update()

    def count(self) -> int:
        return len(self._events)

    def sources(self) -> list[str]:
        return list(self._lanes)

    # -- view math ---------------------------------------------------------------

    def _span(self) -> float:
        return max(self._t1 - self._t0, 1e-6)

    def _plot_rect(self) -> QRectF:
        return QRectF(PAD_L, AXIS_H,
                      max(self.width() - PAD_L - PAD_R, 10),
                      max(self.height() - AXIS_H - PAD_B, 10))

    def fit_all(self) -> None:
        if not self._events:
            return
        t0 = self._events[0].ts.timestamp()
        t1 = self._events[-1].ts.timestamp()
        pad = max((t1 - t0) * 0.03, 60.0)
        self._t0, self._t1 = t0 - pad, t1 + pad
        self.range_changed.emit(self._t0, self._t1)
        self.update()

    def zoom(self, factor: float, center_frac: float | None = None) -> None:
        if not self._events:
            return
        cf = 0.5 if center_frac is None else center_frac
        cx = self._t0 + cf * self._span()
        span = min(max(self._span() * factor, 30.0), 60.0 * 60.0 * 24 * 366 * 30)
        self._t0 = cx - (cx - self._t0) * (span / self._span())
        self._t1 = self._t0 + span
        self.range_changed.emit(self._t0, self._t1)
        self.update()

    def pan(self, dx_px: float) -> None:
        rect = self._plot_rect()
        dt = -dx_px / rect.width() * self._span()
        self._t0 += dt
        self._t1 += dt
        self.range_changed.emit(self._t0, self._t1)
        self.update()

    def _x_of(self, ts: datetime) -> float:
        rect = self._plot_rect()
        frac = (ts.timestamp() - self._t0) / self._span()
        return rect.left() + frac * rect.width()

    def _x_of_ts(self, epoch: float) -> float:
        rect = self._plot_rect()
        frac = (epoch - self._t0) / self._span()
        return rect.left() + frac * rect.width()

    # -- painting ------------------------------------------------------------------

    def paintEvent(self, ev) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        rect = self._plot_rect()

        p.fillRect(self.rect(), QColor("#0b0e14"))

        # lane backgrounds + source labels
        font = QFont(self.font())
        font.setPixelSize(12)
        p.setFont(font)
        for i, src in enumerate(self._lanes):
            y = rect.top() + i * LANE_H
            if y > rect.bottom():
                break
            if i % 2 == 0:
                p.fillRect(QRectF(rect.left(), y, rect.width(), LANE_H),
                           QColor("#0e121c"))
            label = src if len(src) <= 16 else src[:15] + "…"
            p.setPen(QColor("#77809a"))
            p.drawText(QRectF(8, y, PAD_L - 16, LANE_H),
                       Qt.AlignVCenter | Qt.AlignRight, label)

        # time axis
        self._paint_axis(p, rect)

        # events
        if self._has_data:
            self._paint_events(p, rect)

        # hover ring
        if self._hover is not None:
            x = self._x_of(self._hover.ts)
            y = self._y_of(self._hover)
            p.setPen(QPen(QColor("#ffffff"), 1.4))
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(QPointF(x, y), 7.5, 7.5)

        # frame
        p.setPen(QPen(QColor("#1c2333"), 1))
        p.drawLine(rect.topLeft(), rect.bottomLeft())
        p.drawLine(rect.topRight(), rect.bottomRight())
        p.end()

    def _y_of(self, e: _Event) -> float:
        rect = self._plot_rect()
        lane = self._lane_of.get(e.source, 0)
        base = rect.top() + lane * LANE_H + LANE_H / 2
        # deterministic jitter so overlapping markers stay visible
        key = (e.finding_id or 0, e.evidence_id or 0, hash(e.title) & 0xFFFF)
        j = self._y_jitter.get(key)
        if j is None:
            j = ((sum(key) % 7) - 3) * 1.6
            self._y_jitter[key] = j
        return base + j

    def _paint_axis(self, p: QPainter, rect: QRectF) -> None:
        span = self._span()
        step_s, fmt = _TICK_STEPS[-1]
        target = max(rect.width() / 8.0, 40.0)
        for s, f in _TICK_STEPS:
            if rect.width() * (s / span) >= target:
                step_s, fmt = s, f
                break
        # first tick at/after t0 aligned to step
        t = self._t0
        t = math.ceil(t / step_s) * step_s
        font = QFont(self.font())
        font.setPixelSize(11)
        p.setFont(font)
        while t <= self._t1:
            x = self._x_of_ts(t)
            if rect.left() <= x <= rect.right():
                p.setPen(QPen(QColor("#232b3d"), 1))
                p.drawLine(int(x), rect.top(), int(x), rect.bottom())
                p.setPen(QPen(QColor("#2a3348"), 1, Qt.DotLine))
                p.drawLine(int(x), AXIS_H - 8, int(x), rect.bottom())
                dt = datetime.fromtimestamp(t, tz=timezone.utc)
                p.setPen(QColor("#77809a"))
                p.drawText(QRectF(x - 55, 2, 110, AXIS_H - 12),
                           Qt.AlignCenter, dt.strftime(fmt))
            t += step_s

    def _paint_events(self, p: QPainter, rect: QRectF) -> None:
        # adaptive marker radius by density
        visible = 0
        for e in self._events:
            if self._t0 <= e.ts.timestamp() <= self._t1:
                visible += 1
        density = visible / max(rect.width(), 1.0)
        r = 4.2 if density < 0.25 else (3.0 if density < 1.0 else 2.2)
        alpha = 235 if density < 1.0 else 190

        p.setClipRect(rect)
        for e in self._events:
            ts_epoch = e.ts.timestamp()
            if ts_epoch < self._t0 or ts_epoch > self._t1:
                continue
            x = self._x_of(e.ts)
            y = self._y_of(e)
            if y < rect.top() - 6 or y > rect.bottom() + 6:
                continue
            color = QColor(SEV_COLORS.get(e.severity, "#8b93a7"))
            color.setAlpha(alpha)
            p.setPen(Qt.NoPen)
            p.setBrush(color)
            p.drawEllipse(QPointF(x, y), r, r)
            # critical/high get a glow ring
            if e.severity in ("critical", "high") and r > 2.5:
                ring = QColor(color)
                ring.setAlpha(70)
                p.setBrush(Qt.NoBrush)
                p.setPen(QPen(ring, 1.2))
                p.drawEllipse(QPointF(x, y), r + 2.4, r + 2.4)
        p.setClipping(False)

    # -- interaction -----------------------------------------------------------------

    def _event_at(self, pos: QPointF) -> Optional[_Event]:
        best: Optional[_Event] = None
        best_d = 12.0
        rect = self._plot_rect()
        if not (rect.left() - 10 <= pos.x() <= rect.right() + 10):
            return None
        for e in self._events:
            ts = e.ts.timestamp()
            if ts < self._t0 or ts > self._t1:
                continue
            x = self._x_of(e.ts)
            y = self._y_of(e)
            d = math.hypot(x - pos.x(), y - pos.y())
            if d < best_d:
                best_d = d
                best = e
        return best

    def mouseMoveEvent(self, ev) -> None:
        if self._dragging:
            rect = self._plot_rect()
            dt = -(ev.position().x() - self._drag_x0) / rect.width() * \
                (self._drag_t1 - self._drag_t0)
            self._t0 = self._drag_t0 + dt
            self._t1 = self._drag_t1 + dt
            self.range_changed.emit(self._t0, self._t1)
            self.update()
            return
        e = self._event_at(ev.position())
        if e is not self._hover:
            self._hover = e
            self.update()
        if e is not None:
            det = e.details or {}
            tip = (f"<b>{e.title}</b><br>"
                   f"<span style='color:#8b93a7'>{e.source} · "
                   f"{e.ts.strftime('%Y-%m-%d %H:%M:%S')} UTC</span>")
            if e.severity != "informational":
                tip = (f"<b>{e.title}</b><br>"
                       f"<span style='color:{SEV_COLORS.get(e.severity)}'>"
                       f"{e.severity.upper()}</span> · "
                       f"<span style='color:#8b93a7'>{e.source} · "
                       f"{e.ts.strftime('%Y-%m-%d %H:%M:%S')} UTC</span>")
            if det.get("source_ref"):
                tip += f"<br><span style='color:#5cc8ff'>{det['source_ref'][:90]}</span>"
            if e.finding_id:
                tip += f"<br><span style='color:#818cf8'>F{e.finding_id}</span>"
            QToolTip.showText(ev.globalPosition().toPoint(), tip, self)
        else:
            QToolTip.hideText()

    def mousePressEvent(self, ev) -> None:
        if ev.button() == Qt.LeftButton:
            e = self._event_at(ev.position())
            if e is not None:
                self._hover = e
                self.event_selected.emit(e)
                self.update()
            else:
                self._dragging = True
                self._drag_x0 = ev.position().x()
                self._drag_t0, self._drag_t1 = self._t0, self._t1
                self.setCursor(Qt.ClosedHandCursor)

    def mouseReleaseEvent(self, ev) -> None:
        if self._dragging:
            self._dragging = False
            self.setCursor(Qt.ArrowCursor)

    def wheelEvent(self, ev) -> None:
        rect = self._plot_rect()
        frac = (ev.position().x() - rect.left()) / rect.width()
        frac = min(max(frac, 0.0), 1.0)
        self.zoom(0.82 if ev.angleDelta().y() > 0 else 1.22, center_frac=frac)

    def keyPressEvent(self, ev) -> None:
        if ev.key() == Qt.Key_Left:
            self.pan(self._plot_rect().width() * 0.25)
        elif ev.key() == Qt.Key_Right:
            self.pan(-self._plot_rect().width() * 0.25)
        elif ev.key() in (Qt.Key_Plus, Qt.Key_Equal):
            self.zoom(0.7)
        elif ev.key() == Qt.Key_Minus:
            self.zoom(1.4)
        elif ev.key() in (Qt.Key_Home, Qt.Key_End):
            self.fit_all()
        else:
            super().keyPressEvent(ev)
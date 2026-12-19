"""Timeline page: source filter chips, the canvas, and an event detail bar."""

from __future__ import annotations

import json
from html import escape
from PySide6.QtCore import QTimer, QStringListModel
from PySide6.QtWidgets import QApplication, QLineEdit, QComboBox, QListView, QStackedWidget
from datetime import datetime, timezone

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget,
)

from clueslate.ui.app_context import AppContext
from clueslate.ui.theme import SEV_COLORS
from clueslate.ui.timeline_canvas import TimelineCanvas


class TimelinePage(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._build()
        ctx.case_changed.connect(lambda _: self.refresh())
        ctx.data_changed.connect(self._soft_refresh)

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("Forensic Timeline")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addSpacing(14)

        self.chips_row = QHBoxLayout()
        self.chips_row.setSpacing(6)
        head.addLayout(self.chips_row)
        head.addStretch(1)

        self.btn_fit = QPushButton("⤢ Fit All")
        self.btn_fit.setObjectName("ToolBtn")
        self.btn_fit.clicked.connect(lambda: self.canvas.fit_all())
        head.addWidget(self.btn_fit)
        root.addLayout(head)

        tools = QHBoxLayout()
        root.addLayout(tools)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search title, UTC date, details, F12 or E3")
        self.search.setClearButtonEnabled(True)
        self.delay = QTimer(self, singleShot=True, interval=160)
        self.delay.timeout.connect(self._apply_source_filter)
        self.search.textChanged.connect(lambda: self.delay.start())
        tools.addWidget(self.search, 1)
        self.level = QComboBox()
        self.level.addItem("All severities", "")
        for level in SEV_COLORS:
            self.level.addItem(level.title(), level)
        self.level.currentIndexChanged.connect(self._apply_source_filter)
        tools.addWidget(self.level)
        reset = QPushButton("Reset filters")
        reset.clicked.connect(self._reset)
        tools.addWidget(reset)
        self.mode = QComboBox()
        self.mode.addItems(["Chart", "Event list"])
        tools.addWidget(self.mode)
        self.copy = QPushButton("Copy citation")
        self.copy.setEnabled(False)
        self.copy.clicked.connect(self._copy)
        tools.addWidget(self.copy)
        self.summary = QLabel()
        root.addWidget(self.summary)
        self.stack = QStackedWidget()
        self.events = QListView()
        self.events.setUniformItemSizes(True)
        self.model = QStringListModel(self)
        self.events.setModel(self.model)
        self.events.setEditTriggers(QListView.NoEditTriggers)
        self.events.selectionModel().currentChanged.connect(self._pick)
        self.canvas = TimelineCanvas()
        self.canvas.event_selected.connect(self._event_detail)
        self.stack.addWidget(self.canvas)
        self.stack.addWidget(self.events)
        root.addWidget(self.stack, 1)
        self.mode.currentIndexChanged.connect(self.stack.setCurrentIndex)
        self.mode.currentIndexChanged.connect(lambda i: self.btn_fit.setEnabled(i == 0))
        self._chips = []
        self._visible = []
        self._total = self._invalid = 0

        # detail bar
        bar = QWidget()
        bar.setObjectName("EventBar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(14, 10, 14, 10)
        bl.setSpacing(16)
        self.ev_title = QLabel("Select an event")
        self.ev_title.setObjectName("DetailTitle")
        self.ev_title.setMinimumWidth(260)
        self.ev_title.setWordWrap(True)
        bl.addWidget(self.ev_title)
        self.ev_meta = QLabel("")
        self.ev_meta.setObjectName("Muted")
        bl.addWidget(self.ev_meta, 1)
        self.ev_details = QLabel("")
        self.ev_details.setObjectName("Muted")
        self.ev_details.setWordWrap(True)
        self.ev_details.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.ev_details.setMaximumWidth(460)
        bl.addWidget(self.ev_details)
        self.ev_title.setTextFormat(Qt.PlainText)
        self.ev_details.setTextFormat(Qt.PlainText)
        root.addWidget(bar)

    # -- refresh -------------------------------------------------------------

    def _soft_refresh(self) -> None:
        if self.isVisible():
            self.refresh()

    def refresh(self) -> None:
        db, cid = self.ctx.db, self.ctx.case_id
        rows = db.list_timeline_events(cid, limit=20000) if cid else []
        previous = {}
        for chip in getattr(self, "_chips", []):
            if getattr(self, "_last_case", None) == cid:
                previous[chip.text()] = chip.isChecked()
            self.chips_row.removeWidget(chip)
            chip.hide()
            chip.deleteLater()
        self._last_case = cid
        self._chips: list[QCheckBox] = []
        sources = sorted({r["source"] for r in rows})
        for s in sources:
            chip = QCheckBox(s)
            chip.setChecked(previous.get(s, True))
            chip.setStyleSheet(
                "QCheckBox { color:#aeb6c8; font-size:11px; spacing:6px; }"
                "QCheckBox::indicator { width:12px; height:12px; }")
            chip.toggled.connect(self._apply_source_filter)
            self.chips_row.addWidget(chip)
            self._chips.append(chip)
        if getattr(self, "_case", None) != cid:
            self._case = cid
            self.search.clear()
            self.level.setCurrentIndex(0)
        self.canvas.set_events(rows, severity_of=self.ctx.severity_map())
        self._total = self.canvas.count()
        self._invalid = len(rows) - self._total
        self._apply_source_filter()

    def _reset(self):
        self.search.clear()
        self.level.setCurrentIndex(0)
        for chip in self._chips:
            chip.blockSignals(True)
            chip.setChecked(True)
            chip.blockSignals(False)
        self._apply_source_filter()

    @staticmethod
    def _citation(e):
        refs = [f"F{e.finding_id}" if e.finding_id else "",
                f"E{e.evidence_id}" if e.evidence_id else ""]
        return " | ".join(filter(None, [e.ts.isoformat(), e.source, e.severity,
                                        *refs, " ".join(e.title.splitlines())]))

    def _copy(self):
        if self._chosen:
            QApplication.clipboard().setText(self._citation(self._chosen))
            self.copy.setText("Copied")

    def _pick(self, index, previous):
        if index.isValid() and index.row() < len(self._visible):
            self._event_detail(self._visible[index.row()])

    def _apply_source_filter(self):
        self.delay.stop()
        active = {c.text() for c in self._chips if c.isChecked()}
        self._visible = self.canvas.filter_events(active, self.search.text(),
                                                  self.level.currentData())
        self.model.setStringList([self._citation(e) for e in self._visible])
        self._chosen = None
        self.copy.setEnabled(False)
        self.copy.setText("Copy citation")
        self.ev_meta.clear()
        self.ev_details.clear()
        self.ev_title.setText("Select an event" if self._visible else "No matching events")
        note = " (20,000 row limit)" if self._total + self._invalid >= 20000 else ""
        self.summary.setText(f"{len(self._visible):,} of {self._total:,} timed events"
                             f"   |   {self._invalid:,} without a usable timestamp{note}")

    def _event_detail(self, e) -> None:
        self._chosen = e
        self.copy.setText("Copy citation")
        self.copy.setEnabled(True)
        self.ev_title.setText(e.title)
        sev = SEV_COLORS.get(e.severity, "#8b93a7")
        self.ev_meta.setText(
            f"<span style='color:{sev}'>{escape(e.severity.upper())}</span> · "
            f"{escape(e.source)} · {e.ts.strftime('%Y-%m-%d %H:%M:%S')} UTC"
            + (f" · finding F{e.finding_id}" if e.finding_id else ""))
        det = dict(e.details or {})
        det.pop("severity", None)
        self.ev_details.setText(json.dumps(det, indent=1)[:1200] or "—")
"""Findings page: severity/analyzer/evidence filters, search, detail pane,
CSV export, and "Ask AI" hand-off to the chat page."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMessageBox, QPushButton, QSplitter, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from clueslate.ui.app_context import AppContext
from clueslate.ui.widgets import Card, SectionTitle, SeverityBadge

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "informational": 4}


class FindingsPage(QWidget):
    ask_ai = None   # callable(rows) set by main window

    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._rows: list = []
        self._build()
        ctx.case_changed.connect(lambda _: self.refresh())
        ctx.data_changed.connect(self._soft_refresh)

    # -- UI -------------------------------------------------------------------

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        head = QHBoxLayout()
        title = QLabel("Findings")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addSpacing(12)

        self.f_sev = QComboBox()
        self.f_sev.addItems(["All severities", "critical", "high", "medium",
                             "low", "informational"])
        self.f_sev.currentTextChanged.connect(self._apply_filter)
        head.addWidget(self.f_sev)

        self.f_analyzer = QComboBox()
        self.f_analyzer.currentTextChanged.connect(self._apply_filter)
        head.addWidget(self.f_analyzer)

        self.f_evidence = QComboBox()
        self.f_evidence.currentTextChanged.connect(self._apply_filter)
        head.addWidget(self.f_evidence)

        head.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings…")
        self.search.setFixedWidth(220)
        self.search.textChanged.connect(self._apply_filter)
        head.addWidget(self.search)

        self.btn_export = QPushButton("⭳ CSV")
        self.btn_export.setObjectName("ToolBtn")
        self.btn_export.setToolTip("Export the filtered findings as CSV")
        self.btn_export.clicked.connect(self._export_csv)
        head.addWidget(self.btn_export)
        root.addLayout(head)

        split = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["F-ID", "Severity", "Analyzer", "Title", "Source Ref",
             "Timestamp (UTC)", "Evidence"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._detail)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(3, QHeaderView.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        split.addWidget(self.table)

        detail = Card()
        dl = detail.layout_v()
        dl.addWidget(SectionTitle("Finding Detail"))
        self.d_title = QLabel("—")
        self.d_title.setObjectName("DetailTitle")
        self.d_title.setWordWrap(True)
        dl.addWidget(self.d_title)
        self.d_meta = QLabel("")
        self.d_meta.setObjectName("Muted")
        self.d_meta.setWordWrap(True)
        dl.addWidget(self.d_meta)
        self.d_desc = QLabel("")
        self.d_desc.setWordWrap(True)
        self.d_desc.setTextInteractionFlags(Qt.TextBrowserInteraction)
        self.d_desc.setStyleSheet("background:#10141f; border:1px solid #1c2333;"
                                  " border-radius:8px; padding:10px;")
        dl.addWidget(self.d_desc)
        dl.addWidget(QLabel("Structured Details"))
        self.d_details = QLabel("—")
        self.d_details.setObjectName("Muted")
        self.d_details.setWordWrap(True)
        self.d_details.setTextInteractionFlags(Qt.TextSelectableByMouse)
        dl.addWidget(self.d_details)
        for label in (self.d_title, self.d_meta, self.d_desc, self.d_details):
            label.setTextFormat(Qt.PlainText)
        dl.addStretch(1)
        btn_row = QHBoxLayout()
        self.btn_ask = QPushButton("✦ Ask AI About Selected")
        self.btn_ask.setObjectName("PrimaryBtn")
        self.btn_ask.clicked.connect(self._ask)
        btn_row.addWidget(self.btn_ask)
        btn_row.addStretch(1)
        dl.addLayout(btn_row)
        split.addWidget(detail)
        split.setSizes((700, 400))
        root.addWidget(split, 1)

        self.count_lbl = QLabel("")
        self.count_lbl.setObjectName("Muted")
        root.addWidget(self.count_lbl)

    # -- data -------------------------------------------------------------------

    def refresh(self) -> None:
        db, cid = self.ctx.db, self.ctx.case_id
        self._rows = db.list_findings(cid) if cid else []

        # filters
        self.f_analyzer.blockSignals(True)
        self.f_analyzer.clear()
        self.f_analyzer.addItem("All analyzers")
        for a in sorted({r["analyzer"] for r in self._rows}):
            self.f_analyzer.addItem(a)
        self.f_analyzer.blockSignals(False)

        self.f_evidence.blockSignals(True)
        self.f_evidence.clear()
        self.f_evidence.addItem("All evidence")
        if cid:
            for e in db.list_evidence(cid):
                self.f_evidence.addItem(f"#{e['id']} — {e['label']}", e["id"])
        self.f_evidence.blockSignals(False)
        self._apply_filter()

    def _soft_refresh(self) -> None:
        if self.isVisible():
            self.refresh()

    def _apply_filter(self) -> None:
        rows = self._rows
        sev = self.f_sev.currentText()
        if sev != "All severities":
            rows = [r for r in rows if r["severity"] == sev]
        an = self.f_analyzer.currentText()
        if an and an != "All analyzers":
            rows = [r for r in rows if r["analyzer"] == an]
        idx = self.f_evidence.currentIndex()
        if idx > 0:
            eid = self.f_evidence.itemData(idx)
            rows = [r for r in rows if r["evidence_id"] == eid]
        q = self.search.text().lower().strip()
        if q:
            rows = [r for r in rows
                    if q in r["title"].lower()
                    or q in (r["source_ref"] or "").lower()
                    or q in (r["description"] or "").lower()]
        rows = sorted(rows, key=lambda r: (
            SEV_ORDER.get(r["severity"], 9), -r["id"]))
        self.table.clearSelection()
        self._filtered = rows

        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.table.setItem(i, 0, QTableWidgetItem(f"F{r['id']}"))
            self.table.setCellWidget(i, 1, SeverityBadge(r["severity"]))
            self.table.setItem(i, 2, QTableWidgetItem(r["analyzer"]))
            self.table.setItem(i, 3, QTableWidgetItem(r["title"]))
            self.table.setItem(i, 4, QTableWidgetItem(
                (r["source_ref"] or "")[:60]))
            self.table.setItem(i, 5, QTableWidgetItem(
                (r["timestamp_utc"] or "")[:19].replace("T", " ")))
            self.table.setItem(i, 6, QTableWidgetItem(
                f"#{r['evidence_id']}" if r["evidence_id"] else "—"))
        self.table.resizeColumnsToContents()
        self.table.setColumnWidth(3, max(self.table.columnWidth(3), 320))
        self.count_lbl.setText(f"{len(rows)} finding(s) shown")

    def _selected(self) -> list:
        seen: dict[int, object] = {}
        for item in self.table.selectedItems():
            seen[self._filtered[item.row()]["id"]] = \
                self._filtered[item.row()]
        return list(seen.values())

    # -- actions -------------------------------------------------------------------

    def select_finding(self, finding_id: int) -> None:
        """Citation jump (tm:findings/N): reset filters, select the cited
        row and scroll it into view."""
        if getattr(self, "_rows", None) is None:
            self.refresh()
        self.search.clear()
        self.f_sev.setCurrentIndex(0)
        self.f_analyzer.setCurrentIndex(0)
        self.f_evidence.setCurrentIndex(0)
        for i, r in enumerate(getattr(self, "_filtered", []) or []):
            if r["id"] == finding_id:
                self.table.selectRow(i)
                self.table.scrollToItem(self.table.item(i, 0))
                return

    def _detail(self) -> None:
        rows = self._selected()
        if not rows:
            for label in (self.d_title, self.d_meta, self.d_desc, self.d_details):
                label.clear()
            return
        r = rows[0]
        self.d_title.setText(f"F{r['id']} — {r['title']}")
        self.d_meta.setText(
            f"{r['analyzer']}  ·  {r['severity'].upper()}  ·  "
            f"{(r['timestamp_utc'] or '')[:19].replace('T',' ')} UTC  ·  "
            f"evidence #{r['evidence_id'] or '—'}")
        self.d_desc.setText(r["description"] or "(no description)")
        det = r["extra"]
        try:
            det = json.dumps(json.loads(det or "{}"), indent=2)
        except Exception:
            pass
        self.d_details.setText(det[:4000])

    def _ask(self) -> None:
        rows = self._selected()
        if rows and self.ask_ai:
            self.ask_ai(rows)

    def _export_csv(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Findings CSV", "findings.csv", "CSV (*.csv)")
        if not path:
            return
        cols = ["id", "severity", "analyzer", "title", "description",
                "source_ref", "timestamp_utc", "evidence_id", "dedupe_key"]
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for r in getattr(self, "_filtered", self._rows):
                w.writerow([r[c] for c in cols])
        QMessageBox.information(self, "ClueSlate",
                                f"Exported {len(self._filtered)} findings to\n{path}")
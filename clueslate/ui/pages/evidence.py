"""Evidence page: import, table of items, metadata + custody detail pane."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView, QFileDialog, QHBoxLayout, QHeaderView, QLabel,
    QLineEdit, QMenu, QMessageBox, QSplitter, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget,
)

from clueslate.ui.app_context import AppContext
from clueslate.ui.theme import SEV_COLORS
from clueslate.ui.widgets import Card, SectionTitle, SeverityBadge
from clueslate.ui.workers import ImportWorker


class EvidencePage(QWidget):
    analyze_requested = None  # set by main window (callable case_id, ids)

    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._worker: ImportWorker | None = None
        self._build()
        ctx.case_changed.connect(lambda _: self.refresh())
        ctx.data_changed.connect(self._soft_refresh)

    # -- UI ------------------------------------------------------------------

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        head = QHBoxLayout()
        title = QLabel("Evidence")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addStretch(1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter evidence…")
        self.search.setFixedWidth(240)
        self.search.textChanged.connect(self._apply_filter)
        head.addWidget(self.search)

        self.btn_import_files = self._tool_btn("⭳ Import Files")
        self.btn_import_files.clicked.connect(self._import_files)
        self.btn_import_dir = self._tool_btn("⭳ Import Folder")
        self.btn_import_dir.clicked.connect(self._import_folder)
        self.btn_analyze = self._tool_btn("▶ Analyze Selected")
        self.btn_analyze.setObjectName("PrimaryBtn")
        self.btn_analyze.clicked.connect(self._analyze_selected)
        for b in (self.btn_import_files, self.btn_import_dir, self.btn_analyze):
            head.addWidget(b)
        root.addLayout(head)

        split = QSplitter(Qt.Horizontal)

        # table
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["ID", "Label", "Type", "Size", "SHA-256", "Status", "Imported (UTC)"])
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.itemSelectionChanged.connect(self._detail)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        split.addWidget(self.table)

        # detail pane
        detail = Card()
        dl = detail.layout_v()
        dl.addWidget(SectionTitle("Evidence Detail"))
        self.detail_title = QLabel("—")
        self.detail_title.setObjectName("DetailTitle")
        self.detail_title.setTextFormat(Qt.PlainText)
        self.detail_title.setWordWrap(True)
        dl.addWidget(self.detail_title)

        self.meta_grid = QTableWidget(0, 2)
        self.meta_grid.setHorizontalHeaderLabels(["Field", "Value"])
        self.meta_grid.setEditTriggers(QTableWidget.NoEditTriggers)
        self.meta_grid.verticalHeader().setVisible(False)
        self.meta_grid.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.Stretch)
        self.meta_grid.setMaximumHeight(240)
        dl.addWidget(QLabel("Metadata"))
        dl.addWidget(self.meta_grid)

        dl.addWidget(QLabel("Chain of Custody"))
        self.custody_table = QTableWidget(0, 5)
        self.custody_table.setHorizontalHeaderLabels(
            ["#", "Action", "Actor", "When (UTC)", "Detail"])
        self.custody_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.custody_table.verticalHeader().setVisible(False)
        self.custody_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch)
        self.custody_table.setMinimumHeight(120)
        dl.addWidget(self.custody_table)
        split.addWidget(detail)
        split.setSizes((640, 460))
        root.addWidget(split, 1)

        self.status_lbl = QLabel("")
        self.status_lbl.setObjectName("Muted")
        root.addWidget(self.status_lbl)

    def _tool_btn(self, text: str):
        from PySide6.QtWidgets import QPushButton
        b = QPushButton(text)
        b.setObjectName("ToolBtn")
        b.setCursor(Qt.PointingHandCursor)
        return b

    # -- import ----------------------------------------------------------------

    def _import_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Import Evidence Files", "",
            "All files (*);;Images (*.png *.jpg *.jpeg *.bmp *.gif *.webp *.ico);"
            "Documents (*.pdf *.docx *.xlsx *.pptx);;Logs (*.log *.evtx *.csv *.json)")
        if paths:
            self._start_import([Path(p) for p in paths])

    def _import_folder(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Import Evidence Folder")
        if d:
            self._start_import([Path(d)])

    def _start_import(self, paths: list[Path]) -> None:
        if not self.ctx.case_id:
            QMessageBox.warning(self, "ClueSlate",
                                "Create or select a case first.")
            return
        self.btn_import_files.setEnabled(False)
        self.btn_import_dir.setEnabled(False)
        self._worker = ImportWorker(self.ctx.store, self.ctx.case_id, paths)
        self._worker.progress.connect(
            lambda i, n, label: self.status_lbl.setText(
                f"Importing {i + 1}/{n}: {label}"))
        self._worker.item_imported.connect(self._on_imported)
        self._worker.failed.connect(
            lambda p, e: self.status_lbl.setText(f"Import failed — {Path(p).name}: {e}"))
        self._worker.finished_all.connect(self._on_import_done)
        self._worker.setParent(self)
        self._worker.start()

    def _on_imported(self, result) -> None:
        self.status_lbl.setText(
            f"Imported {result.label} — {result.copy_sha256[:16] or result.verdict}… "
            f"({result.size:,} bytes)")
        self.refresh()

    def _on_import_done(self, imported: int, failed: int) -> None:
        self.btn_import_files.setEnabled(True)
        self.btn_import_dir.setEnabled(True)
        self.status_lbl.setText(
            f"Import complete — {imported} item(s) verified"
            + (f", {failed} failed verification or import — review custody" if failed else ""))
        self.ctx.data_changed.emit()

    # -- table -------------------------------------------------------------------

    def refresh(self) -> None:
        rows = self.ctx.db.list_evidence(self.ctx.case_id or None) \
            if self.ctx.case_id else []
        self._rows = rows
        self._apply_filter()

    def _soft_refresh(self) -> None:
        if self.isVisible():
            self.refresh()

    def _apply_filter(self) -> None:
        q = self.search.text().lower().strip()
        rows = self._rows
        if q:
            rows = [r for r in rows if q in r["label"].lower()
                    or q in (r["source_path"] or "").lower()
                    or q in (r["sha256"] or "").lower()
                    or q in r["kind"]]
        self._filtered = rows
        self.table.clearSelection()
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            self.table.setItem(i, 0, QTableWidgetItem(str(r["id"])))
            self.table.setItem(i, 1, QTableWidgetItem(r["label"]))
            self.table.setItem(i, 2, QTableWidgetItem(r["kind"]))
            size = r["size_bytes"] or 0
            self.table.setItem(i, 3, QTableWidgetItem(
                f"{size/1024/1024:.1f} MB" if size > 1048576
                else f"{size:,} B"))
            sha = (r["sha256"] or "")[:20] + "…"
            item = QTableWidgetItem(sha)
            item.setData(Qt.UserRole, r["sha256"])
            self.table.setItem(i, 4, item)
            self.table.setItem(i, 5, QTableWidgetItem(r["status"]))
            self.table.setItem(i, 6, QTableWidgetItem(
                (r["imported_at"] or "")[:19].replace("T", " ")))
        self.table.resizeColumnsToContents()

    def _selected_rows(self) -> list:
        return [self._filtered[i.row()]
                for i in self.table.selectedItems()
                if i.column() == 0]

    def select_evidence(self, evidence_id: int) -> None:
        """Citation jump (tm:evidence/N): reset the filter, select the cited
        row and scroll it into view."""
        if getattr(self, "_rows", None) is None:
            self.refresh()
        self.search.clear()  # reset filter -> table repopulates unfiltered
        for i, r in enumerate(self._rows):
            if r["id"] == evidence_id:
                self.table.selectRow(i)
                self.table.scrollToItem(self.table.item(i, 0))
                return

    def _menu(self, pos) -> None:
        item = self.table.itemAt(pos)
        if item is None:
            return
        row = self._filtered[item.row()]
        menu = QMenu(self)
        act_open = menu.addAction("Open in Explorer")
        act_copy = menu.addAction("Copy SHA-256")
        act_analyze = menu.addAction("Analyze This Item")
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen == act_copy:
            from PySide6.QtWidgets import QApplication
            QApplication.clipboard().setText(row["sha256"] or "")
        elif chosen == act_open and row["stored_path"]:
            p = Path(row["stored_path"])
            target = p if p.is_dir() else p.parent
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))
        elif chosen == act_analyze:
            self._run_analysis([row["id"]])

    def _analyze_selected(self) -> None:
        rows = self._selected_rows()
        if not rows:
            self.status_lbl.setText("Select evidence to analyze first.")
            return
        self._run_analysis([r["id"] for r in rows])

    def _run_analysis(self, ids: list[int] | None) -> None:
        if self.analyze_requested and self.ctx.case_id:
            self.analyze_requested(self.ctx.case_id, ids)

    # -- detail -----------------------------------------------------------------

    def _detail(self) -> None:
        rows = self._selected_rows()
        if not rows:
            self.detail_title.setText("—")
            self.meta_grid.setRowCount(0)
            self.custody_table.setRowCount(0)
            return
        r = rows[0]
        self.detail_title.setText(f"{r['label']}")
        keys = r.keys()
        meta = {}
        if "metadata" in keys:
            try:
                meta = json.loads(r["metadata"] or "{}")
            except Exception:
                meta = {"raw": r["metadata"]}
        elif r["notes"]:
            meta = {"notes": r["notes"]}
        meta["sha256"] = r["sha256"]
        meta["md5"] = r["md5"] if "md5" in keys else ""
        meta["source_path"] = r["source_path"]
        meta["stored_path"] = r["stored_path"]
        meta["imported_at"] = r["imported_at"]
        self.meta_grid.setRowCount(len(meta))
        for i, (k, v) in enumerate(meta.items()):
            self.meta_grid.setItem(i, 0, QTableWidgetItem(str(k)))
            val = QTableWidgetItem(str(v))
            val.setToolTip(str(v))
            self.meta_grid.setItem(i, 1, val)
        self.meta_grid.resizeColumnsToContents()

        custody = self.ctx.db.list_custody(r["id"])
        self.custody_table.setRowCount(len(custody))
        for i, c in enumerate(custody):
            self.custody_table.setItem(i, 0, QTableWidgetItem(str(c["id"])))
            self.custody_table.setItem(i, 1, QTableWidgetItem(c["action"]))
            self.custody_table.setItem(i, 2, QTableWidgetItem(c["actor"]))
            self.custody_table.setItem(i, 3, QTableWidgetItem(
                (c["created_at"] or "")[:19].replace("T", " ")))
            det = c["detail"]
            try:
                det = json.dumps(json.loads(det), indent=1)
            except Exception:
                pass
            item = QTableWidgetItem(det)
            item.setToolTip(det)
            self.custody_table.setItem(i, 4, item)
        self.custody_table.resizeColumnsToContents()
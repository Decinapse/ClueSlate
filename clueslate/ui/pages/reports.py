"""Reports page: generate HTML/Markdown forensic reports and open them."""

from __future__ import annotations

import os
import subprocess
import sys
import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QHBoxLayout, QLabel,
    QMessageBox, QPushButton, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
    QWidget,
)

from clueslate.ui.app_context import AppContext
from clueslate.ui.workers import ReportWorker


class ReportsPage(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._worker: ReportWorker | None = None
        self._paths: dict[int, str] = {}
        self._build()
        ctx.case_changed.connect(lambda _: self.refresh())
        ctx.data_changed.connect(self._soft_refresh)

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("Investigation Reports")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addStretch(1)

        self.fmt = QComboBox()
        self.fmt.addItems(["HTML (styled report)", "Markdown (portable)"])
        self.fmt.setMinimumWidth(200)
        head.addWidget(self.fmt)

        self.narrative_chk = QCheckBox("AI narrative")
        self.narrative_chk.setChecked(True)
        self.narrative_chk.setToolTip(
            "Include a summary by the selected assistant "
            "grounded in the case findings.")
        head.addWidget(self.narrative_chk)

        self.btn_gen = QPushButton("Generate Report")
        self.btn_gen.setObjectName("PrimaryBtn")
        self.btn_gen.clicked.connect(self.generate)
        head.addWidget(self.btn_gen)
        root.addLayout(head)

        body = QHBoxLayout()
        body.setSpacing(14)

        left = QWidget()
        left.setFixedWidth(340)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(10)

        howto = QTreeWidget()
        howto.setHeaderHidden(True)
        howto.setWordWrap(True)
        howto.setRootIsDecorated(False)
        howto.setFixedHeight(230)
        for text in (
            "Every import is copied read-only into the evidence store and "
            "hashed (MD5 / SHA1 / SHA256) with a chain-of-custody record.",
            "Findings carry severity, analyzer provenance and evidence "
            "references — the report cites them by ID.",
            "The selected assistant prepares the optional case summary. "
            "Check its citations against the source records.",
            "Local transfer review is included. Double-click a saved report "
            "to open in your browser.",
        ):
            QTreeWidgetItem(howto, [text])
        ll.addWidget(howto)

        self.status = QLabel("")
        self.status.setObjectName("Muted")
        self.status.setWordWrap(True)
        ll.addWidget(self.status)
        ll.addStretch(1)
        body.addWidget(left)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(10)
        rl.addWidget(QLabel("PREVIOUS REPORTS"))
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Report", "Generated", "Type", "Size"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.tree.itemSelectionChanged.connect(self._sel_changed)
        self.tree.itemDoubleClicked.connect(lambda *_: self._open_selected())
        rl.addWidget(self.tree, 1)

        btn_open = QPushButton("Open Report")
        btn_open.setObjectName("ToolBtn")
        btn_open.clicked.connect(self._open_selected)
        rl.addWidget(btn_open)
        body.addWidget(right, 3)

        root.addLayout(body, 1)

    # ------------------------------------------------------------------

    def refresh(self) -> None:
        cid = self.ctx.case_id
        self.tree.clear()
        self._paths = {}
        if not cid:
            return
        for r in self.ctx.db.list_reports(cid):
            path = r["path"] or ""
            self._paths[r["id"]] = path
            size = os.path.getsize(path) if path and os.path.exists(path) else 0
            item = QTreeWidgetItem(self.tree, [
                f"R{r['id']} — {r['title']}",
                (r["created_at"] or "")[:19].replace("T", " "),
                r["format"].upper(),
                f"{size/1024:.0f} KB" if size else "—"])
            item.setData(0, Qt.UserRole, r["id"])

    def _soft_refresh(self) -> None:
        if self.isVisible():
            self.refresh()

    # ------------------------------------------------------------------

    def generate(self) -> None:
        cid = self.ctx.case_id
        if not cid:
            self.status.setText("Select a case first.")
            return
        if self._worker is not None and self._worker.isRunning():
            return
        fmt = "html" if self.fmt.currentIndex() == 0 else "md"
        self.btn_gen.setEnabled(False)
        note = " with case summary…" if self.narrative_chk.isChecked() else "…"
        self.status.setText(f"Generating report{note}")
        self._report_case = cid
        self._worker = ReportWorker(
            self.ctx.db, self.ctx.llm(), self.ctx.config, cid,
            fmt=fmt, with_narrative=self.narrative_chk.isChecked())
        self._worker.finished_ok.connect(self._on_done)
        self._worker.failed.connect(self._on_fail)
        self._worker.setParent(self)
        self._worker.start()

    def _on_done(self, result) -> None:
        self.btn_gen.setEnabled(True)
        if self._report_case != self.ctx.case_id:
            return
        self.status.setText(f"Saved → {result.path}")
        self.refresh()
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            if self._paths.get(it.data(0, Qt.UserRole)) == str(result.path):
                self.tree.setCurrentItem(it)
                break
        self._open_path(str(result.path))

    def _on_fail(self, msg: str) -> None:
        self.btn_gen.setEnabled(True)
        self.status.setText(f"Report failed: {msg}")

    # ------------------------------------------------------------------

    def _sel_changed(self) -> None:
        pass  # Open button always enabled; keeps layout stable

    def _open_selected(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        rid = items[0].data(0, Qt.UserRole)
        path = self._paths.get(rid)
        if path:
            self._open_path(path)

    def _open_path(self, path: str) -> None:
        if not path or not os.path.exists(path):
            self.status.setText("Report file missing — regenerate it.")
            return
        if sys.platform == "win32":
            try:
                os.startfile(path)  # type: ignore[attr-defined]
                return
            except OSError:
                pass
        webbrowser.open(QUrl.fromLocalFile(path).toString())
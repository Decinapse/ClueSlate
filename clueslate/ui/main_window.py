"""MainWindow: sidebar navigation, case bar, analysis runner, status bar.

Assembles the eight pages onto a shared AppContext and owns the things that
need application-level scope: the case selector / new-case dialog, the
analysis-run dialog (analyzer checklist + AnalysisWorker + progress) and the
local-engine status chip.
"""

from __future__ import annotations

import os

from PySide6.QtCore import Qt, QThread, Signal, QSize
from clueslate.ui.icons import icon
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QProgressBar, QPushButton, QSizePolicy, QStackedWidget,
    QStatusBar, QTextEdit, QVBoxLayout, QWidget,
)

from analysis import ANALYZERS, BY_NAME
from clueslate.config import AppConfig
from clueslate.ui.app_context import AppContext
from clueslate.ui.pages.chat import ChatPage
from clueslate.ui.pages.practice import PracticePage
from clueslate.ui.pages.dashboard import DashboardPage
from clueslate.ui.pages.evidence import EvidencePage
from clueslate.ui.pages.findings import FindingsPage
from clueslate.ui.pages.reports import ReportsPage
from clueslate.ui.pages.settings import SettingsPage
from clueslate.ui.pages.timeline import TimelinePage
from clueslate.ui.workers import AnalysisWorker, BriefWorker, LLMTestWorker

APP_NAME = "ClueSlate"
APP_TAGLINE = "FORENSICS LAB"
from clueslate import __version__ as APP_VERSION


def _brand_logo() -> QLabel:
    lbl = QLabel()
    lbl.setPixmap(icon("brand","#56e4ca").pixmap(34,34))
    lbl.setStyleSheet(
        "font-size: 26px; color: #7c8cf8; background: transparent;")
    lbl.setFixedWidth(34)
    return lbl


class _NavButton(QPushButton):
    def __init__(self, glyph: str, text: str, parent=None):
        super().__init__(parent)
        self.setObjectName("NavButton")
        self.setText("  "+text)
        self.setIcon(icon(glyph))
        self.setIconSize(QSize(19,19))
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(40)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,
                           QSizePolicy.Policy.Fixed)


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._analysis_worker: AnalysisWorker | None = None
        self._brief_worker: BriefWorker | None = None
        self._ping_worker: LLMTestWorker | None = None

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icon("brand"))
        space = self.screen().availableGeometry()
        self.resize(min(1400, space.width()-36), min(880, space.height()-56))
        self.setMinimumSize(1040, 620)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_sidebar())
        root.addWidget(self._build_body(), 1)
        self.setCentralWidget(central)

        # status bar ------------------------------------------------------
        sb = QStatusBar()
        sb.setSizeGripEnabled(False)
        self._status_lbl = QLabel("Ready.")
        self._status_lbl.setObjectName("Muted")
        sb.addWidget(self._status_lbl, 1)
        self.setStatusBar(sb)
        ctx.status.connect(self._status_lbl.setText)

        # wiring -------------------------------------------------------------
        self._evidence_page.analyze_requested = self._run_analysis_dialog
        ctx.case_changed.connect(self._on_case_changed)
        ctx.citation_requested.connect(self._open_citation)
        self._refresh_cases()
        self._refresh_case_bar()
        ctx.config_changed.connect(self._ping_engine)
        self._ping_engine()

    # ------------------------------------------------------------------
    # sidebar
    # ------------------------------------------------------------------

    def busy(self):
        from PySide6.QtCore import QThread
        return any(w.isRunning() for w in self.findChildren(QThread))

    def closeEvent(self, event):
        if self.busy():
            self._status_lbl.setText("Background work is still running. Close again after it finishes.")
            event.ignore()
        else:
            super().closeEvent(event)

    def _build_sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(212)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(14, 13, 14, 8)
        lay.setSpacing(4)

        brand = QHBoxLayout()
        brand.setSpacing(8)
        brand.addWidget(_brand_logo())
        bt = QVBoxLayout()
        bt.setSpacing(0)
        name = QLabel(APP_NAME)
        name.setStyleSheet("font-size: 16px; font-weight: 700; background: transparent;")
        tag = QLabel(APP_TAGLINE)
        tag.setStyleSheet(
            "font-size: 8.5px; letter-spacing: 2.2px; color: #97a7be;"
            " background: transparent;")
        bt.addWidget(name)
        bt.addWidget(tag)
        brand.addLayout(bt)
        brand.addStretch(1)
        lay.addLayout(brand)
        lay.addSpacing(10)

        self._nav: list[tuple[str, _NavButton]] = []
        self._pages: QStackedWidget = QStackedWidget()
        self._pages.setObjectName("PageStack")

        specs = [
            ("practice", "", PracticePage),
            ("dashboard", "◧", DashboardPage),
            ("evidence", "⛁", EvidencePage),
            ("findings", "⚑", FindingsPage),
            ("timeline", "⧗", TimelinePage),
            ("reports", "▤", ReportsPage),
            ("chat", "❝", ChatPage),
            ("settings", "⚙", SettingsPage),
        ]
        pages_by_key: dict[str, QWidget] = {}
        for key, glyph, cls in specs:
            page = cls(self.ctx, self)
            pages_by_key[key] = page
            self._pages.addWidget(page)
            if key in ("dashboard","chat"):
                lay.addSpacing(6)
                cap = QLabel("   WORKSPACE" if key=="dashboard" else "   TOOLS")
                cap.setStyleSheet("color:#90a2ba;font-size:10px;letter-spacing:1.6px;font-weight:600;background:transparent;padding-bottom:6px;")
                lay.addWidget(cap)
            btn = _NavButton(key, "Assistant" if key=="chat" else key.capitalize())
            btn.setShortcut(f"Alt+{len(self._nav)+1}")
            btn.setToolTip(f"Alt+{len(self._nav)+1}")
            btn.clicked.connect(lambda _=False, k=key: self._show(k))
            lay.addWidget(btn)
            self._nav.append((key, btn))

        lay.addStretch(1)
        ver = QLabel(f"v{APP_VERSION}  ·  desktop")
        ver.setStyleSheet(
            "font-size: 10px; color: #98aac1; background: transparent;")
        lay.addWidget(ver)

        self._sidebar = side
        self._pages_by_key = pages_by_key
        self._dashboard = pages_by_key["dashboard"]
        self._dashboard.on_action = self._dash_action  # type: ignore[attr-defined]
        self._evidence_page = pages_by_key["evidence"]  # type: ignore[attr-defined]
        # findings → chat grounded hand-off
        pages_by_key["findings"].ask_ai = self._ask_ai_from_findings  # type: ignore[attr-defined]
        self._show("practice")
        return side

    def _build_body(self) -> QWidget:
        body = QWidget()
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)

        # case bar ---------------------------------------------------------
        bar = QFrame()
        self.case_bar = bar
        bar.setVisible(self._pages.currentWidget() is not self._pages_by_key["practice"])
        bar.setObjectName("CaseBar")
        bar.setFixedHeight(64)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(20, 0, 16, 0)
        bl.setSpacing(10)

        cl = QLabel("CASE")
        cl.setStyleSheet(
            "font-size: 9.5px; letter-spacing: 1.6px; color: #97a7be;"
            " background: transparent;")
        bl.addWidget(cl)

        self.case_combo = QComboBox()
        self.case_combo.setFixedWidth(268)
        self.case_combo.currentIndexChanged.connect(self._on_combo_case)
        bl.addWidget(self.case_combo)

        self.btn_new_case = QPushButton("+ New case")
        self.btn_new_case.setObjectName("ToolBtn")
        self.btn_new_case.clicked.connect(self._new_case_dialog)
        bl.addWidget(self.btn_new_case)

        self.case_info = QLabel("")
        self.case_info.setTextFormat(Qt.PlainText)
        self.case_info.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred)
        self.case_info.setObjectName("Muted")
        bl.addWidget(self.case_info, 1)

        # engine chip ------------------------------------------------------
        self.engine_chip = QPushButton("◌  engine: —")
        self.engine_chip.setObjectName("EngineChip")
        self.engine_chip.setToolTip("Local inference engine status — click to open Settings")
        self.engine_chip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.engine_chip.clicked.connect(lambda: self._show("settings"))
        bl.addWidget(self.engine_chip)
        lay.addWidget(bar)

        lay.addWidget(self._pages, 1)
        return body

    # ------------------------------------------------------------------
    # navigation / cases
    # ------------------------------------------------------------------

    def _show(self, key: str) -> None:
        page = self._pages_by_key[key]
        self._pages.setCurrentWidget(page)
        if hasattr(self, "case_bar"):
            self.case_bar.setVisible(key != "practice")
        for k, btn in self._nav:
            btn.setChecked(k == key)
        if hasattr(page, "refresh"):
            page.refresh()

    def _ask_ai_from_findings(self, rows: list) -> None:
        """Findings page 'Ask AI About Selected' → chat tab, grounded."""
        chat = self._pages_by_key["chat"]
        self._show("chat")
        chat.ask_about(rows)

    def _open_citation(self, kind: str, num: int) -> None:
        """tm: citation link from chat / brief — jump to the cited artifact
        and open its detail: traceability from an AI claim to its source."""
        if not self.ctx.case_id:
            return
        if kind == "E":
            self._show("evidence")
            self._pages_by_key["evidence"].select_evidence(num)
        elif kind == "F":
            self._show("findings")
            self._pages_by_key["findings"].select_finding(num)

    def _refresh_cases(self) -> None:
        self.case_combo.blockSignals(True)
        self.case_combo.clear()
        cases = self.ctx.db.list_cases()
        for c in cases:
            self.case_combo.addItem(f"#{c['id']} — {c['name']}", c["id"])
        self.case_combo.setCurrentIndex(max(0,self.case_combo.findData(self.ctx.case_id)))
        self.case_combo.blockSignals(False)
        if cases and not self.ctx.case_id:
            self.ctx.set_case(cases[0]["id"])

    def _refresh_case_bar(self) -> None:
        case = self.ctx.case
        if case:
            created = (case["created_at"] or "")[:10]
            examiner = case["examiner"] or "—"
            self.case_info.setText(
                f"Opened {created}   /   {examiner[:24]}")
        else:
            self.case_info.setText("No case yet — create one to begin.")

    def _on_combo_case(self, _index: int) -> None:
        cid = self.case_combo.currentData()
        if cid:
            self.ctx.set_case(int(cid))

    def _on_case_changed(self, _cid: int) -> None:
        self._refresh_cases()
        self._refresh_case_bar()
        self._status_lbl.setText(
            f"Case switched → #{self.ctx.case_id}")

    def _new_case_dialog(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("New Case")
        dlg.setMinimumWidth(460)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(10)
        t = QLabel("New Case")
        t.setObjectName("PageTitle")
        lay.addWidget(t)

        name = QLineEdit()
        name.setPlaceholderText("Case name (e.g. Workstation Triage — INC-2214)")
        examiner = QLineEdit()
        examiner.setPlaceholderText("Examiner (your name or initials)")
        desc = QTextEdit()
        desc.setPlaceholderText("Description / scope of the investigation…")
        desc.setFixedHeight(90)
        for lbl_text, w in (("Name:", name), ("Examiner:", examiner),
                            ("Description:", desc)):
            row = QHBoxLayout()
            l = QLabel(lbl_text)
            l.setFixedWidth(90)
            row.addWidget(l)
            row.addWidget(w, 1)
            lay.addLayout(row)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(dlg.reject)
        btns.addWidget(cancel)
        ok = QPushButton("Create Case")
        ok.setObjectName("PrimaryBtn")
        ok.clicked.connect(dlg.accept)
        ok.setDefault(True)
        btns.addWidget(ok)
        lay.addLayout(btns)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        case_name = name.text().strip() or "Untitled Case"
        cid = self.ctx.db.create_case(
            case_name,
            description=desc.toPlainText().strip(),
            examiner=examiner.text().strip() or "ClueSlate",
        )
        self.ctx.set_case(cid)
        self._refresh_cases()
        self._refresh_case_bar()
        self.ctx.status.emit(f"Case #{cid} created.")
        self._show("evidence")

    # ------------------------------------------------------------------
    # analysis run
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # dashboard actions (analyst guidance + AI brief)
    # ------------------------------------------------------------------

    def _dash_action(self, action: str) -> None:
        """Handle a click on an Analyst Guidance / AI Brief card action."""
        if action == "new":
            self._new_case_dialog()
        elif action == "analyze":
            self._run_analysis_dialog(self.ctx.case_id, None)
        elif action == "brief":
            self._generate_brief()
        else:
            page = {"evidence": "evidence", "timeline": "timeline",
                    "chat": "chat", "report": "reports",
                    "settings": "settings"}.get(action)
            if page:
                self._show(page)

    def _generate_brief(self) -> None:
        """Stream a grounded AI case brief via BriefWorker (off the UI
        thread) and file the result in ai_summaries."""
        cid = self.ctx.case_id
        if not cid:
            self.ctx.status.emit("Open a case before generating a brief.")
            return
        if self._brief_worker is not None and self._brief_worker.isRunning():
            return
        self._dashboard.begin_brief_stream()
        self._brief_worker = BriefWorker(self.ctx.db, self.ctx.llm(), cid, self)
        self._brief_case = cid
        self._brief_worker.token.connect(self._brief_token)
        self._brief_worker.finished_brief.connect(self._brief_done)
        self._brief_worker.failed.connect(self._brief_failed)
        self._brief_worker.start()

    def _brief_token(self, piece):
        if self._brief_case == self.ctx.case_id:
            self._dashboard.append_brief_text(piece)

    def _brief_done(self, reply) -> None:
        if self._brief_case != self.ctx.case_id:
            return
        self._dashboard.brief_done(reply)
        self.ctx.status.emit(
            "Case brief saved.")
        self.ctx.data_changed.emit()

    def _brief_failed(self, msg: str) -> None:
        if self._brief_case != self.ctx.case_id:
            return
        self._dashboard.brief_failed(msg)
        self.ctx.status.emit(f"Brief failed: {msg}")

    def _run_analysis_dialog(self, case_id: int, evidence_ids: list[int] | None) -> None:
        dlg = _AnalysisDialog(self.ctx, case_id, evidence_ids, self)
        dlg.run_requested.connect(self._start_analysis)
        dlg.exec()

    def _start_analysis(self, case_id: int, evidence_ids, analyzer_names) -> None:
        if self._analysis_worker is not None and self._analysis_worker.isRunning():
            return
        case = self.ctx.db.get_case(case_id)
        examiner = (case["examiner"] if case else "") or "ClueSlate"
        self._analysis_worker = AnalysisWorker(
            self.ctx.db, self.ctx.store, self.ctx.config, case_id,
            evidence_ids=evidence_ids, analyzer_names=analyzer_names,
            examiner=examiner)
        prog = QProgressBar()
        prog.setRange(0, 1000)
        prog.setTextVisible(False)
        prog.setFixedHeight(6)
        prog.setStyleSheet("QProgressBar::chunk{background:#6366f1;}")
        lbl = QLabel("Starting analysis…")
        lbl.setObjectName("Muted")
        bar_w = QWidget()
        bl = QVBoxLayout(bar_w)
        bl.setContentsMargins(12, 8, 12, 8)
        bl.addWidget(lbl)
        bl.addWidget(prog)

        host = QWidget()
        hl = QVBoxLayout(host)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.addWidget(bar_w)
        dlg = QDialog(self)
        dlg.setWindowTitle("Running Analysis")
        dlg.setFixedWidth(460)
        dl = QVBoxLayout(dlg)
        dl.addWidget(QLabel(
            f"Analyzing case #{case_id} — "
            f"{len(analyzer_names) if analyzer_names else len(ANALYZERS)} "
            "analyzer(s). Progress is written to the database as it lands."))
        dl.addWidget(host)
        dlg.show()

        self._analysis_worker.progress.connect(
            lambda frac, label: (prog.setValue(int(frac * 1000)),
                                 lbl.setText(label)))
        self._analysis_worker.finished_run.connect(
            lambda summary: self._analysis_done(dlg, summary))
        self._analysis_worker.failed.connect(
            lambda msg: self._analysis_failed(dlg, msg))
        self._analysis_worker.setParent(self)
        self._analysis_worker.start()

    def _analysis_done(self, dlg: QDialog, summary: dict) -> None:
        dlg.accept()
        self.ctx.data_changed.emit()
        parts = []
        for k in ("findings_new", "findings_duplicate", "evidence_count", "errors"):
            if k in summary:
                parts.append(f"{k.replace('_', ' ')}: {summary[k]}")
        self.ctx.status.emit("Analysis complete — " + ", ".join(parts))
        self._show("findings")

    def _analysis_failed(self, dlg: QDialog, msg: str) -> None:
        dlg.accept()
        self.ctx.status.emit(f"Analysis failed: {msg[:160]}")

    # ------------------------------------------------------------------
    # engine status
    # ------------------------------------------------------------------

    def _ping_engine(self) -> None:
        if self.ctx.config.llm.builtin:
            ok, detail = self.ctx.llm().health()
            self.engine_chip.setText("●  Core 3.1   /   Offline" if ok else "Core unavailable")
            self.engine_chip.setToolTip(detail)
            return
        self.engine_chip.setToolTip("Model server • click for settings")
        self.engine_chip.setText("◌  engine: checking…")
        if self._ping_worker and self._ping_worker.isRunning():
            return
        self._ping_worker = LLMTestWorker(self.ctx.llm())
        self._ping_worker.finished_ok.connect(
            lambda m: self.engine_chip.setText("●  engine: online"))
        self._ping_worker.failed.connect(
            lambda _m: self.engine_chip.setText("◌  engine: offline"))
        self._ping_worker.setParent(self)
        self._ping_worker.start()


# ---------------------------------------------------------------------------


class _AnalysisDialog(QDialog):
    """Analyzer checklist shown when the user hits ▶ Analyze."""

    run_requested = Signal(int, object, object)  # case_id, ids|None, names|None

    def __init__(self, ctx: AppContext, case_id: int,
                 evidence_ids: list[int] | None, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.case_id = case_id
        self.evidence_ids = evidence_ids
        self.setWindowTitle("Run Analysis")
        self.setMinimumWidth(520)

        lay = QVBoxLayout(self)
        lay.setSpacing(10)
        t = QLabel("Run Analysis")
        t.setObjectName("PageTitle")
        lay.addWidget(t)
        scope = (f"{len(evidence_ids)} selected evidence item(s)"
                 if evidence_ids else "all evidence in this case")
        sub = QLabel(f"Case #{case_id} · {scope}")
        sub.setObjectName("Muted")
        lay.addWidget(sub)

        lay.addWidget(QLabel("ANALYZERS"))
        self._checks: list[tuple[str, QCheckBox]] = []
        grid = QWidget()
        gl = QVBoxLayout(grid)
        gl.setContentsMargins(0, 0, 0, 0)
        gl.setSpacing(4)
        for a in ANALYZERS:
            chk = QCheckBox(f"{a.display_name or a.name}")
            chk.setChecked(True)
            chk.setToolTip(a.name)
            gl.addWidget(chk)
            self._checks.append((a.name, chk))
        lay.addWidget(grid)

        row = QHBoxLayout()
        all_b = QPushButton("Select all")
        all_b.setObjectName("ToolBtn")
        all_b.clicked.connect(lambda: self._set_all(True))
        none_b = QPushButton("Select none")
        none_b.setObjectName("ToolBtn")
        none_b.clicked.connect(lambda: self._set_all(False))
        row.addWidget(all_b)
        row.addWidget(none_b)
        row.addStretch(1)
        lay.addLayout(row)

        btns = QHBoxLayout()
        btns.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        btns.addWidget(cancel)
        run = QPushButton("▶ Run")
        run.setObjectName("PrimaryBtn")
        run.clicked.connect(self._run)
        run.setDefault(True)
        btns.addWidget(run)
        lay.addLayout(btns)

    def _set_all(self, on: bool) -> None:
        for _name, chk in self._checks:
            chk.setChecked(on)

    def _run(self) -> None:
        names = [n for n, chk in self._checks if chk.isChecked()]
        if not names:
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.information(self, "Run Analysis", "Choose at least one analyzer.")
            return
        self.run_requested.emit(self.case_id, self.evidence_ids, names)
        self.accept()
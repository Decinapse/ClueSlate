"""Dashboard: case overview, analyst guidance, AI brief, stats, runs."""

from __future__ import annotations

from typing import Callable, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from clueslate.ai.guidance import GuidanceItem, evaluate
from clueslate.ui.app_context import AppContext
from clueslate.ui.pages.chat import CiteTextEdit
from clueslate.ui.theme import SEV_COLORS
from clueslate.ui.widgets import Card, SectionTitle, SeverityBadge, StatCard

_PRIORITY_COLORS = {0: "#f87171", 1: "#f87171", 2: "#ffc857",
                    3: "#ffc857", 4: "#38bdf8", 5: "#38bdf8"}


class DashboardPage(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.on_action: Optional[Callable[[str], None]] = None
        self._build()
        ctx.case_changed.connect(lambda _: self.refresh())
        ctx.data_changed.connect(self.refresh)

    def _build(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        inner = QWidget()
        scroll.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(16)

        title = QLabel("Case overview")
        title.setObjectName("PageTitle")
        heading = QHBoxLayout()
        heading.addWidget(title)
        heading.addStretch()
        for text,action in [("Open assistant","chat"),("+ Add evidence","evidence")]:
            btn=QPushButton(text)
            btn.clicked.connect(lambda checked=False,a=action:self._fire(a))
            heading.addWidget(btn)
        self.add_btn=btn
        self.add_btn.setObjectName("PrimaryBtn")
        self.add_btn.clicked.disconnect()
        self.add_btn.clicked.connect(lambda:self._fire("evidence" if self.ctx.case_id else "new"))
        root.addLayout(heading)

        # stat cards
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.card_evidence = StatCard("Evidence items", "0", "#38bdf8")
        self.card_volume = StatCard("Volume", "0 B", "#818cf8")
        self.card_findings = StatCard("Findings", "0", "#ffc857")
        self.card_timeline = StatCard("Timeline events", "0", "#57dec5")
        for c in (self.card_evidence, self.card_volume,
                  self.card_findings, self.card_timeline):
            cards.addWidget(c)
        root.addLayout(cards)

        # guidance + AI brief row
        guide_row = QHBoxLayout()
        guide_row.setSpacing(14)

        guide_card = Card()
        glay = guide_card.layout_v()
        glay.addWidget(SectionTitle("Review queue"))
        self.guide_sub = QLabel(
            "Suggested checks for this case")
        self.guide_sub.setObjectName("Muted")
        self.guide_sub.setStyleSheet("font-size: 11px;")
        glay.addWidget(self.guide_sub)
        self.guidance_box = QVBoxLayout()
        self.guidance_box.setSpacing(8)
        glay.addLayout(self.guidance_box)
        glay.addStretch(1)
        guide_row.addWidget(guide_card, 3)

        brief_card = Card()
        blay = brief_card.layout_v()
        blay.addWidget(SectionTitle("Case brief"))
        self.brief_status = QLabel("Not generated yet")
        self.brief_status.setObjectName("Muted")
        self.brief_status.setStyleSheet("font-size: 11px;")
        self.brief_status.setWordWrap(True)
        blay.addWidget(self.brief_status)
        self.brief_btn = QPushButton("Generate brief")
        self.brief_btn.setObjectName("PrimaryBtn")
        self.brief_btn.setCursor(Qt.PointingHandCursor)
        self.brief_btn.clicked.connect(self._on_brief_clicked)
        brow = QHBoxLayout()
        brow.addStretch(1)
        brow.addWidget(self.brief_btn)
        blay.addLayout(brow)
        self.brief_view = CiteTextEdit()  # rich text: clickable [E#]/[F#] cites
        self.brief_view.setReadOnly(True)
        self.brief_view.setFrameShape(QFrame.StyledPanel)
        self.brief_view.setPlaceholderText(
            "A structured, grounded summary of the case produced by your "
            "local model — filed with the case so it survives restarts.")
        self.brief_view.setMinimumHeight(170)
        self.brief_view.setMaximumHeight(320)
        self.brief_view.anchorClicked.connect(self._brief_link)
        blay.addWidget(self.brief_view, 1)
        guide_row.addWidget(brief_card, 2)

        root.addLayout(guide_row)

        body = QHBoxLayout()
        body.setSpacing(14)

        # severity distribution card
        sev_card = Card()
        sev_lay = sev_card.layout_v()
        sev_lay.addWidget(SectionTitle("Severity Distribution"))
        self.sev_table = QTableWidget(0, 3)
        self.sev_table.setColumnCount(3)
        self.sev_table.setHorizontalHeaderLabels(["Severity", "Count", "Share"])
        self.sev_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.sev_table.setSelectionMode(QTableWidget.NoSelection)
        self.sev_table.verticalHeader().setVisible(False)
        self.sev_table.setMinimumHeight(200)
        self.sev_table.horizontalHeader().setStretchLastSection(True)
        sev_lay.addWidget(self.sev_table)
        body.addWidget(sev_card, 2)

        # recent runs card
        run_card = Card()
        run_lay = run_card.layout_v()
        run_lay.addWidget(SectionTitle("Recent Analysis Runs"))
        self.runs_table = QTableWidget(0, 5)
        self.runs_table.setHorizontalHeaderLabels(
            ["#", "Started (UTC)", "Status", "Findings", "Errors"])
        self.runs_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.runs_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.runs_table.verticalHeader().setVisible(False)
        run_lay.addWidget(self.runs_table)
        body.addWidget(run_card, 3)
        root.addLayout(body, 1)

        # top findings
        top_card = Card()
        top_lay = top_card.layout_v()
        top_lay.addWidget(SectionTitle("Highest-Severity Findings"))
        self.top_table = QTableWidget(0, 4)
        self.top_table.setHorizontalHeaderLabels(
            ["ID", "Severity", "Analyzer", "Title"])
        self.top_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.top_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.top_table.verticalHeader().setVisible(False)
        self.top_table.setMinimumHeight(220)
        top_lay.addWidget(self.top_table)
        root.addWidget(top_card, 2)

    # ------------------------------------------------------------------
    # guidance rendering
    # ------------------------------------------------------------------

    def _clear_layout(self, lay: QVBoxLayout) -> None:
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
            sub = item.layout()
            if sub is not None:
                self._clear_layout(sub)

    def _guidance_row(self, g: GuidanceItem) -> QWidget:
        row = QFrame()
        row.setStyleSheet(
            "QFrame{background: rgba(255,255,255,0.025); border-radius: 8px;}")
        hl = QHBoxLayout(row)
        hl.setContentsMargins(12, 9, 12, 9)
        hl.setSpacing(10)

        dot = QLabel("●")
        dot.setStyleSheet(
            f"color: {_PRIORITY_COLORS.get(g.priority, '#64748b')};"
            "background: transparent; font-size: 12px;")
        dot.setFixedWidth(14)
        hl.addWidget(dot, 0, Qt.AlignTop)

        texts = QVBoxLayout()
        texts.setSpacing(2)
        t = QLabel(g.title)
        t.setStyleSheet("font-weight: 600; font-size: 12px;"
                        "background: transparent;")
        t.setWordWrap(True)
        texts.addWidget(t)
        b = QLabel(g.body)
        b.setObjectName("Muted")
        b.setStyleSheet("font-size: 11px; background: transparent;")
        b.setWordWrap(True)
        texts.addWidget(b)
        hl.addLayout(texts, 1)

        if g.action:
            btn = QPushButton(g.action_label)
            btn.setObjectName("ToolBtn")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet("font-size: 11px;")
            btn.clicked.connect(lambda _=False, a=g.action: self._fire(a))
            hl.addWidget(btn, 0, Qt.AlignTop)
        return row

    def _fire(self, action: str) -> None:
        if self.on_action:
            self.on_action(action)

    def _render_guidance(self) -> None:
        self._clear_layout(self.guidance_box)
        items = evaluate(self.ctx.db, self.ctx.case_id,
                         llm_online=self.ctx.llm_online)
        if not items:
            lbl = QLabel("No guidance available.")
            lbl.setObjectName("Muted")
            self.guidance_box.addWidget(lbl)
            return
        for g in items:
            self.guidance_box.addWidget(self._guidance_row(g))

    # ------------------------------------------------------------------
    # AI brief lifecycle (driven by main_window's BriefWorker)
    # ------------------------------------------------------------------

    def _on_brief_clicked(self) -> None:
        self._fire("brief")

    def begin_brief_stream(self) -> None:
        self.brief_view.clear()
        self.brief_btn.setText("⏳ Generating…")
        self.brief_btn.setEnabled(False)
        self.brief_status.setText("Streaming from the local model…")

    def append_brief_text(self, piece: str) -> None:
        self.brief_view.insertPlainText(piece)
        sb = self.brief_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _set_brief_html(self, text: str) -> None:
        """Rich-render the FINAL brief: markdown + clickable [E#]/[F#]
        citations that jump to the cited evidence/finding."""
        from clueslate.ai.citations import CiteContext, render as _render
        from clueslate.ui.pages.chat import md_to_html
        html = md_to_html(text)
        cid = self.ctx.case_id
        if cid:
            html = _render(html, CiteContext(self.ctx.db, cid).valid)
        self.brief_view.setHtml(html)

    def _brief_link(self, url) -> None:
        """Click a citation in the rendered brief → jump to the artifact."""
        from clueslate.ai.citations import parse_link
        kind, num = parse_link(url.toString())
        if kind:
            self.ctx.citation_requested.emit(kind, num)

    def brief_done(self, reply) -> None:
        self.brief_btn.setText("↻ Regenerate")
        self.brief_btn.setEnabled(True)
        if (reply.text or "").strip():
            self._set_brief_html(reply.text.strip())
            self.brief_status.setText(
                f"{reply.model or 'local model'} · "
                f"{reply.latency_s*1000:.0f} ms · filed to the case")
        else:
            self.brief_status.setText("Model returned an empty response.")

    def brief_failed(self, msg: str) -> None:
        self.brief_btn.setText("✦ Try Again")
        self.brief_btn.setEnabled(True)
        self.brief_status.setText(f"Brief failed: {msg}")

    def _load_brief(self) -> None:
        row = self.ctx.db.latest_ai_summary(self.ctx.case_id)
        if row is None:
            self.brief_view.clear()
            self.brief_status.setText("Not generated yet")
            self.brief_btn.setText("Generate brief")
            self.brief_btn.setEnabled(True)
        else:
            self._set_brief_html(row["text"])
            self.brief_status.setText(
                f"{row['model'] or 'local model'} · "
                f"{(row['created_at'] or '')[:19].replace('T', ' ')} UTC")
            self.brief_btn.setText("↻ Regenerate")
            self.brief_btn.setEnabled(True)

    # -- refresh ----------------------------------------------------------

    def refresh(self) -> None:
        self.add_btn.setText("+ Add evidence" if self.ctx.case_id else "+ Create case")
        self._render_guidance()
        self._load_brief()
        db = self.ctx.db
        cid = self.ctx.case_id
        if not cid:
            for table in (self.top_table, self.sev_table, self.runs_table):
                table.setRowCount(0)
            for card in (self.card_evidence, self.card_volume, self.card_findings, self.card_timeline):
                card.set_value("—")
            return
        stats = db.case_stats(cid)

        def fmt_bytes(n):
            n = float(n or 0)
            for u in ("B", "KB", "MB", "GB", "TB"):
                if n < 1024 or u == "TB":
                    return f"{n:,.0f} {u}" if u == "B" else f"{n:,.1f} {u}"
                n /= 1024

        self.card_evidence.set_value(str(stats["evidence_count"]))
        self.card_volume.set_value(fmt_bytes(stats["evidence_bytes"]))
        self.card_findings.set_value(str(stats["finding_count"]))
        self.card_timeline.set_value(str(stats["timeline_count"]))

        findings = db.query("SELECT severity, count(*) n FROM findings WHERE case_id=? GROUP BY severity",(cid,))
        sev_counts: dict[str, int] = {}
        for f in findings:
            sev_counts[f["severity"]] = f["n"]
        total = max(sum(sev_counts.values()), 1)
        order = ["critical", "high", "medium", "low", "informational"]
        rows = [(s, sev_counts[s]) for s in order if sev_counts.get(s)]
        self.sev_table.setRowCount(len(rows))
        for i, (sev, n) in enumerate(rows):
            badge = SeverityBadge(sev)
            self.sev_table.setCellWidget(i, 0, badge)
            self.sev_table.setItem(i, 1, QTableWidgetItem(str(n)))
            self.sev_table.setItem(i, 2, QTableWidgetItem(f"{100*n/total:.0f}%"))
        self.sev_table.resizeColumnsToContents()
        self.sev_table.setColumnWidth(0,135)

        # top findings
        top = db.query("""SELECT id,severity,analyzer,title FROM findings WHERE case_id=?
            ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
            WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,id LIMIT 12""",(cid,))
        self.top_table.setRowCount(len(top))
        for i, f in enumerate(top):
            self.top_table.setItem(i, 0, QTableWidgetItem(f"F{f['id']}"))
            self.top_table.setCellWidget(i, 1, SeverityBadge(f["severity"]))
            self.top_table.setItem(i, 2, QTableWidgetItem(f["analyzer"]))
            self.top_table.setItem(i, 3, QTableWidgetItem(f["title"]))
        self.top_table.resizeColumnsToContents()

        # runs
        runs = db.list_runs(cid)[:10]
        self.runs_table.setRowCount(len(runs))
        for i, r in enumerate(runs):
            self.runs_table.setItem(i, 0, QTableWidgetItem(str(r["id"])))
            self.runs_table.setItem(i, 1, QTableWidgetItem(
                (r["started_at"] or "")[:19].replace("T", " ")))
            self.runs_table.setItem(i, 2, QTableWidgetItem(r["status"]))
            import json as _json
            try:
                st = _json.loads(r["stats"] or "{}")
            except Exception:
                st = {}
            self.runs_table.setItem(i, 3, QTableWidgetItem(
                str(st.get("findings_new", "—"))))
            self.runs_table.setItem(i, 4, QTableWidgetItem(
                str(st.get("errors", "—"))))
        self.runs_table.resizeColumnsToContents()
"""AI Assistant page: case review with Core or a configured model, grounded in
case findings + evidence. Chat history persists in SQLite.

Evidence Intelligence v1: assistant replies (live stream and reloaded
history) render [E#]/[F#] citation tokens as clickable tm: links that route
to the cited evidence/finding through AppContext.citation_requested, and
every assistant bubble carries a citation-coverage chip (n citations ·
m unresolved) so the examiner can see grounding at a glance."""

from __future__ import annotations

import json
import re
from clueslate.ui.document_view import DocumentView
import time

from PySide6.QtCore import Qt, QThread, Signal, QUrl
from PySide6.QtWidgets import (
    QGridLayout, QFileDialog, QFrame, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit,
    QPushButton, QScrollArea, QTextEdit, QVBoxLayout, QWidget,
)

from clueslate.ai.client import LLMClient
from clueslate.ai.core import CoreClient
from clueslate.ai.citations import (CiteContext, coverage as _cite_coverage,
                                    parse_link as _parse_link,
                                    render as _render_citations)
from clueslate.ai.context import build_messages, selected_findings_block
from clueslate.ui.app_context import AppContext
from clueslate.ui.workers import ChatWorker


class _ProbeWorker(QThread):
    """Non-blocking reachability check for the configured LLM endpoint."""
    result = Signal(bool, str)  # (online, detail)

    def __init__(self, client: LLMClient, parent=None):
        super().__init__(parent)
        self._client = client

    def run(self) -> None:
        try:
            self.result.emit(*self._client.health())
        except Exception as exc:  # noqa: BLE001
            self.result.emit(False, str(exc)[:160])


def md_to_html(text: str) -> str:
    """Lightweight markdown → Qt rich-text HTML (headings, bold, code,
    bullets). Module-level so the dashboard brief renderer shares it."""
    import re
    t = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"`([^`]+)`", r"<code style='color:#5cc8ff;'>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
    lines = []
    for ln in t.split("\n"):
        m = re.match(r"^(#{1,4})\s+(.*)$", ln)
        if m:
            size = 15 - len(m.group(1))
            lines.append(
                f"<div style='font-size:{size}px;font-weight:700;"
                f"margin-top:6px;color:#ffffff;'>{m.group(2)}</div>")
        elif re.match(r"^\s*[-*]\s+", ln):
            bullet = ln.lstrip()[1:].lstrip()
            lines.append(
                f"<div style='margin-left:10px;'>• "
                f"{bullet}</div>")
        else:
            lines.append(ln)
    return "<br>".join(lines) if len(lines) > 1 else (lines[0] if lines else "")


class CiteTextEdit(QTextEdit):
    """QTextEdit whose [E#]/[F#] citation links route IN-APP.

    QTextEdit swallows anchor clicks (or hands them to the OS when external
    links are open); this subclass catches the release, resolves the anchor
    and re-emits it as ``anchorClicked`` for the page to route.
    """

    anchorClicked = Signal(QUrl)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        anchor = self.anchorAt(event.position().toPoint())
        if anchor:
            self.anchorClicked.emit(QUrl(anchor))
        else:
            super().mouseReleaseEvent(event)


class _Bubble(QFrame):
    def __init__(self, role: str, cite: CiteContext | None = None,
                 parent=None):
        super().__init__(parent)
        self.role = role
        self.cite = cite            # case citation index (None = no case)
        self.on_citation = None     # callable(kind, num) — wired by ChatPage
        self.setObjectName(f"Bubble_{role}")
        bg = "#161d2e" if role == "user" else "#11151f"
        border = "#2b3a5c" if role == "user" else "#1e2638"
        self.setStyleSheet(
            f"#Bubble_{role} {{ background:{bg}; border:1px solid {border};"
            f" border-radius:10px; }}")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 9, 12, 9)
        lay.setSpacing(4)
        who = QLabel("EXAMINER" if role == "user" else "CLUESLATE")
        who.setStyleSheet(
            f"color:{'#5cc8ff' if role=='user' else '#818cf8'};"
            " font-size:9.5px; font-weight:700; letter-spacing:1px;"
            " border:none; background:transparent;")
        lay.addWidget(who)
        self.body = QLabel("")
        self.body.setWordWrap(True)
        self.body.setTextInteractionFlags(Qt.TextSelectableByMouse)
        if cite is not None:
            # [E#]/[F#] tokens render as tm: links — clickable traceability
            # from an AI claim straight to the cited forensic artifact.
            self.body.setOpenExternalLinks(False)
            self.body.setTextInteractionFlags(
                Qt.TextSelectableByMouse | Qt.LinksAccessibleByMouse)
            self.body.linkActivated.connect(self._on_citation_link)
        self.body.setStyleSheet(
            "color:#dbe2ef; font-size:13px; border:none; background:transparent;")
        lay.addWidget(self.body)
        self.footer = QLabel("")
        self.footer.setStyleSheet(
            "color:#5c6577; font-size:10px; border:none; background:transparent;")
        lay.addWidget(self.footer)

    def set_markdown(self, text: str) -> None:
        html = md_to_html(text)
        if self.cite is not None:
            html = _render_citations(html, self.cite.valid)
        if self.role=="assistant":
            html=re.sub(r"\[D(\d{1,16}):(\d{1,8})\]",
                        r'<a style="color:#5fe2cb" href="tm:document/\1/\2">Line \2</a>',html)
        self.body.setText(html)

    def _on_citation_link(self, href: str) -> None:
        """tm:evidence/3 | tm:findings/7 → ChatPage routes via the context."""
        match=re.fullmatch(r"tm:document/(\d{1,16})/(\d{1,8})",href)
        if match and self.cite:
            page=self.window()
            ctx=getattr(page,"ctx",None)
            if ctx and self.cite.db is ctx.db and self.cite.case_id==ctx.case_id:
                view=DocumentView(ctx,int(match[1]),int(match[2]),self)
                view.exec()
                view.deleteLater()
            return
        kind, num = _parse_link(href)
        if kind and self.on_citation is not None:
            self.on_citation(kind, num)


class ChatPage(QWidget):
    def __init__(self, ctx: AppContext, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self._worker: ChatWorker | None = None
        self._probe: _ProbeWorker | None = None
        self._last_probe = 0.0
        self._stream_buf = ""
        self._cite: CiteContext | None = None
        self._build()
        self._on_case_changed(ctx.case_id)
        ctx.case_changed.connect(self._on_case_changed)
        self._update_conn_label()

    # -- UI -------------------------------------------------------------------

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(12)

        head = QHBoxLayout()
        title = QLabel("AI Assistant")
        title.setObjectName("PageTitle")
        head.addWidget(title)
        head.addStretch(1)
        self.conn_lbl = QLabel("● model —")
        self.conn_lbl.setObjectName("Muted")
        head.addWidget(self.conn_lbl)
        self.btn_test = QPushButton("Test Connection")
        self.btn_test.setObjectName("ToolBtn")
        self.btn_test.clicked.connect(self._test_conn)
        head.addWidget(self.btn_test)
        self.btn_compare=QPushButton("Compare exports")
        self.btn_compare.setObjectName("PrimaryBtn")
        self.btn_compare.setToolTip("Compare explicit allowed fields in text documents with CSV or TSV headers")
        self.btn_compare.clicked.connect(lambda:self._quick("Which fields are authorized? Which export matches the ticket?"))
        head.addWidget(self.btn_compare)
        self.btn_draft=QPushButton("AI draft")
        self.btn_draft.setToolTip("Generate a local draft from checked incident records. Verify against the citations below it.")
        self.btn_draft.clicked.connect(lambda:self._quick("Draft incident summary"))
        head.addWidget(self.btn_draft)
        self.btn_clear = QPushButton("Clear Chat")
        self.btn_clear.setObjectName("ToolBtn")
        self.btn_clear.clicked.connect(self._clear)
        head.addWidget(self.btn_clear)
        root.addLayout(head)

        self.shortcuts = QWidget()
        quick = QGridLayout(self.shortcuts)
        quick.setSpacing(7)
        quick.setContentsMargins(0, 0, 0, 0)
        for label, question in [("Summary","Case summary"),("Findings","Top findings"),
                                ("Hashes","Show recorded hashes"),("Custody","Chain of custody"),
                                ("Timeline","Recent timeline"),("Runs","Analysis runs"),
                                ("Next steps","Next steps"),("Triage","Triage"),("Transfers","Transfer review"),("Reconstruct","Reconstruct events")]:
            button = QPushButton(label)
            button.setObjectName("ToolBtn")
            button.clicked.connect(lambda checked=False, q=question: self._quick(q))
            quick.addWidget(button,quick.count()//5,quick.count()%5)
        for label,question in [
                ("Incident","Reconstruct the entire incident and cite supporting evidence."),
                ("Delivery","Which file was sent?"),("Disclosure","Was unauthorized information disclosed?"),
                ("Elapsed time","How long between acceptance and hold?"),("Sender","Who sent the file?")]:
            button=QPushButton(label)
            button.setObjectName("ToolBtn")
            button.clicked.connect(lambda checked=False,q=question:self._quick(q))
            quick.addWidget(button,quick.count()//5,quick.count()%5)
        root.addWidget(self.shortcuts)
        self.welcome = QLabel(
            "<h2 style='color:#61e3ce;'>What would you like to investigate?</h2><p>Reconstruct a job, compare file hashes or check how long a hold took.</p>"
            "<p>Try <b>Transfer review E1 E2</b> &nbsp; · &nbsp; <b>Explain F2</b> &nbsp; · &nbsp; <b>docs: receipt</b></p>"
            "<p>Core reads saved records. Check the linked sources before drawing conclusions.</p>")
        self.welcome.setAlignment(Qt.AlignCenter)
        self.welcome.setWordWrap(True)
        self.welcome.setStyleSheet("color:#a9bad8; padding:18px;")
        root.addWidget(self.welcome,1)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        self.inner = QWidget()
        self.vbox = QVBoxLayout(self.inner)
        self.vbox.setContentsMargins(4, 4, 24, 4)
        self.vbox.setSpacing(10)
        self.vbox.addStretch(1)
        self.scroll.setWidget(self.inner)
        root.addWidget(self.scroll, 1)

        inp_row = QHBoxLayout()
        self.input = QPlainTextEdit()
        self.input.setPlaceholderText(
            "Ask about the case…  (Ctrl+Enter to send)")
        self.input.setFixedHeight(84)
        self.input.installEventFilter(self)
        inp_row.addWidget(self.input, 1)
        send_col = QVBoxLayout()
        self.btn_send = QPushButton("Send")
        self.btn_send.setObjectName("PrimaryBtn")
        self.btn_send.setFixedHeight(40)
        self.btn_send.clicked.connect(self.send)
        send_col.addWidget(self.btn_send)
        self.btn_tuned=QPushButton("Ask tuned AI")
        self.btn_tuned.setToolTip("Use the Qwen adapter to interpret this incident question. Requires Setup-Local-AI.bat.")
        self.btn_tuned.clicked.connect(self._send_tuned)
        send_col.addWidget(self.btn_tuned)
        self.cancel_btn = QPushButton("Stop")
        self.cancel_btn.clicked.connect(self._stop)
        self.cancel_btn.hide()
        send_col.addWidget(self.cancel_btn)
        self.stop_lbl = QLabel("")
        self.stop_lbl.setObjectName("Muted")
        send_col.addWidget(self.stop_lbl)
        inp_row.addLayout(send_col)
        root.addLayout(inp_row)

        self.status_lbl = QLabel("")
        self.status_lbl.setObjectName("Muted")
        root.addWidget(self.status_lbl)

        self.ctx.config_changed.connect(self._update_conn_label)
        self.ctx.data_changed.connect(self._update_conn_label)

    def eventFilter(self, obj, ev):
        if obj is self.input and ev.type() == ev.Type.KeyPress:
            if (ev.modifiers() & Qt.ControlModifier and ev.key() in
                    (Qt.Key_Return, Qt.Key_Enter)):
                self.send()
                return True
        return super().eventFilter(obj, ev)

    # -- connection --------------------------------------------------------------

    def refresh(self) -> None:
        """Called by the main window when this page is shown."""
        if self._worker is None:
            self._load_history()
        if not self.ctx.config.llm.builtin:
            self._probe_conn()

    def _quick(self, question):
        if self._worker is None and not self.input.toPlainText().strip():
            self.input.setPlainText(question)
            self.send()
        else:
            self.status_lbl.setText("Finish your current question before using shortcuts.")

    def _update_conn_label(self) -> None:
        cfg = self.ctx.config.llm
        self.shortcuts.setVisible(cfg.builtin)
        self.btn_compare.setVisible(cfg.builtin)
        from clueslate.ai.local_model import PATH
        self.btn_draft.setVisible(cfg.builtin and PATH.is_file())
        self.btn_tuned.setVisible(cfg.builtin and PATH.is_file())
        self._empty_state()
        self.btn_test.setVisible(not cfg.builtin)
        if cfg.builtin:
            self.conn_lbl.setText("Tuned Qwen   /   Offline" if PATH.is_file() else "Core 3.1   /   Offline")
            self.input.setPlaceholderText("Ask about authorized fields, type “docs: receipt” for text or “search: Firefox” for findings. Ctrl+Enter to send.")
            return
        self.input.setPlaceholderText("Ask your model about the case…")
        model = cfg.model.rsplit("/", 1)[-1][:38]
        self.conn_lbl.setText(f"● {cfg.base_url.split('//')[-1]} · {model}")

    def _probe_conn(self, force: bool = False) -> None:
        """Non-blocking endpoint reachability check (throttled to 20 s)."""
        if self._probe is not None:
            return
        now = time.monotonic()
        if not force and now - self._last_probe < 20:
            return
        self._last_probe = now
        self.conn_lbl.setText("● probing…")
        self._probe = _ProbeWorker(self.ctx.llm(), self)
        self._probe.result.connect(self._on_probe)
        self._probe.finished.connect(self._probe.deleteLater)
        self._probe.start()

    def _on_probe(self, online: bool, detail: str) -> None:
        if self._probe is not None:
            self._probe = None
        prev = self.ctx.llm_online
        self.ctx.llm_online = online
        self.conn_lbl.setText(
            f"● {'online' if online else 'offline'} — {detail}"
            if online else f"● offline — {detail}")
        # guidance + dashboard react to reachability flips
        if prev is not None and prev != online:
            self.ctx.data_changed.emit()

    def _test_conn(self) -> None:
        self._probe_conn(force=True)

    # -- history --------------------------------------------------------------------

    def _on_case_changed(self, _cid: int) -> None:
        cid = self.ctx.case_id
        self._active_bubble = None
        self.input.clear()
        self._cite = CiteContext(self.ctx.db, cid) if cid else None
        self._load_history()

    def _empty_state(self):
        empty = self.ctx.config.llm.builtin and self.vbox.count()==1
        self.welcome.setVisible(empty)
        self.scroll.setVisible(not empty)

    def _load_history(self) -> None:
        for i in range(self.vbox.count() - 1, -1, -1):
            w = self.vbox.itemAt(i).widget()
            if isinstance(w, _Bubble):
                self.vbox.removeWidget(w)
                w.deleteLater()
        self._empty_state()
        cid = self.ctx.case_id
        if not cid:
            return
        msgs = self.ctx.db.list_chat_messages(cid, limit=60)
        for m in msgs:
            footer = ""
            if m["role"] == "assistant":
                bits = []
                if m["model"]:
                    bits.append(m["model"].rsplit("/", 1)[-1][:30])
                if m["prompt_tokens"]:
                    bits.append(f"{m['prompt_tokens']}→{m['completion_tokens']} tok")
                footer = " · ".join(bits)
                cov = self._cite_footer(m["content"])
                if cov:
                    footer = f"{footer} · {cov}" if footer else cov
            self._bubble(m["role"], m["content"], footer=footer)

    def _bubble(self, role: str, text: str, footer: str = "") -> _Bubble:
        b = _Bubble(role, cite=self._cite)
        b.on_citation = lambda kind, num: self.ctx.citation_requested.emit(
            kind, num)
        b.set_markdown(text)
        if footer:
            b.footer.setText(footer)
        # insert before the stretch
        self.vbox.insertWidget(self.vbox.count() - 1, b)
        self._empty_state()
        return b

    def _cite_footer(self, text: str) -> str:
        """Citation-coverage chip: how many [E#]/[F#] refs, unresolved count."""
        if self._cite is None or not text:
            return ""
        st = _cite_coverage(text, self._cite.valid)
        if not st["total"]:
            return ""
        s = f"{st['total']} citation{'s' if st['total'] > 1 else ''}"
        if st["unresolved"]:
            s += f" · ⚠ {st['unresolved']} unresolved"
        return s

    # -- send ------------------------------------------------------------------------

    def _send_tuned(self):
        text=self.input.toPlainText().strip()
        if not self.ctx.config.llm.builtin or self._worker is not None:
            return
        if not text or len(text)>350:
            self.status_lbl.setText("Enter an incident question of up to 350 characters first.")
            return
        if not self.ctx.case_id or self.ctx.pending_selected_findings:
            self.status_lbl.setText("Open a case and finish any selected-finding review first.")
            return
        if not text.lower().startswith("investigate:"):
            self.input.setPlainText("Investigate: "+text)
        self.send()

    def send(self) -> None:
        text = self.input.toPlainText().strip()
        if not text or self._worker is not None:
            return
        cid = self.ctx.case_id
        if not cid:
            self.status_lbl.setText("Select a case first.")
            return
        self.input.clear()
        if self._cite is not None:
            self._cite.refresh()
        self._bubble("user", text)
        reply_bubble = self._bubble("assistant", "")
        reply_bubble.body.setText("…")
        self._stream_buf = ""
        self.status_lbl.clear()

        client = self.ctx.llm()
        if isinstance(client, CoreClient):
            selected = self.ctx.pending_selected_findings or []
            messages = (cid, text, tuple(row["id"] for row in selected), None)
            self.ctx.pending_selected_findings = None
        else:
            extra_block = ""
            if getattr(self.ctx, "pending_selected_findings", None):
                extra_block = selected_findings_block(
                    self.ctx.pending_selected_findings)
                self.ctx.pending_selected_findings = None
            messages = build_messages(
                self.ctx.db, cid,
                history=self._history_for_llm(),
                user_message=text,
                extra_block=extra_block, lite=self.ctx.config.llm.lite_mode,
            )

        started = time.monotonic()
        self.btn_tuned.setEnabled(False)
        self.btn_send.setEnabled(False)
        self.stop_lbl.setText("generating…")

        self._request = (self.ctx.db, cid, text, started)
        self._active_bubble = reply_bubble
        self.btn_clear.setEnabled(False)
        self._worker = ChatWorker(client, messages, parent=self)
        self._worker.token.connect(self._on_token)
        self._worker.finished_reply.connect(self._on_done)
        self._worker.failed.connect(self._on_fail)
        self._worker.finished.connect(self._release_worker)
        self.cancel_btn.show()
        self.cancel_btn.setEnabled(True)
        self._worker.start()

    def _stop(self):
        if self._worker is not None:
            self._worker.requestInterruption()
            self.stop_lbl.setText("Stopping…")
            self.cancel_btn.setEnabled(False)

    def _release_worker(self):
        self.cancel_btn.hide()
        self._worker.deleteLater()
        self._worker = None
        self.btn_tuned.setEnabled(True)
        self.btn_send.setEnabled(True)
        self.btn_clear.setEnabled(True)
        self.stop_lbl.clear()

    def _on_token(self, piece: str) -> None:
        bubble = self._active_bubble
        if bubble is None:
            return
        self._stream_buf += piece
        bubble.set_markdown(self._stream_buf)
        # keep scrolled to bottom
        sb = self.scroll.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _on_done(self, reply) -> None:
        if self._worker.isInterruptionRequested() or not self.cancel_btn.isEnabled():
            self._on_fail("Cancelled")
            return
        db, cid, user_text, t0 = self._request
        db.insert_chat_message(cid, "user", user_text, model=reply.model if isinstance(self._worker._client, CoreClient) else "")
        db.insert_chat_message(cid, "assistant", reply.text, model=reply.model,
                               prompt_tokens=reply.prompt_tokens,
                               completion_tokens=reply.completion_tokens)
        bubble = self._active_bubble
        if bubble is None or db is not self.ctx.db or cid != self.ctx.case_id:
            if db is self.ctx.db and cid == self.ctx.case_id:
                self._load_history()
            return
        dt = time.monotonic() - t0
        bubble.set_markdown(reply.text)
        meta = (f"{reply.latency_s or dt:.1f}s · "
                f"{reply.prompt_tokens or '?'}→{reply.completion_tokens or '?'} tokens"
                + (f" · {reply.model.rsplit('/', 1)[-1][:30]}" if reply.model else ""))
        if isinstance(self._worker._client, CoreClient):
            meta = f"ClueSlate Core · {dt*1000:.0f} ms"
        cov = self._cite_footer(reply.text)
        if cov:
            meta += f" · {cov}"
        bubble.footer.setText(meta)

    def _on_fail(self, msg: str) -> None:
        if self._active_bubble is not None:
            self._active_bubble.set_markdown("Cancelled." if msg == "Cancelled" else "Reply unavailable. Check the local model connection.")
            self.status_lbl.setText(f"LLM error: {msg}")

    def _clear(self) -> None:
        cid = self.ctx.case_id
        if cid and self.ctx.db.list_chat_messages(cid):
            if QMessageBox.question(
                    self, "ClueSlate",
                    "Clear the chat history for this case?") != QMessageBox.Yes:
                return
            self.ctx.db.clear_chat(cid)
        self._load_history()

    # -- context assembly --------------------------------------------------------------

    def _history_for_llm(self) -> list[dict[str, str]]:
        cid = self.ctx.case_id
        if not cid:
            return []
        msgs = self.ctx.db.list_chat_messages(cid, limit=self.ctx.config.llm.context_messages)
        return [{"role": m["role"], "content": m["content"]}
                for m in msgs if m["role"] in ("user", "assistant") and not (m["model"] or "").startswith("ClueSlate Core")]

    def _case_brief(self) -> str:
        """Short textual brief (kept for potential future use / debugging)."""
        db, cid = self.ctx.db, self.ctx.case_id
        if not cid:
            return "No case selected."
        stats = db.case_stats(cid)
        return (f"Case #{cid}: {stats['evidence_count']} evidence items, "
                f"{stats['finding_count']} findings, {stats['timeline_count']} "
                f"timeline events.")

    # -- hand-off from findings page ------------------------------------------------

    def ask_about(self, findings_rows: list) -> None:
        """Findings page → chat: attach selected findings as grounded context."""
        self.ctx.pending_selected_findings = list(findings_rows)
        lines = ["Analyze the findings I selected (see EXAMINER-SELECTED "
                 "CONTEXT): what do they mean together, what is the most "
                 "likely explanation, and what should the examiner do next?"]
        if self.ctx.config.llm.builtin:
            lines = ["Review selected findings " + ", ".join(f"F{r['id']}" for r in self.ctx.pending_selected_findings)]
        self.input.setPlainText("\n".join(lines))
        self.send()
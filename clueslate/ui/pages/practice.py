"""Guided offline labs. The workbench and its chat are outside this page."""
from hashlib import sha256
from pathlib import Path
from string import ascii_uppercase as LETTERS
from zipfile import ZipFile
import math

from PySide6.QtCore import Qt, QSignalBlocker
from PySide6.QtWidgets import (
    QCheckBox, QListWidget, QAbstractItemView,
    QApplication, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy,
    QVBoxLayout, QWidget,
)
from clueslate.lab.cases import LABS
from clueslate.lab.progress import load, save
from clueslate.lab.training import LEADS, events, challenge, ruling, report
from clueslate.lab.tutor import teach
from clueslate.ui.icons import icon

MINT = "#65e3c4"
MUTED = "#a0b4c9"
ACCENTS = [MINT, "#79c4ff", "#c2a4ff", "#ffbc81", "#ff9fae"]
SYMBOLS = ["files", "clock", "table", "wave", "split"]
STYLE = """
QFrame#Panel {background:#111f2e;border:1px solid #26394b;border-radius:13px;}
QFrame#First {background:#102b30;border:1px solid #2e6865;border-radius:13px;}
QPushButton#Answer {background:#172a3b;color:#dae9f7;border:1px solid #33485d;
                   border-radius:8px;text-align:left;padding:10px;font-size:13px;}
QPushButton#Answer:checked {background:#153b38;color:#8dffdf;border:1px solid #59d9bb;}
QPushButton#Answer:hover {border-color:#68e3c5;}
QComboBox {background:#0c1926;border:1px solid #35485a;padding:8px;}
QComboBox:focus, QLineEdit:focus, QPushButton:focus {border:1px solid #84e1ff;}
QPlainTextEdit {background:#0b1622;border:1px solid #26394b;padding:9px;}
QLineEdit {background:#0b1622;border:1px solid #34485a;}
QScrollArea {border:none;}
"""


def label(text, size=13, color="#edf5fb", bold=False, wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.PlainText)
    widget.setStyleSheet(f"font-size:{size}px;color:{color};font-weight:{700 if bold else 400};background:transparent;")
    widget.setWordWrap(wrap)
    if wrap:
        widget.setMinimumWidth(1)
        widget.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
    return widget


def button(text, slot, primary=False):
    control = QPushButton(text)
    control.setObjectName("PrimaryBtn" if primary else "ToolBtn")
    control.setCursor(Qt.PointingHandCursor)
    control.clicked.connect(lambda checked=False: slot())
    return control


def row(parent, spacing=10):
    line = QHBoxLayout()
    line.setSpacing(spacing)
    parent.addLayout(line)
    return line


def panel(parent, horizontal=False, first=False, pad=16):
    frame = QFrame()
    frame.setObjectName("First" if first else "Panel")
    layout = QHBoxLayout(frame) if horizontal else QVBoxLayout(frame)
    layout.setContentsMargins(pad, pad, pad, pad)
    layout.setSpacing(10)
    parent.addWidget(frame)
    return layout


def names(lab):
    return [f"{letter}    {e.filename}" for letter, e in zip(LETTERS, lab.files)]


def exhibit_text(f):
    if f.filename.endswith(".bin"):
        counts = [f.data.count(i) / len(f.data) for i in range(256)]
        entropy = -sum(p * math.log2(p) for p in counts if p)
        text = f"Entropy   {entropy:.3f} bits/byte\n\nFirst 64 bytes in hex\n" + "\n".join(
            f.data[i:i+8].hex(" ") for i in range(0, 64, 8))
    else:
        text = f.data.decode("utf-8")
    return text


def first_difference(left, right):
    """Describe the first mismatching byte, including unequal-length prefixes."""
    if left == right:
        return "Every byte matches. The files alone cannot tell you who copied them."
    pos = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
               min(len(left), len(right)))

    def describe(data):
        if pos == len(data):
            return "end of file"
        value = data[pos]
        name = {9: "tab", 10: "line feed", 13: "carriage return", 32: "space"}.get(value)
        if 33 <= value <= 126:
            name = repr(chr(value))
        return f"0x{value:02X}" + (f" ({name})" if name else "")

    return (f"First difference at byte {pos + 1:,} (offset {pos:,})"
            f"   /   First file {describe(left)}   /   Second file {describe(right)}")


class Compare(QDialog):
    """Modify a temporary copy to demonstrate the effect of a single byte."""
    def __init__(self, lab, selected, parent):
        super().__init__(parent)
        self.lab = lab
        self.setWindowTitle("Compare file fingerprints")
        self.resize(720, 486)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addWidget(label("Compare files", 22, bold=True))
        layout.addWidget(label("The SHA-256 below covers each whole file. A digest written inside a log describes a different object.", 13, MUTED, wrap=True))
        self.selectors, self.values = [], []
        for idx in (selected, (selected + 1) % len(lab.files)):
            box = QComboBox()
            box.setAccessibleName("Second file" if self.selectors else "First file")
            box.addItems(names(lab))
            box.setCurrentIndex(idx)
            self.selectors.append(box)
            layout.addWidget(box)
            value = label("", 13, "#b9dfff")
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            layout.addWidget(value)
            self.values.append(value)
            box.currentIndexChanged.connect(self.change_file)
        self.status = label("", 15, MINT, True)
        layout.addWidget(self.status)
        self.difference = label("", 14, "#b9dfff", wrap=True)
        self.difference.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.difference)
        self.detail = label("", 13, MUTED, wrap=True)
        layout.addWidget(self.detail)
        actions = row(layout)
        self.modify = button("Add one space to the second copy", self.calculate)
        self.modify.setCheckable(True)
        actions.addWidget(self.modify)
        actions.addStretch()
        actions.addWidget(button("Done", self.accept, True))
        self.calculate()

    def change_file(self, *_):
        # Never carry an experimental change into a new comparison.
        self.modify.setChecked(False)
        self.calculate()

    def calculate(self, *_):
        left, right = [self.lab.files[s.currentIndex()].data for s in self.selectors]
        edited = self.modify.isChecked()
        if edited:
            right += b" "
        self.modify.setText("Undo the extra space" if edited else "Add one space to the second copy")
        for widget, data in zip(self.values, (left, right)):
            widget.setText(sha256(data).hexdigest())
        self.status.setText(("Same bytes" if left == right else "Different bytes") +
                            f"   /   {len(left):,} and {len(right):,} bytes")
        self.difference.setText(first_difference(left, right))
        self.detail.setText("Comparing a temporary copy with an added space. Original exhibits are unchanged." if edited else
                            "Try choosing the same file twice, then change one byte. This experiment leaves the exhibits intact.")


class PracticePage(QWidget):
    def __init__(self, ctx, parent=None):
        super().__init__(parent)
        self.ctx = ctx
        self.setStyleSheet(STYLE)
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        root.addWidget(self.scroll)
        self.active = None
        self.page_db = None
        ctx.config_changed.connect(self.refresh)

    def refresh(self):
        if self.page_db is not self.ctx.db:
            self.home()

    def canvas(self):
        old = self.scroll.takeWidget()
        if old:
            old.hide()
            old.deleteLater()
        self.body = QWidget()
        self.layout_box = QVBoxLayout(self.body)
        self.layout_box.setSpacing(13)
        self.layout_box.setContentsMargins(26, 24, 26, 24)
        self.scroll.setWidget(self.body)
        self.scroll.verticalScrollBar().setValue(0)
        return self.layout_box

    def home(self):
        self.page_db = self.ctx.db
        self.active = None
        outer = self.canvas()
        states = [load(self.page_db, lab) for lab in LABS]
        completed = sum(s.tries > 0 for s in states)
        next_index = next((i for i, s in enumerate(states) if not s.submitted), None)
        head = row(outer)
        head.addWidget(label("DIGITAL FORENSICS     /     STUDENT LAB", 11, MINT, True))
        head.addStretch()
        head.addWidget(label("Offline    •    Fictional evidence", 12, MUTED))
        title = row(outer)
        title.addWidget(label("Practice investigations", 27, bold=True))
        title.addStretch()
        title.addWidget(label(f"{completed} of 5 completed", 14, MINT, True))
        outer.addWidget(label("Inspect the records, choose a conclusion and cite the evidence. Each case has four questions and a guided debrief.", 14, MUTED, wrap=True))
        meter = row(outer, 6)
        for s in states:
            stripe = QFrame()
            stripe.setFixedHeight(4)
            stripe.setStyleSheet(f"background:{MINT if s.tries else '#26394b'};border-radius:2px;")
            meter.addWidget(stripe)
        tools = row(outer)
        self.track = QCheckBox("Guided path  /  Unlock each case by finishing the previous one")
        self.track.setChecked(getattr(self, "guided_path", False))
        tools.addWidget(self.track)
        tools.addStretch()
        tools.addWidget(button("Classroom", self.classroom))
        self.cards = []
        for i, (lab, s) in enumerate(zip(LABS, states)):
            line = panel(outer, True, i == next_index, 15)
            number = label(f"{i+1:02d}", 13, ACCENTS[i], True)
            number.setFixedWidth(24)
            line.addWidget(number)
            badge = QLabel()
            badge.setPixmap(icon(SYMBOLS[i], ACCENTS[i]).pixmap(30, 30))
            badge.setFixedWidth(42)
            line.addWidget(badge)
            desc = QVBoxLayout()
            desc.setSpacing(5)
            desc.addWidget(label(lab.name, 17, bold=True))
            desc.addWidget(label(lab.skill, 13, MUTED))
            line.addLayout(desc, 1)
            meta = QVBoxLayout()
            meta.setSpacing(5)
            meta.addWidget(label(lab.level, 12, ACCENTS[i], True))
            meta.addWidget(label(f"{lab.minutes} min   /   {len(lab.files)} files", 12, MUTED))
            line.addLayout(meta)
            line.addSpacing(15)
            answered = sum(x >= 0 and bool(y) for x, y in s.answers)
            started = answered or s.current or any(s.hints) or s.notes or any(a >= 0 or b for a, b in s.answers)
            status = f"Best  {s.best}/100" if s.tries else (f"{answered}/4 saved" if started else "New")
            line.addWidget(label(status, 12, MUTED))
            action = button("Review" if s.submitted else ("Resume" if started else "Start case"),
                            lambda idx=i: self.open_lab(idx), i == next_index)
            action.setFixedWidth(112)
            action.setAccessibleName(f"{action.text()} {lab.name}")
            line.addWidget(action)
            self.cards.append(action)
        outer.addWidget(label("Choose any case. Hints are free, and progress stays on this computer. Use the workspace for your own files.", 12, MUTED, wrap=True))
        def unlock(enabled):
            self.guided_path = enabled
            for i, card in enumerate(self.cards):
                card.setEnabled(not enabled or all(s.tries for s in states[:i]) or bool(states[i].tries))
        self.track.toggled.connect(unlock)
        unlock(self.track.isChecked())
        outer.addStretch(1)

    def classroom(self):
        from clueslate.ui.pages.classroom import Classroom
        dialog = Classroom(self)
        if dialog.exec():
            self.assignment = dialog.assignment
            self.open_lab(LABS.index(self.assignment) if self.assignment in LABS else len(LABS))
        dialog.deleteLater()

    def open_lab(self, index):
        self.active = index
        self.lab = self.assignment if index == len(LABS) else LABS[index]
        self.attempt = load(self.page_db, self.lab)
        self.exhibit = 0
        if self.attempt.submitted:
            self.debrief()
        else:
            self.lesson()

    def persist(self):
        if self.page_db is self.ctx.db and self.active is not None:
            save(self.page_db, self.lab, self.attempt)

    def heading(self, outer):
        head = row(outer)
        self.back = button("All cases", self.home)
        head.addWidget(self.back)
        head.addWidget(label(f"CASE {self.active+1:02d}    /    {self.lab.level.upper()}", 11, ACCENTS[self.active % len(ACCENTS)], True))
        head.addStretch()
        head.addWidget(label("Practice data   •   Saved locally", 12, MUTED))
        head.addWidget(button("Timeline", self.timeline))
        head.addWidget(button("Notebook", self.notebook))
        head.addWidget(button("Export exhibits", self.export))
        outer.addWidget(label(self.lab.name, 25, bold=True))
        outer.addWidget(label(self.lab.brief, 14, "#c0d3e7", wrap=True))

    def window(self, title):
        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(780, 580)
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)
        layout.addWidget(label(title, 21, MINT, True))
        return dlg, layout

    def timeline(self):
        dlg, layout = self.window("Evidence timeline")
        rows = events(self.lab)
        dated = sum(stamp is not None for stamp, _, _ in rows)
        guide = ("Click two dated rows to compare them. Click again to deselect. "
                 "Double-click a row to read its exhibit." if dated >= 2 else
                 "Fewer than two events have a usable date, time and time zone. "
                 "Open an exhibit to check what its clock actually records.")
        layout.addWidget(label(guide, wrap=True))
        table = QListWidget()
        table.setAccessibleName("Evidence events")
        table.setSelectionMode(QAbstractItemView.MultiSelection)
        for stamp, ref, text in rows:
            date = stamp.strftime("%b %d %Y  %H:%M:%S UTC") if stamp else "Unplaced"
            table.addItem(f"{date}     [{ref}]   {text}")
        layout.addWidget(table)
        status = label("", 14, MINT, True, True)
        layout.addWidget(status)

        def inspect(item):
            ref = rows[table.row(item)][1]
            self.view_source(self.lab.files[LETTERS.index(ref)])

        actions = row(layout)
        read = button("Open exhibit", lambda: inspect(table.selectedItems()[0]))
        clear = button("Clear selection", table.clearSelection)
        actions.addWidget(read)
        actions.addWidget(clear)
        actions.addStretch()
        actions.addWidget(button("Done", dlg.accept, True))

        def measure():
            selected = sorted(idx.row() for idx in table.selectedIndexes())
            read.setEnabled(len(selected) == 1)
            clear.setEnabled(bool(selected))
            if not rows:
                message = "No time entries found in these exhibits."
            elif not selected:
                message = f"{dated} dated events   /   {len(rows)-dated} unplaced"
            elif len(selected) > 2:
                message = "Select only two events. Clear the selection to start again."
            elif any(rows[i][0] is None for i in selected):
                message = "Unplaced events lack a usable date, time or time zone. Elapsed time is unknown."
            elif len(selected) == 1:
                message = "Select another dated event." if dated >= 2 else "No second dated event."
            else:
                start, end = (rows[i] for i in selected)
                seconds = int((end[0] - start[0]).total_seconds())
                hours, rest = divmod(seconds, 3600)
                minutes, secs = divmod(rest, 60)
                message = (f"[{start[1]}] to [{end[1]}]   /   {seconds:,} seconds"
                           f"   /   {hours:02d}h {minutes:02d}m {secs:02d}s")
            status.setText(message)

        table.itemSelectionChanged.connect(measure)
        table.itemDoubleClicked.connect(inspect)
        measure()
        dlg.exec()
        dlg.deleteLater()

    def notebook(self):
        dlg, layout = self.window("Investigation notebook")
        layout.addWidget(label("Bookmark exhibits and write a hypothesis for each one. Your notebook stays with this case across retries.", wrap=True))
        pick = QComboBox()
        layout.addWidget(pick)
        star = QCheckBox("Bookmark this exhibit")
        layout.addWidget(star)
        editor = QPlainTextEdit()
        editor.setPlaceholderText("What might this explain? What would disprove it?")
        layout.addWidget(editor)
        a = self.attempt

        def title(i):
            return ("*  " if LETTERS[i] in a.bookmarks else "") + names(self.lab)[i]

        def select(i):
            star.setChecked(LETTERS[i] in a.bookmarks)
            editor.blockSignals(True)
            editor.setPlainText(a.hypotheses.get(LETTERS[i], ""))
            editor.blockSignals(False)

        def record():
            i = pick.currentIndex()
            ref = LETTERS[i]
            a.hypotheses[ref] = editor.toPlainText()
            if star.isChecked() and ref not in a.bookmarks:
                a.bookmarks.append(ref)
            elif not star.isChecked() and ref in a.bookmarks:
                a.bookmarks.remove(ref)
            pick.setItemText(i, title(i))
            self.persist()

        pick.addItems([title(i) for i in range(len(self.lab.files))])
        pick.setCurrentIndex(self.exhibit)
        select(self.exhibit)
        pick.currentIndexChanged.connect(select)
        star.clicked.connect(record)
        editor.textChanged.connect(record)
        actions = row(layout)
        actions.addWidget(button("Read exhibit", lambda: self.view_source(self.lab.files[pick.currentIndex()])))
        actions.addWidget(button("Done", dlg.accept, True))
        dlg.exec()
        if not a.submitted:
            self.picker.setCurrentIndex(pick.currentIndex())
        dlg.deleteLater()

    def court(self):
        dlg, layout = self.window("Courtroom Mode")
        a = self.attempt
        layout.addWidget(label("Practice cross-examination. The original score stays fixed. Only the claim and citation are checked automatically. Review your written argument against the explanation.", 13, MUTED, wrap=True))
        pick = QComboBox()
        pick.addItems([f"Question {i+1}" for i in range(4)])
        layout.addWidget(pick)
        prompt = label("", 14, bold=True, wrap=True)
        layout.addWidget(prompt)
        testimony = label("", 14, "#ffc489", wrap=True)
        layout.addWidget(testimony)
        claim = QComboBox()
        claim.setAccessibleName("Final claim")
        layout.addWidget(claim)
        line = row(layout)
        source = QComboBox()
        source.addItems(names(self.lab))
        line.addWidget(source, 1)
        line.addWidget(button("Inspect record", lambda: self.view_source(self.lab.files[source.currentIndex()])))
        argument = QPlainTextEdit()
        argument.setAccessibleName("Courtroom testimony")
        source.setAccessibleName("Exhibit for testimony")
        pick.setAccessibleName("Courtroom challenge")
        argument.setPlaceholderText("Explain what this record proves and why the competing claim falls short.")
        layout.addWidget(argument)
        verdict = label("", 13, MINT, wrap=True)
        layout.addWidget(verdict)

        draft_notice = "Draft saved locally. Only submitted testimony appears in reports."

        def save_draft():
            i = pick.currentIndex()
            key = str(i)
            draft = [claim.currentIndex(), LETTERS[source.currentIndex()], argument.toPlainText()]
            saved = a.defenses.get(key)
            if draft == (saved or [*a.answers[i], ""]):
                a.testimony_drafts.pop(key, None)
                verdict.setText(ruling(self.lab.questions[i], a.answers[i], saved) if saved else "")
            else:
                a.testimony_drafts[key] = draft
                verdict.setText(draft_notice)
            self.persist()

        def present(i):
            q = self.lab.questions[i]
            prompt.setText(q.prompt)
            testimony.setText(challenge(q, a.answers[i]))
            saved = a.defenses.get(str(i))
            draft = a.testimony_drafts.get(str(i))
            choice, ref, text = draft or saved or (*a.answers[i], "")
            with QSignalBlocker(claim), QSignalBlocker(source), QSignalBlocker(argument):
                claim.clear()
                claim.addItems(q.choices)
                claim.setCurrentIndex(choice)
                source.setCurrentIndex(LETTERS.index(ref))
                argument.setPlainText(text)
            verdict.setText(draft_notice if draft else ruling(q, a.answers[i], saved) if saved else "")

        def defend():
            i = pick.currentIndex()
            text = argument.toPlainText().strip()
            if len(text) > 3000:
                verdict.setText("Keep testimony under 3,001 characters.")
                return
            if not text:
                verdict.setText("Write your reasoning before submitting testimony.")
                return
            defense = [claim.currentIndex(), LETTERS[source.currentIndex()], text]
            a.defenses[str(i)] = defense
            a.testimony_drafts.pop(str(i), None)
            self.persist()
            verdict.setText(ruling(self.lab.questions[i], a.answers[i], defense))

        argument.textChanged.connect(save_draft)
        claim.currentIndexChanged.connect(save_draft)
        source.currentIndexChanged.connect(save_draft)
        pick.currentIndexChanged.connect(present)
        present(0)
        actions = row(layout)
        actions.addWidget(button("Submit testimony", defend, True))
        actions.addWidget(button("Next challenge", lambda: pick.setCurrentIndex((pick.currentIndex()+1)%4)))
        actions.addStretch()
        actions.addWidget(button("Done", dlg.accept))
        dlg.exec()
        dlg.deleteLater()

    def performance(self):
        dlg, layout = self.window("Performance report")
        content = QPlainTextEdit(report(self.lab, self.attempt))
        content.setReadOnly(True)
        layout.addWidget(content)

        def export_report():
            path, _ = QFileDialog.getSaveFileName(dlg, "Save report including testimony", self.lab.key+"-report.txt", "Text (*.txt)")
            if path:
                try:
                    Path(path).write_text(content.toPlainText(), encoding="utf8")
                except OSError as exc:
                    QMessageBox.warning(dlg, "Save failed", str(exc))

        layout.addWidget(button("Save report with testimony", export_report))
        layout.addWidget(button("Done", dlg.accept, True))
        dlg.exec()
        dlg.deleteLater()

    def rate(self, i):
        self.attempt.confidence[self.attempt.current] = ["", "Low", "Medium", "High"][i]
        self.persist()

    def toggle_guide(self):
        self.attempt.guided = not self.attempt.guided
        self.persist()
        self.show_question()


    def lesson(self):
        outer = self.canvas()
        self.heading(outer)
        if self.active == 0:
            guide = row(outer)
            self.guide = label("", 13, MINT, wrap=True)
            guide.addWidget(self.guide, 1)
            self.guide_toggle = button("Hide guide", self.toggle_guide)
            guide.addWidget(self.guide_toggle)
        split = row(outer, 14)
        split.setAlignment(Qt.AlignTop)
        left = panel(split)
        right = panel(split)
        split.setStretch(0, 10)
        split.setStretch(1, 12)
        actions = row(left)
        actions.addWidget(label("Evidence", 16, bold=True))
        actions.addStretch()
        self.compare = button("Compare files", self.compare_files)
        self.cite_open = button("Cite exhibit", self.cite_visible)
        self.cite_open.setToolTip("Use the open exhibit as the source for this question.")
        actions.addWidget(self.cite_open)
        actions.addWidget(self.compare)
        self.picker = QComboBox()
        self.picker.setAccessibleName("Evidence file")
        self.picker.addItems(names(self.lab))
        self.picker.setCurrentIndex(self.exhibit)
        self.picker.currentIndexChanged.connect(self.inspect)
        left.addWidget(self.picker)
        self.origin = label("", 12, MUTED, wrap=True)
        left.addWidget(self.origin)
        self.content = QPlainTextEdit()
        self.content.setReadOnly(True)
        self.content.setAccessibleName("Evidence contents")
        self.content.setMinimumHeight(130)
        self.content.setStyleSheet("font-family:Menlo,Consolas,monospace;font-size:13px;")
        left.addWidget(self.content, 2)
        digest_line = row(left)
        digest_line.addWidget(label("FILE SHA-256", 11, MINT, True))
        digest_line.addStretch()
        digest_line.addWidget(button("Copy hash", self.copy_digest))
        self.digest = label("", 12, "#b9dfff", wrap=True)
        self.digest.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.digest.setStyleSheet("font-family:Menlo,Consolas,monospace;color:#b9dfff;font-size:12px;")
        left.addWidget(self.digest)
        left.addWidget(label("Your notes", 13, bold=True))
        self.note = QPlainTextEdit()
        self.note.setAccessibleName("Practice notes")
        self.note.setPlaceholderText("What does this record show? What is missing?")
        self.note.setPlainText(self.attempt.notes)
        self.note.setMinimumHeight(65)
        self.note.setMaximumHeight(125)
        self.note.textChanged.connect(self.notes_changed)
        left.addWidget(self.note, 1)
        if self.lab.key in LEADS:
            left.addWidget(label("Unverified tip   /   " + LEADS[self.lab.key][0], 13, "#ffc489", wrap=True))
        self.inspect(self.exhibit)
        self.step = label("", 12, MINT, True)
        right.addWidget(self.step)
        self.prompt = label("", 16, bold=True, wrap=True)
        right.addWidget(self.prompt)
        self.options = []
        for idx in range(3):
            control = button("", lambda i=idx: self.choose(i))
            control.setCheckable(True)
            control.setObjectName("Answer")
            control.setMinimumHeight(40)
            control.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            right.addWidget(control)
            self.options.append(control)
        right.addWidget(label("Which record supports your answer?", 13, bold=True))
        self.citation = QComboBox()
        self.citation.setAccessibleName("Cite one source")
        self.citation.addItems(["Select a source"] + names(self.lab))
        self.citation.currentIndexChanged.connect(self.cite)
        self.confidence = QComboBox()
        self.confidence.setAccessibleName("Confidence before submission")
        self.confidence.addItems(["Confidence (optional)", "Low confidence", "Medium confidence", "High confidence"])
        self.confidence.currentIndexChanged.connect(self.rate)
        right.addWidget(self.confidence)
        right.addWidget(self.citation)
        self.readiness = label("", 12, MUTED, wrap=True)
        right.addWidget(self.readiness)
        nav = row(right)
        self.prev = button("Previous", lambda: self.move(-1))
        nav.addWidget(self.prev)
        nav.addStretch()
        self.next = button("Next question", lambda: self.move(1), True)
        nav.addWidget(self.next)
        right.addStretch()
        tutor = row(right)
        tutor.addWidget(label("Offline tutor", 15, bold=True))
        tutor.addStretch()
        self.hint = button("Hint", lambda: self.talk("hint"))
        tutor.addWidget(self.hint)
        self.reply = label("", 13, "#b9dfff", wrap=True)
        self.reply.setMinimumHeight(50)
        right.addWidget(self.reply)
        ask = row(right)
        self.input = QLineEdit()
        self.input.setMaxLength(350)
        self.input.setAccessibleName("Ask the offline tutor")
        self.input.setPlaceholderText("Ask about a concept or request a hint")
        self.input.returnPressed.connect(self.ask_tutor)
        ask.addWidget(self.input, 1)
        ask.addWidget(button("Ask", self.ask_tutor))
        outer.addStretch()
        self.show_question()

    def inspect(self, index):
        if index < 0:
            return
        self.exhibit = index
        self.cite_open.setText(f"Cite {LETTERS[index]}")
        self.cite_open.setAccessibleName(f"Cite exhibit {LETTERS[index]} for this question")
        f = self.lab.files[index]
        self.origin.setText(f"{f.origin}    /    {len(f.data):,} bytes")
        self.digest.setText(f.digest[:32] + "\n" + f.digest[32:])
        self.content.setPlainText(exhibit_text(f))

    def copy_digest(self):
        QApplication.clipboard().setText(self.lab.files[self.exhibit].digest)

    def notes_changed(self):
        self.attempt.notes = self.note.toPlainText()
        self.persist()

    def compare_files(self):
        dialog = Compare(self.lab, self.exhibit, self)
        dialog.exec()
        dialog.deleteLater()

    def show_question(self):
        i = self.attempt.current
        q = self.lab.questions[i]
        choice, ref = self.attempt.answers[i]
        self.step.setText(f"QUESTION {i+1} OF 4     /     15 pts answer  +  10 pts evidence")
        self.confidence.blockSignals(True)
        self.confidence.setCurrentIndex(["", "Low", "Medium", "High"].index(self.attempt.confidence[i]))
        self.confidence.blockSignals(False)
        if self.active == 0:
            steps = ("Open the evidence menu. Find the approved copy, read its first line, choose a conclusion and cite the file.",
                     "Open Compare files. Compare the screen against each design. Cite the matching design.",
                     "Separate the bytes you observed from the story of how they got there. Record a hypothesis in Notebook.",
                     "Check the console log for individual sign-ins. Rate your confidence, submit, then try Courtroom Mode.")
            self.guide.setText(f"Step {i+1} of 4   /   {steps[i]}" if self.attempt.guided else "")
            self.guide_toggle.setText("Hide guide" if self.attempt.guided else "Show guide")
        self.prompt.setText(q.prompt)
        for j, option in enumerate(self.options):
            option.setText(f"{j+1}    {q.choices[j]}")
            option.setToolTip(q.choices[j])
            option.setChecked(choice == j)
        self.citation.blockSignals(True)
        self.citation.setCurrentIndex(LETTERS.index(ref)+1 if ref else 0)
        self.citation.blockSignals(False)
        self.prev.setEnabled(i > 0)
        self.next.setText("Submit case" if i == 3 else "Next question")
        used = self.attempt.hints[i]
        self.reply.setText(q.hints[used-1] if used else "Ask me about hashes, time zones, evidence or scoring. You can use two hints per question without losing points.")
        self.hint.setText(("1. Nudge", "2. Focus", "Repeat hint")[used])
        self.input.clear()
        self.update_next()

    def update_next(self):
        choice, source = self.attempt.answers[self.attempt.current]
        missing = []
        if choice < 0:
            missing.append("choose an answer")
        if not source:
            missing.append("cite an exhibit")
        message = ("To continue, " + " and ".join(missing) + "." if missing else
                   f"Answer saved with exhibit {source}.")
        self.readiness.setText(message)
        self.next.setAccessibleDescription(message)
        self.next.setEnabled(not missing)

    def cite_visible(self):
        # The first item is the empty prompt. Use the normal save/validation path.
        self.citation.setCurrentIndex(self.picker.currentIndex() + 1)

    def choose(self, index):
        self.attempt.answers[self.attempt.current][0] = index
        for i, button_widget in enumerate(self.options):
            button_widget.setChecked(i == index)
        self.persist()
        self.update_next()

    def cite(self, index):
        self.attempt.answers[self.attempt.current][1] = LETTERS[index-1] if index > 0 else ""
        self.persist()
        self.update_next()

    def move(self, direction):
        pos = self.attempt.current + direction
        if pos >= len(self.lab.questions):
            try:
                self.attempt.finish(self.lab)
            except ValueError as exc:
                self.show_question()
                self.reply.setText(str(exc))
                return
            self.persist()
            self.debrief()
        else:
            self.attempt.current = max(0, pos)
            self.persist()
            self.show_question()

    def ask_tutor(self):
        question = self.input.text().strip()
        if question:
            self.talk(question)
            self.input.clear()

    def talk(self, question):
        i = self.attempt.current
        response, step = teach(question, self.lab.questions[i].hints, self.attempt.hints[i])
        self.attempt.hints[i] = step
        self.reply.setText(response)
        self.hint.setText(("1. Nudge", "2. Focus", "Repeat hint")[step])
        self.persist()

    def debrief(self):
        outer = self.canvas()
        self.heading(outer)
        a = self.attempt
        pts = a.points(self.lab)
        total = sum(pts)
        info = panel(outer, first=True)
        score = row(info)
        score.addWidget(label(f"{total}/100", 26, MINT, True))
        score.addWidget(label(f"Attempt {a.tries}    /    Best {a.best}    /    {sum(a.hints)} hints", 12, MUTED))
        score.addStretch()
        self.retry = button("Try again", self.retry_case)
        score.addWidget(self.retry)
        self.advance = button("Next case" if self.active < 4 else "Finish", self.advance_case, True)
        score.addWidget(self.advance)
        info.addWidget(label(self.lab.takeaway, 14, "#bff6eb", True, True))
        review = row(info)
        review.addWidget(button("Courtroom Mode", self.court, True))
        review.addWidget(button("Performance report", self.performance))
        from clueslate.ui.pages.classroom import export_result
        review.addWidget(button("Export for instructor", lambda: export_result(self)))
        review.addStretch()
        if self.lab.key in LEADS:
            tip, limit = LEADS[self.lab.key]
            info.addWidget(label(f"Testing the tip   /   {tip}   {limit}", 13, "#ffc489", wrap=True))
        if a.notes.strip():
            outer.addWidget(label("Your notes   /   " + a.notes, 13, MUTED, wrap=True))
        self.feedback = []
        self.sources = []
        self.alternative_sources = []
        for i, (q, earned) in enumerate(zip(self.lab.questions, pts)):
            block = panel(outer)
            choice, ref = a.answers[i]
            heading = row(block)
            heading.addWidget(label(f"{i+1}.  {q.prompt}", 14, bold=True, wrap=True), 1)
            heading.addWidget(label(f"{earned}/25", 14, MINT if earned == 25 else "#ffc489", True))
            block.addWidget(label(f"You chose   {q.choices[choice]}   /   Exhibit {ref}", 13, MUTED, wrap=True))
            exhibit = self.lab.files[LETTERS.index(q.cite)]
            correct = row(block)
            correct.addWidget(label(f"Supported answer   {q.choices[q.correct]}", 13, MINT, True, True), 1)
            view = button(f"View {q.cite} · {exhibit.filename}", lambda f=exhibit: self.view_source(f))
            correct.addWidget(view)
            self.sources.append(view)
            block.addWidget(label(q.reason, 13, wrap=True))
            self.feedback.append(q.reason)

            alt = q.alternative
            source = self.lab.files[LETTERS.index(alt.cite)]
            comparison = row(block)
            comparison.addWidget(label(f"Alternative to test   {q.choices[alt.choice]}", 13, "#ffc489", True, True), 1)
            inspect = button(f"View {alt.cite} · {source.filename}", lambda f=source: self.view_source(f))
            comparison.addWidget(inspect)
            self.alternative_sources.append(inspect)
            block.addWidget(label(alt.explanation, 13, wrap=True))
        outer.addStretch()

    def view_source(self, exhibit):
        dialog = QDialog(self)
        dialog.setWindowTitle(exhibit.filename)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(14)
        layout.addWidget(label(exhibit.filename, 19, bold=True))
        layout.addWidget(label(exhibit.origin, 13, MUTED))
        content = QPlainTextEdit(exhibit_text(exhibit))
        content.setReadOnly(True)
        layout.addWidget(content)
        fingerprint = label("SHA-256    " + exhibit.digest, 13, MINT)
        fingerprint.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(fingerprint)
        layout.addWidget(button("Back", dialog.accept, True))
        dialog.resize(720, 420)
        dialog.exec()
        dialog.deleteLater()

    def retry_case(self):
        self.attempt = self.attempt.retry(self.lab)
        self.exhibit = 0
        self.persist()
        self.lesson()

    def advance_case(self):
        if self.active < len(LABS)-1:
            self.open_lab(self.active+1)
        else:
            self.home()

    def export(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export synthetic evidence", f"{self.lab.key}-exhibits.zip", "ZIP (*.zip)")
        if not path:
            return
        try:
            write_exhibits(self.lab, Path(path))
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))


def write_exhibits(lab, path):
    with ZipFile(path, "x") as archive:
        for file in lab.files:
            archive.writestr(file.filename, file.data)

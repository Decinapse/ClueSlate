"""Guided offline labs. The workbench and its chat are outside this page."""
from hashlib import sha256
from pathlib import Path
from string import ascii_uppercase as LETTERS
from zipfile import ZipFile
import math

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy,
    QVBoxLayout, QWidget,
)
from clueslate.lab.cases import LABS
from clueslate.lab.progress import load, save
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


class Compare(QDialog):
    """Modify a temporary copy to demonstrate the effect of a single byte."""
    def __init__(self, lab, selected, parent):
        super().__init__(parent)
        self.lab = lab
        self.setWindowTitle("Compare file fingerprints")
        self.resize(680, 400)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)
        layout.addWidget(label("Compare files", 22, bold=True))
        layout.addWidget(label("The SHA-256 below covers each whole file. A digest written inside a log describes a different object.", 13, MUTED, wrap=True))
        self.selectors, self.values = [], []
        for idx in (selected, (selected + 1) % len(lab.files)):
            box = QComboBox()
            box.addItems(names(lab))
            box.setCurrentIndex(idx)
            self.selectors.append(box)
            layout.addWidget(box)
            value = label("", 13, "#b9dfff")
            value.setTextInteractionFlags(Qt.TextSelectableByMouse)
            layout.addWidget(value)
            self.values.append(value)
            box.currentIndexChanged.connect(self.calculate)
        self.status = label("", 15, MINT, True)
        layout.addWidget(self.status)
        self.detail = label("", 13, MUTED, wrap=True)
        layout.addWidget(self.detail)
        actions = row(layout)
        self.modify = button("Add one space to the second copy", self.calculate)
        self.modify.setCheckable(True)
        actions.addWidget(self.modify)
        actions.addStretch()
        actions.addWidget(button("Done", self.accept, True))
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
        self.detail.setText("One temporary space added. Original exhibits are unchanged." if edited else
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
        outer.addStretch(1)

    def open_lab(self, index):
        self.active = index
        self.lab = LABS[index]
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
        head.addWidget(label(f"CASE {self.active+1:02d}    /    {self.lab.level.upper()}", 11, ACCENTS[self.active], True))
        head.addStretch()
        head.addWidget(label("Practice data   •   Saved locally", 12, MUTED))
        head.addWidget(button("Export exhibits", self.export))
        outer.addWidget(label(self.lab.name, 25, bold=True))
        outer.addWidget(label(self.lab.brief, 14, "#c0d3e7", wrap=True))

    def lesson(self):
        outer = self.canvas()
        self.heading(outer)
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
        self.content.setStyleSheet("font-family:Consolas,monospace;font-size:13px;")
        left.addWidget(self.content, 2)
        digest_line = row(left)
        digest_line.addWidget(label("FILE SHA-256", 11, MINT, True))
        digest_line.addStretch()
        digest_line.addWidget(button("Copy hash", self.copy_digest))
        self.digest = label("", 12, "#b9dfff", wrap=True)
        self.digest.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.digest.setStyleSheet("font-family:Consolas,monospace;color:#b9dfff;font-size:12px;")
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
        right.addWidget(self.citation)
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
        self.hint.setText(f"Hint  {used}/2" if used < 2 else "Repeat hint")
        self.input.clear()
        self.update_next()

    def update_next(self):
        choice, source = self.attempt.answers[self.attempt.current]
        self.next.setEnabled(choice >= 0 and bool(source))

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
        self.hint.setText(f"Hint  {step}/2" if step < 2 else "Repeat hint")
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
        layout.addWidget(button("Back to debrief", dialog.accept, True))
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

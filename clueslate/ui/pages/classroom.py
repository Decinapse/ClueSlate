"""File-based assignments for offline classes. All uploaded results are self-reported."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import re

from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QInputDialog,
                               QListWidget, QMessageBox, QPlainTextEdit, QVBoxLayout)
from clueslate.lab.cases import LABS, Lab, Question, Alternative, record
from clueslate.lab.training import report
from clueslate.ui.pages.practice import button, label, row

LIMIT = 256000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def template():
    lab = LABS[0]
    obj = asdict(lab)
    del obj["key"]
    for f in obj["files"]:
        f["data"] = f["data"].decode()
    return json.dumps(obj, indent=2)


def read(path):
    with Path(path).open("rb") as stream:
        data = stream.read(LIMIT+1)
    require(len(data) <= LIMIT, "Maximum size is 256 KB.")
    return data.decode("utf-8-sig")


def parse(text):
    require(len(text.encode()) <= LIMIT, "Maximum size is 256 KB.")
    obj = json.loads(text)
    require(type(obj) is dict, "Expected a case object.")
    if "builtin" in obj:
        for lab in LABS:
            if obj["builtin"] == lab.key:
                return lab
        raise ValueError("Unknown case.")

    def field(item, key, size=500):
        val = item.get(key) if type(item) is dict else None
        require(type(val) is str and 0 < len(val.strip()) <= size and len(val) <= size and "\0" not in val,
                f"Check {key} (1 to {size} characters).")
        return val

    def strings(item, key, length, size):
        vals = item.get(key)
        require(type(vals) is list and len(vals) == length, f"Expected {length} entries for {key}.")
        result = tuple(field({key: v}, key, size) for v in vals)
        require(len(set(result)) == length, f"Duplicate {key}.")
        return result

    require(type(obj.get("files")) is list and 2 <= len(obj["files"]) <= 6, "Use 2 to 6 text exhibits.")
    files = []
    for f in obj["files"]:
        name = field(f, "filename", 45)
        require(re.fullmatch(r"[A-Za-z0-9_-]+\.(txt|csv|log)", name) and
                not re.match(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)\.", name) and
                all(x.filename.lower() != name.lower() for x in files), "Use unique simple .txt, .csv or .log filenames.")
        files.append(record(name, field(f,"origin",80), field(f,"data",20000)))
    require(type(obj.get("questions")) is list and len(obj["questions"]) == 4, "Use four questions.")
    questions = []
    for q in obj["questions"]:
        prompt = field(q, "prompt", 250)
        alt = q.get("alternative")
        cite, other = field(q,"cite",1), field(alt,"cite",1)
        require(all(c in "ABCDEF"[:len(files)] for c in (cite,other)), "Citation must match an exhibit.")
        correct, rival = q.get("correct"), alt.get("choice")
        require(all(type(i) is int and i in range(3) for i in (correct,rival)) and correct != rival,
                "Use different answer indexes from 0 to 2.")
        questions.append(Question(prompt, strings(q,"choices",3,60), correct, cite, strings(q,"hints",2,300),
                                  field(q,"reason"), Alternative(rival, other, field(alt,"explanation"))))
    minutes = obj.get("minutes")
    require(type(minutes) is int and 1 <= minutes <= 180, "Minutes must be between 1 and 180.")
    key = "class-" + sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()
    return Lab(key,field(obj,"name",60),field(obj,"skill",60),field(obj,"level",24),minutes,
               field(obj,"brief"),tuple(files),tuple(questions),field(obj,"takeaway"))


ERRORS = (ValueError, OSError, RecursionError, OverflowError)


def export_result(page):
    alias, ok = QInputDialog.getText(page, "Export answers, confidence and testimony",
                                    "Student alias (notes and notebook stay private)")
    if not ok or not alias.strip():
        return
    data = dict(alias=alias.strip()[:60], case=page.lab.name, key=page.lab.key,
                score=sum(page.attempt.points(page.lab)), detail=report(page.lab,page.attempt))
    save(page, json.dumps(data,ensure_ascii=False), "result.json")


def save(parent, text, default):
    path, _ = QFileDialog.getSaveFileName(parent, "Save for sharing", default, "JSON (*.json)")
    if path:
        try:
            require(len(text.encode()) <= LIMIT, "File exceeds 256 KB. Shorten the testimony.")
            Path(path).write_bytes(text.encode())
        except ERRORS as exc:
            QMessageBox.warning(parent,"Cannot save",str(exc))


class Classroom(QDialog):
    def __init__(self, page):
        super().__init__(page)
        self.setWindowTitle("Classroom")
        self.resize(790,600)
        layout = QVBoxLayout(self)
        layout.addWidget(label("Offline classroom", 22, bold=True))
        layout.addWidget(label("Students can open an assignment and export their result after submission. Instructors can save a case for distribution or edit the JSON template below. Answer keys are public.",wrap=True))
        actions = row(layout)
        actions.addWidget(button("Open assignment",self.open_case,True))
        actions.addWidget(button("Instructor dashboard",self.dashboard))
        actions.addStretch()
        actions.addWidget(button("Close",self.reject))
        self.pick = QComboBox()
        self.pick.addItems([lab.name for lab in LABS]+["Custom case builder"])
        layout.addWidget(self.pick)
        layout.addWidget(label("Custom cases use four questions and 2 to 6 fictional text files. Number choices from 0. Cite files by letter starting at A.",wrap=True))
        self.editor = QPlainTextEdit(template())
        layout.addWidget(self.editor)
        self.pick.currentIndexChanged.connect(self.mode)
        self.pick.setCurrentIndex(len(LABS))
        options = row(layout)
        options.addWidget(button("Test case",lambda: self.build(True)))
        options.addWidget(button("Save assignment",lambda: self.build(False),True))

    def mode(self,i):
        self.editor.setVisible(i == len(LABS))

    def open_case(self):
        path,_ = QFileDialog.getOpenFileName(self,"Open assignment", "", "JSON (*.json)")
        if path:
            try:
                self.assignment = parse(read(path))
                self.accept()
            except ERRORS as exc:
                QMessageBox.warning(self,"Cannot open assignment",str(exc))

    def build(self, preview):
        i = self.pick.currentIndex()
        text = self.editor.toPlainText() if i == len(LABS) else json.dumps({"builtin":LABS[i].key})
        try:
            self.assignment = parse(text)
            if preview:
                self.accept()
            else:
                save(self,text,"assignment.json")
        except ERRORS as exc:
            QMessageBox.warning(self,"Check assignment",str(exc))

    def dashboard(self):
        paths,_ = QFileDialog.getOpenFileNames(self,"Select student results", "", "JSON (*.json)")
        if not paths:
            return
        dlg = QDialog(self)
        dlg.resize(760,580)
        dlg.setWindowTitle("Instructor dashboard")
        layout = QVBoxLayout(dlg)
        records = []
        listing = QListWidget()
        for path in paths:
            try:
                obj = json.loads(read(path))
                require(type(obj) is dict and all(type(obj.get(k)) is str for k in ("alias","case","detail"))
                        and type(obj.get("score")) is int and 0 <= obj["score"] <= 100,"Invalid result")
                listing.addItem(f"{obj['alias'][:60]}   /   {obj['case'][:60]}   /   {obj['score']}/100")
                records.append(obj)
            except ERRORS:
                continue
        mean = sum(obj["score"] for obj in records)/max(len(records),1)
        layout.addWidget(label(f"{len(records)} self-reported results   /   Mean {mean:.1f}   /   {len(paths)-len(records)} skipped",16,bold=True))
        layout.addWidget(listing)
        detail = QPlainTextEdit()
        detail.setReadOnly(True)
        layout.addWidget(detail,2)
        listing.currentRowChanged.connect(lambda i: detail.setPlainText(records[i]["detail"]))
        if records:
            listing.setCurrentRow(0)
        layout.addWidget(button("Done",dlg.accept))
        dlg.exec()

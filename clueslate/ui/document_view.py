"""Plain-text, read-only source view. Never executes rich text or external links."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QLabel, QVBoxLayout, QPlainTextEdit, QPushButton
from clueslate.ai.documents import source,safe

class DocumentView(QDialog):
    def __init__(self,ctx,file_id,number,parent=None):
        super().__init__(parent)
        self.setWindowTitle("ClueSlate  /  Source check")
        self.resize(840,480)
        layout=QVBoxLayout(self)
        heading=QLabel()
        heading.setWordWrap(True)
        heading.setTextFormat(Qt.PlainText)
        heading.setObjectName("SectionTitle")
        layout.addWidget(heading)
        self.body=QPlainTextEdit()
        self.body.setReadOnly(True)
        layout.addWidget(self.body)
        try:
            row,lines=source(ctx.db,ctx.case_id,file_id)
            if not 1<=number<=len(lines):
                raise ValueError()
            start=max(1,number-10)
            stop=min(len(lines),number+10)
            heading.setText(f"E{row['evidence_id']}   /   {safe(row['rel_path'])}     •     Line {number}")
            self.body.setPlainText("\n".join(
                f"{i:>5}   {safe(lines[i-1],2000)}" for i in range(start,stop+1)))
            cursor=self.body.textCursor()
            cursor.setPosition(self.body.document().findBlockByNumber(number-start).position())
            cursor.select(cursor.SelectionType.BlockUnderCursor)
            self.body.setTextCursor(cursor)
            self.body.centerCursor()
            layout.addWidget(QLabel(f"SHA-256 matches import   /   Lines {start}–{stop} of {len(lines)}   /   Normalized preview, up to 2,000 characters per line"))
        except (ValueError,OSError,RuntimeError):
            heading.setText("Source unavailable")
            self.body.setPlainText("Could not verify this line in the active case. Check the stored copy and recorded hash.")
        close=QPushButton("Close")
        close.clicked.connect(self.accept)
        layout.addWidget(close,0,Qt.AlignRight)
        ctx.case_changed.connect(self.reject)

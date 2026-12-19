"""Practice attempts live in the active database, separate from real case data."""
from dataclasses import dataclass, field
import json
from clueslate.core.database import utcnow


@dataclass
class Attempt:
    answers: list
    hints: list
    current: int = 0
    submitted: bool = False
    best: int = -1
    tries: int = 0
    notes: str = ""
    confidence: list = field(default_factory=lambda: [""]*4)
    bookmarks: list = field(default_factory=list)
    hypotheses: dict = field(default_factory=dict)
    defenses: dict = field(default_factory=dict)
    guided: bool = True
    testimony_drafts: dict = field(default_factory=dict)

    @classmethod
    def new(cls, lab):
        return cls([[-1, ""] for _ in lab.questions], [0] * len(lab.questions))

    def points(self, lab):
        return [(15 if choice == q.correct else 0) + (10 if source in tuple(q.cite) else 0)
                for q, (choice, source) in zip(lab.questions, self.answers)]

    def finish(self, lab):
        if self.submitted or len(self.answers) != len(lab.questions):
            raise ValueError("No active attempt")
        for i, (choice, source) in enumerate(self.answers):
            if choice not in range(len(lab.questions[i].choices)) or source not in list("ABCDEF"[:len(lab.files)]):
                self.current = i
                raise ValueError(f"Question {i+1} needs a conclusion and a source.")
        self.submitted = True
        self.tries += 1
        self.best = max(self.best, sum(self.points(lab)))

    def retry(self, lab):
        result = Attempt.new(lab)
        result.best, result.tries, result.notes = self.best, self.tries, self.notes
        result.bookmarks = self.bookmarks.copy()
        result.hypotheses = self.hypotheses.copy()
        result.guided = False
        return result


def ensure(db):
    db.execute("""CREATE TABLE IF NOT EXISTS practice_v2(
        lab TEXT PRIMARY KEY, state TEXT NOT NULL, updated TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS practice_v1(
        lab TEXT PRIMARY KEY, state TEXT NOT NULL, updated TEXT NOT NULL)""")


def load(db, lab):
    ensure(db)
    row = db.query_one("SELECT state FROM practice_v2 WHERE lab=?", (lab.key,))
    if not row:
        row = db.query_one("SELECT state FROM practice_v1 WHERE lab=?", (lab.key,))
    return Attempt(**json.loads(row["state"])) if row else Attempt.new(lab)


def save(db, lab, attempt):
    ensure(db)
    db.execute("""INSERT INTO practice_v2(lab,state,updated) VALUES(?,?,?)
        ON CONFLICT(lab) DO UPDATE SET state=excluded.state,updated=excluded.updated""",
        (lab.key, json.dumps(vars(attempt)), utcnow()))

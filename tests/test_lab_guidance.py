"""Check what students are told, independently of the multiple-choice score."""
from datetime import datetime, time

import pytest

from clueslate.lab.cases import LABS
from clueslate.lab.tutor import classify, teach


def test_printer_debrief_distinguishes_clock_readings_from_elapsed_time():
    lab = next(case for case in LABS if case.key == "bib")
    files = {f.filename: f.data.decode() for f in lab.files}
    accepted = datetime.fromisoformat(files["intake.csv"].splitlines()[1].split(",")[2])
    # The printer gives a UTC time of day only. Assigning a date is an assumption.
    hold = time.fromisoformat(files["audit.log"].split()[0])
    same_day = datetime.combine(accepted.date(), hold)
    assert (same_day - accepted).total_seconds() == 32
    reason = lab.questions[-1].reason
    assert "no date" in reason
    assert "If both events occurred on the same UTC date" in reason
    assert "32 seconds" in reason


@pytest.mark.parametrize("question", [
    "How do I convert -05:00 to UTC?", "What does +01:00 mean?",
    "What is −05:00?", "What does Z mean?",
])
def test_tutor_explains_both_offset_signs_and_midnight(question):
    reply, used = teach(question, ("one", "two"), 0)
    assert used == 0
    assert "-05:00, add 5 hours" in reply and "18:00 becomes 23:00 UTC" in reply
    assert "+01:00, subtract 1 hour" in reply and "00:10 becomes 23:10 UTC the previous day" in reply
    assert "Z means" in reply


@pytest.mark.parametrize("question, expected", [
    ("What is a citation?", "verify your claim"),
    ("How do I choose a source?", "Select the record"),
    ("Explain scoring", "15 points"),
    ("Do hints cost points?", "Hints cost nothing"),
    ("What is uncertainty?", "leaves a question open"),
    ("What if a date is missing?", "leaves a question open"),
])
def test_student_questions_receive_lessons_without_spending_hints(question, expected):
    reply, used = teach(question, ("one", "two"), 1)
    assert expected in reply
    assert used == 1


def test_vague_question_does_not_trigger_the_utc_lesson():
    assert classify("What does that mean?") is None
    reply, used = teach("What does that mean?", ("one", "two"), 0)
    assert "Name the term" in reply and used == 0

"""Offline practice tools. Keep ambiguous times separate from dated events."""
from datetime import datetime, timezone
import re
from string import ascii_uppercase as LETTERS

CLOCK = re.compile(r"(?:(\d{4}-\d\d-\d\d)[T ])?(\d\d:\d\d(?::\d\d)?)(?: *(UTC|Z|[+-]\d\d:\d\d))?")


def events(lab):
    rows = []
    for ref, file in zip(LETTERS, lab.files):
        if file.filename.endswith(".bin"):
            continue
        for line in file.data.decode().splitlines():
            match = CLOCK.search(line)
            if not match:
                continue
            date, clock, zone = match.groups()
            stamp = None
            if date and zone:
                try:
                    local = datetime.fromisoformat(date+"T"+clock+("+00:00" if zone in ("UTC","Z") else zone))
                    stamp = local.astimezone(timezone.utc)
                except (ValueError, OverflowError):
                    pass
            rows.append((stamp, ref, line))
    return sorted(rows, key=lambda item: (item[0] is None, item[0]))


def report(lab, attempt):
    if not attempt.submitted:
        raise ValueError("Submit the case before reviewing performance.")
    results = attempt.points(lab)
    claims = sum(p >= 15 for p in results)
    cites = sum(p in (10, 25) for p in results)
    risky = [str(i+1) for i,p in enumerate(results) if p < 25 and attempt.confidence[i] == "High"]
    focus = ("Recheck which record directly supports each claim." if cites < claims else
             "Narrow your claims to what the records establish." if claims < len(results) else
             "Try defending your conclusions against a competing explanation.")
    lines = [lab.skill, f"Conclusions {claims}/4   |   Citations {cites}/4   |   Score {sum(results)}/100",
             "High confidence with lost points on " + ", ".join(risky) if risky else "No high-confidence misses recorded.",
             focus, ""]
    for i, (q, score) in enumerate(zip(lab.questions, results)):
        pick, ref = attempt.answers[i]
        lines.extend([f"{i+1}. {q.prompt}", f"{score}/25   |   Confidence {attempt.confidence[i] or 'unrated'}   |   Hints {attempt.hints[i]}",
                      f"Submitted [{ref}] {q.choices[pick]}", f"Supported [{q.cite}] {q.choices[q.correct]}",
                      q.reason, q.alternative.explanation])
        defense = attempt.defenses.get(str(i))
        if defense:
            choice, source, argument = defense
            lines.append(f"Courtroom [{source}] {q.choices[choice]} - {argument}")
        lines.append("")
    return "\n".join(lines)


def challenge(q, answer):
    choice, source = answer
    rival = q.alternative.choice if choice == q.correct else q.correct
    ref = q.alternative.cite if choice == q.correct else q.cite
    return (f"You testified to '{q.choices[choice]}' using exhibit {source}. "
            f"Counsel points to exhibit {ref} and argues '{q.choices[rival]}'. "
            "Which claim can you defend? Identify the decisive record and explain the limits of the other interpretation.")


def ruling(q, answer, defense):
    choice, ref, _ = defense
    changed = "Revised" if [choice, ref] != list(answer) else "Maintained"
    claim = "supported claim" if choice == q.correct else "claim needs revision"
    cite = "direct citation" if ref == q.cite else f"review exhibit {q.cite}"
    return f"{changed}  /  {claim}  /  {cite}\n{q.reason}\n{q.alternative.explanation}"

# Unverified witness statements provide leads, never primary citations.
LEADS = {
    "poster": ("The designer was the last person I saw near the console.", "Proximity cannot establish who used a shared account."),
    "relay": ("The booth clock said 00:04, so the file must have opened after playback.", "The note lacks a date and time zone."),
    "bib": ("I saw a clean preview. The vendor must have received it.", "A preview does not identify the received bytes. Compare the intake digest."),
    "noise": ("Three failed logins right before success means someone ran the file.", "Sign-ins establish neither execution nor an individual operator."),
    "encore": ("Both systems recorded job 307, so the two files must match.", "The job identifier stayed the same while the digests differed."),
}

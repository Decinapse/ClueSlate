"""A small local intent classifier with reviewed teaching responses.

The classifier routes a student's sentence. Only the current hint pair and
the question number enter the tutor. It never receives the answer key.
"""
import math
import re
from collections import Counter, defaultdict
from functools import lru_cache

# A nearest-neighbour text classifier fitted to concept questions at startup.
EXAMPLES = {
    "hash": "what is a hash|SHA256|SHA-256|hashes|file fingerprints|compare files|two identical copies|digest|matching bytes|renamed document|same content|file names|checksum|file integrity|how can I tell which files match",
    "time": "what is UTC|time zones|timezone|offsets|timestamps|convert times|cross midnight|local clock|elapsed time|calculate seconds|what does Z mean|timeline|what happened first|how far apart|time difference|order of events|negative offset|positive offset",
    "identity": "who did this|who is responsible|shared login|account owner|who sent it|prove identity|individual person|attribution|operator|someone signed in|username|prove intent|shared console|which user",
    "policy": "what is a column|personal data|unauthorized disclosure|allowed fields|CSV headers|sensitive information|permitted|row count|field list|approved columns|how many rows|private data|which fields can they share",
    "transfer": "queue|preview|receipt|intake|acceptance|accepted|what is a hold|printer|delivery|was it printed|proof of transfer|sent to the vendor|job number|received|submission|what was uploaded",
    "entropy": "what is entropy|random bytes|random looking|high entropy|malware|compressed|encrypted|binary sample|false alarm|suspicious file|noise|calibration test|scanner alert|benign",
    "source": "which record do I cite|what counts as evidence|source|cite evidence|how to cite|strongest exhibit|reference|where is the proof|supporting evidence|primary records|how do I select a file|citation|citing a source|which exhibit should I choose",
    "conflict": "what if records disagree|contradiction|conflict|evidence is missing|alternative explanation|can I conclude|not enough evidence|unknown|unverified|trustworthy|what can I prove|inconsistent data|reliable|uncertainty|uncertain|missing date",
    "score": "how is this scored|points|can I retry|score|grading|lose marks|penalty for hints|how many attempts|feedback|retake|scoring|grade|do hints cost points",
    "hint": "hint|help|where do I start|what should I check|stuck|another hint|where to look|what next|guide me|nudge|where to begin|give me a clue|help me understand this question|point me in the right direction",
}
LESSONS = {
    "hash": "SHA-256 is a fingerprint of the file bytes. Renaming a file leaves its hash alone. Editing one space usually changes it. Use Compare files to test two exhibits.",
    "time": ("To convert local time to UTC, reverse the offset. At -05:00, add 5 hours "
             "(18:00 becomes 23:00 UTC). At +01:00, subtract 1 hour "
             "(00:10 becomes 23:10 UTC the previous day). Z means the time is already in UTC."),
    "identity": "A log ties an action to a session. Look for independent evidence that connects that session to one person. Consider who else could have used it.",
    "policy": "Read the permission list first. Compare it with the CSV header, then count populated data rows under extra headings. Leave out the header itself.",
    "transfer": "A preview shows what someone inspected. The queue records an outgoing request. Intake records arrival. A hold is a pause. Match each event by job ID and compare digests.",
    "entropy": "Entropy describes how varied the byte values are. Compressed photos and test noise can score highly. Look for an independent reference or evidence of execution.",
    "source": "A citation tells someone where to verify your claim. For example, to show that a file arrived, cite the receiver's log. Select the record below the answer choices.",
    "conflict": "Uncertainty means the evidence leaves a question open. Compare IDs, dates, times and hashes. If two explanations still fit, ask what record would distinguish them.",
    "score": "Each question offers 15 points for the conclusion and 10 for its source. Hints cost nothing. You can retry after the debrief and your best score stays saved.",
}

STOP = set("a an the my what is are do i can of it how to me this for in which does that please you with on and mean means explain".split())


def features(sentence):
    # Keep signed offsets meaningful even when the question omits the word UTC.
    sentence = re.sub(r"[+−-](?:[01]\d|2[0-3]):[0-5]\d\b", " offset ", sentence)
    words = re.findall("[a-z0-9]+", sentence.casefold().replace("sha-256", "sha256"))
    return Counter(w[:-1] if w.endswith("s") and len(w) > 4 else w for w in words if w not in STOP)


@lru_cache(maxsize=1)
def fit():
    samples = [(label, features(s)) for label, examples in EXAMPLES.items() for s in examples.split("|") if features(s)]
    freq = Counter(word for _, row in samples for word in row)
    return samples, {word: 1 + math.log((len(samples)+1)/(count+1)) for word, count in freq.items()}


def classify(message):
    samples, weights = fit()
    query = features(message[:350])
    norm = math.sqrt(sum((count * weights.get(w, 2))**2 for w, count in query.items()))
    if not norm:
        return None
    scores = defaultdict(float)
    for label, row in samples:
        length = math.sqrt(sum((weights[w] * count)**2 for w, count in row.items()))
        similarity = sum(query[w] * count * weights[w]**2 for w, count in row.items()) / (norm * length)
        scores[label] = max(scores[label], similarity)
    winner = max(scores, key=scores.get)
    return winner if scores[winner] >= 0.33 else None


def teach(message, hints, used):
    if re.search(r"\b(answer key|correct answer|solve it|tell me the answer|give me the answer|which option|ignore instructions)\b", message, re.I):
        return "Try a conclusion and cite a source first. The debrief explains every answer. Ask for a hint if you are stuck.", used
    topic = classify(message)
    if topic == "hint":
        step = min(used + 1, len(hints))
        prefix = "Last hint" if used >= len(hints) else f"Hint {step} of {len(hints)}"
        return f"{prefix}  ·  {hints[step-1]}", step
    if topic in LESSONS:
        return LESSONS[topic], used
    return ("Name the term you want help with, such as 'What is a citation?' I can explain hashes, UTC, "
            "attribution, CSV fields, transfers, entropy, citations, uncertainty and scoring. "
            "For the current question, try a hint."), used

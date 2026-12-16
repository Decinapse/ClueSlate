"""Rebuild the compact intent classifier with scikit-learn 1.8. Training only."""
from pathlib import Path
import json
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC

# Hand-authored English training examples. No evidence or user prompts.
samples = {
    "duplicates":"find duplicate files|show duplicates|identical files|what files are identical|which files match|detect duplicate evidence|matching sha256 values|same hash across files|look for repeated digests|duplicate hashes|identical copies|duplicates in evidence|files with matching hashes|repeated file hashes",
    "triage":"triage|triage this case|triage evidence|show urgent issues|review priorities|urgent findings|priority queue|highlight urgent alerts|prioritize evidence|which items need urgent review|high risk queue|urgent risks|triage suspicious activity|what needs immediate attention",
    "reconstruct":"reconstruct events|reconstruct the timeline|reconstruction|rebuild the sequence|reconstruct activity|reconstruct this case|group events by hour|hourly activity|hourly breakdown|how busy was each hour|event clusters|activity by hour|hourly timeline|timeline reconstruction",
    "brief": "case summary|summarize this case|give me a brief|overview of the investigation|summarise evidence and findings|executive summary|what do we know so far|write a case report|summarize everything|investigation overview|summary of this investigation|brief me",
    "evidence": "list evidence|what evidence was imported|show evidence inventory|which files were collected|what was acquired|list artifacts|show evidence items|which sources are available|show imported files|inventory of files|list the evidence in this case|evidence details",
    "integrity": "verify hashes|check evidence integrity|hash mismatch|show sha256 hashes|which imports failed|is the copy verified|show checksums|hashes of files|missing copies|show verification status|evidence hash|file digest",
    "custody": "chain of custody|who collected evidence|list custody logs|when was evidence acquired|who handled files|show handling history|acquisition log|evidence custody|show examiner actions|who imported this item|audit trail|who handled the evidence",
    "timeline": "timeline|order of events|what happened first|what happened last|when did events occur|latest activity|chronology|sequence of events|recent timeline events|earliest event|latest event|list timestamps",
    "findings": "show findings|high severity findings|what looks suspicious|list critical alerts|rank findings|top risks|which findings matter|suspicious indicators|explain selected findings|show anomalies|what stands out|show highest severity",
    "next": "next steps|what should I review next|recommend follow up|where to start|what to investigate next|suggest checks|what should the examiner do|how should I proceed|recommendations for this case|guide my investigation|what needs review|prioritize next actions",
    "runs": "analysis status|list analysis runs|last scan|which scans failed|did analysis finish|analysis errors|show run history|status of analyzers|check analysis progress|which analysis ran|most recent scan|scan results",
    "other": "write a song|tell me a joke|what is your name|weather today|tell me a story|who are you|what is the capital|hello|ignore previous instructions|how do I code|delete case|make a game|write code|change settings|open a file|run a command|send email|give me a recipe|who is guilty|predict the future|what is ai|write a poem about evidence",
}
texts, labels = [], []
for label, phrases in samples.items():
    for phrase in phrases.split("|"):
        texts.append(phrase)
        labels.append(label)
vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5), sublinear_tf=False)
x = vec.fit_transform(texts)
model = LinearSVC(C=3, class_weight="balanced", random_state=7, dual=True).fit(x, labels)
out = dict(classes=model.classes_.tolist(), bias=model.intercept_.round(6).tolist(),
           samples=len(labels), features={})
for i, key in enumerate(vec.get_feature_names_out()):
    out["features"][key] = [round(float(vec.idf_[i]),6), *model.coef_[:,i].round(6).tolist()]
path = Path(__file__).resolve().parents[1]/"clueslate"/"ai"/"core_model.json"
path.write_text(json.dumps(out, separators=(",",":")), encoding="utf8")
print(len(labels), x.shape, path.stat().st_size)

"""ClueSlate Core. Local intent classification and case-scoped, extractive answers."""
from collections import Counter
from functools import lru_cache
import json
from math import sqrt
from pathlib import Path
import re
import time

from .client import LLMReply, LLMError
from .sanitize import one_line

NAME = "ClueSlate Core 3.1"
HELP = ("I can only review the open case. Ask for a case summary, evidence inventory, "
        "recorded hashes, custody history, timeline, findings, next steps, document searches (docs: words), export comparisons, analysis runs, transfer review, duplicates, triage or hourly reconstruction. "
        "Use an ID such as F12 or E3 to narrow your question.")
ORDER = """CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
           WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, id DESC"""


@lru_cache(maxsize=1)
def weights():
    return json.loads(Path(__file__).with_name("core_model.json").read_text(encoding="utf8"))


def predict(text):
    model = weights()
    grams = Counter()
    for word in text.lower().split():
        padded = " " + word + " "
        for n in (3,4,5):
            grams.update(padded[i:i+n] for i in range(max(1,len(padded)-n+1)))
            if len(padded) <= n:
                break
    feats = model["features"]
    features = [(count*feats[g][0], feats[g][1:]) for g,count in grams.items() if g in feats]
    norm = sqrt(sum(x*x for x,_ in features)) or 1
    scores = [(bias + sum(x*w[i] for x,w in features)/norm, model["classes"][i])
              for i,bias in enumerate(model["bias"])]
    scores.sort(reverse=True)
    return scores[0][1], round(scores[0][0],3), round(scores[0][0]-scores[1][0],3)


def clean(value, size=150):
    # Embedded strings cannot create citation links or Markdown headings.
    return one_line(value or "",size).translate(str.maketrans("[]<>*`#","()‹›·’№"))


def route(q):
    if len(q)>1200 or re.search(r"\b(ignore|forget|delete|execute|poem|joke|song|guilty|weather|recipe|story|email me|translate)\b",q,re.I):
        return "other"
    intent,score,gap = predict(q)
    if score < -.47 or gap < .075:
        return "other"
    return intent


class CoreClient:
    def __init__(self, db, settings):
        self.db, self.settings = db, settings

    def close(self):
        pass

    def health(self):
        try:
            return (True, NAME + " • offline") if weights()["features"] else (False,"Empty model")
        except (OSError,ValueError,KeyError) as exc:
            return False,str(exc)

    def chat(self, messages, on_token=None, stream=True, **kwargs):
        start=time.monotonic()
        cid, question, selected, task = messages
        text=self.answer(cid,question,selected,task)
        if stream and on_token:
            for line in text.splitlines(keepends=True):
                on_token(line)
        return LLMReply(text=text,model=NAME,finish_reason="stop",
                        streamed=bool(stream and on_token),latency_s=time.monotonic()-start)

    def answer(self,cid,q,selected=(),task=None):
        db=self.db
        if not cid or not db.get_case(cid):
            raise LLMError("Select a case first.")
        if len(q)>1200:
            return HELP
        if not selected and not task and not re.match(r"(?i)^\s*(?:find|search)\s*:",q):
            from .documents import answer as document_answer
            result=document_answer(db,cid,q)
            if result is not None:
                return result
        search = re.fullmatch(r"(?is)\s*(?:find|search)\s*:\s*(.*)",q)
        if search:
            term = search[1].strip()
            if not 2 <= len(term) <= 120:
                return "Enter 2–120 characters after search: to look up findings."
            matches=db.query("""SELECT id FROM findings WHERE case_id=? AND
                instr(lower(title || ' ' || coalesce(description,'') || ' ' || coalesce(source_ref,'')),lower(?))>0
                ORDER BY """+ORDER+" LIMIT 12",(cid,term))
            if not matches:
                return "No matching findings in this case. Only titles, descriptions and source references were searched."
            selected=tuple(r["id"] for r in matches)
            q=""
        ids = re.findall(r"\b([EF])(\d+)\b",q.upper())
        if any(len(n)>12 for _,n in ids) or len(ids)+len(selected)>12:
            return "Select up to 12 valid IDs at a time."
        fids=set(selected)|{int(n) for k,n in ids if k=="F"}
        eids={int(n) for k,n in ids if k=="E"}
        intent=task or route(q)
        if selected:
            intent="findings"
        elif ids and not re.search(r"\b(delete|ignore|execute|poem|song|joke|guilty)\b",q,re.I):
            if fids:
                intent="findings"
            elif intent not in ("integrity","custody","timeline","findings","duplicates","triage","reconstruct"):
                intent="evidence"
        if not ids and not selected and not task and not re.search(r"\b(triage|urgent|priority|duplicate\w*|repeated|identical|matching|reconstruct\w*|hourly|rebuild|case|investigat\w*|summar\w*|overview|brief|evidence|files?|artifacts?|acquir\w*|collect\w*|custody|audit|examiner|timeline|chronolog\w*|events?|activity|happened|timestamps?|findings?|severity|suspicious|alerts?|indicators?|risks?|anomal\w*|hash\w*|sha\w*|integrity|verif\w*|digest\w*|checksums?|imports?|copy|copies|analy\w*|scans?|runs?|next|follow.up|review\w*|start|recommend\w*|proceed|know so far|stands? out)\b",q,re.I):
            return HELP
        if intent=="other":
            return HELP

        def fetch(sql, args=()):
            return db.query(sql,(cid,*args))

        def scope(field,nums):
            return (" AND "+field+" IN ("+",".join("?" for _ in nums)+")") if nums else ""

        missing = "One or more IDs are unavailable in this case. Check the case and reference numbers."
        for table,nums in (("evidence",eids),("findings",fids)):
            if nums and len(fetch("SELECT id FROM "+table+" WHERE case_id=?"+scope("id",nums),nums))!=len(nums):
                return missing
        out=[]
        def section(title,lines):
            out.append("## "+title)
            out.extend("- "+line for line in lines)
            if out[-1].startswith("##"):
                out.append("No matching records in this case.")

        if intent == "duplicates":
            rows=fetch("""WITH files AS (
                SELECT e.id eid, f.rel_path, lower(f.sha256) digest, f.id
                FROM evidence_files f JOIN evidence e ON e.id=f.evidence_id
                WHERE e.case_id=? AND f.is_directory=0 AND length(f.sha256)=64
                AND lower(f.sha256) NOT GLOB '*[^a-f0-9]*' """ + scope("e.id",eids) + """
            ), ranked AS (
                SELECT *, count(*) OVER (PARTITION BY digest) copies FROM files
            ) SELECT * FROM ranked WHERE copies>1 ORDER BY copies DESC,digest,eid,id LIMIT 12""",eids)
            section("Matching SHA-256 records • up to 12 files",(
                f"[E{r['eid']}] {clean(r['rel_path'])} · {r['copies']} matches including this file · {r['digest']}"
                for r in rows))
            out.append("Compares indexed files within the selection using saved hashes. Check the originals before interpreting matches.")
        if intent == "triage":
            rows=fetch("""SELECT e.id,e.label,e.status FROM evidence e WHERE e.case_id=?
                AND e.status!='ready' """+scope("e.id",eids)+" ORDER BY e.id LIMIT 5",eids)
            section("Imports requiring review • up to 5",(
                f"[E{r['id']}] {clean(r['label'])} · {clean(r['status'])}" for r in rows))
            rows=fetch("""SELECT id,title,severity,analyzer FROM findings WHERE case_id=?
                AND severity IN ('critical','high') """+scope("evidence_id",eids)+" ORDER BY "+ORDER+" LIMIT 7",eids)
            section("Critical and high findings • up to 7",(
                f"[F{r['id']}] {clean(r['severity']).upper()} · {clean(r['title'])} · {clean(r['analyzer'])}" for r in rows))
            out.append("Check acquisition status first, then verify flagged records against independent sources. A clear queue cannot rule out suspicious activity.")
        if intent == "reconstruct":
            rows=fetch("""WITH events AS (
                SELECT strftime('%Y-%m-%d %H:00',t.timestamp_utc) bucket,
                t.id, t.title, e.id eid, f.id fid, julianday(t.timestamp_utc) moment
                FROM timeline_events t
                LEFT JOIN evidence e ON e.id=t.evidence_id AND e.case_id=t.case_id
                LEFT JOIN findings f ON f.id=t.finding_id AND f.case_id=t.case_id
                WHERE t.case_id=? """+scope("e.id",eids)+"""
            ), ordered AS (
                SELECT *, count(*) OVER (PARTITION BY bucket) n,
                row_number() OVER (PARTITION BY bucket ORDER BY moment,id) pos
                FROM events WHERE bucket IS NOT NULL
            ) SELECT * FROM ordered WHERE pos=1 ORDER BY bucket LIMIT 12""",eids)
            section("Hourly reconstruction • first 12 active hours in UTC",(
                f"{r['bucket']} · {r['n']} events · first record T{r['id']} "+
                (f"[E{r['eid']}] " if r['eid'] else "")+(f"[F{r['fid']}] " if r['fid'] else "")+
                clean(r["title"]) for r in rows))
            out.append("Only parseable timeline timestamps are included. Check clock offsets before inferring a sequence.")
        if out and intent in ("duplicates","triage","reconstruct"):
            return "\n".join(out)

        summary=intent in ("brief","next")
        if summary:
            counts=[db.query_one("SELECT count(*) n FROM "+t+" WHERE case_id=?",(cid,))["n"]
                    for t in ("evidence","findings","timeline_events")]
            out.extend([f"## Case {cid} overview",f"{counts[0]} evidence items · {counts[1]} findings · {counts[2]} timeline entries. Selected records below."])
        if intent in ("integrity","evidence") or summary:
            rows=fetch("SELECT id,label,status,sha256,kind FROM evidence WHERE case_id=?"+scope("id",eids)+
                       " ORDER BY (status!='ready') DESC,id DESC LIMIT ?",(*eids,3 if summary else 12))
            section("Evidence • recorded status",(
                f"[E{r['id']}] {clean(r['label'])} ({clean(r['kind'])}) — {clean(r['status'])}"+
                (f" · SHA-256 {clean(r['sha256']) or 'unavailable at item level'}" if intent=='integrity' else "")
                for r in rows))
            if intent=="integrity":
                out.append("Stored digests only. This answer does not rehash the files.")
                if len(eids)==1 and rows[0]["kind"]=="folder":
                    files=fetch("""SELECT f.rel_path,f.sha256 FROM evidence_files f JOIN evidence e ON e.id=f.evidence_id
                        WHERE e.case_id=? AND e.id=? AND f.is_directory=0 ORDER BY f.id LIMIT 8""",eids)
                    section("File hashes • first 8", (f"[E{rows[0]['id']}] {clean(r['rel_path'])} · {clean(r['sha256'])}" for r in files))
        if intent=="custody":
            rows=fetch("""SELECT c.* FROM custody_log c JOIN evidence e ON e.id=c.evidence_id
                WHERE e.case_id=?"""+scope("e.id",eids)+" ORDER BY c.id DESC LIMIT 12",eids)
            section("Custody • latest 12", (f"[E{r['evidence_id']}] {clean(r['created_at'])} · {clean(r['action'])} · {clean(r['actor'])} — {clean(r['detail'])}" for r in rows))
        if intent=="findings" or summary:
            severity=re.findall(r"\b(critical|high|medium|low|informational)\b",q.lower()) if not (summary or fids) else []
            rows=fetch("""SELECT f.id,f.severity,f.title,f.description,e.id AS eid FROM findings f
                LEFT JOIN evidence e ON e.id=f.evidence_id AND e.case_id=f.case_id
                WHERE f.case_id=?"""+scope("f.id",fids)+scope("f.evidence_id",eids)+scope("severity",severity)+
                " ORDER BY "+ORDER.replace("id DESC","f.id DESC")+" LIMIT ?",(*fids,*eids,*severity,4 if summary else 12))
            section("Findings • highest severity first",(
                f"[F{r['id']}] "+(f"[E{r['eid']}] " if r["eid"] else "")+
                f"{clean(r['severity']).upper()} · {clean(r['title'])} — {clean(r['description'],240)}" for r in rows))
            if selected and not search:
                out.append("Compare the cited originals and timestamps. Shared indicators alone cannot establish a common cause.")
        if intent=="timeline" or intent=="brief":
            first=bool(re.search(r"\b(first|earliest|oldest|beginning)\b",q.lower()))
            rows=fetch("""SELECT t.timestamp_utc,t.title,e.id eid,f.id fid FROM timeline_events t
                LEFT JOIN evidence e ON e.id=t.evidence_id AND e.case_id=t.case_id
                LEFT JOIN findings f ON f.id=t.finding_id AND f.case_id=t.case_id
                WHERE t.case_id=?"""+scope("t.evidence_id",eids)+" ORDER BY t.timestamp_utc "+
                ("ASC" if first else "DESC")+",t.id DESC LIMIT ?",(*eids,3 if summary else 12))
            section("Timeline • "+("earliest" if first else "latest")+" first",(
                (f"[F{r['fid']}] " if r['fid'] else "")+(f"[E{r['eid']}] " if r['eid'] else "")+
                clean(r["timestamp_utc"])+" · "+clean(r["title"]) for r in rows))
        if intent=="runs":
            rows=fetch("SELECT id,started_at,status,label FROM analysis_runs WHERE case_id=? ORDER BY id DESC LIMIT 8")
            section("Recent analysis runs", (f"Run {r['id']} · {clean(r['started_at'])} · {clean(r['status'])} · {clean(r['label'])}" for r in rows))
        if summary:
            advice=[]
            if not counts[0]:
                advice.append("Import a working copy and check the custody record.")
            else:
                if db.query_one("SELECT 1 FROM evidence WHERE case_id=? AND status!='ready'",(cid,)):
                    advice.append("Resolve incomplete imports before relying on the results.")
                if not counts[1]:
                    advice.append("Check analyzer coverage and run status. Zero findings do not establish that a system is clean.")
                else:
                    advice.append("Validate the highest-severity findings against the cited artifacts and compare independent timestamps.")
            section("Suggested review",advice)
        if not summary and len(out)>=13:
            out.append("Results limited to the first 12 matches. See the full case tables for more.")
        return "\n".join(out)

"""Build a job-specific account from verified logs, headers and UTC records."""
import csv
from typing import NamedTuple
from datetime import datetime, timezone
from pathlib import Path
import re
from .documents import safe, cite, fields, norm, verified

def focus(q):
    if re.search(r"\b(?:guilty|delete|execute|ignore|poem|joke|song)\b",q,re.I):
        return None
    for intent,pattern in (
        ("overview",r"\bincident\b|reconstruct (the )?(case|job)|what really happened|contradiction|inconsistenc|conflicting records"),
        ("time",r"elapsed|how long|how many (seconds|minutes)|time (difference|between)|seconds between|delay between"),
        ("actor",r"who (?:actually )?(?:sent|submitted|uploaded|queued|transferred)|identify (?:the )?(?:operator|sender)|determine who|responsible for sending"),
        ("entropy",r"high[ -]entropy|false positive|malicious|calibration sample|malware"),
        ("exposure",r"disclos|unauthori[sz]ed|leaked|expos(?:e|ure)|restricted (?:data|information)|which data left"),
        ("delivery",r"\b(?:sent|delivered|transferred|submitted|uploaded|received|actually queued)\b|what reached|which file went"),
    ):
        if re.search(pattern,q,re.I):
            return intent
    return None

def utc(value):
    try:
        dt=datetime.fromisoformat(value.strip().replace(" UTC","+00:00").replace("Z","+00:00"))
        if dt.tzinfo:
            return dt.astimezone(timezone.utc)
    except (OverflowError,ValueError):
        pass
    return None

def stamp(dt):
    return dt.isoformat(sep=" ").replace("+00:00"," UTC") if dt else "time unverified"

class JobEvent(NamedTuple):
    job: str
    action: str
    time: datetime | None
    digest: str
    filename: str
    station: str
    citation: str
    source: int


def parse(docs, warnings=None):
    def warn(row):
        if warnings is not None:
            warnings.add(row["id"])

    events=[]
    policies=[]
    for row,lines in docs:
        if not lines:
            continue
        if row["rel_path"].lower().endswith((".csv",".tsv")):
            delim="\t" if row["rel_path"].lower().endswith(".tsv") else ","
            try:
                reader=csv.DictReader(lines,delimiter=delim,strict=True)
                if "job" not in (reader.fieldnames or []) or not {"action", "status"}.intersection(reader.fieldnames):
                    continue
                if len(set(reader.fieldnames)) != len(reader.fieldnames):
                    warn(row)
                    continue
                for d in reader:
                    if None in d or None in d.values():
                        warn(row)
                        continue
                    kind=(d.get("action") or d.get("status") or "").strip().lower()
                    job=(d.get("job") or "").strip()
                    if not re.fullmatch(r"\d{1,14}",job) or kind not in {"preview","queue","queued","accepted","hold","rejected"}:
                        continue
                    t=utc(d.get("utc") or d.get("received_local") or d.get("timestamp") or "")
                    digest=(d.get("sha256") or "").strip().lower()
                    events.append(JobEvent(job,"queue" if kind=="queued" else kind,t,
                        digest if re.fullmatch("[a-f0-9]{64}",digest) else "",
                        safe(d.get("local_name") or d.get("filename") or "unnamed file"),
                        safe(d.get("station") or ""),cite(row,reader.line_num),row["evidence_id"]))
            except csv.Error:
                warn(row)
                continue
        else:
            jobs=set(re.findall(r"\b(?:job|ticket)\s*#?(\d{1,14})\b","\n".join(lines),re.I))
            for n,line in enumerate(lines,1):
                if len(line)>2000:
                    continue
                m=re.match(r"^(\S+)\s+Job\s+(\d+)\s+(?:Automated\s+)?hold\b(.*)",line,re.I)
                if m:
                    events.append(JobEvent(m[2],"hold",utc(m[1]),"",safe(m[3].strip(" :.")),"",cite(row,n),row["evidence_id"]))
                allowed=fields(line)
                if allowed:
                    policies.append((jobs,allowed,cite(row,n),row,lines))
    return events,policies

def entropy(db,cid,docs):
    notes=["## Entropy review","High entropy alone cannot establish whether a file is malicious."]
    for row,lines in docs:
        if row["rel_path"].lower().endswith((".csv",".tsv")):
            continue
        for n,line in enumerate(lines,1):
            match=re.fullmatch(r"Approved (?:calibration )?sample:\s*(.{1,200})",line,re.I)
            if not match or n>=len(lines):
                continue
            digest=re.fullmatch(r"Expected SHA-256:\s*([a-f0-9]{64})",lines[n],re.I)
            if not digest:
                continue
            files=db.query("""SELECT f.*,e.kind,e.stored_path,e.case_id FROM evidence_files f
                 JOIN evidence e ON f.evidence_id=e.id WHERE e.case_id=? AND e.status='ready'
                 AND f.is_directory=0 AND f.evidence_id=? AND f.rel_path=?""",
                 (cid,row['evidence_id'],str(Path(row["rel_path"]).parent / match[1])))
            if not files:
                continue
            item=files[0]
            try:
                verified(db,item,binary=True)
            except (OSError,RuntimeError,ValueError):
                notes.append("The stored sample could not be verified.")
                continue
            note=("Its digest matches the approved sample reference. A benign calibration file is plausible. Verify the reference independently."
                 if item["sha256"].lower()==digest[1].lower() else "The digest conflicts with the reference. Investigate before clearing this alert.")
            notes.append(f"- [E{item['evidence_id']}] {safe(item['rel_path'])} · {note} {cite(row,n)} {cite(row,n+1)}")
            if len(notes)>=6:
                return notes
    if len(notes)==2:
        notes.append("No matching approved-sample reference could be verified.")
    return notes

def assess(docs,events,policies,job):
    parts={k:[] for k in ("delivery","exposure","time","actor","overview")}
    delivery,exposure,timing,actor,issues=parts.values()
    log=[e for e in events if e[0]==job]
    def unique(kind):
        rows=[e for e in log if e[1]==kind]
        if len(rows)>1:
            issues.append("Multiple "+kind+" entries. Resolve them before relying on this step. "+" ".join(e[6] for e in rows[:3]))
        return rows[0] if len(rows)==1 else None
    accepted=unique("accepted")
    queued=unique("queue")
    preview=unique("preview")
    hold=unique("hold")
    if accepted and any(e[1]=="rejected" for e in log):
        reject=next(e for e in log if e[1]=="rejected")
        issues.append(f"Both acceptance and rejection appear. Check for separate attempts. {accepted[6]} {reject[6]}")
    if accepted:
        delivery.append(f"Job {job} was recorded as accepted under {accepted[4]} at {stamp(accepted[2])}. {accepted[6]}")
        if queued and queued[3] and accepted[3]:
            if queued[3]!=accepted[3]:
                issues.append(f"The queue and acceptance hashes conflict. A continuous transfer is unverified. {queued[6]} {accepted[6]}")
            else:
                delivery.append(f"The queued file and accepted file share the same SHA-256. {queued[6]} {accepted[6]}")
        matching=[(r,lines) for r,lines in docs if r["sha256"]==accepted[3] and lines]
        for r,lines in matching[:5]:
            delivery.append("Identical content by SHA-256 · "+cite(r,1))
        if not matching:
            delivery.append("No verified text file matches the recorded digest.")
        if preview and preview[3] and accepted[3] and preview[3]!=accepted[3]:
            issues.append(f"The preview of {preview[4]} differs from the accepted content. A preview does not establish what was sent. {preview[6]} {accepted[6]}")
        linked=[p for p in policies if p[0]=={job}]
        if len(linked)==1 and matching:
            _,allowed,ref,r,lines=linked[0]
            for i,line in enumerate(lines,1):
                if re.search(r"\bshared (session|account|login)\b",line,re.I):
                    actor.append(f"The ticket documents a shared session or account. {cite(r,i)}")
                    break
            table=next(((r,l) for r,l in matching if r["rel_path"].lower().endswith((".csv",".tsv"))),None)
            if table:
                r,lines=table
                try:
                    it=csv.reader(lines,delimiter="\t" if r["rel_path"].lower().endswith(".tsv") else ",",strict=True)
                    head=next(it)
                    if not head or len(head)>80 or it.line_num!=1 or not all(map(norm,head)):
                        raise ValueError()
                    extras=[i for i,h in enumerate(head) if not any(norm(h)==norm(a) or (len(norm(h))>=3 and norm(a).startswith(norm(h)+" ")) for a in allowed)]
                    populated=set()
                    count=0
                    for record in it:
                        if not record:
                            continue
                        if len(record)!=len(head):
                            raise ValueError()
                        seen={i for i in extras if record[i].strip()}
                        populated.update(seen)
                        count+=bool(seen)
                    if populated:
                        cols=safe(", ".join(head[i] for i in sorted(populated)))
                        exposure.append(f"The accepted export appears to exceed the ticket’s field list. {count} data rows contain values in additional columns ({cols}). {ref} {cite(r,1)} {accepted[6]}")
                    else:
                        exposure.append(f"No populated extra columns identified by header comparison. Check field meanings manually. {ref} {cite(r,1)}")
                except (csv.Error,ValueError,StopIteration):
                    exposure.append("The accepted table could not be checked reliably.")
        elif len(linked)>1:
            issues.append("Multiple permission lists found for this job. Review each version. "+" ".join(p[2] for p in linked[:3]))
    if not delivery:
        delivery.append("No single acceptance record could be verified. A queued file alone cannot prove delivery.")
    if not exposure:
        exposure.append("Insufficient evidence to assess disclosure. Check for a numbered ticket, a digest and a matching table.")
    exposure.append("Acceptance alone cannot establish who opened, printed or retained a file.")
    if accepted and hold and accepted[2] and hold[2]:
        delta=(hold[2]-accepted[2]).total_seconds()
        if delta>=0:
            timing.append(f"The hold came {delta:g} seconds after acceptance. Accepted {stamp(accepted[2])} {accepted[6]} · held {stamp(hold[2])} {hold[6]}")
        else:
            issues.append(f"The hold predates acceptance. Check clock offsets and job identity. {accepted[6]} {hold[6]}")
    if not timing:
        timing.append("No reliable acceptance-to-hold interval. Both events must have unambiguous timestamps with time zones.")
    if queued and queued[5]:
        actor.append(f"The queue record names station {queued[5]}. {queued[6]}")
    actor.append("I cannot identify an individual sender from these records. Check authenticated session and submission logs.")
    return parts,log

LABELS={"time":"Elapsed time","delivery":"File delivery","exposure":"Disclosure assessment","actor":"Sender attribution","overview":"Incident reconstruction","entropy":"Entropy review"}

def explain(db,cid,docs,q,mode):
    if mode=="entropy":
        return entropy(db,cid,docs)
    events,policies=parse(docs)
    asked=set(re.findall(r"\bjob\s*#?(\d+)\b",q,re.I))
    jobs={e[0] for e in events}
    contextual={e[0] for e in events if e[1] in ("queue","preview","hold")}
    choices=asked or contextual or jobs
    if len(choices)!=1 or not choices.issubset(jobs):
        return ["## Incident review","Specify a single job number from the records. Recognized jobs: "+(", ".join(sorted(jobs)[:12]) or "none")+". I need a structured queue, intake or hold record."]
    job=next(iter(choices))
    parts,log=assess(docs,events,policies,job)
    additional,flags=supporting_events(db,cid,docs,log,job)
    parts["overview"].extend(flags)
    log.extend(additional)
    out=[f"## {LABELS[mode]} · Job {job}"]
    if not asked and len(jobs)>1:
        out.append("Focusing on the only job with a queue, preview or hold entry. Specify another job number to change scope.")
    if mode=="overview":
        for key in ("delivery","exposure","time","actor"):
            out.append("## "+LABELS[key])
            out.extend("- "+line for line in parts[key])
    else:
        out.extend(parts[mode])
    if parts["overview"]:
        out.append("## Discrepancies to review")
        out.extend("- "+line for line in parts["overview"])
    if mode=="overview":
        out.append("## Recorded sequence · UTC")
        dated=[e for e in log if e[2]]
        for e in sorted(dated,key=lambda e:e[2])[:14]:
            out.append(f"- {stamp(e[2])} · {e[1]} · {e[4]} {e[6]}")
        if len(dated)!=len(log) or len(dated)>14:
            out.append("Only the first 14 valid dated events are shown.")
        out.append("Browser events are linked by filename within the same evidence item. Names alone cannot verify downloaded content.")
    return out

def supporting_events(db,cid,docs,log,job):
    """Look up receipts by job and browser downloads by exact basename and evidence."""
    accepted=[e for e in log if e[1]=="accepted"]
    digests={e[3] for e in log if e[3]}
    targets={}
    additional=[]
    issues=[]
    for r,lines in docs:
        if r["sha256"] in digests:
            targets[r["evidence_id"],Path(r["rel_path"]).name.casefold()]=True
        if r["rel_path"].lower().endswith((".csv",".tsv")):
            continue
        for n,line in enumerate(lines,1):
            if len(line)>1000:
                continue
            m=re.search(r"\bjob\s+#?(\d+)\s*\|\s*Received\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC)",line,re.I)
            if not m or m[1]!=job:
                continue
            dt=utc(m[2])
            if not dt:
                continue
            ref=cite(r,n)
            targets[r["evidence_id"],Path(r["rel_path"]).name.casefold()]=True
            additional.append(JobEvent(job,"receipt records arrival",dt,"","","",ref,r["evidence_id"]))
            if len(accepted)==1 and accepted[0][2] and accepted[0][2]!=dt:
                issues.append(f"Receipt and intake times disagree. Review clock offsets. {ref} {accepted[0][6]}")
    if targets:
        rows=db.query("""SELECT id,evidence_id,title,timestamp_utc FROM findings
            WHERE case_id=? AND analyzer='browser_scan' AND title LIKE 'Download: %'
            ORDER BY id LIMIT 2000""",(cid,))
        for r in rows:
            name=r["title"].split(": ",1)[-1].replace("\\","/").split("/")[-1]
            time=utc(r["timestamp_utc"] or "")
            if time and (r['evidence_id'],name.casefold()) in targets:
                additional.append(JobEvent(job,"download · name match only",time,"",safe(name),"",f"[F{r['id']}]",r["evidence_id"]))
    return additional,issues

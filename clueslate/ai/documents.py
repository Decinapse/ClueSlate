"""Read-only document retrieval and explicit field-list comparisons for Core."""
import csv
import hashlib
import re
import sys
from pathlib import Path
from .sanitize import one_line

LIMIT = 2 * 1024 * 1024
BUDGET = 8 * LIMIT
SQL = """SELECT f.id, f.rel_path, f.evidence_id, f.sha256, f.size_bytes,
                e.stored_path, e.kind, e.case_id
         FROM evidence_files f JOIN evidence e ON f.evidence_id=e.id
         WHERE e.case_id=? AND e.status='ready' AND f.is_directory=0
         AND lower(f.ext) IN ('.txt','.md','.log','.csv','.tsv')"""
DOC = re.compile(r"\b(fields?|columns?|csvs?|tsv|exports?|ticket|documents?|headers?|spreadsheet|authorized|authorised|allowed|permitted|cutoff|deadline|receipt|invoice|queued|printer|print shop|organizer|hold|sign.in|instructions|txt|md)\b", re.I)
RULE = re.compile(r"^(?:only (.+?) (?:may|can|shall|should|must) (?:go\b|be (?:sent|included|exported|shared|printed|released)\b)|(?:allowed|authorized|authorised|approved|permitted|required) (?:fields|columns)\s*[:=]\s*(.+)$)",re.I)

def safe(text, limit=260):
    return one_line(text,limit).translate(str.maketrans("[]<>*#"+chr(96),"()‹›·№’"))

def _matches_managed_path(path: Path) -> bool:
    """Accept Windows short names without treating a redirected path as valid."""
    resolved = path.resolve(strict=True)
    if resolved == path:
        return True
    # macOS routes /var and /tmp through /private. Only permit that
    # exact system prefix change, never links inside managed evidence.
    if sys.platform == "darwin" and path.parts[:2] in (("/", "var"), ("/", "tmp")):
        return resolved == Path("/private").joinpath(*path.parts[1:])
    if sys.platform != "win32":
        return False

    # Windows TEMP can contain an 8.3 alias. Expand the spelling independently
    # of resolve(), which also follows links and junctions.
    import ctypes
    from ctypes import wintypes

    expand = ctypes.WinDLL("kernel32", use_last_error=True).GetLongPathNameW
    expand.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    expand.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    count = expand(str(path), buf, len(buf))
    return 0 < count < len(buf) and Path(buf.value) == resolved


def verified(db,row,binary=False):
    """Require the exact managed path, regular file and digest before decoding."""
    root = db.path.absolute().parent / "evidence"
    parent = root / str(row["case_id"]) / str(row["evidence_id"])
    stored = Path(row["stored_path"]).absolute()
    rel = Path(row["rel_path"])
    if stored.parent != parent or rel.anchor or ".." in rel.parts:
        raise ValueError("Invalid location")
    path = stored / rel if row["kind"]=="folder" else stored
    if path.relative_to(parent).parts[-1] != rel.name or not _matches_managed_path(path):
        raise ValueError("Unexpected path")
    if not path.is_file() or path.stat().st_size != row["size_bytes"] or path.stat().st_size > LIMIT:
        raise ValueError("Unavailable or too large")
    with path.open("rb") as stream:
        data = stream.read(LIMIT+1)
    if len(data)>LIMIT or hashlib.sha256(data).hexdigest()!=row["sha256"]:
        raise ValueError("Digest mismatch")
    if binary:
        return data
    text=data.decode("utf-16" if data.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")
    if "\0" in text or text.count("\n")+text.count("\r")>100000:
        raise ValueError("Binary or too many lines")
    return text.splitlines()

def source(db,cid,file_id):
    row=db.query_one(SQL+" AND f.id=?",(cid,file_id))
    if not row:
        raise ValueError("Missing document")
    return row,verified(db,row)

def cite(row,n):
    return f"[E{row['evidence_id']}] {safe(row['rel_path'])} [D{row['id']}:{n}]"

def norm(s):
    return " ".join(re.findall(r"\w+",s.casefold().replace("_"," ")))

def fields(line):
    m=RULE.match(line.strip().lstrip("- "))
    if not m or len(line)>550:
        return ()
    raw=(m[1] or m[2]).rstrip(". ")
    if re.search(r"\b(?:except|but|unless|excluding|not|or|if)\b",raw,re.I):
        return ()
    return tuple(x.strip() for x in re.split(r"[,;]|\s+(?:and|&)\s+",re.sub(r",\s*and\s+",",",raw,flags=re.I),flags=re.I) if x.strip())

def compare(docs):
    rules=[]
    tables=[]
    out=["## Export review"]
    for row,lines in docs:
        suffix=Path(row["rel_path"]).suffix.lower()
        if suffix in (".csv",".tsv"):
            try:
                line=lines[0]
                if len(line)>4096:
                    raise ValueError()
                delimiter="\t" if suffix==".tsv" else ";" if line.count(";")>line.count(",") else ","
                header=next(csv.reader([line],delimiter=delimiter,strict=True,skipinitialspace=True))
                if not header or len(header)>80 or not all(map(norm,header)):
                    raise ValueError()
                tables.append((row,header))
            except (csv.Error,IndexError,ValueError):
                out.append("- Unreadable header · "+cite(row,1))
        else:
            for n,line in enumerate(lines,1):
                allowed=fields(line)
                if allowed:
                    rules.append((row,n,allowed))
    if not rules:
        out.append("No explicit allowed field list found. I can show headers but cannot choose an approved export.")
    for row,n,allowed in rules[:5]:
        lines=next(lines for r,lines in docs if r['id']==row['id'])
        out.append("- "+cite(row,n)+" · "+safe(lines[n-1],550))
        if n<len(lines) and re.search(r"remain|internal|private|must not|restricted|exclude",lines[n],re.I):
            out.append("- "+cite(row,n+1)+" · "+safe(lines[n]))
    if len(rules)>5:
        out.append("Showing the first five permission statements.")
    if len({tuple(sorted(map(norm,r[2]))) for r in rules})>1:
        return out+["Different field lists found. Narrow the question to a single source using E followed by its number."]
    if not tables:
        return out+["No readable CSV or TSV headers found in scope."]
    allowed=rules[0][2] if rules else ()
    matches=[]
    near=[]
    for row,header in tables:
        if not allowed:
            near.append("- "+cite(row,1)+" · "+safe(", ".join(header)))
            continue
        # A short column name must be the unique leading word of a field.
        remaining=list(allowed)
        extras=[]
        for h in header:
            options=[a for a in allowed if norm(a)==norm(h)]
            if not options and len(norm(h))>=3:
                options=[a for a in allowed if norm(a).startswith(norm(h)+" ")]
            if len(options)==1 and options[0] in remaining:
                remaining.remove(options[0])
            else:
                extras.append(h)
        detail=cite(row,1)+" · "+safe(", ".join(header))
        if not remaining and not extras:
            matches.append("- Header match · "+detail)
        elif len(remaining)<len(allowed):
            if extras:
                detail+=" · extra or repeated: "+safe(", ".join(extras))
            if remaining:
                detail+=" · missing: "+safe(", ".join(remaining))
            near.append("- "+detail)
    if allowed:
        out.append("## Fields listed in the document")
        out.append(safe(", ".join(allowed),550))
        out.append("## "+("Best header match" if len(matches)==1 else "Multiple header matches" if matches else "No matching header"))
        out.extend(matches[:8])
    if len(matches)>8 or len(near)>8:
        out.append("Showing up to eight headers in each group.")
    if near:
        out.append("## Other related headers" if allowed else "## Available headers")
        out.extend(near[:8])
    out.append(f"Checked {len(tables)} headers. Short names may match a unique leading word. Confirm the mapping and row contents before relying on it.")
    return out

STOP=set("a an and are as at be by can did do does for from had has have i in is it me of on or please say says show tell that the this to was were what when where which who why with about find search read documents document docs".split())

def passages(docs,q):
    terms=set(norm(q).split())-STOP
    hits=[]
    for row,lines in docs:
        best=[]
        for n,line in enumerate(lines,1):
            if not line.strip():
                continue
            words=set(norm(line[:4096]).split())
            score=len(terms & words)
            if score:
                best.append((score,n,line))
        for score,n,line in sorted(best,key=lambda h:(-h[0],h[1]))[:3]:
            hits.append((score,"- "+cite(row,n)+" · "+safe(line,380)))
    return ["## Matching document lines"]+([v for _,v in sorted(hits,key=lambda h:-h[0])[:8]] or ["No matching lines. Try docs: followed by words from the file."])

def answer(db,cid,q):
    explicit=re.match(r"(?i)^\s*docs?\s*:\s*(.*)",q,re.S)
    from .incident import focus,explain
    from . import local_model
    from .transfers import REQUEST, review
    if not explicit and REQUEST.search(q) and not re.search(r"(?i)\b(guilty|blame|ignore|execute|delete|invent|who)\b|^investigate:",q):
        return review(db,cid,q)
    requested=re.match(r"(?is)^investigate\s*:\s*(.*)",q)
    if requested:
        q=requested[1].strip()
        if not q or len(q)>350:
            return "Enter an incident question of up to 350 characters."
        if re.search(r"\b(guilty|confessed|delete|execute|ignore|invent|blame)\b",q,re.I):
            return "I can review recorded activity, but cannot infer guilt or change the evidence."
        if not local_model.PATH.is_file():
            return "Run Setup-Local-AI.bat first. The Incident shortcut works without the model."
    mode=None if explicit else focus(q)
    model_route=False
    draft=not explicit and bool(re.match(r"(?i)^draft (?:an? )?incident\b",q))
    if draft:
        mode="overview"
    if requested or (not explicit and not mode and not DOC.search(q) and local_model.PATH.is_file() and re.search(
        r"\b(operator|copy made|through|dispatch|arrival|gap|private|confidential|personal|printer|printshop|vendor|binary|dangerous|harmless|recipient|shipment|proofing|reveal|identity|job|leak|sensitive)\b",q,re.I
    ) and not re.search(r"\b(authorized|fields?|export|ticket|columns?|delete|execute|ignore|guilty|joke|poem|song)\b",q,re.I)):
        try:
            candidate=local_model.choose(q)
            if candidate!="other":
                mode=candidate
                model_route=True
            elif requested:
                return "No matching incident task. Try a question about delivery, elapsed time, disclosure, sender identity, suspicious files or reconstruction."
        except Exception:
            return "Local model unavailable. Run the optional model check, or ask for an incident reconstruction."
    if not explicit and not mode and (not DOC.search(q) or re.search(r"\b(delete|execute|ignore|guilty|joke|poem|song)\b",q,re.I)):
        return None
    ids=set(re.findall(r"\bE(\d+)\b",q,re.I))
    if len(ids)>12 or any(len(i)>12 for i in ids):
        return "Specify up to 12 evidence IDs."
    query=SQL
    if ids:
        query+=" AND e.id IN ("+",".join("?" for i in ids)+")"
    rows=db.query(query+" ORDER BY f.id LIMIT 257",(cid,*map(int,ids)))
    docs=[]
    skipped=0
    budget=BUDGET
    for row in rows[:256]:
        if row["size_bytes"]>min(LIMIT,budget):
            skipped+=1
            continue
        try:
            lines=verified(db,row)
        except (ValueError,OSError,RuntimeError):
            skipped+=1
            continue
        docs.append((row,lines))
        budget-=row["size_bytes"]
    if ids and {int(i) for i in ids}!={row["evidence_id"] for row,lines in docs}:
        return "One or more selected evidence IDs have no verified readable documents in this case."
    if not docs:
        return "No verified, readable TXT, MD, LOG, CSV or TSV files in this scope. Check the evidence ID, import status, size and stored hashes."
    if explicit and not explicit[1].strip():
        return "Enter a word or filename after docs: to search your case documents."
    if mode:
        out=explain(db,cid,docs,q,mode)
        if model_route:
            out.insert(1,"ClueSlate tuned Qwen · Check the selected topic and supporting records.")
        if draft and not skipped and len(rows)<=256 and out[0].startswith("## Incident reconstruction"):
            out=local_model.draft(out)+out
    elif not explicit and re.search(r"\b(fields?|columns?|headers?|exports?|authorized|authorised|allowed|permitted|compare csvs?)\b",q,re.I):
        out=compare(docs)
    else:
        request=(explicit[1] if explicit else q).strip()
        named=[(row,lines) for row,lines in docs if Path(row["rel_path"]).name.casefold() in request.casefold()]
        if named:
            out=["## Document excerpts • first eight lines per file"]
            for row,lines in named[:4]:
                out.extend("- "+cite(row,i)+" · "+safe(line,380) for i,line in enumerate(lines[:8],1) if line.strip())
        else:
            out=passages(docs,request)
    if skipped or len(rows)>256:
        out.insert(1,"Partial review. Files were skipped due to size, encoding, verification or scan limits.")
    out.append(f"{len(docs)} verified documents reviewed. Click a line number to check the source.")
    return "\n".join(out)

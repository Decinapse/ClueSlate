"""Measure Core response latency on synthetic case data. Never opens a user case."""
import os
import sys
from pathlib import Path
from statistics import median, quantiles
from tempfile import TemporaryDirectory
from time import perf_counter
import tracemalloc
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from clueslate.ai.core import CoreClient, weights
from clueslate.core.database import Database
from clueslate.config import LLMSettings

if hasattr(os,"sched_setaffinity"):
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    print("Logical CPUs",len(os.sched_getaffinity(0)))
with TemporaryDirectory() as folder:
    db=Database(Path(folder)/"bench.db")
    cid=db.create_case("Synthetic")
    with db.conn:
        db.conn.executemany("""INSERT INTO findings(case_id,analyzer,title,description,severity,created_at)
             VALUES (1,'fixture',?,?,'medium','2026-01-01')""",
             ((f"Record {i}", "A"*256) for i in range(10000)))
        db.conn.executemany("""INSERT INTO timeline_events(case_id,source,timestamp_utc,title)
             VALUES (1,'fixture','2026-01-01T00:00:00Z',?)""",((f"Item {i}",) for i in range(10000)))
    eid=db.insert_evidence(cid,"folder","demo","src","dst")
    with db.conn:
        db.conn.executemany("INSERT INTO evidence_files(evidence_id,rel_path,sha256) VALUES (?,?,?)",
            ((eid,f"file{i}",f"{i//2:064x}") for i in range(10000)))
    tracemalloc.start()
    weights()
    print("Model load Python heap retained/peak in bytes",tracemalloc.get_traced_memory())
    tracemalloc.stop()
    core=CoreClient(db,LLMSettings())
    for question in ("Case summary","Top findings","Recent timeline","search: Record 890","F44","Triage","Reconstruct events","Find duplicates"):
        times=[]
        for i in range(51):
            start=perf_counter()
            ans=core.answer(cid,question)
            times.append(1000*(perf_counter()-start))
        print(question,"median / p95 ms",round(median(times[1:]),2),round(quantiles(times[1:],n=20)[18],2))
    db.close()

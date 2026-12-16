"""Run live CPU checks against the installed quantized model, without opening a case."""
import sys
from pathlib import Path
from time import perf_counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from clueslate.ai import local_model,tuned

if not local_model.PATH.is_file():
    raise SystemExit("Run Setup-Local-AI.bat and try again.")
checks=[
    ("Which file was actually sent to the printer?","delivery"),
    ("Was unauthorized information disclosed?","exposure"),
    ("How many seconds elapsed between acceptance and the automated hold?","time"),
    ("Is the high-entropy file actually malicious?","entropy"),
    ("Can you determine who sent the file?","actor"),
    ("Reconstruct the entire incident and cite supporting evidence.","overview"),
]
print("Loading Qwen and ClueSlate output weights on CPU...",flush=True)
tuned.adapter()
passed=0
for q,expected in checks:
    start=perf_counter()
    actual=local_model.choose(q)
    passed+=actual==expected
    print("PASS" if actual==expected else "MISS",actual,"expected",expected,round(perf_counter()-start,2),"seconds",flush=True)
print(f"{passed}/{len(checks)} test questions routed correctly. Check answers against the sources.")
sys.exit(int(passed<len(checks)))

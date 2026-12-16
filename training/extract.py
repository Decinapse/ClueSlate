"""Cache synthetic training features. No case database is read."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from clueslate.ai import tuned,local_model
import numpy as np

def data(split):
    return [(q,local_model.OPTIONS.index(s[0])) for line in (ROOT/'training'/f'{split}.txt').read_text(encoding='utf8').splitlines() if line for s in [line.split('|')] for q in s[1:]]

if __name__=='__main__':
    m=local_model.engine()
    for split in sys.argv[1:] or ('prompts','development','heldout'):
        rows=data(split)
        pairs=[]
        for i,(q,y) in enumerate(rows):
            pairs.append(tuned.features(m,q))
            if i%20==0: print(split,i,len(rows),flush=True)
        z,h=zip(*pairs)
        np.savez(split+'.npz',z=z,h=h,y=[y for q,y in rows])

"""Apply a saved projection once to held-out logits and hidden states."""
from extract import data,tuned,local_model
from fit import score
import numpy as np
d,b=tuned.adapter()
with np.load('heldout.npz') as batch:
    h,z,y=(batch[k] for k in ['h','z','y'])
out=z+h@d+b
print('Original label logits',score(z,y),'adapted',score(out,y))
for i,name in enumerate(local_model.OPTIONS):
    mask=y==i
    print(name,score(z[mask],y[mask]),score(out[mask],y[mask]))
for (q,i),pred in zip(data("heldout"),out.argmax(axis=1)):
    if i!=pred:
        print("Miss:",q,local_model.OPTIONS[i],"->",local_model.OPTIONS[pred])

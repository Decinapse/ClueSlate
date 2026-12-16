"""Fit an additive update to seven output rows with cross entropy and weight decay."""
import numpy as np
from extract import data,tuned

def fit(h,z,y,reg):
    # Optimize the exact residual softmax objective in the span of training
    # vectors. No surrogate labels or generated predictions are used.
    center=h.mean(axis=0)
    scale=np.sqrt(((h-center)**2).sum(axis=1).mean())
    x=np.column_stack(((h-center)/scale,np.full(len(h),0.3)))
    gram=x@x.T
    target=np.eye(7)[y]
    step=1/(0.5*np.linalg.eigvalsh(gram)[-1]+reg)
    a=np.zeros_like(z)
    velocity=a.copy()
    for i in range(500):
        scores=z+gram@velocity
        probs=np.exp(scores-scores.max(axis=1,keepdims=True))
        grads=probs/probs.sum(axis=1,keepdims=True)-target
        new=velocity-step*(grads+reg*velocity)
        velocity=new+(i/(i+3))*(new-a)
        a=new
    w=x.T@a
    delta=w[:-1]/scale
    return delta,0.3*w[-1]-center@delta

def score(logits,y):
    return int((logits.argmax(axis=1)==y).sum()),len(y)

def train():
    with np.load("prompts.npz") as batch:
        h,z,y=(batch[k] for k in ["h","z","y"])
    assert np.isfinite(h).all() and np.isfinite(z).all()
    assert not {q.casefold() for q,_ in data("prompts")} & {q.casefold() for q,_ in data("heldout")}
    with np.load("development.npz") as batch:
        hd,zd,yd=(batch[k] for k in ["h","z","y"])
    print("Train set before",score(z,y))
    # Stratified validation uses only the training partition.
    folds=np.zeros(len(y),int)
    for group in np.unique(y):
        folds[y==group]=np.arange((y==group).sum())%4
    results=[]
    for reg in [0.0001,0.001,0.01,0.05,0.2,1.0]:
        validation=np.zeros_like(z)
        for j in range(4):
            train=folds!=j
            d,b=fit(h[train],z[train],y[train],reg)
            validation[~train]=z[~train]+h[~train]@d+b
        loss=np.mean(np.logaddexp.reduce(validation,axis=1)-validation[np.arange(len(y)),y])
        print("Regularization",reg,"4-fold",score(validation,y),"loss",round(loss,4))
        d,b=fit(h,z,y,reg)
        check=zd+hd@d+b
        print("Development",score(check,yd))
        results.append((score(validation,y)[0]/len(y)+score(check,yd)[0]/len(yd),-loss,reg))
    best=max(results)[2]
    d,b=fit(h,z,y,best)
    print("Selected",best,"train set after",score(z+h@d+b,y))
    np.savez_compressed(tuned.WEIGHTS,delta=d.astype('float32'),bias=b.astype('float32'),signature=tuned.signature())

if __name__=="__main__":
    train()

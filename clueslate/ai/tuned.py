"""Task-specific additive updates to Qwen's final next-token projection."""
from pathlib import Path
from functools import lru_cache
import hashlib
from . import local_model as base

# The seven labels begin with distinct Qwen tokens. "exposure" is split.
LABELS=base.OPTIONS
INSTRUCTION=base.PROMPT
WEIGHTS=Path(__file__).with_name("qwen_case.npz")

def prefix():
    return "<|im_start|>system\n"+INSTRUCTION+"<|im_end|>\n<|im_start|>user\n"

def features(model,question):
    """Read the same final position as both logits and final normalized hidden state."""
    import llama_cpp as lc
    import numpy as np
    tokens=model.tokenize(prefix().encode(),add_bos=False,special=True)
    cut=len(tokens)
    tokens+=model.tokenize(question[:350].encode(),add_bos=False,special=False)[:300]
    tokens+=model.tokenize(b"<|im_end|>\n<|im_start|>assistant\n",add_bos=False,special=True)
    ids=[model.tokenize(c.encode(),add_bos=False) for c in LABELS]
    if len(set(i[0] for i in ids))!=len(LABELS):
        raise ValueError("Unexpected tokenizer")
    if model.n_tokens>=cut and list(model.input_ids[:cut])==tokens[:cut]:
        model.n_tokens=cut
    else:
        model.reset()
    model.eval(tokens[model.n_tokens:])
    ptr=model._ctx.get_logits()
    z=np.array([ptr[i[0]] for i in ids],dtype=np.float64)
    try:
        lc.llama_set_embeddings(model._ctx.ctx,True)
        model.n_tokens-=1
        model.eval(tokens[-1:])
        vec=lc.llama_get_embeddings_ith(model._ctx.ctx,-1)
        if not vec:
            raise RuntimeError("Missing hidden state")
        h=np.array(vec[:model.n_embd()],dtype=np.float64)
    finally:
        lc.llama_set_embeddings(model._ctx.ctx,False)
        model.n_tokens=cut
    return z,h

def signature():
    return hashlib.sha256((base.SHA+prefix()+"|".join(base.OPTIONS)).encode()).hexdigest()

@lru_cache(maxsize=1)
def adapter():
    import numpy as np
    with np.load(WEIGHTS,allow_pickle=False) as data:
        if data['signature'].item()!=signature():
            raise ValueError("Wrong model or prompt version for adapter")
        delta,bias=data['delta'],data['bias']
        if delta.shape!=(1536,7) or bias.shape!=(7,) or not np.isfinite(delta).all() or not np.isfinite(bias).all():
            raise ValueError("Invalid output weights")
        return delta,bias

def predict(question):
    import numpy as np
    with base.LOCK:
        delta,bias=adapter()
        z,h=features(base.engine(),question)
        logits=z+h@delta+bias
    if not np.isfinite(logits).all():
        return "other"
    return base.OPTIONS[int(logits.argmax())]

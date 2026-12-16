"""Reference 0.5 constrained decoder on the final evaluation split."""
from extract import data,local_model
import json
if __name__=='__main__':
    predictions=[]
    for q,y in data("heldout"):
        result=local_model.baseline(q)
        predictions.append(result)
        print(result,local_model.OPTIONS[y],q,flush=True)
    print('Correct',sum(r==local_model.OPTIONS[y] for r,(_,y) in zip(predictions,data("heldout"))),len(predictions))
    with open('baseline.json','w') as f:
        json.dump(predictions,f)

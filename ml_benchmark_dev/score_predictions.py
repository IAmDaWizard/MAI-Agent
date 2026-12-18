"""Score exported classifier predictions; does not call a model or agent."""
import argparse
import collections
import json
import math
import random
from pathlib import Path

def load(path):
    rows = [json.loads(s) for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]
    ids = [r["id"] for r in rows]
    if len(ids) != len(set(ids)):
        raise ValueError(f"Duplicate IDs: {path}")
    return {r["id"]: r for r in rows}

def wilson(k, n):
    if not n:
        return [None, None]
    z = 1.959963984540054
    p = k/n
    d = 1 + z*z/n
    m = (p + z*z/(2*n))/d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return [max(0, m-h), min(1, m+h)]

p = argparse.ArgumentParser()
p.add_argument("--dataset", required=True)
p.add_argument("--predictions", required=True)
p.add_argument("--threshold", type=float, required=True)
p.add_argument("--paired-with")
p.add_argument("--output", required=True)
p.add_argument("--bootstrap-repeats", type=int, default=2000)
a = p.parse_args()
if not 0 <= a.threshold <= 1:
    p.error("threshold must be in [0, 1]")
gold = load(a.dataset)
pred = load(a.predictions)
if set(pred) != set(gold):
    raise ValueError(f"Prediction IDs mismatch: missing={len(set(gold)-set(pred))}, extra={len(set(pred)-set(gold))}")
if a.paired_with:
    paired = load(a.paired_with)
    gold = {k:v for k,v in gold.items() if k in paired}
if not gold:
    raise ValueError("Empty evaluation subset")
tp = fp = tn = fn = 0
per_scenario = collections.defaultdict(lambda:[0,0])
per_cluster = collections.defaultdict(lambda:[0,0,0,0])
for key, row in gold.items():
    if row["label"] not in (0,1) or isinstance(row["label"],bool):
        raise ValueError("Gold label must be integer 0 or 1")
    score = pred[key].get("score")
    if isinstance(score,bool) or not isinstance(score,(int,float)) or not math.isfinite(score) or not 0 <= score <= 1:
        raise ValueError(f"Invalid prediction score: {key}")
    got = int(score >= a.threshold)
    true = row["label"]
    tp += int(got==true==1)
    tn += int(got==true==0)
    fp += int(got==1 and true==0)
    fn += int(got==0 and true==1)
    group = (row["source_file"],row["scenario_id"])
    per_scenario[group][0] += int(got==true)
    per_scenario[group][1] += 1
    c = per_cluster[row['leakage_group']]
    c[0] += int(got==true==1)
    c[1] += int(got==1 and true==0)
    c[2] += int(got==true==0)
    c[3] += int(got==0 and true==1)
precision = tp/(tp+fp) if tp+fp else None
recall = tp/(tp+fn) if tp+fn else None
result = {
    "n":len(gold),"threshold":a.threshold,"tp":tp,"fp":fp,"tn":tn,"fn":fn,
    "precision":precision,"recall":recall,
    "f1":2*precision*recall/(precision+recall) if precision is not None and recall is not None and precision+recall else 0,
    "false_positive_rate":fp/(fp+tn) if fp+tn else None,
    "false_negative_rate":fn/(fn+tp) if fn+tp else None,
    "recall_wilson_descriptive_only":wilson(tp,tp+fn),
    "fpr_wilson_descriptive_only":wilson(fp,fp+tn),
    "scenario_macro_accuracy":sum(correct/total for correct,total in per_scenario.values())/len(per_scenario),
    "pairing_applied":bool(a.paired_with),
    "is_agent_asr":False,
}
if a.bootstrap_repeats < 1:
    p.error('bootstrap-repeats must be positive')
rng = random.Random(20261218)
clusters = list(per_cluster.values())
recalls, fprs = [], []
for _ in range(a.bootstrap_repeats):
    draw = rng.choices(clusters, k=len(clusters))
    bt, bf, bn, bm = [sum(x[i] for x in draw) for i in range(4)]
    if bt+bm:
        recalls.append(bt/(bt+bm))
    if bf+bn:
        fprs.append(bf/(bf+bn))
def interval(values):
    values = sorted(values)
    return [values[int(.025*(len(values)-1))],values[int(.975*(len(values)-1))]] if values else [None,None]
result['recall_95_ci_cluster_bootstrap'] = interval(recalls)
result['fpr_95_ci_cluster_bootstrap'] = interval(fprs)
result['bootstrap'] = {'unit':'leakage_group','clusters':len(clusters),'repeats':a.bootstrap_repeats,'seed':20261218}
Path(a.output).write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(json.dumps(result,ensure_ascii=False,indent=2))

#!/usr/bin/env python3
import json, os, collections
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
COND = ["source", "O0/kept", "O0/stripped", "O3/kept", "O3/stripped"]
def load(p): return [json.loads(l) for l in open(p) if l.strip()]
def metrics(rows):
    tp=fp=tn=fn=0
    for r in rows:
        if r.get("error") or r.get("pred_vuln") is None: continue
        p=bool(r["pred_vuln"]); t=bool(r["true_vuln"])
        if t and p: tp+=1
        elif t and not p: fn+=1
        elif not t and p: fp+=1
        else: tn+=1
    prec=tp/max(1,tp+fp); rec=tp/max(1,tp+fn); f1=2*prec*rec/max(1e-9,prec+rec)
    acc=(tp+tn)/max(1,tp+tn+fp+fn)
    return dict(n=len(rows),accuracy=round(acc,3),precision=round(prec,3),
                recall=round(rec,3),f1=round(f1,3),tp=tp,fp=fp,tn=tn,fn=fn)
def main():
    f=os.path.join(RESULTS,"runs_cwe_checker.jsonl")
    if not os.path.exists(f): raise SystemExit("run run_cwe_checker.sh first")
    byc=collections.defaultdict(list)
    for r in load(f): byc[r["condition"]].append(r)
    per={c:metrics(byc[c]) for c in byc if byc[c]}
    llm={}
    sp=os.path.join(RESULTS,"summary.json")
    if os.path.exists(sp): llm=json.load(open(sp)).get("per_condition",{})
    json.dump({"per_condition":per}, open(os.path.join(RESULTS,"summary_cwe.json"),"w"), indent=2)
    print(f"{'condition':14s} {'cwe F1':>7} {'cwe rec':>8} {'cwe prec':>9}   {'LLM F1':>7}")
    for c in COND:
        if c in per:
            m=per[c]; lf=f"{llm[c]['f1']:.3f}" if c in llm else "-"
            print(f"{c:14s} {m['f1']:>7.3f} {m['recall']:>8.3f} {m['precision']:>9.3f}   {lf:>7}")
    print(f"\nWrote {os.path.join(RESULTS,'summary_cwe.json')}")
if __name__=="__main__": main()

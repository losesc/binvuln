#!/usr/bin/env python3
"""score.py — per-condition metrics with bootstrap + Wilson confidence intervals."""
import json, os, sys, csv, collections, glob, math, random

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
COND_ORDER = ["source", "O0/kept", "O0/stripped", "O3/kept", "O3/stripped"]
B = 10000
SEED = 1234
CI = 0.95

def load(path):
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows

def cwe_norm(x):
    if not x:
        return None
    return x.upper().replace(" ", "").replace("CWE-", "CWE-")

def _counts(rows):
    tp = fp = tn = fn = 0
    for r in rows:
        if r.get("error") or r.get("pred_vuln") is None:
            continue
        pred = bool(r["pred_vuln"]); true = bool(r["true_vuln"])
        if true and pred: tp += 1
        elif true and not pred: fn += 1
        elif not true and pred: fp += 1
        else: tn += 1
    return tp, fp, tn, fn

def _f1(rows):
    tp, fp, tn, fn = _counts(rows)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    if prec + rec == 0:
        return 0.0
    return 2 * prec * rec / (prec + rec)

def metrics_for(rows):
    tp = fp = tn = fn = 0
    cwe_right = cwe_total = 0
    halluc = 0; good_n = 0
    errors = 0
    for r in rows:
        if r.get("error") or r.get("pred_vuln") is None:
            errors += 1
            continue
        pred = bool(r["pred_vuln"]); true = bool(r["true_vuln"])
        if true and pred: tp += 1
        elif true and not pred: fn += 1
        elif not true and pred: fp += 1
        else: tn += 1
        if true and pred:
            cwe_total += 1
            if cwe_norm(r.get("pred_cwe")) == cwe_norm(r.get("true_cwe")):
                cwe_right += 1
        if not true:
            good_n += 1
            if pred: halluc += 1
    acc = (tp + tn) / max(1, tp + tn + fp + fn)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = 2 * prec * rec / max(1e-9, prec + rec)
    return {
        "n": len(rows), "errors": errors,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": round(acc, 3), "precision": round(prec, 3),
        "recall": round(rec, 3), "f1": round(f1, 3),
        "cwe_match": round(cwe_right / max(1, cwe_total), 3), "cwe_match_n": cwe_total,
        "hallucination": round(halluc / max(1, good_n), 3), "good_n": good_n,
        "recall_k": tp, "recall_nn": tp + fn,
        "precision_k": tp, "precision_nn": tp + fp,
    }

def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z*z/n
    center = (p + z*z/(2*n)) / d
    half = (z * math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / d
    return (max(0.0, center - half), min(1.0, center + half))

def by_program(rows):
    d = collections.defaultdict(list)
    for r in rows:
        d[r.get("program", "?")].append(r)
    return d

def boot_f1_ci(rows, rng):
    groups = by_program(rows)
    progs = list(groups)
    if not progs:
        return (0.0, 0.0)
    vals = []
    for _ in range(B):
        picked = [groups[rng.choice(progs)] for _ in progs]
        sample = [r for g in picked for r in g]
        vals.append(_f1(sample))
    vals.sort()
    lo = vals[int((1 - CI) / 2 * B)]
    hi = vals[int((1 + CI) / 2 * B) - 1]
    return (round(lo, 3), round(hi, 3))

def boot_delta_ci(rows_a, rows_b, rng):
    ga, gb = by_program(rows_a), by_program(rows_b)
    progs = sorted(set(ga) & set(gb))
    if not progs:
        return {"delta": 0.0, "lo": 0.0, "hi": 0.0, "excludes_zero": False}
    point = _f1([r for p in progs for r in ga[p]]) - _f1([r for p in progs for r in gb[p]])
    vals = []
    for _ in range(B):
        pick = [rng.choice(progs) for _ in progs]
        a = [r for p in pick for r in ga[p]]
        b = [r for p in pick for r in gb[p]]
        vals.append(_f1(a) - _f1(b))
    vals.sort()
    lo = vals[int((1 - CI) / 2 * B)]
    hi = vals[int((1 + CI) / 2 * B) - 1]
    return {"delta": round(point, 3), "lo": round(lo, 3), "hi": round(hi, 3),
            "excludes_zero": (lo > 0 or hi < 0)}

def main():
    files = sys.argv[1:] or sorted(glob.glob(os.path.join(RESULTS, "runs_*.jsonl")))
    if not files:
        print("no runs_*.jsonl found in results/", file=sys.stderr); sys.exit(1)
    rows = []
    for f in files:
        rows += load(f)
    by_cond = collections.defaultdict(list)
    for r in rows:
        by_cond[r["condition"]].append(r)

    per = {c: metrics_for(by_cond[c]) for c in by_cond}

    rng = random.Random(SEED)
    for c in by_cond:
        per[c]["f1_ci"] = boot_f1_ci(by_cond[c], rng)
        per[c]["recall_ci"] = tuple(round(x, 3) for x in
                                    wilson(per[c]["recall_k"], per[c]["recall_nn"]))
        per[c]["precision_ci"] = tuple(round(x, 3) for x in
                                       wilson(per[c]["precision_k"], per[c]["precision_nn"]))

    os.makedirs(RESULTS, exist_ok=True)
    csv_path = os.path.join(RESULTS, "metrics_by_condition.csv")
    cols = ["condition", "n", "accuracy", "precision", "recall", "f1",
            "f1_ci_lo", "f1_ci_hi", "cwe_match", "hallucination",
            "tp", "fp", "tn", "fn", "errors"]
    with open(csv_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for c in COND_ORDER:
            if c in per:
                m = per[c]
                w.writerow({"condition": c, "f1_ci_lo": m["f1_ci"][0],
                            "f1_ci_hi": m["f1_ci"][1],
                            **{k: m[k] for k in cols if k not in ("condition", "f1_ci_lo", "f1_ci_hi")}})

    summary = {
        "per_condition": {c: per[c] for c in COND_ORDER if c in per},
        "factor_effects": {},
        "bootstrap": {"resamples": B, "seed": SEED, "ci": CI, "unit": "program-cluster"},
        "files": files,
    }
    need = ["O0/kept", "O3/kept", "O0/stripped", "O3/stripped"]
    if all(c in by_cond for c in need):
        rng2 = random.Random(SEED)
        strip_O0 = boot_delta_ci(by_cond["O0/kept"], by_cond["O0/stripped"], rng2)
        strip_O3 = boot_delta_ci(by_cond["O3/kept"], by_cond["O3/stripped"], rng2)
        opt_kept = boot_delta_ci(by_cond["O0/kept"], by_cond["O3/kept"], rng2)
        opt_strip = boot_delta_ci(by_cond["O0/stripped"], by_cond["O3/stripped"], rng2)
        src_bin = boot_delta_ci(by_cond["source"], by_cond["O0/kept"], rng2) \
                  if "source" in by_cond else None
        summary["factor_effects"] = {
            "stripping_effect_f1_O0": strip_O0,
            "stripping_effect_f1_O3": strip_O3,
            "optimization_effect_f1_kept": opt_kept,
            "optimization_effect_f1_stripped": opt_strip,
            "source_to_binary_f1": src_bin,
        }

    with open(os.path.join(RESULTS, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)

    print(f"{'condition':14s} {'n':>3} {'F1':>5} {'F1 95% CI':>14} "
          f"{'recall':>6} {'recall 95% CI':>15} {'err':>3}")
    for c in COND_ORDER:
        if c in per:
            m = per[c]
            f1c = f"[{m['f1_ci'][0]:.2f},{m['f1_ci'][1]:.2f}]"
            rc = f"[{m['recall_ci'][0]:.2f},{m['recall_ci'][1]:.2f}]"
            print(f"{c:14s} {m['n']:>3} {m['f1']:>5} {f1c:>14} "
                  f"{m['recall']:>6} {rc:>15} {m['errors']:>3}")

    fe = summary.get("factor_effects")
    if fe:
        print("\nFactor effects on F1 (positive = performance dropped), 95% CI, paired bootstrap:")
        def show(name, d):
            star = "  <- CI excludes 0" if d["excludes_zero"] else "  (CI includes 0: not distinguishable from noise)"
            print(f"  {name:34s} {d['delta']:+.3f}  [{d['lo']:+.3f}, {d['hi']:+.3f}]{star}")
        if fe.get("source_to_binary_f1"):
            show("source -> O0/kept (compile)", fe["source_to_binary_f1"])
        show("stripping at O0 (kept->stripped)", fe["stripping_effect_f1_O0"])
        show("stripping at O3 (kept->stripped)", fe["stripping_effect_f1_O3"])
        show("optimization, kept (O0->O3)", fe["optimization_effect_f1_kept"])
        show("optimization, stripped (O0->O3)", fe["optimization_effect_f1_stripped"])
        print("\nNote: with small n the CIs are wide. A CI that includes 0 means that")
        print("single comparison is not separable from sampling noise at this sample size.")

    print(f"\nWrote {csv_path}")
    print(f"Wrote {os.path.join(RESULTS,'summary.json')}")

if __name__ == "__main__":
    main()

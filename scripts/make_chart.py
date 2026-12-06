#!/usr/bin/env python3
import argparse, json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

COND_ORDER = ["source", "O0/kept", "O0/stripped", "O3/kept", "O3/stripped"]
LABELS = ["source", "O0\nkept", "O0\nstripped", "O3\nkept", "O3\nstripped"]
FALLBACK = {
    "source":      {"f1": 0.875, "recall": 0.875},
    "O0/kept":     {"f1": 0.571, "recall": 0.500},
    "O0/stripped": {"f1": 0.364, "recall": 0.250},
    "O3/kept":     {"f1": 0.500, "recall": 0.429},
    "O3/stripped": {"f1": 0.500, "recall": 0.429},
}

def load(metric):
    here = os.path.dirname(os.path.abspath(__file__))
    summ = os.path.join(here, "..", "results", "summary.json")
    if os.path.exists(summ):
        per = json.load(open(summ))["per_condition"]
        return [per[c][metric] for c in COND_ORDER], "results/summary.json"
    return [FALLBACK[c][metric] for c in COND_ORDER], "fallback values"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--metric", default="f1", choices=["f1", "recall"])
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    vals, src = load(a.metric)
    colors = ["#1D9E75", "#378ADD", "#185FA5", "#BA7517", "#854F0B"]
    fig, ax = plt.subplots(figsize=(8.5, 5.0), dpi=200)
    bars = ax.bar(LABELS, vals, color=colors, width=0.68, edgecolor="white", linewidth=1.2)
    for b, v in zip(bars, vals):
        ax.text(b.get_x()+b.get_width()/2, v+0.015, f"{v:.2f}", ha="center", va="bottom",
                fontsize=15, fontweight="bold", color="#173C3A")
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("F1" if a.metric=="f1" else "Recall", fontsize=15, color="#173C3A")
    ax.set_title(f"{'F1' if a.metric=='f1' else 'Recall'} by condition  (qwen2.5-coder:14b, 16 cases each)",
                 fontsize=15, fontweight="bold", color="#173C3A", pad=12)
    ax.axhline(vals[0], color="#5C6F6B", linestyle="--", linewidth=1, alpha=0.6)
    ax.text(len(vals)-0.5, vals[0]+0.02, "source level", ha="right", va="bottom", fontsize=11, color="#5C6F6B")
    ax.spines[["top","right"]].set_visible(False)
    ax.tick_params(labelsize=13, colors="#173C3A")
    ax.set_axisbelow(True); ax.yaxis.grid(True, color="#E1E5E3", linewidth=1)
    fig.tight_layout()
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{a.metric}_by_condition.png")
    fig.savefig(out, bbox_inches="tight", facecolor="white")
    print(f"wrote {out}  (data: {src})")

if __name__ == "__main__":
    main()

#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BUILD="$ROOT/build"; OUT="$ROOT/results/runs_cwe_checker.jsonl"
RAW="$ROOT/results/cwe_raw"; LABELS="$ROOT/targets/labels.csv"
IMAGE="${CWE_IMAGE:-fkiecad/cwe_checker}"
mkdir -p "$ROOT/results" "$RAW"; : > "$OUT"
command -v docker >/dev/null || { echo "Docker not found."; exit 1; }
declare -A CWE_OF
while IFS=, read -r prog cwe cwename class; do
    [ "$prog" = "program" ] && continue; CWE_OF["$prog"]="$cwe"
done < "$LABELS"
parse() {
python3 -I - "$1" "$2" "$3" "$4" "$5" <<'PY'
import json,sys
raw,program,variant,condition,true_cwe = sys.argv[1:6]
txt=open(raw,errors="ignore").read()
lines=txt.splitlines(); data=[]
for i,l in enumerate(lines):
    if l.strip()=="[":
        try: data=json.loads("\n".join(lines[i:]))
        except Exception: data=[]
        break
# only count bug-relevant CWEs, not hygiene (215 debug info, 676 dangerous import)
RELEVANT={"CWE-119","CWE-121","CWE-122","CWE-124","CWE-125","CWE-134",
          "CWE-415","CWE-416","CWE-457","CWE-476","CWE-787"}
found=set()
for w in data:
    nm=str(w.get("name","")).upper().replace("CWE","CWE-").replace("CWE--","CWE-")
    if nm in RELEVANT: found.add(nm)
pred=len(found)>0
tc=true_cwe.upper().replace(" ","")
pc=tc if tc in found else (next(iter(found)) if found else None)
print(json.dumps(dict(program=program,variant=variant,condition=condition,
    true_vuln=(variant=="bad"),true_cwe=true_cwe,pred_vuln=pred,pred_cwe=pc,
    model="cwe_checker",error=None)))
PY
}
cond_of(){ case "$1" in *__O0) echo O0/kept;; *__O0_s) echo O0/stripped;;
  *__O3) echo O3/kept;; *__O3_s) echo O3/stripped;; *) echo "";; esac; }
n=0
for bin in "$BUILD"/*__*; do
    [ -f "$bin" ] || continue
    base="$(basename "$bin")"; cond="$(cond_of "$base")"; [ -z "$cond" ] && continue
    prog="${base%%__*}"; rest="${base#*__}"; variant="${rest%%__*}"
    tc="${CWE_OF[$prog]:-N/A}"; raw="$RAW/$base.txt"
    docker run --rm -v "$BUILD":/in "$IMAGE" "/in/$base" --json > "$raw" 2>/dev/null || true
    parse "$raw" "$prog" "$variant" "$cond" "$tc" >> "$OUT"
    n=$((n+1)); printf "\r  cwe_checker: %d" "$n"
done
echo; echo "Wrote $n verdicts to $OUT (raw in $RAW)"

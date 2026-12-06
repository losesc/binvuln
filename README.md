# Limitations of Automated Binary Vulnerability Analysis

Reproduce Khare et al.'s source-level LLM vulnerability detection on Juliet C/C++,
then measure how far it degrades on decompiled binaries, isolating compiler
optimization from symbol stripping. Final result: the source-to-binary drop is
large and significant (F1 0.80 -> 0.46, 95% CI of the drop [+0.19,+0.51]); within
the binary setting, stripping and optimization effects are not distinguishable from
zero at n=72 per condition.

## Layout
- targets/       Juliet-derived jNNNN.c (bad+good) + labels.csv; juliet_manifest.csv
                 maps each back to its Juliet file. Hand-written t01-t08 in targets/handwritten/
- scripts/       compile / verify / decompile / run / score / make_chart
- build/         compiled binaries + build_matrix.csv (generated)
- decompiled/    model-input text per binary + source/ corpus (generated)
- results/       JSONL runs, metrics_by_condition.csv, summary.json (generated);
                 handwritten/ holds the 16-case reproduction run
- report_final/  final_report.tex -> final_report.pdf (+ neuripslike.sty)

## Run order (local, with Ollama + GPU)
1. ollama pull qwen2.5-coder:14b
2. bash scripts/fetch_juliet.sh --limit 36      (18 overflow, 6 format, 12 UAF)
3. bash scripts/compile.sh
4. bash scripts/verify_builds.sh
5. bash scripts/decompile.sh                     (set GHIDRA_HOME for pseudo-C; else objdump)
6. python3 scripts/run_pipeline.py --model qwen2.5-coder:14b --prompt cwe
7. python3 scripts/score.py                      (metrics + bootstrap/Wilson 95% CIs)

## Notes
- Stripping is applied to a COPY of each binary, so kept/stripped pairs share
  identical .text; symbols are the only difference.
- -U_FORTIFY_SOURCE -fno-stack-protector keep -O3 from changing the bug.
- verify_builds.sh flags any target whose bug it cannot trigger at -O0/-O3.
- score.py writes summary.json with per-condition CIs and paired-bootstrap factor effects.
- make_chart.py plots F1 by condition.
- Report is LaTeX in report_final/ (neuripslike.sty is a NeurIPS-style stand-in).

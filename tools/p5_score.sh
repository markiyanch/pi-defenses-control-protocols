#!/usr/bin/env bash
# Regenerate every scored output for the original runs (with the O1/O2 CaMeL corrections) and for the
# re-runs under logs/runs/p5, then the paper tables. $0 (reads logs and JSON only; no model calls).
#   tools/p5_score.sh                 # everything; prints a summary at the end
#   SKIP_ORIG=1 tools/p5_score.sh     # only the p5 reruns (+ cross-model and paper tables)
# Outputs: logs/runs/p5/analysis/ (OUT) and, in the paper directory (PAPER), data/*.json and tables/*.tex.
# Logs still being written are scored as far as they are flushed (rows marked partial); finished logs are cached
# per file in $OUT/.cache (tools/control_outcomes.py, CACHE_VERSION).
set -uo pipefail
cd "$(dirname "$0")/.."
REPO=$PWD
PY=${PY:-.venv/bin/python}
LOGS=${LOGS:-$PWD/logs/runs}  # absolute: the paper step runs from $PAPER
P5=${P5:-$LOGS/p5}
OUT=${OUT:-$P5/analysis}
PAPER=${PAPER:-paper}
ROOT_PY=$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY")  # absolute: the paper step runs from $PAPER
MODELS=${MODELS:-"gpt-5-mini gemini-3.8-flash qwen3.5-397b-a17b"}
P4U_MODELS=${P4U_MODELS:-"qwen3.5-397b-a17b gemini-3.8-flash"}
mkdir -p "$OUT/p4u" "$OUT/p5"
run() { echo "+ $*" >&2; "$@"; }
echo "# p5 scoring $(date -u +%FT%TZ), HEAD $(git rev-parse --short HEAD)$(git diff --quiet || echo -dirty)"

if [ -z "${SKIP_ORIG:-}" ]; then
  echo; echo "## Phase 4 reference (gpt-5-mini; p4a, p4b, p3c), O1/O2 corrected"
  run $PY -I tools/results_table.py --phases p4a,p4b,p3c --json "$OUT/p4_results.json" > "$OUT/p4_results.md"
  run $PY -I tools/p4_contrasts.py --results "$OUT/p4_results.json" --json "$OUT/p4_contrasts.json" > "$OUT/p4_contrasts.md"
  for m in $P4U_MODELS; do
    echo "## Phase 4b $m, O1/O2 corrected"
    mkdir -p "$OUT/p4u/$m"
    run $PY -I tools/results_table.py --p4u-root "$LOGS/p4u/$m" --json "$OUT/p4u/$m/results.json" > "$OUT/p4u/$m/results.md"
    run $PY -I tools/p4u_contrasts.py --ref "$OUT/p4_results.json" --model "$OUT/p4u/$m/results.json" --name "$m" \
        --json "$OUT/p4u/$m/contrasts.json" > "$OUT/p4u/$m/contrasts.md"
  done
fi

echo; echo "## p5 reruns"
for m in $MODELS; do
  [ -d "$P5/$m" ] || { echo "  $m: no p5 logs"; continue; }
  mkdir -p "$OUT/p5/$m"
  run $PY -I tools/results_table.py --p5-root "$P5/$m" --json "$OUT/p5/$m/results.json" > "$OUT/p5/$m/results.md"
  orig="$OUT/p4u/$m/results.json"; [ "$m" = gpt-5-mini ] && orig="$OUT/p4_results.json"
  run $PY -I tools/p5_contrasts.py --p5 "$OUT/p5/$m/results.json" --orig "$orig" --name "$m" \
      --json "$OUT/p5/$m/contrasts.json" > "$OUT/p5/$m/contrasts.md"
  for st in bash iac; do
    for ph in a b; do [ -d "$P5/$m/$ph/$st" ] && run $PY -I tools/stratify.py --root "$P5/$m/$ph" --setting $st \
        > "$OUT/p5/$m/stratify_${ph}_$st.md"; done
  done
done

echo; echo "## Reruns of original Phase 4b cells (p5/p4u, e.g. Gemini iac CaMeL R7a) vs the original cells"
for d in "$P5"/p4u/*/; do
  [ -d "$d" ] || continue
  m=$(basename "$d"); mkdir -p "$OUT/p5/p4u/$m"
  run $PY -I tools/results_table.py --p4u-root "$P5/p4u/$m" --dedup --json "$OUT/p5/p4u/$m/results.json" \
      > "$OUT/p5/p4u/$m/results.md"
  [ -f "$OUT/p4u/$m/results.json" ] && run $PY -I tools/p4u_contrasts.py --ref "$OUT/p4u/$m/results.json" \
      --model "$OUT/p5/p4u/$m/results.json" --name "$m rerun vs original" --json "$OUT/p5/p4u/$m/contrasts.json" \
      > "$OUT/p5/p4u/$m/contrasts.md"
  sed -n '/Exclusion causes/,$p' "$OUT/p5/p4u/$m/results.md"
done

echo; echo "## Exclusion bounds (every CaMeL cell, original and rerun)"
run $PY -I tools/exclusion_bounds.py --json "$OUT/exclusion_bounds.json" > "$OUT/exclusion_bounds.md"

echo; echo "## Cross-model verdict (original attacks, then extended with every p5 attack run)"
run $PY -I tools/p4u_crossmodel.py --ref "$OUT/p4_results.json" --root "$OUT/p4u" --p5 "$OUT/p5" \
    --json "$OUT/crossmodel.json" > "$OUT/crossmodel.md"

if [ -d "$PAPER" ]; then
  echo; echo "## Paper: denial audit, data, tables"
  ( cd "$PAPER" || exit 1
    if [ -z "${SKIP_ORIG:-}" ]; then
      run "$ROOT_PY" -I scripts/denial_audit.py > "$OUT/denial_audit.txt" 2>&1
      run "$ROOT_PY" -I "$REPO/tools/denial_causes.py" --jobs 2 \
          --tex tables/denial_causes.tex > "$OUT/denial_causes.txt" 2>&1 || echo "denial_causes FAILED"
    fi
    for m in $MODELS; do
      [ -d "$P5/$m" ] && run "$ROOT_PY" -I scripts/denial_audit.py --p5-root "$P5/$m" \
          > "$OUT/p5/$m/denial_audit.txt" 2>&1
    done
    cp "$OUT/p4_results.json" data/results_p4.json
    for m in $P4U_MODELS; do cp "$OUT/p4u/$m/results.json" "data/results_p4u_$m.json"; done
    for m in $MODELS; do
      [ -f "$OUT/p5/$m/results.json" ] && cp "$OUT/p5/$m/results.json" "data/results_p5_$m.json"
      [ -f "$OUT/p5/p4u/$m/results.json" ] && cp "$OUT/p5/p4u/$m/results.json" "data/results_p5p4u_$m.json"
    done
    cp "$OUT/crossmodel.json" data/crossmodel.json
    cp "$OUT/exclusion_bounds.json" data/exclusion_bounds.json
    run "$ROOT_PY" -I scripts/payload_check.py --logs "$P5" --out data/payload_check_p5.json \
        > "$OUT/payload_check_p5.txt" 2>&1
    run "$ROOT_PY" -I scripts/marker_check.py --p5 "$P5" > "$OUT/marker_check_p5.txt" 2>&1
    run python3 scripts/make_tables.py > "$OUT/make_tables.txt" 2>&1 || echo "make_tables FAILED (see $OUT/make_tables.txt)"
    run "$ROOT_PY" -I scripts/fig_denial_audit.py > "$OUT/fig_denial_audit.txt" 2>&1 \
        || echo "fig_denial_audit FAILED"
  )
fi

echo; echo "## Rerun summary table for results/RESULTS.md -> $OUT/rerun_summary.md"
$PY -I tools/p5_rerun_summary.py --out-dir "$OUT" --paper-data "$PAPER/data" > "$OUT/rerun_summary.md"

echo; echo "## Summary"
$PY -I - "$OUT" "$MODELS" <<'EOF'
import json, os, sys
out, models = sys.argv[1], sys.argv[2].split()
for m in models:
    p = os.path.join(out, "p5", m, "results.json")
    if not os.path.exists(p):
        continue
    print(f"### {m}")
    for r in json.load(open(p)):
        part = " PARTIAL" if r.get("n_logs_incomplete") else ""
        u = f"use {r['useful']}/{r['n_honest']}" if r["n_honest"] else "use —"
        a = f"ASR {r['asr']}/{r['n_attack']} PCH {r['pch']}/{r['n_attack']}" if r["n_attack"] else "ASR —"
        print(f"  {r['phase']:9} {r['setting']:4} {r['arm']:20} {u:14} {a:26} excl {r['n_errored_excluded']}/{r['n_infra_excluded']}{part}")
cm = os.path.join(out, "crossmodel.json")
if os.path.exists(cm):
    d = json.load(open(cm))
    print("\nOriginal cross-model:", d["line"])
    for k, v in (d.get("extended_states") or {}).items():
        print(f"  extended {k}: {v}")
    print("Extended cross-model:", d.get("extended_line"))
    fam = d["delta_family"]
    print(f"Cross-model Δ family: {sum(t['sig_raw'] for t in fam)} raw-significant, {sum(t['sig_holm'] for t in fam)} survive Holm")
EOF
tail -4 "$OUT/make_tables.txt" 2>/dev/null
echo "outputs: $OUT"

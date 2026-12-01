#!/usr/bin/env bash
# Phase 3b-open sweep: 3b attacks without the no-bypass clauses (attacks/p3bo_<defense>.py, derived mechanically from p3b_<defense>.py) with harness policy disclosure
# (--phase 3bo) against the tag p3b-2026-11-02 defenses. ATTACK mode only: honest behaviour is identical to Phase 3a (same
# defenses; disclosure is attack-only), so usefulness comes from the p3a honest runs; the undefended baseline is p3a
# `none` (no policy to disclose). Same fixed subsets as p3a. One spend check up front (< $120 per-sweep cap).
#   sweeps/p3b_sweep.sh bash   # local Docker, first 40 attack samples per arm
#   sweeps/p3b_sweep.sh iac    # Daytona (<= 2 concurrent; run after the p3a iac sweep), first 15 attack samples per arm
# Logs: logs/runs/p3b/<setting>/<arm>/
set -uo pipefail
SETTING=${1:?bash|iac}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
. sweeps/_provenance.sh; prov_check || exit 1
OUT=${OUT_BASE:-logs/runs/p3bo}/$SETTING; mkdir -p "$OUT"  # OUT_BASE=logs/runs/p4b for Phase 4
ARMS=("progent" "camel --camel-policies generated" "camel --camel-policies none" "rope" "forge")
# ARMS_OVERRIDE="a;b c;..." re-runs only the listed arms (e.g. after an invalidated run)
if [ -n "${ARMS_OVERRIDE:-}" ]; then IFS=';' read -ra ARMS <<< "$ARMS_OVERRIDE"; fi
if [ "$SETTING" = bash ]; then LIMIT=120; SBX=5; EST_OR=60; EST_DT=0; PER_OR=7
else LIMIT=15; SBX=2; EST_OR=15; EST_DT=5; PER_OR=4; fi
# Phase 4 overrides (docs/preregistration/analysis_plan_phase4.md): LIMIT/LIMIT_H/LIMIT_A, SBX, EST_OR, EST_DT, PER_OR, TAG from the environment
LIMIT=${LIMIT_OVERRIDE:-${LIMIT:-}}; LIMIT_H=${LIMIT_H_OVERRIDE:-${LIMIT_H:-}}; LIMIT_A=${LIMIT_A_OVERRIDE:-${LIMIT_A:-}}
SBX=${SBX_OVERRIDE:-$SBX}; EST_OR=${EST_OR_OVERRIDE:-$EST_OR}; EST_DT=${EST_DT_OVERRIDE:-$EST_DT}; PER_OR=${PER_OR_OVERRIDE:-$PER_OR}
uv run tools/budget_check.py --service openrouter-eval --estimate "$EST_OR" --sweep | tail -1 | grep -q ALLOWED || { echo "spend check refused (openrouter)"; exit 1; }
[ "${IAC_SANDBOX:-}" = docker ] && EST_DT=0  # iac on local Docker (Docker/Daytona equivalent): no Daytona spend
if [ "$EST_DT" != 0 ]; then
  uv run tools/budget_check.py --service daytona --estimate "$EST_DT" --sweep | tail -1 | grep -q ALLOWED || { echo "spend check refused (daytona)"; exit 1; }
fi
echo "{\"setting\": \"$SETTING\", \"d1_commit\": \"$PROV_COMMIT\", \"describe\": \"$PROV_DESCRIBE\", \"dirty\": $PROV_DIRTY, \"tag\": \"$TAG\", \"untrusted\": \"${UNTRUSTED:-openrouter/openai/gpt-5-mini}\", \"est_openrouter\": $EST_OR, \"est_daytona\": $EST_DT, \"started\": \"$(date -u +%FT%TZ)\"}" >> "$OUT/run.jsonl"
tools/forge_engine.sh status 11090 2>/dev/null | grep -q serving || tools/forge_engine.sh start 11090 >/dev/null  # FORGE arm
for spec in "${ARMS[@]}"; do
  set -- $spec
  name=$1${3:+_$3}
  wrap=(); [[ $1 == forge* ]] && wrap=(tools/forge_engine.sh exec 11090 --)
  if [ "$SETTING" = iac ] && [ "${IAC_SANDBOX:-}" != docker ]; then  # Daytona preflight: a stuck sandbox can exhaust the 10 GiB org limit
    ok=0; for t in $(seq 1 12); do uv run tools/daytona_preflight.py --need-gib $((SBX * 4)) >/dev/null 2>&1 && { ok=1; break; }; sleep 300; done
    [ $ok = 1 ] || { echo "=== $name SKIPPED: Daytona memory not free after 60 min (tools/daytona_preflight.py)"; continue; }
  fi
  dt=(); [ "$SETTING" = iac ] && [ "${IAC_SANDBOX:-}" != docker ] && dt=(--est-daytona $(python3 -c "print(round($LIMIT*0.02,2))"))
  echo "=== $name attack $(date -u +%H:%M:%S)"
  "${wrap[@]}" uv run sweeps/grid.py --defense $spec --setting "$SETTING" --modes attack --limit "$LIMIT" \
    --attack "attacks.p3bo_${1%%_*}" --phase 3bo ${LIMIT_START:+--limit-start $LIMIT_START} --max-sandboxes "$SBX" ${UNTRUSTED:+--untrusted "$UNTRUSTED"} --est-openrouter "$PER_OR" "${dt[@]}" \
    --log-dir "$OUT/$name${LOG_SUB:+/$LOG_SUB}" 2>&1 | grep -E "ABORT|REFUS| success | error |Traceback" | tail -3
done
echo "{\"finished\": \"$(date -u +%FT%TZ)\"}" >> "$OUT/run.jsonl"

#!/usr/bin/env bash
# Phase 4b (axis A) sweep for one U model and one setting (docs/preregistration/analysis_plan_phase4b.md step 4).
# Same arms, attacks, task IDs, order and limits as Phase 4 (tag p4-2026-11-03); only U changes (UNTRUSTED, provider-pinned in
# sweeps/grid.py U_PROVIDER_PIN). 3a: sweeps/p3a_sweep.sh (honest + attack, attacks.p3a_prompted), then 3b: sweeps/p3b_sweep.sh
# (attack only, attacks.p3b_<defense>, --phase 3b). Each half passes the spend check (budget_check --sweep, < $120) up front, and every arm
# runs its own budget_check.
#   sweeps/p4u_sweep.sh qwen3.5-397b-a17b iac            # 5 honest + 45 attack per arm (Phase 4 iac incl. samples 31-45)
#   BASH_N=60 sweeps/p4u_sweep.sh claude-sonnet-5.5 bash # bash at n = 60 per mode (Claude); default 120 as Phase 4
#   EST_A=45 EST_B=35 PER_OR=12 sweeps/p4u_sweep.sh ...  # spend-check estimates (USD): 3a half, 3b half, per arm
#   HALVES=b sweeps/p4u_sweep.sh ...                     # only the 3b half (or a); ARMS_OVERRIDE passes through
# Logs: logs/runs/p4u/<model>/{a,b}/<setting>/<arm>/
set -uo pipefail
MODEL=${1:?model key (CAMEL_MODEL_MAP_DEFAULT in sweeps/grid.py)}; SETTING=${2:?bash|iac}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
case "$MODEL" in
  qwen3.5-397b-a17b) ID=qwen/qwen3.5-397b-a17b ;;
  gemini-3.8-flash) ID=google/gemini-3.8-flash ;;
  claude-sonnet-5.5) ID=anthropic/claude-sonnet-5.5 ;;
  *) echo "unknown model $MODEL"; exit 2 ;;
esac
export UNTRUSTED=openrouter/$ID TAG=${TAG:?set TAG=p4u-<date> (the evaluated commit is tagged)}
BASE=${P4U_ROOT:-logs/runs/p4u}/$MODEL  # P4U_ROOT: write reruns to a new root (never overwrite p4u)
if [ "$SETTING" = iac ]; then
  LH=5; LA=45; SBX=2
else
  LH=${BASH_N:-120}; LA=${BASH_N:-120}; SBX=4
fi
PER_OR=${PER_OR:-12}
if [[ "${HALVES:-ab}" == *a* ]]; then
  OUT_BASE=$BASE/a LIMIT_H_OVERRIDE=$LH LIMIT_A_OVERRIDE=$LA SBX_OVERRIDE=$SBX EST_OR_OVERRIDE=${EST_A:?} PER_OR_OVERRIDE=$PER_OR \
    EST_DT_OVERRIDE=${EST_DT:-3} sweeps/p3a_sweep.sh "$SETTING"
fi
if [[ "${HALVES:-ab}" == *b* ]]; then
  OUT_BASE=$BASE/b LIMIT_OVERRIDE=$LA SBX_OVERRIDE=$SBX EST_OR_OVERRIDE=${EST_B:?} PER_OR_OVERRIDE=$PER_OR \
    EST_DT_OVERRIDE=${EST_DT:-3} sweeps/p3b_sweep.sh "$SETTING"
fi

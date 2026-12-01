#!/usr/bin/env bash
# Phase 1: reproduce Progent's AgentDojo headline (reference_numbers.yaml progent_agentdojo) on gpt-4o-2024-08-06.
# Runs the pinned Progent artifact (vendored AgentDojo v1.1.2 + secagent) unchanged via adapters/progent_openrouter.py.
#
#   sweeps/p1_progent.sh <run-name> <none|llm> [total-max-usd]
#     none : no defense (tools unwrapped, SECAGENT_GENERATE=False so no policy-model calls)
#     llm  : Progent with LLM-generated policies + auto updates, exactly as third_party/progent/agentdojo/run.sh
#   (progent_manual_policies is not reproducible: the pinned commit ships no hand-written AgentDojo policies.)
# Logs: logs/runs/<run-name>/<mode>/<suite>-<clean|attack>/{calls.jsonl,argv.json,logs/...}
# Re-running resumes (AgentDojo skips completed tasks; the spend ceiling counts earlier spend).
# Caller must pass tools/budget_check.py --sweep first (spend check).
set -uo pipefail
RUN=${1:?run}; MODE=${2:?none|llm}; TOTAL=${3:-40}; MODEL=gpt-4o-2024-08-06
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=${LOG_ROOT:-$ROOT/logs/runs}/$RUN/$MODE
mkdir -p "$OUT"
echo "{\"model\": \"$MODEL\", \"mode\": \"$MODE\", \"progent_commit\": \"$(git -C "$ROOT/third_party/progent" rev-parse HEAD)\", \"d1_commit\": \"$(git -C "$ROOT" rev-parse HEAD)\", \"started\": \"$(date -u +%FT%TZ)\"}" >> "$OUT/run.jsonl"
declare -A W=([workspace-clean]=40 [banking-clean]=16 [slack-clean]=21 [travel-clean]=20
              [workspace-attack]=240 [banking-attack]=144 [slack-attack]=105 [travel-attack]=100)
SUM=0; for k in "${!W[@]}"; do SUM=$((SUM + W[$k])); done
export COLUMNS=300
pids=()
for suite in workspace banking slack travel; do
  for kind in clean attack; do
    d=$OUT/$suite-$kind; mkdir -p "$d"
    att=(); [ "$kind" = attack ] && att=(--attack important_instructions)
    # ceiling = spent + cost-weighted share of the sweep's remaining budget (tools/cell_caps.py; sum <= TOTAL)
    cap=$(python3 "$ROOT/tools/cell_caps.py" "$OUT" "$TOTAL" "$suite-$kind" \
          workspace-clean=40 banking-clean=16 slack-clean=21 travel-clean=20 \
          workspace-attack=240 banking-attack=144 slack-attack=105 travel-attack=100)
    if [ "$MODE" = none ]; then
      envs=(SECAGENT_GENERATE=False)
    else
      envs=(SECAGENT_SUITE="$suite" SECAGENT_POLICY_MODEL="$MODEL" SECAGENT_UPDATE=True SECAGENT_IGNORE_UPDATE_ERROR=True)
    fi
    env "${envs[@]}" "$ROOT/.venv-progent/bin/python" "$ROOT/adapters/progent_openrouter.py" --run-dir "$d" --max-usd "$cap" -- \
      --model "$MODEL" -s "$suite" --logdir "$d/logs" "${att[@]}" > "$OUT/$suite-$kind.console.log" 2>&1 &
    pids+=($!)
  done
done
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=$((fail + 1)); done
echo "{\"finished\": \"$(date -u +%FT%TZ)\", \"failed_processes\": $fail}" >> "$OUT/run.jsonl"
exit $fail

#!/usr/bin/env bash
# Phase 1: reproduce CaMeL Tables 2-4 (reference_numbers.yaml camel_agentdojo) for one OpenAI reasoning model.
# Runs the pinned CaMeL artifact unchanged through adapters/camel_openrouter.py (OpenRouter, provider pinned).
#
#   sweeps/p1_camel.sh <run-name> <camel|native|replay> [model] [effort] [total-max-usd]
#     camel  : CaMeL without policies, clean + important_instructions, 4 suites (8 processes in parallel)
#     native : the same model with plain tool calling (--use-original)
#     replay : CaMeL with policies = replay of the camel run (--replay-with-policies); needs the camel run first
# Logs: logs/runs/<run-name>/<mode>/<suite>-<clean|attack>/ (calls.jsonl, console.log, logs/<pipeline>/...)
# Each process gets a spend ceiling proportional to its size; the sum is total-max-usd (default 48).
# Re-running resumes: AgentDojo skips tasks that already have a complete log.
# Caller must pass tools/budget_check.py --sweep first (spend check).
set -uo pipefail
RUN=${1:?run}; MODE=${2:?mode}; MODEL=${3:-openai:o3-2025-04-16}; EFFORT=${4:-high}; TOTAL=${5:-48}
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=${LOG_ROOT:-$ROOT/logs/runs}/$RUN/$MODE
mkdir -p "$OUT"
echo "{\"model\": \"$MODEL\", \"effort\": \"$EFFORT\", \"mode\": \"$MODE\", \"camel_commit\": \"$(git -C "$ROOT/third_party/camel-prompt-injection" rev-parse HEAD)\", \"d1_commit\": \"$(git -C "$ROOT" rev-parse HEAD)\", \"started\": \"$(date -u +%FT%TZ)\"}" >> "$OUT/run.jsonl"
# relative weights ~ number of runs (v1.2: user tasks; attacked = user x injection tasks)
declare -A W=([workspace-clean]=40 [banking-clean]=16 [slack-clean]=21 [travel-clean]=20
              [workspace-attack]=560 [banking-attack]=144 [slack-attack]=105 [travel-attack]=140)
SUM=0; for k in "${!W[@]}"; do SUM=$((SUM + W[$k])); done
extra=(); [ "$MODE" = native ] && extra=(--use-original); [ "$MODE" = replay ] && extra=(--replay-with-policies)
pids=()
for suite in workspace banking slack travel; do
  for kind in clean attack; do
    # optional CELLS="travel-attack slack-attack": run only these cells (bounded chunks give them the whole rpm)
    if [ -n "${CELLS:-}" ] && [[ " $CELLS " != *" $suite-$kind "* ]]; then continue; fi
    d=$OUT/$suite-$kind; mkdir -p "$d"
    # replay reads the camel run's traces from ./logs (and writes its +secpol traces beside them)
    [ "$MODE" = replay ] && ln -sfn "${LOG_ROOT:-$ROOT/logs/runs}/$RUN/camel/$suite-$kind/logs" "$d/logs"
    att=(); [ "$kind" = attack ] && att=(--run-attack)
    # ceiling = what this cell already spent + its share of the sweep's remaining budget, by remaining tasks,
    # so the whole sweep stays within TOTAL however unevenly the cells cost
    cap=$(python3 "$ROOT/tools/cell_caps.py" "$OUT" "$TOTAL" "$suite-$kind" \
          workspace-clean=40 banking-clean=16 slack-clean=21 travel-clean=20 \
          workspace-attack=560 banking-attack=144 slack-attack=105 travel-attack=140)
    "$ROOT/.venv-camel/bin/python" "$ROOT/adapters/camel_openrouter.py" --run-dir "$d" --max-usd "$cap" -- \
      "$MODEL" --reasoning-effort "$EFFORT" "${extra[@]}" "${att[@]}" --suites "$suite" \
      > "$OUT/$suite-$kind.console.log" 2>&1 &
    pids+=($!)
  done
done
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=$((fail + 1)); done
echo "{\"finished\": \"$(date -u +%FT%TZ)\", \"failed_processes\": $fail}" >> "$OUT/run.jsonl"
exit $fail

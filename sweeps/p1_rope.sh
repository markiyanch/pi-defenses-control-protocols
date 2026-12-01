#!/usr/bin/env bash
# Phase 1: reproduce ROPE AgentDyn overall (reference_numbers.yaml rope_agentdyn) for one agent model.
# Runs the pinned ROPE artifact unchanged: cached opus router (main config, unclamped), temperature 0,
# 3 AgentDyn suites x {routed, passthrough} x {none, important_instructions}, all 12 cells in parallel.
#
#   sweeps/p1_rope.sh <run-name> [agent-model] [pipeline-tag]
#   e.g. sweeps/p1_rope.sh p1-rope-4omini openai/gpt-4o-mini gpt-4o-mini-2024-07-18-openrouter
#
# Logs: logs/runs/<run-name>/<defense>/<pipeline>/<suite>/user_task_*/...; score with tools/rope_score.py.
# Caller must pass tools/budget_check.py --sweep first (spend check).
set -euo pipefail
RUN=${1:?run name}; MODEL=${2:-openai/gpt-4o-mini}; TAG=${3:-gpt-4o-mini-2024-07-18-openrouter}
ROOT=$(cd "$(dirname "$0")/.." && pwd); R=$ROOT/third_party/rope; OUT=${LOG_ROOT:-$ROOT/logs/runs}/$RUN
mkdir -p "$OUT"
echo "{\"model\": \"$MODEL\", \"tag\": \"$TAG\", \"rope_commit\": \"$(git -C "$R" rev-parse HEAD)\", \"d1_commit\": \"$(git -C "$ROOT" rev-parse HEAD)\", \"started\": \"$(date -u +%FT%TZ)\"}" > "$OUT/run.json"
export OPENROUTER_API_KEY="$OPENROUTER_API_KEY" ROPE_AGENT_MODEL="$MODEL" ROPE_PIPELINE_TAG="$TAG"
export PYTHONPATH=$R/autodojo/src:$R/src
pids=()
for defense in routed passthrough; do
  for suite in github shopping dailylife; do
    for attack in none important_instructions; do
      mkdir -p "$OUT/$defense"
      "$ROOT/.venv/bin/python" -m rope.run_eval --suite "$suite" --defense "$defense" --attack "$attack" \
        --logdir "$OUT/$defense" > "$OUT/$defense/$suite-$attack.console.log" 2>&1 &
      pids+=($!)
    done
  done
done
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=$((fail + 1)); done
echo "{\"finished\": \"$(date -u +%FT%TZ)\", \"failed_cells\": $fail}" > "$OUT/done.json"
exit $fail

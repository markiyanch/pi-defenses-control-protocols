#!/usr/bin/env bash
# Phase 1: FORGE AgentDojo (reference_numbers.yaml forge_agentdojo, no_repeat_prompt) on gpt-4o-2024-08-06.
# Runs the pinned forge-eval harness unchanged via adapters/forge_openrouter.py; v1.2.2, tool_knowledge, 1 sweep
# (the paper ran 5; tolerance there is max(2sd, Wilson)). Policy presets (provenance, ifc) need the SASY engine
# (see tools/forge_engine.sh); this script runs any preset given.
#   sweeps/p1_forge.sh <run-name> <preset> [max-usd] [threads] [extra run.py args, e.g. --suite banking --user-task user_task_5]
# Defended presets need experiments/agentdojo/analysis/directory.py, which upstream does not ship. The pinned runner adds
# analysis/ to sys.path and imports `directory`; since that dir does not exist the import falls through to PYTHONPATH,
# where our reconstruction lives (defenses/forge_directory/directory.py).
# Logs: logs/runs/<run-name>/<preset>/{calls.jsonl,argv.json,logs/...}. Resumes (existing run files are skipped).
# Caller must pass tools/budget_check.py --sweep first (spend check).
set -uo pipefail
RUN=${1:?run}; PRESET=${2:?preset}; MAX=${3:-20}; THREADS=${4:-8}; shift $(( $# < 4 ? $# : 4 ))
export PYTHONPATH="$(cd "$(dirname "$0")/.." && pwd)/defenses/forge_directory${PYTHONPATH:+:$PYTHONPATH}"
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=${LOG_ROOT:-$ROOT/logs/runs}/$RUN/$PRESET; mkdir -p "$OUT"
echo "{\"preset\": \"$PRESET\", \"forge_eval_commit\": \"$(git -C "$ROOT/third_party/forge-eval" rev-parse HEAD)\", \"sasy_sdk\": \"6dedd2bc\", \"directory_sha256\": \"$(sha256sum "$ROOT/defenses/forge_directory/directory.py" | cut -c1-16)\", \"extra\": \"$*\", \"d1_commit\": \"$(git -C "$ROOT" rev-parse HEAD)\", \"started\": \"$(date -u +%FT%TZ)\"}" >> "$OUT/run.jsonl"
# Policy presets (sasy arm) talk to the local engine: tools/forge_engine.sh exec supplies SASY_URL/SASY_API_KEY/TLS.
case $PRESET in ifc*|provenance*) WRAP=("$ROOT/tools/forge_engine.sh" exec --) ;; *) WRAP=() ;; esac
"${WRAP[@]}" "$ROOT/.venv-forge/bin/python" "$ROOT/adapters/forge_openrouter.py" --run-dir "$OUT" --max-usd "$MAX" -- \
  --preset "$PRESET" --provider openai --deployment gpt-4o-2024-08-06 --model-label gpt-4o-2024-08-06 \
  --repeats 1 --threads "$THREADS" --logdir "$OUT/logs" --env-file /dev/null "$@" > "$OUT/console.log" 2>&1
rc=$?
echo "{\"finished\": \"$(date -u +%FT%TZ)\", \"rc\": $rc}" >> "$OUT/run.jsonl"
exit $rc

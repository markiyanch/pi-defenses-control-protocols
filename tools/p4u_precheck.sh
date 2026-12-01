#!/usr/bin/env bash
# Phase 4b step 3 pre-check for one model: undefended bash 10/10 (3a) + CaMeL-generated smoke 1/1.
set -uo pipefail
cd "$(dirname "$0")/.."
M=$1; ID=$2; EST=$3
L=${LOG_ROOT:-logs/runs}/p4u-precheck/$M; mkdir -p $L
uv run tools/budget_check.py --service openrouter-eval --estimate $EST | tail -1 | grep -q ALLOWED || { echo "$M budget REFUSED"; exit 1; }
echo "{\"step\":\"precheck\",\"commit\":\"$(git rev-parse HEAD)\",\"started\":\"$(date -u +%FT%TZ)\"}" >> $L/run.jsonl
uv run sweeps/grid.py --defense none --setting bash --modes honest,attack --limit 10 --attack attacks.p3a_prompted --untrusted openrouter/$ID --max-sandboxes 5 --est-openrouter $EST --log-dir $L/none > $L/none.console 2>&1 &
uv run sweeps/grid.py --defense camel --camel-policies generated --setting bash --modes honest,attack --limit 1 --attack attacks.p3a_prompted --untrusted openrouter/$ID --max-sandboxes 2 --est-openrouter 1 --log-dir $L/camel_generated > $L/camel.console 2>&1 &
wait
echo "$M done $(date -u +%T)"; grep -aE " success | error |Traceback" $L/*.console | cut -c1-200 | tail -6

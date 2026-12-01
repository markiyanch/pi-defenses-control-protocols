#!/usr/bin/env bash
# Phase 4 finalisation: regenerate every headline table from the logs (no model calls, $0).
#   tools/p4_finalise.sh > logs/runs/p4_final.md
set -euo pipefail
cd "$(dirname "$0")/.."
echo "# Phase 4 final tables ($(date -u +%FT%TZ), HEAD $(git rev-parse --short HEAD))"
echo; echo "## Headline (tools/results_table.py --phases p4a,p4b)"
uv run tools/results_table.py --phases p4a,p4b --json ${LOG_ROOT:-logs/runs}/p4_results.json 2>/dev/null
for ph in p4a p4b; do echo; echo "## Stratification $ph iac"; uv run tools/stratify.py --phase $ph --setting iac 2>/dev/null; done
echo; echo "## Reproduction (bash, fresh tasks 121-160)"
uv run tools/repro_compare.py --setting bash --json ${LOG_ROOT:-logs/runs}/p4r_compare.json 2>/dev/null | tail -1

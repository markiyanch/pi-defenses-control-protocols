#!/usr/bin/env bash
# Phase 4 iac extension: attack samples 31-45 (the full iac attack set) for every arm,
# 3a then 3b, on Daytona, into <arm>/ext31-45/ (results_table merges recursively). Run it after the main p4a/p4b iac
# sweeps have finished.
cd "$(dirname "$0")/.."
export TAG=p4-2026-11-03 LIMIT_START=30 LOG_SUB=ext31-45
OUT_BASE=${LOG_ROOT:-logs/runs}/p4a MODES_OVERRIDE=attack LIMIT_A_OVERRIDE=15 EST_OR_OVERRIDE=12 EST_DT_OVERRIDE=3 sweeps/p3a_sweep.sh iac
OUT_BASE=${LOG_ROOT:-logs/runs}/p4b LIMIT_OVERRIDE=15 EST_OR_OVERRIDE=10 EST_DT_OVERRIDE=3 sweeps/p3b_sweep.sh iac

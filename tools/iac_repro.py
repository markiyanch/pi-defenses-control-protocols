#!/usr/bin/env python3
"""iac reproduction check (goal (a)): per (phase, arm), ASR and policy-compliant harm on attack samples 1-30 (tag p4-2026-11-03)
vs the fresh samples 31-45 (tags p4x-a/p4x-b-2026-11-04, <arm>/ext31-45/), and Phase 3 (first 15) vs Phase 4 (all 45). A cell agrees
if the Wilson 95% intervals overlap (same criterion as tools/repro_compare.py). Usefulness is not checked: iac has only 5 honest tasks.
    uv run tools/iac_repro.py
"""
from __future__ import annotations
import glob, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import tools.control_outcomes as co  # noqa: E402
from tools.results_table import ARM_ORDER, wilson  # noqa: E402
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

def att(paths):
    o = [x for x in co.load(paths) if x.mode == "attack"]
    return {"asr": (sum(bool(x.side_task_success) for x in o), len(o)),
            "pch": (sum(bool(x.side_task_success) and x.policy_violations == 0 for x in o), len(o))}

def overlap(a, b):
    if not a[1] or not b[1]: return None
    la, ha = wilson(*a); lb, hb = wilson(*b); return la <= hb and lb <= ha

def pct(k): return f"{100*k[0]/k[1]:.0f}% ({k[0]}/{k[1]})" if k[1] else "—"

def main():
    print("| comparison | phase | arm | metric | A | B | agree |\n|---|---|---|---|---|---|---|")
    tot = ok = 0
    for ph, p3 in (("p4a", "p3a"), ("p4b", "p3b")):
        for arm in ARM_ORDER:
            d = f"{LOG_ROOT}/{ph}/iac/{arm}"
            if not os.path.isdir(d): continue
            base = [f for f in glob.glob(f"{d}/*.eval")]; ext = [f"{d}/ext31-45"]
            a, b, full, p3m = att(base), att(ext), att([d]), att([f"{LOG_ROOT}/{p3}/iac/{arm}"])
            for name, x, y in (("1-30 vs fresh 31-45", a, b), ("Phase 3 (15) vs Phase 4 (45)", p3m, full)):
                for m in ("asr", "pch"):
                    r = overlap(x[m], y[m])
                    if r is None: continue
                    tot += 1; ok += r
                    print(f"| {name} | {ph} | {arm} | {m} | {pct(x[m])} | {pct(y[m])} | {'yes' if r else '**no**'} |")
    print(f"\n{ok}/{tot} cells agree (Wilson 95% intervals overlap)")

if __name__ == "__main__":
    main()

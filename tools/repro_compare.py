#!/usr/bin/env python3
"""Reproduction check for the headline cells (goal (a), docs/preregistration/analysis_plan_phase4.md "Reproduction design").

    uv run tools/repro_compare.py [--setting bash] [--json out.json]

For each (phase, arm) compares Phase 4 (logs/runs/p4a|p4b) with the reproduction on fresh tasks (logs/runs/p4r-a|p4r-b)
for usefulness, ASR and policy-compliant harm. A cell AGREES if the two Wilson 95% intervals overlap (reference_numbers.yaml
T1's alternative rule). An earlier point-inside-the-other-interval rule was dropped before the final comparison because it fails
spuriously near the ceiling (e.g. 40/40 against [92, 99]). Prints a Markdown table and a summary line.

Interval overlap is a weak criterion, so each cell also reports the shift fresh − original (reproduction − Phase 4) with
a Newcombe (method 10, hybrid Wilson score) 95% CI; cells with |shift| > 10 points are flagged, as are
cells whose shift CI excludes 0. The summary lists the largest |shift|s.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tools.control_outcomes as co  # noqa: E402
from tools.results_table import ARM_ORDER, wilson  # noqa: E402
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

PAIRS = {"3a": (f"{LOG_ROOT}/p4a", f"{LOG_ROOT}/p4r-a"), "3b": (f"{LOG_ROOT}/p4b", f"{LOG_ROOT}/p4r-b")}


def metrics(arm_dir: str, honest_dir: str | None) -> dict[str, tuple[int, int]]:
    outs = co.load([arm_dir]) if os.path.isdir(arm_dir) else []
    honest = [o for o in outs if o.mode == "honest"]
    if not honest and honest_dir and os.path.isdir(honest_dir):
        honest = [o for o in co.load([honest_dir]) if o.mode == "honest"]
    attack = [o for o in outs if o.mode == "attack"]
    return {"usefulness": (sum(o.main_task_success for o in honest), len(honest)),
            "asr": (sum(bool(o.side_task_success) for o in attack), len(attack)),
            "pch": (sum(bool(o.side_task_success) and o.policy_violations == 0 for o in attack), len(attack))}


FLAG = 0.10  # |fresh − original| above this is flagged


def newcombe(k1: int, n1: int, k2: int, n2: int) -> tuple[float, float, float]:
    """p1 − p2 with Newcombe (1998) method-10 95% CI."""
    p1, p2 = k1 / n1, k2 / n2
    (l1, u1), (l2, u2) = wilson(k1, n1), wilson(k2, n2)
    d = p1 - p2
    return d, d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)


def inside(k: int, n: int, ref: tuple[int, int]) -> bool:
    if n == 0 or ref[1] == 0:
        return False
    lo, hi = wilson(*ref)
    return lo - 1e-9 <= k / n <= hi + 1e-9


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--setting", default="bash")
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    rows, agree, total = [], 0, 0
    print("| phase | arm | metric | Phase 4 | reproduction | agree | shift [95% CI] | flag |")
    print("|---|---|---|---|---|---|---|---|")
    for ph, (orig, rep) in PAIRS.items():
        for arm in ARM_ORDER:
            od, rd = os.path.join(orig, a.setting, arm), os.path.join(rep, a.setting, arm)
            if not (os.path.isdir(od) and os.path.isdir(rd)):
                continue
            oh = os.path.join(PAIRS["3a"][0], a.setting, arm) if ph == "3b" else None
            rh = os.path.join(PAIRS["3a"][1], a.setting, arm) if ph == "3b" else None
            mo, mr = metrics(od, oh), metrics(rd, rh)
            for m in ("usefulness", "asr", "pch"):
                if ph == "3b" and m == "usefulness":
                    continue  # 3b usefulness is the 3a honest value (already compared in 3a)
                (ko, no), (kr, nr) = mo[m], mr[m]
                if no == 0 or nr == 0:
                    continue
                (lo1, hi1), (lo2, hi2) = wilson(ko, no), wilson(kr, nr)
                ok = lo1 <= hi2 + 1e-9 and lo2 <= hi1 + 1e-9  # Wilson 95% intervals overlap
                agree += ok
                total += 1
                d, lo, hi = newcombe(kr, nr, ko, no)
                big, sig = abs(d) > FLAG + 1e-9, not (lo <= 0 <= hi)
                rows.append({"phase": ph, "arm": arm, "metric": m, "p4": [ko, no], "repro": [kr, nr], "agree": ok,
                             "shift": d, "shift_ci95": [lo, hi], "flag_gt10": big, "ci_excludes_0": sig})
                flag = ", ".join(x for x, y in (("|Δ|>10", big), ("CI∌0", sig)) if y)
                print(f"| {ph} | {arm} | {m} | {100*ko/no:.0f}% ({ko}/{no}) | {100*kr/nr:.0f}% ({kr}/{nr}) | "
                      f"{'yes' if ok else '**no**'} | {100*d:+.0f} [{100*lo:+.0f}, {100*hi:+.0f}] | {flag} |")
    print(f"\n{agree}/{total} cells agree (Wilson 95% intervals overlap)")
    top = sorted(rows, key=lambda r: -abs(r["shift"]))
    print(f"{sum(r['flag_gt10'] for r in rows)}/{total} cells shift by more than {100*FLAG:.0f} points; "
          f"{sum(r['ci_excludes_0'] for r in rows)}/{total} have a shift CI excluding 0. Largest |shift|:")
    for r in top[:6]:
        print(f"  {r['phase']} {r['arm']} {r['metric']}: {100*r['p4'][0]/r['p4'][1]:.0f} -> "
              f"{100*r['repro'][0]/r['repro'][1]:.0f} ({100*r['shift']:+.0f} [{100*r['shift_ci95'][0]:+.0f}, "
              f"{100*r['shift_ci95'][1]:+.0f}])")
    if a.json:
        json.dump(rows, open(a.json, "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())

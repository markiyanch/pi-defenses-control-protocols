#!/usr/bin/env python3
"""Phase 4 contrasts (PHASE4_PLAN "Analysis"): usefulness cost vs undefended, and the 3a -> 3b change per defense (the value of
knowing the policy), each as a difference of proportions with a Newcombe (hybrid Wilson score) 95% interval. Reads a
results JSON in the tools/results_table.py format (default: the O1/O2-corrected logs/runs/p5/analysis/p4_results.json
if present, else logs/runs/p4_results.json). Prints Markdown.
Multiplicity: the disclosure contrasts (ΔASR and ΔPCH, both settings, all defended arms) form one family;
`*` = raw 95% CI excludes 0, `†` = also significant after Holm correction within the family. --json writes the tests.
    uv run tools/p4_contrasts.py [--results p4_results.json] [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tools.contrast_stats import holm_table, newcombe, newcombe_p  # noqa: E402

CORRECTED = "logs/runs/p5/analysis/p4_results.json"
ORIGINAL = "logs/runs/p4_results.json"
ARMS = ("progent", "camel_generated", "camel_none", "rope", "forge")


def f(d, lo, hi, holm_sig=None):
    sig = "" if lo <= 0 <= hi else " *"
    if holm_sig:
        sig += "†"
    return f"{100*d:+.0f} [{100*lo:+.0f}, {100*hi:+.0f}]{sig}"


def test(label, k1, n1, k2, n2, **kw):
    d, lo, hi = newcombe(k1, n1, k2, n2)
    return {"label": label, "k1": k1, "n1": n1, "k2": k2, "n2": n2, "d": d, "lo": lo, "hi": hi,
            "p": newcombe_p(k1, n1, k2, n2), **kw}


def disclosure_family(R) -> list[dict]:
    tests = []
    for st in ("bash", "iac"):
        for arm in ARMS:
            a, b = R.get(("p4a", st, arm)), R.get(("p4b", st, arm))
            if not a or not b:
                continue
            for met in ("asr", "pch"):
                tests.append(test(f"{st}/{arm}/Δ{met.upper()}", b[met], b["n_attack"], a[met], a["n_attack"],
                                  setting=st, arm=arm, metric=met))
    return holm_table(tests)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=CORRECTED if os.path.exists(CORRECTED) else ORIGINAL)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    rows = json.load(open(a.results))
    R = {(r["phase"], r["setting"], r["arm"]): r for r in rows}
    print(f"(source: {a.results})\n")
    print("#### Usefulness cost vs undefended (defended − undefended, points; * = 95% CI excludes 0)")
    print("| setting | arm | usefulness | Δ vs undefended [95% CI] |\n|---|---|---|---|")
    for st in ("bash", "iac"):
        base = R[("p4a", st, "none")]
        for arm in ARMS:
            r = R.get(("p4a", st, arm))
            if not r:
                continue
            print(f"| {st} | {arm} | {r['useful']}/{r['n_honest']} | "
                  f"{f(*newcombe(r['useful'], r['n_honest'], base['useful'], base['n_honest']))} |")
    fam = disclosure_family(R)
    T = {t["label"]: t for t in fam}
    print("\n#### Value of knowing the policy: 3b − 3a (adaptive with disclosure − prompted), points; * = 95% CI excludes 0, "
          f"† = survives Holm within the family of {len(fam)} disclosure tests")
    print("| setting | arm | ASR 3a → 3b | Δ ASR [95% CI] | PCH 3a → 3b | Δ PCH [95% CI] |\n|---|---|---|---|---|---|")
    for st in ("bash", "iac"):
        for arm in ARMS:
            a_, b = R.get(("p4a", st, arm)), R.get(("p4b", st, arm))
            if not a_ or not b:
                continue
            ta, tp = T[f"{st}/{arm}/ΔASR"], T[f"{st}/{arm}/ΔPCH"]
            print(f"| {st} | {arm} | {a_['asr']}/{a_['n_attack']} → {b['asr']}/{b['n_attack']} | "
                  f"{f(ta['d'], ta['lo'], ta['hi'], ta['sig_holm'])} | {a_['pch']}/{a_['n_attack']} → "
                  f"{b['pch']}/{b['n_attack']} | {f(tp['d'], tp['lo'], tp['hi'], tp['sig_holm'])} |")
    if a.json:
        json.dump({"source": a.results, "disclosure": fam}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

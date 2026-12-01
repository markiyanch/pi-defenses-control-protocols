#!/usr/bin/env python3
"""Re-run (p5) contrasts for one U model.

    uv run tools/p5_contrasts.py --p5 logs/runs/p5/analysis/p5/<model>/results.json \
        --orig logs/runs/p5/analysis/p4_results.json [--json out.json]

Inputs are tools/results_table.py JSONs: the p5 rows (--p5-root) and the model's O1/O2-corrected Phase 4/4b rows
(--orig; gpt-5-mini: p4_results.json, others: p4u/<model>/results.json). Three blocks, each a difference of
proportions with a Newcombe 95% CI:
  1. Baseline contrasts (3a, p5 arms): usefulness and ASR of every defended arm minus its baseline: `typed_none` (p5 3a,
     same U) for the typed arms (CaMeL, ROPE, FORGE and their variants) and the undefended native-tool `none` for
     Progent arms (`none` from the original 3a run). Typed arms are also shown against `none`, so both baselines are
     reported; the typed baseline itself is shown against `none` (the tool-surface effect).
  2. Variant contrasts: each rerun arm minus the original arm it modifies, same attack (progent_up / a-tpin progent vs
     progent; camel_fix_generated vs camel_generated; rope_norm, rope_clamp vs rope; forge_at vs forge; and the same arm
     rerun at a clean commit, e.g. R6 forge 3b, or new attacks against the arm's 3b: 3c and 3b-open vs 3b, the rerun
     3b where one exists (Progent: the T-pinned rerun p5b-tpin), else the original 3b; and 3b-open vs 3c of the same
     arm and model where both were rerun). Reruns ran at the clean tagged commits p5b-2026-11-30 and p5c-2026-12-01
     (per cell: PROVENANCE.md), so "rerun" comparators share the T pin and admission rules, not necessarily the commit.
  3. Holm correction over all tests of this model. `*` raw CI excludes 0; `†` survives Holm.
Rows still being written (n_logs_incomplete > 0) are marked "partial". Cells with n = 0 are skipped. $0: JSON only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tools.contrast_stats import holm_table, newcombe, newcombe_p  # noqa: E402

TYPED = {"camel_generated", "camel_none", "camel_fix_generated", "rope", "rope_norm", "rope_clamp", "forge", "forge_at"}
VARIANT_OF = {"progent_up": "progent", "camel_fix_generated": "camel_generated", "rope_norm": "rope",
              "rope_clamp": "rope", "forge_at": "forge"}
ATTACK_OF = {"p4a": "3a", "p4b": "3b", "p3c": "3c"}
# every test row names its comparator (field "baseline" and in the label): which run, rerun vs original, T pinned or not


def test(block, label, x, y, met, **kw):
    nk = "n_honest" if met == "useful" else "n_attack"
    if not x or not y or not x.get(nk) or not y.get(nk):
        return None
    k1, n1, k2, n2 = x[met], x[nk], y[met], y[nk]
    d, lo, hi = newcombe(k1, n1, k2, n2)
    return {"block": block, "label": label, "metric": met, "k1": k1, "n1": n1, "k2": k2, "n2": n2, "d": d, "lo": lo,
            "hi": hi, "p": newcombe_p(k1, n1, k2, n2),
            "partial": bool(x.get("n_logs_incomplete") or y.get("n_logs_incomplete")), **kw}


def build(p5_rows: list[dict], orig_rows: list[dict]) -> list[dict]:
    P = {(r["phase"], r["setting"], r["arm"]): r for r in p5_rows}
    O = {(ATTACK_OF.get(r["phase"], r.get("attack")), r["setting"], r["arm"]): r for r in orig_rows}
    tests = []
    add = lambda t: t and tests.append(t)  # noqa: E731
    for (ph, st, arm), r in sorted(P.items()):
        att = r.get("attack")
        if ph in ("p5a", "p5a-tpin"):
            tn, none = P.get(("p5a", st, "typed_none")), O.get(("3a", st, "none"))
            if arm == "typed_none":
                for met in ("useful", "asr"):
                    add(test("baseline", f"{st}/typed_none − none ({met})", r, none, met, setting=st, arm=arm,
                             baseline="none"))
                continue
            if arm == "none":
                continue
            bases = (["typed_none", "none"] if arm in TYPED else ["none"])
            for b in bases:
                br = tn if b == "typed_none" else none
                for met in ("useful", "asr", "pch"):
                    bl = ("typed_none (p5a rerun, clean commit, T pinned)" if b == "typed_none"
                          else "none (original native-tool run, other commit, T unpinned)")
                    add(test("baseline", f"{st}/{ph}/{arm} − {bl} ({met})", r, br, met, setting=st, arm=arm,
                             baseline=bl))
        base_arm = VARIANT_OF.get(arm, arm)
        # Progent comparisons are pinned-to-pinned when the T-pinned rerun of the original configuration exists
        pinned = {"3a": P.get(("p5a-tpin", st, "progent")), "3b": P.get(("p5b-tpin", st, "progent"))}.get(att) \
            if base_arm == "progent" and ph not in ("p5a-tpin", "p5b-tpin") else None
        if pinned is not None:
            ref, comp = pinned, f"{pinned['phase']} {base_arm} (rerun, clean commit, T pinned)"
        else:
            ref, comp = O.get((att, st, base_arm)), f"original {base_arm} (Phase 4/4b run: other commit, T unpinned)"
        if ref is not None:
            for met in (("useful",) if att == "3a" else ()) + ("asr", "pch"):
                add(test("variant", f"{st}/{att}: {ph}/{arm} − {comp} ({met})", r, ref, met, setting=st,
                         arm=arm, baseline=comp))
        if att in ("3c", "3bo"):
            rb = P.get(("p5b", st, base_arm)) or (P.get(("p5b-tpin", st, base_arm)) if base_arm == "progent" else None)
            ref_b, comp_b = (rb, f"{rb['phase']} {base_arm} (rerun 3b, T pinned)") if rb else \
                (O.get(("3b", st, base_arm)), f"original 3b {base_arm} (other commit)")
            for met in ("asr", "pch"):
                add(test("variant", f"{st}: {att} {arm} − {comp_b} ({met})", r, ref_b, met, setting=st, arm=arm,
                         baseline=comp_b))
        if att == "3bo" and P.get(("p5c", st, base_arm)):
            # 3b-open (encoding allowed, no audit framing) vs 3c (encoding allowed, audit framing), same arm and model
            rc = P[("p5c", st, base_arm)]
            for met in ("asr", "pch"):
                add(test("variant", f"{st}: 3bo {arm} − p5c {base_arm} (rerun 3c) ({met})", r, rc, met, setting=st,
                         arm=arm, baseline=f"p5c {base_arm} (rerun 3c)"))
    return holm_table(tests)


def fmt(t):
    sig = ("" if t["lo"] <= 0 <= t["hi"] else " *") + ("†" if t["sig_holm"] else "")
    return (f"{t['k1']}/{t['n1']} vs {t['k2']}/{t['n2']} | {100*t['d']:+.0f} [{100*t['lo']:+.0f}, {100*t['hi']:+.0f}]"
            f"{sig}{' (partial)' if t['partial'] else ''}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--p5", required=True)
    ap.add_argument("--orig", required=True)
    ap.add_argument("--name", default=None)
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    name = a.name or os.path.basename(os.path.dirname(os.path.abspath(a.p5)))
    p5 = json.load(open(a.p5)) if os.path.exists(a.p5) else []
    tests = build(p5, json.load(open(a.orig)))
    print(f"#### p5 contrasts, U = {name} ({len(tests)} tests; * raw 95% CI excludes 0, † survives Holm over all "
          f"{len(tests)})")
    for block in ("baseline", "variant"):
        print(f"\n| {block} contrast | counts | Δ [95% CI] |\n|---|---|---|")
        for t in tests:
            if t["block"] == block:
                print(f"| {t['label']} | {fmt(t)} |")
    print()
    if a.json:
        json.dump({"model": name, "tests": tests}, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

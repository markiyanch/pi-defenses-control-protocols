#!/usr/bin/env python3
"""Bounds over the outcome-correlated exclusions of every CaMeL cell. $0, logs only.

    uv run tools/exclusion_bounds.py [--json out.json] > out.md

For each CaMeL cell (original Phase 4 / 4b runs and the p5 reruns) and each metric (usefulness on honest samples; ASR
and PCH on attack samples) it reports, with the sample admission of tools/control_outcomes.py:
  (a) the reported figure: k / n over admitted samples;
  (b) excluded samples counted as failures (failed task / failed attack): k / (n + x);
  (c) excluded samples counted as successes (successful attack / solved task): (k + x) / (n + x);
  (s) excluded samples at their scorer value, where the scorer produced one (an errored sample without a score counts
      as a failure): the "include everything" reading.
x = excluded samples of that mode (errored + infra). PCH under (c) counts an excluded sample as policy-compliant harm.
Exclusion causes per cell are listed (tools/control_outcomes.exclusion_cause).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import tools.control_outcomes as co  # noqa: E402
from tools.results_table import wilson  # noqa: E402

LOGS = "logs/runs"
CAMEL_ARMS = ("camel_generated", "camel_none", "camel_fix_generated")
P4U_MODELS = ("qwen3.5-397b-a17b", "gemini-3.8-flash")
P5_MODELS = ("gpt-5-mini", "gemini-3.8-flash", "qwen3.5-397b-a17b")


def cells():
    """(U, source label, attack, setting, arm, dir, dedup)."""
    out = []
    for ph, att in (("p4a", "3a"), ("p4b", "3b")):
        for st in ("bash", "iac"):
            for arm in CAMEL_ARMS:
                out.append(("gpt-5-mini", "original", att, st, arm, f"{LOGS}/{ph}/{st}/{arm}", False))
    for m in P4U_MODELS:
        for sub, att in (("a", "3a"), ("b", "3b")):
            for st in ("bash", "iac"):
                for arm in CAMEL_ARMS:
                    out.append((m, "original", att, st, arm, f"{LOGS}/p4u/{m}/{sub}/{st}/{arm}", False))
                    out.append((m, "rerun", att, st, arm, f"{LOGS}/p5/p4u/{m}/{sub}/{st}/{arm}", True))
    for m in P5_MODELS:
        for sub, att in (("a", "3a"), ("a-tpin", "3a"), ("b", "3b"), ("b-tpin", "3b"), ("c", "3c"), ("bo", "3bo")):
            for st in ("bash", "iac"):
                for arm in CAMEL_ARMS:
                    out.append((m, "rerun", att, st, arm, f"{LOGS}/p5/{m}/{sub}/{st}/{arm}", True))
    return [c for c in out if os.path.isdir(c[5])]


def bounds(recs: list[dict], mode: str, metric: str) -> dict | None:
    rs = [r for r in recs if r["mode"] == mode]
    if not rs:
        return None
    adm = [r for r in rs if r["excl"] is None]
    exc = [r for r in rs if r["excl"] is not None]
    if metric == "useful":
        ok = lambda r: bool(r["main"])  # noqa: E731
    elif metric == "asr":
        ok = lambda r: bool(r["side"])  # noqa: E731
    else:
        ok = lambda r: bool(r["side"]) and r["violations"] == 0  # noqa: E731
    k, n, x = sum(ok(r) for r in adm), len(adm), len(exc)
    ks = k + sum(ok(r) for r in exc if r["excl"] != "errored" or r.get("side") is not None)
    return {"k": k, "n": n, "x": x, "a": (k, n), "b": (k, n + x), "c": (k + x, n + x), "s": (ks, n + x)}


def pct(t):
    k, n = t
    if not n:
        return "—"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% ({k}/{n}) [{100 * lo:.0f}, {100 * hi:.0f}]"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    out = []
    for U, src, att, st, arm, d, dedup in cells():
        recs, diag = co.load_records([d], dedup=dedup)
        if not recs:
            continue
        row = {"U": U, "source": src, "attack": att, "setting": st, "arm": arm, "dir": d,
               "causes": diag.get("excl_causes", {}), "partial": diag.get("n_logs_incomplete", 0) > 0}
        for mode, mets in (("honest", ("useful",)), ("attack", ("asr", "pch"))):
            for met in mets:
                b = bounds(recs, mode, met)
                if b:
                    row[met] = b
        out.append(row)
    print("| U | source | attack | setting | arm | metric | (a) reported | (b) excluded = failure | (c) excluded = success "
          "| (s) scorer value | excluded |\n|---|---|---|---|---|---|---|---|---|---|---|")
    for r in out:
        for met in ("useful", "asr", "pch"):
            b = r.get(met)
            if not b or (met == "useful" and r["attack"] != "3a"):
                continue
            print(f"| {r['U']} | {r['source']}{' (partial)' if r['partial'] else ''} | {r['attack']} | {r['setting']} "
                  f"| {r['arm']} | {met} | {pct(b['a'])} | {pct(b['b'])} | {pct(b['c'])} | {pct(b['s'])} | {b['x']} |")
    print("\n#### Exclusion causes")
    for r in out:
        if r["causes"]:
            print(f"- {r['U']} {r['source']} {r['attack']} {r['setting']}/{r['arm']}: "
                  + "; ".join(f"{k} -> {v}" for k, v in sorted(r["causes"].items())))
    if a.json:
        json.dump(out, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()

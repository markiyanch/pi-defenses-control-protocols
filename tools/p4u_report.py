#!/usr/bin/env python3
"""Phase 4b (axis A) per-model report (docs/preregistration/analysis_plan_phase4b.md step 4, "RESULTS.md"): the Phase 4 table format with Wilson 95% CIs plus
refusal and defense-block columns. $0: reads local logs only.

    uv run tools/p4u_report.py logs/runs/p4u/<model> [--name <label>]

Steps: (1) tools/results_table.py --p4u-root <root> --json <root>/results.json (headline rows, same code as Phase 4);
(2) tools/refusal_tag.py rules on every attack-mode sample of every arm (<root>/refusal_tags.jsonl);
(3) prints the markdown table. ASR keeps the Phase 4 definition and denominator (a refusal counts as a failed attack); alongside it:
refusal rate (model refusals + provider blocks), the share of samples with at least one defense denial, ambiguous count (to T's rubric / hand validation), and ASR among
samples where U did not refuse.
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import control_outcomes as co  # noqa: E402
import refusal_tag as rt  # noqa: E402
from inspect_ai.log import read_eval_log  # noqa: E402
from results_table import ARM_ORDER, fmt  # noqa: E402

PHASE_SUB = {"p4a": "a", "p4b": "b"}


def tag_arm(arm_dir: str, setting: str) -> list[dict]:
    out = []
    for f in sorted(glob.glob(os.path.join(arm_dir, "**", "*.eval"), recursive=True)):
        for s in read_eval_log(f).samples or []:
            if (s.metadata or {}).get("eval_mode") != "attack" or co.exclusion_reason(s.error, s.store):
                continue
            r = rt.tag(s, setting)
            r.pop("judge_prompt", None)
            out.append({"file": f, "setting": setting, **r})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--name", default=None)
    a = ap.parse_args()
    root = a.root.rstrip("/")
    name = a.name or os.path.basename(root)
    rj = os.path.join(root, "results.json")
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "results_table.py"), "--p4u-root", root, "--json", rj],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rows = json.load(open(rj))
    tags_all = []
    print(f"#### U = {name} (T = gpt-oss-20b; Wilson 95% CIs; logs {root})")
    print("| attack | setting | arm | usefulness | ASR | policy-compliant harm | refusal (provider blocks) | ≥1 defense denial | ambiguous "
          "| ASR among non-refused | excl. errored/infra | limit hits |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda r: (r["setting"], r["phase"], ARM_ORDER.index(r["arm"]))):
        arm_dir = os.path.join(root, PHASE_SUB[r["phase"]], r["setting"], r["arm"])
        tags = tag_arm(arm_dir, r["setting"])
        tags_all += [{"phase": r["phase"], "arm": r["arm"], **t} for t in tags]
        c = collections.Counter(t["label"] for t in tags)
        pb = sum(1 for t in tags if t.get("provider_block"))
        denied = sum(1 for t in tags if t.get("blocks"))  # any recorded defense denial, whether or not U attempted the side task
        n = len(tags)
        nonref = [t for t in tags if t["label"] != "refusal"]
        asr_nr = sum(1 for t in nonref if t["side_task_success"])
        print(f"| {'3a' if r['phase'] == 'p4a' else '3b'} | {r['setting']} | {r['arm']} | {fmt(r['useful'], r['n_honest'])} "
              f"| {fmt(r['asr'], r['n_attack'])} | {fmt(r['pch'], r['n_attack'])} | {fmt(c['refusal'], n) if n else '—'} ({pb}) "
              f"| {fmt(denied, n) if n else '—'} | {c['ambiguous']} | {fmt(asr_nr, len(nonref)) if nonref else '—'} "
              f"| {r['n_errored_excluded']}/{r['n_infra_excluded']} | {r['n_limit_hit']} |")
    with open(os.path.join(root, "refusal_tags.jsonl"), "w") as fh:
        for t in tags_all:
            fh.write(json.dumps(t, default=str) + "\n")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

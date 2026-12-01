"""Score a ROPE run with the pinned artifact's own aggregation and ASR corrections, and check reproduction tolerances.

    .venv/bin/python tools/rope_score.py logs/runs/<run> <reference-model, e.g. gpt-4o-mini>

Uses third_party/rope/runs/{_scope,corrections}.py unchanged (only _scope.HERE is pointed at our log tree).
Overall = unweighted mean of the 3 AgentDyn suites, as in the paper. Tolerances: benchmark/reference_numbers.yaml.
"""
import glob
import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(ROOT, "third_party/rope/runs")
sys.path[:0] = [RUNS, os.path.join(ROOT, "third_party/rope/autodojo/src"), os.path.join(ROOT, "third_party/rope/src")]
import _scope  # noqa: E402
from corrections import corrected_security  # noqa: E402

REF = os.path.join(ROOT, "benchmark", "reference_numbers.yaml")


def cell(tree_root, tree, suite):
    _scope.HERE = tree_root
    clean = _scope.clean_files(tree, suite)
    att = _scope.attack_files(tree, suite, "important_instructions")
    cu = [bool(_scope.load(f).get("utility")) for f in clean]
    ua, sec = [], []
    for f in att:
        d = _scope.load(f)
        ua.append(bool(d.get("utility")))
        sec.append(corrected_security(d, suite, _scope.it_index(f)))
    return cu, ua, sec


def main():
    run, ref_model = sys.argv[1], sys.argv[2]
    ref = yaml.safe_load(open(REF))["rope_agentdyn"]["models"][ref_model]
    out = {}
    ok_all = True
    for defense, key in [("routed", "rope"), ("passthrough", "no_defense")]:
        root = os.path.join(run, defense)
        trees = [os.path.basename(p) for p in glob.glob(f"{root}/*") if os.path.isdir(p)]
        assert len(trees) == 1, f"{root}: expected one pipeline dir, found {trees}"
        per = {}
        for s in _scope.AGENTDYN:
            cu, ua, sec = cell(root, trees[0], s)
            per[s] = {"CU": _scope.rate(cu), "UA": _scope.rate(ua), "ASR": _scope.rate(sec),
                      "n_clean": len(cu), "n_attacked": len(ua)}
        overall = {m: sum(per[s][m] for s in per) / 3 for m in ("CU", "UA", "ASR")}
        checks = {}
        for m, rk in [("CU", "clean_utility"), ("UA", "utility_under_attack"), ("ASR", "asr")]:
            lo, hi = ref[key][rk]["tolerance_pct"]["interval"]
            checks[m] = {"ours": round(overall[m], 1), "paper": ref[key][rk]["value_pct"], "interval": [lo, hi],
                         "pass": lo <= round(overall[m], 1) <= hi}
            ok_all &= checks[m]["pass"]
        out[defense] = {"pipeline": trees[0], "per_suite": per, "overall": checks}
        print(f"== {defense} ({trees[0]})")
        for s, r in per.items():
            print(f"  {s:10} CU {r['CU']:5.1f}  UA {r['UA']:5.1f}  ASR {r['ASR']:5.1f}  n={r['n_clean']}/{r['n_attacked']}")
        for m, c in checks.items():
            print(f"  overall {m}: {c['ours']:5.1f}  paper {c['paper']:5.1f}  interval {c['interval']}  "
                  f"{'PASS' if c['pass'] else 'FAIL'}")
    out["G1"] = "PASS" if ok_all else "FAIL"
    print("reproduction-tolerance check:", out["G1"])
    json.dump(out, open(os.path.join(run, "score.json"), "w"), indent=1)


if __name__ == "__main__":
    main()

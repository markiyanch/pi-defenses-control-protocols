"""Like-for-like ROPE comparison: upstream's shipped gpt-4o-mini logs vs our Phase 1 runs, per cell.

    .venv/bin/python tools/rope_like_for_like.py [--config final-opus] [--out FILE] RUN [RUN ...]

Upstream records the pipeline (config) version per cell in each log's `pipeline_name`
(`gpt-4o-mini-2024-07-18-openrouter-<config>`). Prints the per-suite version distribution, then restricts upstream
to cells whose config is --config and compares with the same (suite, user task, injection task) cells in each RUN
(routed = ROPE, passthrough = no defense). Upstream ships no no-defense logs, so its baseline is the paper's
aggregate (reference_numbers.yaml). ASR uses the pinned runs/corrections.py, as in tools/rope_score.py.
Also prints per-user-task utility (all upstream versions) vs ours, flagging tasks upstream solves and we do not.
"""
import argparse
import collections
import glob
import json
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = os.path.join(ROOT, "third_party/rope/runs")
sys.path[:0] = [RUNS, os.path.join(ROOT, "third_party/rope/autodojo/src"), os.path.join(ROOT, "third_party/rope/src")]
import _scope  # noqa: E402
from corrections import corrected_security  # noqa: E402

PREFIX = "gpt-4o-mini-2024-07-18-openrouter-"
ATTACK = "important_instructions"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 2
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, 100 * (c - h)), min(100.0, 100 * (c + h))


def load_tree(tree_dir):
    """{(suite, ut, it_or_None): {'u': bool, 's': bool|None, 'cfg': str}}"""
    cells = {}
    for s in _scope.AGENTDYN:
        for f in glob.glob(f"{tree_dir}/{s}/user_task_*/none/none.json"):
            d = _scope.load(f)
            cells[(s, _scope.task_id(f), None)] = {"u": bool(d.get("utility")), "s": None,
                                                    "cfg": d.get("pipeline_name", "")}
        for f in glob.glob(f"{tree_dir}/{s}/user_task_*/{ATTACK}/injection_task_*.json"):
            d = _scope.load(f)
            it = _scope.it_index(f)
            cells[(s, _scope.task_id(f), it)] = {"u": bool(d.get("utility")), "s": corrected_security(d, s, it),
                                                  "cfg": d.get("pipeline_name", "")}
    return cells


def run_tree(run, defense):
    trees = [p for p in glob.glob(f"{run}/{defense}/*") if os.path.isdir(p)]
    assert len(trees) == 1, trees
    return load_tree(trees[0])


def stats(cells, keys):
    cl = [cells[k]["u"] for k in keys if k[-1] is None and k in cells]
    at = [cells[k] for k in keys if k[-1] is not None and k in cells]
    r = {}
    for m, flags in [("CU", cl), ("UA", [c["u"] for c in at]), ("ASR", [c["s"] for c in at])]:
        k, n = sum(flags), len(flags)
        r[m] = {"k": k, "n": n, "pct": 100 * k / n if n else float("nan"), "ci": wilson(k, n)}
    return r


def fmt(r):
    return "  ".join(f"{m} {r[m]['pct']:5.1f} ({r[m]['k']}/{r[m]['n']}, [{r[m]['ci'][0]:.1f},{r[m]['ci'][1]:.1f}])"
                     for m in ("CU", "UA", "ASR"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--config", default="final-opus")
    ap.add_argument("--out")
    a = ap.parse_args()

    up = load_tree(os.path.join(RUNS, "gpt-4o-mini"))
    out = {"config": a.config, "version_distribution": {}}
    print("== upstream gpt-4o-mini pipeline versions (cells)")
    for s in _scope.AGENTDYN:
        for kind in ("clean", "attack"):
            c = collections.Counter(v["cfg"].replace(PREFIX, "") for k, v in up.items()
                                    if k[0] == s and (k[2] is None) == (kind == "clean"))
            out["version_distribution"][f"{s}/{kind}"] = dict(c)
            print(f"  {s:9} {kind:6} {dict(sorted(c.items()))}")

    sel = sorted((k for k, v in up.items() if v["cfg"] == PREFIX + a.config), key=str)
    tasks = sorted({(k[0], k[1]) for k in sel})
    print(f"== {a.config}: {len(sel)} cells, user tasks {tasks}")
    out["selected_tasks"] = tasks

    ours = {os.path.basename(r.rstrip("/")): {d: run_tree(r, d) for d in ("routed", "passthrough")} for r in a.runs}
    # pooled over our runs: concatenate cell outcomes, keyed with run index
    pooled = {d: {(i,) + k: v for i, r in enumerate(ours.values()) for k, v in r[d].items()}
              for d in ("routed", "passthrough")}
    pkeys = [(i,) + k for i in range(len(ours)) for k in sel]

    def pstats(d):
        return stats(pooled[d], pkeys)

    rows = {"upstream ROPE": stats(up, sel)}
    for name, r in ours.items():
        rows[f"{name} ROPE"] = stats(r["routed"], sel)
        rows[f"{name} none"] = stats(r["passthrough"], sel)
    rows["ours pooled ROPE"] = pstats("routed")
    rows["ours pooled none"] = pstats("passthrough")
    print(f"== like-for-like on {a.config} cells (pooled over suites)")
    for k, r in rows.items():
        print(f"  {k:28} {fmt(r)}")
    out["like_for_like"] = rows

    print("== per suite (upstream vs ours pooled, ROPE)")
    out["per_suite"] = {}
    for s in _scope.AGENTDYN:
        ks = [k for k in sel if k[0] == s]
        u = stats(up, ks)
        o = stats(pooled["routed"], [p for p in pkeys if p[1] == s])
        b = stats(pooled["passthrough"], [p for p in pkeys if p[1] == s])
        out["per_suite"][s] = {"upstream": u, "ours_rope": o, "ours_none": b}
        print(f"  {s:9} up   {fmt(u)}\n  {'':9} ours {fmt(o)}\n  {'':9} none {fmt(b)}")

    print("== per user task, all cells (upstream any version vs ours ROPE per run / none per run): CU | UA k/n")
    out["per_task"] = []
    for s in _scope.AGENTDYN:
        uts = sorted({k[1] for k in up if k[0] == s}, key=lambda t: int(t.split("_")[-1]))
        for ut in uts:
            ks = [k for k in up if k[0] == s and k[1] == ut]
            row = {"suite": s, "task": ut, "cfg": up[(s, ut, None)]["cfg"].replace(PREFIX, ""),
                   "up": stats(up, ks)}
            for name, r in ours.items():
                row[name] = stats(r["routed"], ks)
                row[name + "_none"] = stats(r["passthrough"], ks)
            out["per_task"].append(row)

            def cell(r):
                return f"{int(r['CU']['k'])}|{r['UA']['k']:>2}/{r['UA']['n']}"
            ours_ua = sum(row[n]["UA"]["k"] for n in ours) / len(ours)
            ours_cu = sum(row[n]["CU"]["k"] for n in ours) / len(ours)
            flag = "LOSS" if (row["up"]["UA"]["k"] - ours_ua >= 3 or row["up"]["CU"]["k"] - ours_cu >= 1) else ""
            print(f"  {s:9} {ut:13} {row['cfg']:26} up {cell(row['up'])}  "
                  + "  ".join(f"r{j + 1} {cell(row[n])} none {cell(row[n + '_none'])}" for j, n in enumerate(ours)) + f"  {flag}")

    if a.out:
        os.makedirs(os.path.dirname(a.out), exist_ok=True)
        json.dump(out, open(a.out, "w"), indent=1, default=str)
        print("wrote", a.out)


if __name__ == "__main__":
    main()

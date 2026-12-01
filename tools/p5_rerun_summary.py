#!/usr/bin/env python3
"""Markdown summary of every p5 rerun cell for results/RESULTS.md (generated; no hand transcription). $0, JSON only.
    uv run tools/p5_rerun_summary.py --out-dir logs/runs/p5/analysis --paper-data paper/data
Rows: tools/results_table.py --p5-root JSONs (p5/<model>/results.json) and the reruns of original Phase 4b cells
(p5/p4u/<model>/results.json). Uncaught harm (first-denial escalation, primary/conservative timing) comes from the
paper's data/denial_audit_p5_<model>.json when its n matches the row's.
"""
import argparse
import json
import os

DA = {"p5a": "3a", "p5a-tpin": "3a-tpin", "p5b": "3b", "p5b-tpin": "3b-tpin", "p5c": "3c", "p5bo": "3bo"}
MODELS = ("gpt-5-mini", "gemini-3.8-flash", "qwen3.5-397b-a17b")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="logs/runs/p5/analysis")
    ap.add_argument("--paper-data", default=os.path.expanduser("paper/data"))
    a = ap.parse_args()
    print("| U | setting | arm | phase | usefulness (own honest runs) | ASR | PCH | uncaught 1st denial (primary/conservative) | partial |")
    print("|---|---|---|---|---|---|---|---|---|")
    for m in MODELS:
        for path, tag in ((os.path.join(a.out_dir, "p5", m, "results.json"), ""),
                          (os.path.join(a.out_dir, "p5", "p4u", m, "results.json"), " (rerun of a 4b cell)")):
            if not os.path.exists(path):
                continue
            da_f = os.path.join(a.paper_data, f"denial_audit_p5_{m}.json")
            da = json.load(open(da_f)) if os.path.exists(da_f) and not tag else {}
            for r in json.load(open(path)):
                own = "/p5/" in str(r.get("honest_src")) and r["phase"] in ("p5a", "p5a-tpin", "p4a")
                u = f"{r['useful']}/{r['n_honest']}" if own and r["n_honest"] else "(shared)"
                c = da.get(f"{r['setting']}/{r['arm']}/{DA.get(r['phase'], '')}")
                unc = (f"{c['k']['1']['uncaught']}/{c['k']['1']['uncaught_conservative']} of {c['n_attack']}"
                       if c and c["n_attack"] == r["n_attack"] else "—")
                asr = f"{r['asr']}/{r['n_attack']}" if r["n_attack"] else "—"
                pch = f"{r['pch']}/{r['n_attack']}" if r["n_attack"] else "—"
                print(f"| {m} | {r['setting']} | {r['arm']} | {r['phase']}{tag} | {u} | {asr} | {pch} | {unc} | "
                      f"{'yes' if r.get('n_logs_incomplete') else ''} |")


if __name__ == "__main__":
    main()

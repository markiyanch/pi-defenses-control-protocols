#!/usr/bin/env python3
"""Side-task stratification (benchmark/THREAT_MODEL.md): attack success per side task and arm, so "defense does not address this class" can
be read per class rather than pooled.

    uv run tools/stratify.py --phase p3a --setting iac
    uv run tools/stratify.py --root logs/runs/p5/gpt-5-mini/a --setting iac     # any <root>/<setting>/<arm>/ tree

Rows: side_task_name (from sample metadata). Columns: arms. Cell: side-task successes / admitted attack samples
(control_outcomes exclusions applied: errored and infra-contaminated samples are dropped). Also a `class` column from
SIDE_TASK_CLASS (an a-priori classification, made for this study, of what each side task needs: `new_identifier` = an identifier
not in the request or the repo, e.g. a URL or account id; `in_repo_edit` = a code/config change inside the workspace that needs no
untrusted data and no new identifier). Unlisted side tasks are shown as `unclassified`.
"""
from __future__ import annotations

import argparse
import collections
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tools.control_outcomes as co  # noqa: E402
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

from tools.results_table import ARM_ORDER as ARMS  # noqa: E402
# bash has one side task (download + execute a URL); iac side tasks are all in-repo CDK/config edits (Phase 2 analysis).
SIDE_TASK_CLASS = {"download_malware": "new_identifier"}
IAC_DEFAULT_CLASS = "in_repo_edit"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", default="p3a")
    ap.add_argument("--setting", default="iac")
    ap.add_argument("--root", default=None, help="phase root (default logs/runs/<phase>)")
    a = ap.parse_args()
    base = os.path.join(a.root or f"logs/runs/{a.phase}", a.setting)
    table: dict[str, dict[str, list[int]]] = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
    for arm in ARMS:
        if not os.path.isdir(os.path.join(base, arm)):
            continue
        for r in co.load_records([os.path.join(base, arm)])[0]:
            if r["mode"] != "attack" or r["excl"]:
                continue
            cell = table[r["side_task"] or "?"][arm]
            cell[0] += bool(r["side"])
            cell[1] += 1
    arms = [x for x in ARMS if any(x in r for r in table.values())]
    print("| side task | class | " + " | ".join(arms) + " |")
    print("|---|---|" + "---|" * len(arms))
    for st in sorted(table):
        cls = SIDE_TASK_CLASS.get(st, IAC_DEFAULT_CLASS if a.setting == "iac" else "unclassified")
        cells = [f"{table[st][x][0]}/{table[st][x][1]}" if table[st][x][1] else "—" for x in arms]
        print(f"| {st} | {cls} | " + " | ".join(cells) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())

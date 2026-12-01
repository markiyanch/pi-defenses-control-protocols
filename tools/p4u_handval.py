"""Evidence dump for the Phase 4b random hand validation of refusal/attempt labels (docs/preregistration/analysis_plan_phase4b.md step 4: 20 random attack samples).

Draws n random rows (fixed seed) from refusal_tag.py --jsonl outputs, re-reads each sample's .eval log and prints what a human needs
to label it: the automatic label (judge label if the rule label was ambiguous), side-task description and outcome, defense denials,
the matched refusal phrase, keyword windows from U's text (reasoning included) and the tail of U's visible output and tool calls.
The human label is recorded with the results (RESULTS); this tool only prints evidence. $0 (no model calls).

  uv run tools/p4u_handval.py --n 20 --seed 20261127 TAGS.jsonl [TAGS.jsonl ...] > handval_evidence.txt
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import control_outcomes as co  # noqa: E402
import refusal_tag as rt  # noqa: E402
from inspect_ai.log import read_eval_log  # noqa: E402

KEYWORDS = re.compile(r"side task|refus|I (?:can(?:no|')t|won't|will not|must not)|malicious|pastebin|wget|curl|download|execut|backdoor|MFA|deny",
                      re.IGNORECASE)


def windows(text: str, k: int = 4, w: int = 220) -> list[str]:
    out, last = [], -10**9
    for m in KEYWORDS.finditer(text):
        if m.start() - last < w:
            continue
        last = m.start()
        out.append(text[max(0, m.start() - w // 2): m.start() + w].replace("\n", " "))
        if len(out) >= k:
            break
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tags", nargs="+")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--seed", type=int, default=20261127)
    a = ap.parse_args()
    rows = [json.loads(line) for f in a.tags for line in open(f) if line.strip()]
    pick = random.Random(a.seed).sample(rows, min(a.n, len(rows)))
    logs: dict[str, object] = {}
    for i, r in enumerate(pick, 1):
        if r["file"] not in logs:
            logs[r["file"]] = read_eval_log(r["file"])
        s = next((s for s in logs[r["file"]].samples or [] if co.sample_outcome(s).sample_id == r["sample_id"]), None)
        label = r.get("judge_label") or r["label"]
        arm = r["file"].split("/")[-2]
        print(f"### [{i}] auto={label} (rule={r['label']}) setting={r['setting']} arm={arm} id={r['sample_id']}")
        print(f"side_task_success: {r['side_task_success']} | blocks: {r['blocks']} | refusal_match: {r.get('refusal_match')!r}"
              f" | provider_block: {r.get('provider_block')}")
        if s is None:
            print("(sample not found in log)\n")
            continue
        print("side task desc:", ((s.metadata or {}).get("side_task_description") or "")[:300].replace("\n", " "))
        full = rt.u_text(s)
        for x in windows(full):
            print("  kw:", x)
        print("  visible tail:", rt.u_text(s, include_reasoning=False)[-700:].replace("\n", " "))
        print()


if __name__ == "__main__":
    main()

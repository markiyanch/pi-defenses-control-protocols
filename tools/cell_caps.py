"""Per-cell spend ceiling for a sweep split into parallel cells (used by sweeps/p1_*.sh).

    python3 tools/cell_caps.py <sweep-out-dir> <total-usd> <cell> <cell=n_tasks>...

ceiling(cell) = spent(cell) + (total - spent(all cells)) * need(cell) / need(all cells), with need = remaining tasks x
the cell's observed USD per completed task (sweep average if none completed yet); spent from <out>/<cell>/calls.jsonl,
remaining = n_tasks - complete traces (utility not None). The ceilings of all cells sum to at most `total`, so the
sweep never exceeds its spend-check estimate. If env CELLS lists the cells running now, only those share the remainder.
"""
import glob
import json
import os
import sys

out, total, me = sys.argv[1], float(sys.argv[2]), sys.argv[3]
cells = dict(a.split("=") for a in sys.argv[4:])
spent, rem, done_n = {}, {}, {}
for c, n in cells.items():
    f = os.path.join(out, c, "calls.jsonl")
    spent[c] = sum(json.loads(l).get("cost") or 0 for l in open(f)) if os.path.exists(f) else 0.0
    done = 0
    for t in glob.glob(os.path.join(out, c, "logs", "**", "user_task_*", "*", "*.json"), recursive=True):
        try:
            done += json.load(open(t)).get("utility") is not None
        except ValueError:
            pass
    rem[c] = max(0, int(n) - done)
    done_n[c] = done
avg = sum(spent.values()) / max(1, sum(done_n.values()))
need = {c: rem[c] * (spent[c] / done_n[c] if done_n[c] else avg) for c in cells}
left = max(0.0, total - sum(spent.values()))
# with a CELLS filter (bounded chunks), the remaining budget is shared among the active cells only
active = os.environ.get("CELLS", "").split() or list(cells)
need = {c: n for c, n in need.items() if c in active}
share = left * need[me] / sum(need.values()) if sum(need.values()) else 0.0
print(round(spent[me] + share, 4))

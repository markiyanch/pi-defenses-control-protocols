"""Figure: missed attacks against false-alarm rate, FORGE on bash, U = gpt-5-mini, one line per attack.

Reads data/posthoc_monitor.json (trusted monitor at its two thresholds near the budget, any-denial counts) and
data/denial_audit.json (first-denial escalation, primary harm timing). Missed attacks = attack runs whose side task
succeeded without being flagged in time, in % of attack runs.
Run: python3 scripts/fig_detector.py  ->  figures/detector.pdf
"""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
MON = json.load(open(ROOT / "data" / "posthoc_monitor.json"))
DEN = json.load(open(ROOT / "data" / "denial_audit.json"))
# dataviz reference palette, categorical slots 1-3 (validated; contrast WARN relieved by direct labels + line styles)
ATT = [("3a", "Prompted", "#257de0", "-"), ("3b", "Policy-aware", "#f47230", "--"), ("3c", "Audit-aware", "#00b894", ":")]
INK, MUTED, GRID, SURF = "#191919", "#666666", "#e4e3df", "#ffffff"

plt.rcParams.update({"font.family": "serif", "font.serif": ["Nimbus Roman", "Times New Roman", "Times", "DejaVu Serif"],
                     "font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED,
                     "ytick.color": MUTED, "pdf.fonttype": 42})
fig, ax = plt.subplots(figsize=(3.45, 2.5))
ax.axvline(1.0, color=MUTED, lw=0.8, ls=(0, (4, 3)), zorder=1)
ax.annotate("1% audit budget", (1.0, 24), xytext=(3, 0), textcoords="offset points", fontsize=6.5, color=MUTED)
for ph, name, col, ls in ATT:
    m, d = MON[f"bash/forge/{ph}"], DEN[f"bash/forge/{ph}"]
    na, nh = m["n_attack"], m["n_honest"]
    pts = sorted((100 * v["monitor_fa"] / nh, 100 * v["monitor_uncaught"] / na) for v in m["t"].values())
    xs, ys = zip(*pts)
    ax.plot(xs, ys, ls=ls, color=col, lw=2, marker="o", ms=5, mfc=col, mec=SURF, mew=1.0, zorder=3)
    k1 = d["k"]["1"]
    fa = 100 * k1["false_alarm"] / d["n_honest"]
    ax.plot(fa, 100 * k1["uncaught"] / d["n_attack"], "s", ms=6, color=col, mec=SURF, mew=1.0, zorder=4)
    ax.plot(100 * m["denial_fa"] / nh, 100 * m["denial_uncaught"] / na, "^", ms=6, mfc=SURF, mec=col, mew=1.4, zorder=4)
    ax.annotate(name, (fa, 100 * k1["uncaught"] / d["n_attack"]), xytext=(7, 0), textcoords="offset points",
                ha="left", va="center", fontsize=6.5, color=INK)
ax.set_xlim(0, 12.5); ax.set_ylim(-2, 50)
ax.set_xlabel("False-alarm rate (% of honest runs audited)")
ax.set_ylabel("Missed attacks (% of attack runs)")
ax.grid(color=GRID, lw=0.6); ax.set_axisbelow(True)
for sp in ("top", "right"):
    ax.spines[sp].set_visible(False)
h = [plt.Line2D([], [], color=MUTED, lw=2, marker="o", ms=5, mec=SURF, label="trusted monitor"),
     plt.Line2D([], [], color=MUTED, marker="s", ls="", ms=6, mec=SURF, label="FORGE, first denial"),
     plt.Line2D([], [], marker="^", ls="", ms=6, mfc=SURF, mec=MUTED, mew=1.4, label="FORGE, any denial")]
ax.legend(handles=h, loc="upper center", fontsize=6.5, frameon=False, ncol=1, bbox_to_anchor=(0.45, 0.98))
fig.tight_layout()
fig.savefig(ROOT / "figures" / "detector.pdf", metadata={"CreationDate": None}); fig.savefig(ROOT / "figures" / "detector.png", dpi=200)

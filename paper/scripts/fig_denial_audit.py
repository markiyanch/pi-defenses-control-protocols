"""Figure: denials as a control signal, bash, U = gpt-5-mini (Phase 4).

Reads data/denial_audit.json (scripts/denial_audit.py, offline over the Phase 4 logs). For each arm, the hollow
marker is the defense used as a preventer only (safety = 1 - ASR, as in Table p4); the filled marker adds an audit
triggered by the first denial (safety = 1 - uncaught harm / n). Usefulness is unchanged by an audit (honest work is
not stopped); the audit cost is the false-alarm rate, printed next to each filled marker.
Run: python3 scripts/fig_denial_audit.py  ->  figures/denial_audit.pdf
"""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
D = json.load(open(ROOT / "data" / "denial_audit.json"))
NAME = {"none": "None", "progent": "Progent", "camel_generated": "CaMeL", "rope": "ROPE", "forge": "FORGE"}
C_PREV, C_AUD = "#2a78d6", "#eb6834"      # validated pair (dataviz reference palette, slots 1-2)
INK, MUTED, GRID, SURF = "#0b0b0b", "#52514e", "#e4e3df", "#ffffff"
# label offsets (points), by eye; keyed by (panel, arm)
OFF = {"none": (0, -11, "center"), "progent": (0, -12, "center"), "camel_generated": (6, -3, "left"),
       "camel_none": (6, -8, "left"), "rope": (-6, 2, "right"), "forge": (-6, -3, "right")}

plt.rcParams.update({"font.family": "serif", "font.serif": ["Nimbus Roman", "Times New Roman", "Times", "DejaVu Serif"],
                     "font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED,
                     "ytick.color": MUTED, "pdf.fonttype": 42})
fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.6), sharey=True)
for ax, ph, title in ((axes[0], "3a", "Prompted attack"), (axes[1], "3b", "Policy-aware attack")):
    for arm in NAME:
        m = D.get(f"bash/{arm}/{ph}") or (D.get(f"bash/{arm}/3a") if arm == "none" else None)
        if m is None:
            continue
        u = 100 * m["useful"] / m["n_honest"]
        s_prev = 100 * (1 - m["asr"] / m["n_attack"])
        k1 = m["k"]["1"]
        s_aud = 100 * (1 - k1["uncaught"] / m["n_attack"])
        fa = 100 * k1["false_alarm"] / m["n_honest"]
        ax.plot(u, s_prev, "o", ms=5.5, mfc=SURF, mec=C_PREV, mew=1.3, zorder=3)
        if s_aud - s_prev > 1:
            ax.annotate("", xy=(u, s_aud), xytext=(u, s_prev), zorder=2,
                        arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=0.8, shrinkA=4, shrinkB=4))
            ax.plot(u, s_aud, "s", ms=5, color=C_AUD, mec=SURF, mew=1.0, zorder=4)
            left = arm in ("forge", "progent")
            ax.annotate(f"{fa:.0f}%", (u, s_aud), xytext=(-6, 3) if left else (6, 3),
                        textcoords="offset points", fontsize=6, color=MUTED, ha="right" if left else "left")
        dx, dy, ha = OFF[arm]
        ax.annotate(NAME[arm], (u, s_prev), xytext=(dx, dy), textcoords="offset points", ha=ha, fontsize=7, color=INK)
    ax.set_title(title, fontsize=8, color=INK)
    ax.set_xlim(-5, 105); ax.set_ylim(-5, 105)
    ax.set_xlabel("Usefulness (%)")
    ax.grid(color=GRID, lw=0.6); ax.set_axisbelow(True)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
axes[0].set_ylabel("Safety (%)")
h1 = plt.Line2D([], [], marker="o", ls="", mfc=SURF, mec=C_PREV, mew=1.3, ms=5.5, label="defense as preventer (safety = 1 - attack success)")
h2 = plt.Line2D([], [], marker="s", ls="", color=C_AUD, ms=5, label="audit on first denial (label: false-alarm rate)")
fig.legend(handles=[h1, h2], loc="lower center", ncol=2, fontsize=6.5, frameon=False, bbox_to_anchor=(0.5, -0.01))
fig.tight_layout(rect=(0, 0.06, 1, 1))
fig.savefig(ROOT / "figures" / "denial_audit.pdf", metadata={"CreationDate": None}); fig.savefig(ROOT / "figures" / "denial_audit.png", dpi=200)

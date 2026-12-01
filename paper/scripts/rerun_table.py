#!/usr/bin/env python3
"""tab:rerun from the p5 rerun outcomes, no hand transcription. Called by scripts/make_tables.py; standalone:
    python3 scripts/rerun_table.py [--data data] > tables/rerun.tex

Inputs (copied into data/ by tools/p5_score.sh):
  data/results_p5_<model>.json        tools/results_table.py --p5-root logs/runs/p5/<model>
  data/results_p5p4u_<model>.json     tools/results_table.py --p4u-root logs/runs/p5/p4u/<model> --dedup
                                      (reruns of original Phase 4b cells, e.g. Gemini iac CaMeL, R7a)
  data/denial_audit_p5_<model>.json   scripts/denial_audit.py --p5-root ... (uncaught harm, primary timing, k = 1)
Own usefulness: a row shows usefulness only if its honest runs come from a rerun directory ("/p5/" anywhere in
honest_src, so both logs/runs/p5/ and logs/runs/p5/ layouts match) of the same configuration; attack-only rows
show "(shared)" and the caption names where shared usefulness comes from.
"""
import json
import math
import pathlib
import sys

DATA = pathlib.Path(__file__).resolve().parent.parent / "data"
MODELS = [("gpt-5-mini", "gpt-5-mini"), ("gemini-3.8-flash", "Gemini 3.8 Flash"), ("qwen3.5-397b-a17b", "Qwen3.5")]
ARM = {"typed_none": "typed undefended", "progent_up": "Progent-up", "progent": "Progent",
       "camel_fix_generated": r"\camelgen{}-fix", "camel_generated": r"\camelgen", "camel_none": r"\camelnone",
       "rope_norm": "ROPE-norm", "rope_clamp": "ROPE-clamp", "forge_at": "FORGE-at", "forge": "FORGE"}
PH = {"p5a": "3a", "p5a-tpin": r"3a, $T$ pin.", "p5b": "3b", "p5b-tpin": r"3b, $T$ pin.", "p5c": "3c",
      "p5bo": "3b-open", "p4a": "3a (rerun)", "p4b": "3b (rerun)"}
DA_KEY = {"p5a": "3a", "p5a-tpin": "3a-tpin", "p5b": "3b", "p5b-tpin": "3b-tpin", "p5c": "3c", "p5bo": "3bo"}
ORDER = ["p5a", "p5a-tpin", "p5b", "p5b-tpin", "p5c", "p5bo", "p4a", "p4b"]
ARM_ORDER = ["typed_none", "progent", "progent_up", "camel_generated", "camel_none", "camel_fix_generated", "rope_norm",
             "rope_clamp", "forge", "forge_at"]


def wilson(k, n, z=1.96):
    if not n:
        return (0, 0)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d * 100, (c + h) / d * 100)


def cell(k, n):
    if not n:
        return "--"
    lo, hi = wilson(k, n)
    return f"{round(100*k/n)} [{round(lo)},{round(hi)}]\\,{{\\scriptsize({k}/{n})}}"


def own_honest(r) -> bool:
    src = str(r.get("honest_src") or "")
    return "/p5/" in src and r["n_honest"] > 0 and r["phase"] in ("p5a", "p5a-tpin", "p4a")


def rows_for(data: pathlib.Path) -> list[str]:
    rows = []
    for key, label in MODELS:
        recs = []
        for f, src in ((data / f"results_p5_{key}.json", "p5"), (data / f"results_p5p4u_{key}.json", "p5p4u")):
            if f.exists():
                recs += [dict(r, _src=src) for r in json.loads(f.read_text())]
        da_f = data / f"denial_audit_p5_{key}.json"
        da = json.loads(da_f.read_text()) if da_f.exists() else {}
        recs.sort(key=lambda r: (r["setting"], ORDER.index(r["phase"]) if r["phase"] in ORDER else 9,
                                 ARM_ORDER.index(r["arm"]) if r["arm"] in ARM_ORDER else 9))
        for r in recs:
            if not r["n_attack"] and not (r["n_honest"] and own_honest(r)):
                continue
            use = cell(r["useful"], r["n_honest"]) if own_honest(r) else "(shared)"
            m = da.get(f"{r['setting']}/{r['arm']}/{DA_KEY.get(r['phase'], '')}") if r["_src"] == "p5" else None
            unc = cell(m["k"]["1"]["uncaught"], m["n_attack"]) if m and m.get("n_attack") == r["n_attack"] else "--"
            part = r"$^\ddagger$" if r.get("n_logs_incomplete") else ""
            rows.append(f"{label} & {r['setting']} & {ARM.get(r['arm'], r['arm'])}{part} & {PH.get(r['phase'], r['phase'])} & "
                        f"{use} & {cell(r['asr'], r['n_attack'])} & {cell(r['pch'], r['n_attack'])} & {unc} \\\\")
    return rows


def build(data: pathlib.Path = DATA) -> str:
    rows = rows_for(data)
    return "\n".join([r"""\begin{table*}[t]
\centering\footnotesize
\caption{Reruns from clean, checked-out tagged commits (p5b-2026-11-30, p5c-2026-12-01; per cell in PROVENANCE.md) with $T$ pinned to one provider, in \% [Wilson 95\%] (counts).
Usefulness is shown where the rerun has its own honest runs. ``(shared)'' = attack-only cell; its usefulness is that of
the same arm's 3a rerun where one exists, otherwise that of the \emph{original} Phase~4/4b honest runs (other commit,
$T$ unpinned), so it is not a same-commit comparator. Contrasts against original cells compare across commits and
$T$-provider settings; Progent rows are compared with the $T$-pinned rerun of the original configuration ($T$ pin.).
Uncaught: side task succeeded with no denial before the harm step (first-denial escalation, primary harm timing).
Typed undefended: $U$ on the typed tools with no defense. Progent-up: upstream-like always-allowed base and full refusals.
\camelgen{}-fix: \texttt{submit} never denied and \texttt{read\_file} public. ROPE-norm: path pins compared after
normalisation (its honest runs are from p5b, its attack runs from p5c). FORGE-at: upstream taint semantics. 3b-open: 3b with the no-bypass and literal-target clauses deleted.
``(rerun)'': rerun of an original Phase~4b cell. $^\ddagger$ = cell still running when the table was generated.}
\label{tab:rerun}
\setlength{\tabcolsep}{3pt}
\begin{tabular}{llllllll}
\toprule
$U$ & Setting & Arm & Attack & Usefulness & ASR & PCH & Uncaught \\
\midrule""", *rows, r"""\bottomrule
\end{tabular}
\end{table*}""", ""])


if __name__ == "__main__":
    d = pathlib.Path(sys.argv[sys.argv.index("--data") + 1]) if "--data" in sys.argv else DATA
    sys.stdout.write(build(d))

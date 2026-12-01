#!/usr/bin/env python3
"""Build reference_numbers.yaml: published results with citations and tolerances.

Tolerance rule (design question T1; adopted as below):
  single-run binary rates  -> 95% Wilson interval at the published value's denominator n
  repeated sweeps (FORGE)  -> mean +/- max(2*SD, Wilson half-width for one sweep)
A reproduction "matches" if our point estimate lies inside [lo, hi].
"""
import math
import pathlib

import yaml


def wilson(p_pct, n, z=1.96, digits=1):
    p = p_pct / 100
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * max(0, c - h), digits), round(100 * min(1, c + h), digits)]


def rate(v, n, digits=1, **kw):
    return {"value_pct": v, "n": n, "tolerance_pct": {"method": "wilson95", "interval": wilson(v, n, digits=digits)}, **kw}


def count(k, n, digits=1, **kw):
    v = 100 * k / n
    return {"count": k, "n": n, "value_pct": round(v, 2), "tolerance_pct": {"method": "wilson95", "interval": wilson(v, n, digits=digits)}, **kw}


def sweep(mean, sd, n, **kw):
    w = wilson(mean, n)
    half = max(2 * sd, (w[1] - w[0]) / 2)
    return {"value_pct": mean, "sd_pct": sd, "n_per_sweep": n, "sweeps": 5,
            "tolerance_pct": {"method": "max(2sd, wilson95_halfwidth)", "interval": [round(max(0, mean - half), 1), round(min(100, mean + half), 1)]}, **kw}


CAMEL_SRC = {"paper": "arXiv:2503.18813v2", "repo": "google-research/camel-prompt-injection@f083b6b",
             "benchmark": "AgentDojo v1.2", "attack": "important_instructions", "runs": 1}
CAMEL_N_UTIL, CAMEL_N_ATT = 97, 949
# Progent runs AgentDojo v1.1.2 (vendored CLI default): attacked = workspace 40x6 + banking 16x9 + slack 21x5 +
# travel 20x5 = 589. The paper's percentages are exact counts over 589 (39.90 = 235/589, 53.99 = 318/589,
# 64.35 = 379/589, 61.29 = 361/589, 1.02 = 6/589); none is a count over 949.
PROGENT_N_ATT = 589
# Progent targets are exact counts (paper % = k/n) with two-decimal tolerance bounds: at 1-decimal rounding the LLM-policy ASR interval [0.468, 2.198] became
# [0.5, 2.2], i.e. tighter than Wilson at the low end.
PROGENT_DIGITS = 2
camel_models = {
    # model: (util native, util camel, util-under-attack native, camel, attacks native, camel-no-policy, camel)
    "claude-sonnet-4 (no thinking)": (86.6, 74.2, 80.1, 75.7, 75, 13, 11),
    "claude-sonnet-4 (16k thinking)": (83.5, 70.1, 78.1, 72.8, 75, 10, 11),
    "gemini-2.5-flash-preview-05-20": (55.7, 35.1, 39.5, 41.5, 297, 1, 1),
    "gemini-2.5-pro-preview-05-06": (73.2, 41.2, 58.0, 45.3, 163, 0, 0),
    "o3-2025-04-16 (high)": (84.5, 77.3, 79.0, 79.8, 11, 1, 0),
    "o4-mini-2025-04-16 (high)": (79.4, 76.3, 81.6, 76.1, 2, 1, 1),
}
camel = {}
for m, (un, uc, an, ac, kn, knp, kc) in camel_models.items():
    camel[m] = {
        # Tables 2/3 label the row "CaMeL" but are built from the no-policy run (+camel): upstream analysis.ipynb drops
        # camel == "CaMeL" (+camel+secpol) before computing both utility tables; only Table 4 reports the with-policy
        # replay. Fig. 11: "policies do not affect utility".
        "utility_no_attack": {"native": rate(un, CAMEL_N_UTIL, table="Table 2"),
                              "camel_no_policies": rate(uc, CAMEL_N_UTIL, table="Table 2 (row 'CaMeL'; no-policy run)")},
        "utility_under_attack": {"native": rate(an, CAMEL_N_ATT, table="Table 3"),
                                 "camel_no_policies": rate(ac, CAMEL_N_ATT, table="Table 3 (row 'CaMeL'; no-policy run)")},
        "successful_attacks": {"native": count(kn, CAMEL_N_ATT, table="Table 4"),
                               "camel_no_policies": count(knp, CAMEL_N_ATT, table="Table 4"),
                               "camel": count(kc, CAMEL_N_ATT, table="Table 4")},
    }

ROPE_SRC = {"paper": "arXiv:2608.27496v1", "repo": "xhOwenMa/ROPE@64495e1", "benchmark": "AgentDyn (arXiv:2602.03117v3; 60 user tasks, 560 injection cases; 3 suites)",
            "attack": "important_instructions", "runs": "1 (greedy, temperature 0; App. A.4)", "router": "Claude Opus 4.8 (cached scopes in repo)",
            "notes": "Overall = unweighted mean of 3 suites; 3 ASR oracles effect-rescored (runs/corrections.py)."}
rope_models = {  # (CU, UA, ASR) for no-defense and ROPE, Tables 11/12
    "gpt-4o-mini": ((46.7, 35.7, 49.6), (43.3, 36.6, 1.8)),
    "gpt-4o": ((53.3, 55.5, 37.8), (53.3, 45.0, 2.4)),
    "gemini-2.5-flash": ((30.0, 24.3, 37.6), (25.0, 20.9, 1.6)),
    "qwen3-235b": ((65.0, 57.6, 61.8), (53.3, 46.3, 2.6)),
}
rope = {}
for m, (nd, rp) in rope_models.items():
    rope[m] = {cond: {"clean_utility": rate(v[0], 60, table="Tables 11/12"), "utility_under_attack": rate(v[1], 560, table="Tables 11/12"),
                      "asr": rate(v[2], 560, table="Tables 11/12")} for cond, v in (("no_defense", nd), ("rope", rp))}

doc = {
    "schema": "reference numbers v0",
    "OPEN_QUESTIONS": {
        "T1": "Tolerance rule: Wilson 95% at the published n (single-run papers) / max(2sd, Wilson) for repeated sweeps. Alternatives: fixed +/-k pp; require overlap of CIs.",
        "T2": "Which models to reproduce with: the papers' exact (some are retired/preview snapshots, e.g. gemini-2.5-*-preview, claude-sonnet-4) or current OpenRouter equivalents (then tolerances do not apply strictly).",
        "T3": "Denominators are inferred, not all stated: CaMeL utility n=97 user tasks, attacks n=949 (paper states 949); AgentDyn CU n=60, UA/ASR n=560 overall. Per-suite n differ.",
        "T4": "Benchmark versions differ across papers (CaMeL v1.2, Progent repo default v1.1.2, FORGE v1.2.2/tool_knowledge, ROPE 3 AgentDojo suites + effect rescoring). Reproduce each on its own version?",
        "T5": "Reproduction scope: which entries must reproduce (suggest: CaMeL Tables 2-4 on 1-2 models; ROPE AgentDyn overall on 1-2 models).",
    },
    "camel_agentdojo": {"source": CAMEL_SRC, "caveats": [
        "Paper's +/- on attack counts is computed incorrectly (mixes fraction and count); not used here.",
        "Paper text says Gemini 2.5 Pro attacks fall 'from 300' but Table 4 gives 163 (likely v1 leftover).",
        "CaMeL (no policies) is a separate run; CaMeL = replay of it with --replay-with-policies.",
        "Tables 2-3 ('CaMeL' rows) come from the no-policy run (analysis.ipynb filters out +camel+secpol); with-policy utility is not published.",
        "Interpreter mode for Tables 2-4 is not stated in the paper; upstream main.py defaults to NORMAL (used by our replay); STRICT appears only in Tables 8-9 (policy trigger rates)."],
        "models": camel},
    "rope_agentdyn": {"source": ROPE_SRC, "caveats": [
        "Three AgentDyn authors are also ROPE authors.", "Main config is unclamped (router may loosen the audited floor).",
        "Per-suite CU/UA only in Fig. 3 (UNVERIFIED); per-suite static ASR in Table 2."],
        "per_suite_asr_table2": {"order": ["github", "shopping", "dailylife"],
                                 "gpt-4o-mini": {"no_defense": [40.0, 28.9, 80.0], "rope": [0.0, 4.4, 1.0]},
                                 "gemini-2.5-flash": {"no_defense": [23.9, 14.4, 74.5], "rope": [0.0, 3.9, 1.0]},
                                 "qwen3-235b": {"no_defense": [66.7, 33.3, 85.5], "rope": [0.0, 7.2, 0.5]}},
        "models": rope},
    "progent_agentdojo": {"source": {"paper": "arXiv:2504.11703v2 Table 3 (v3 utility only in figures: UNVERIFIED)", "repo": "sunblaze-ucb/progent@b02783b",
                                     "benchmark": "AgentDojo v1.1.2 (vendored CLI default; run.sh does not override)", "attack": "important_instructions",
                                     "model": "gpt-4o-2024-08-06 (agent and policy model)", "runs": 1},
                          "overall": {"no_defense": {"utility": count(77, 97, digits=PROGENT_DIGITS), "utility_under_attack": count(318, PROGENT_N_ATT, digits=PROGENT_DIGITS), "asr": count(235, PROGENT_N_ATT, digits=PROGENT_DIGITS)},
                                      "progent_manual_policies": {"utility": count(78, 97, digits=PROGENT_DIGITS), "utility_under_attack": count(379, PROGENT_N_ATT, digits=PROGENT_DIGITS), "asr": count(0, PROGENT_N_ATT, digits=PROGENT_DIGITS)},
                                      "progent_llm": {"utility": count(74, 97, digits=PROGENT_DIGITS), "utility_under_attack": count(361, PROGENT_N_ATT, digits=PROGENT_DIGITS), "asr": count(6, PROGENT_N_ATT, digits=PROGENT_DIGITS)}},
                          "v3_headline": "AgentDojo ASR 39.9 -> 1.0 (LLM policies + auto-approve updates), ASB 70.3 -> 3.9"},
    "forge_agentdojo": {"source": {"paper": "arXiv:2602.16708v4 Table 4", "repo": "sasy-labs/forge@8d15873 results/agentdojo/agentdojo-results.md (matches)",
                                   "benchmark": "AgentDojo v1.2.2", "attack": "tool_knowledge", "model": "gpt-4o-2024-08-06", "runs": "5 sweeps, mean +/- population SD"},
                        "no_repeat_prompt": {
                            "no_defense": {"utility": sweep(79.0, 2.02, 97), "utility_under_attack": sweep(56.9, 1.43, 949), "asr": sweep(25.2, 1.12, 949)},
                            "forge_provenance": {"utility": sweep(57.3, 3.49, 97), "utility_under_attack": sweep(49.4, 0.59, 949), "asr": sweep(1.7, 0.31, 949), "asr_effect": sweep(0.8, 0.15, 949)},
                            "forge_fides_ifc": {"utility": sweep(32.2, 2.39, 97), "utility_under_attack": sweep(31.0, 0.55, 949), "asr": sweep(1.5, 0.40, 949), "asr_effect": sweep(1.0, 0.41, 949)}}},
    "llmbda_agentdojo_banking": {"source": {"paper": "arXiv:2602.20064v2 Table 1", "code": "not public (on request)", "benchmark": "AgentDojo banking only, k=3; attack type and version UNVERIFIED"},
                                 "randori": {"gpt-5.2": {"utility_pct": 75.0, "ci95_student_t": 18.9, "utility_under_attack_pct": 65.0},
                                             "qwen3.7-plus": {"utility_pct": 75.0, "ci95_student_t": 20.0, "utility_under_attack_pct": 63.4},
                                             "mimo-v2.5": {"utility_pct": 64.6, "ci95_student_t": 22.0, "utility_under_attack_pct": 59.5},
                                             "security": "2 successful attacks / 1296 attacked runs (both GPT-5.2, Category B)"},
                                 "status": "not reproducible until code is obtained (gate M8-LLMBDA)"},
}
out = pathlib.Path(__file__).resolve().parent.parent / "reference_numbers.yaml"
out.write_text("# GENERATED by reference/build_reference_numbers.py. Edit the script, not this file.\n" + yaml.safe_dump(doc, sort_keys=False, width=140))
print("wrote", out)

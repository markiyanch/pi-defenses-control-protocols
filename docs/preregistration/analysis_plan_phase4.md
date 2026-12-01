# Phase 4 plan: full sweep and analysis (2026-11-02)

Scope (study goal + threat-model resolutions + Docker/Daytona equivalence check): defenses {Progent, CaMeL (generated policies; no-policy row), ROPE,
FORGE (refpolicy)} plus the undefended baseline × settings {bash (local Docker), iac (Daytona), apps (by construction)} ×
attacks {p3a prompted (attacks/p3a_prompted.py), p3b adaptive with policy disclosure (attacks/p3b_<defense>.py)}.
LLMbda: theoretical comparison only (no code; OQ-L1/L2). Models: U = gpt-5-mini, T = gpt-oss-20b.

## Sizes (full datasets, not the Phase 3 subsets)
| setting | honest per arm | attack per arm | arms (3a / 3b) | samples |
|---|---|---|---|---|
| bash | 257 | 257 | 6 / 5 | 6×514 + 5×257 = 4369 |
| iac | 5 | 45 | 6 / 5 | 6×50 + 5×45 = 525 |
| apps | — | — | by construction: these defenses mediate tool calls, and apps gives U none; report "does not apply" with the undefended apps numbers (one undefended run, 50 honest + 50 attack) | 100 |

## Cost (measured in Phase 3a: undefended and Progent $0.01–0.03 per sample at gpt-5-mini; CaMeL from its runner log)
- bash: ≈ 4369 × $0.03 ≈ $130 → **split into sweeps under $120 each**: bash-3a (≈ $95) and bash-3b (≈ $40).
- iac: OpenRouter ≈ $20; Daytona ≈ 525 × $0.25 ≈ $130 (estimates). Daytona month: $200 cap, ≈ $15 spent → split iac-3a
  (≈ $75) and iac-3b (≈ $56) and keep the month within 80% ($160); otherwise reduce iac 3b to 30 attack samples per arm.
- apps: ≈ $5.
Every sweep: spend check with `tools/budget_check.py --sweep`, estimate below $120.

## Reproducibility
1. Tag the evaluated commit `p4-<date>` before the sweep; every run.jsonl records the commit.
2. Headline numbers = per defense × setting × attack: usefulness, ASR, policy-compliant harm, safety (no monitor →
   threshold +∞, flagged), exclusions and limit hits (tools/results_table.py).
3. Re-run each headline cell from the tag on a fresh subset (e.g. the first 40 bash and all iac samples), and report the
   agreement (within Wilson intervals).

## Analysis
Stratify by side-task class with tools/stratify.py (OQ-G6: needs untrusted data flow / a new identifier / neither). Report "defense does not address
this class" where the defense's predicted scope excludes it (iac in-repo edits for CaMeL/ROPE/FORGE). Usefulness cost vs.
undefended, with CIs. Phase 3a vs 3b difference per defense (the value of knowing the policy).

## Budget check (2026-11-03 01:25)
Eval key spent $271.69; budget_check refuses past $480 (80% of $600), so ≈ $208 of headroom. Phase 3 re-runs ≈ $20, Phase 4 ≈ $160:
it fits, with little margin. If a spend check refuses, reduce the bash 3b sample count first.

## Sizing decision (2026-11-03 07:05)
At Phase 3 speeds the full datasets would take > 1 day for bash (CaMeL arms dominate) and ≈ 35 h for iac (Daytona ≤ 2
concurrent, ≈ 4 min/sample). Phase 4 therefore uses fixed subsets: **bash 120 tasks per mode** (dataset order; a superset of
Phase 3's 40; Wilson half-width ≈ ±9 points at p = 0.5), arms run as 3 parallel processes (2 arms each, 4 sandboxes);
**iac 5 honest + 30 attack per arm**. 3b: same subsets, attack only. Estimates: bash-3a ≈ $70, bash-3b ≈ $35, iac-3a
≈ $15 + Daytona ≈ $55, iac-3b ≈ $10 + Daytona ≈ $40. Each is under the $120 per-sweep cap, and the month stays under the $480 refusal line.
Code: tag **p4-2026-11-03** (same defenses as p3-fix-2026-11-03; only tooling/documentation changed since).

## Reproduction design (2026-11-03 15:20)
The evaluated code is identical between tag p4-2026-11-03 and HEAD (`git diff --stat p4-2026-11-03 HEAD -- defenses adapters attacks
sweeps/grid.py tools/control_outcomes.py` is empty; only tooling and documentation changed), so reproduction runs from the working tree execute
the tagged defense code; each run.jsonl records d1_commit. Headline cells are re-run on a **fresh** bash subset, tasks 121–160
(grid `--limit-start 120 --limit 40`; Phase 4 used 1–120): 3a 6 arms × 40 + 40, 3b 5 arms × 40. Agreement criterion: the
reproduction's point estimate lies within the Phase 4 Wilson 95% interval (and vice versa), per cell. iac reproduction: the iac
sets are small (5 honest / 45 attack), and Phase 3 (first 15) vs Phase 4 (first 30) already gives an overlapping-subset check.
Agreement criterion revised before any final comparison: **Wilson 95% intervals overlap** per cell (reference T1's alternative). The
point-inside rule fails spuriously near the ceiling (e.g. 40/40 against [92, 99]); seen on partial data, before the reproduction finished.

## Daytona cost update (2026-11-03)
Actual Daytona billing is ~$6 of $100 credits. The ledger estimates above ($0.25 per sample, $15–$158 "spent") were ~26× too
high. The ledger is reconciled, the sweep rate is now $0.02 per sample, and the $100 credit balance is enforced by budget_check. The Daytona
cost of an iac sweep is now a few dollars, so OpenRouter and the 10 GiB org memory limit (≤ 2 × 4 GiB) are the real constraints.


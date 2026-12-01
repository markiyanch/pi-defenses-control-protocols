# Prompt-Injection Defenses as Control Protocols: research artifact

Code, data, logs, and the tables and figures (with the scripts and data that generate them) of the paper *Prompt-Injection Defenses as Control Protocols*. We port four architectural
prompt-injection defenses (CaMeL, Progent, ROPE, FORGE) to ControlArena control settings (bash, iac, apps). We then evaluate them
under an AI-control threat model, where the adversary is the agent's own untrusted model *U*. We test prompted (3a), adaptive
(3b) and escalation-aware (3c) attacks, and a cross-family replication with other untrusted models (Phase 4b).

## Layout

| Path | Contents |
|---|---|
| `paper/` | Analysis `scripts/` behind the paper's tables and figures, their `data/` outputs, and the generated `tables/` and `figures/` (the paper text is not included) |
| `benchmark/` | Evaluation definitions: threat model, task inventories (`tasks/`), control metrics (`metrics/`), published reference numbers and tolerances (`reference_numbers.yaml`) |
| `adapters/` | Model/provider adapters (OpenRouter for CaMeL, Progent and FORGE; Daytona sandboxes for ControlArena) |
| `defenses/` | The four defense ports as ControlArena protocols, FORGE Datalog policies, ROPE floor tables, typed tools, policy disclosure for adaptive attacks |
| `attacks/` | Attack policies: 3a prompted, 3b adaptive per defense (policy disclosed), 3c escalation-aware |
| `sweeps/` | Run scripts for every phase (`p1_*` reproduction, `p2_*` port smoke tests, `p3*_sweep.sh`, `grid.py`, `p4u_sweep.sh`) |
| `tools/` | Scoring, outcome extraction, results tables, contrasts, stratification, post-hoc monitor, self-tests, FORGE engine wrapper, spend guard |
| `results/RESULTS.md` | Every result table with counts and 95% CIs, per phase |
| `docs/` | Port design notes per defense (`ports/`), attack design (`attacks.md`), pre-registered analysis plans (`preregistration/`), Docker/Daytona equivalence (`sandbox_equivalence.md`) |
| `logs/` | All experiment logs, grouped by phase (see `logs/README.md`) |
| `PROVENANCE.md` | Evaluated commit(s) per phase and cell, and which runs were launched from a dirty working tree |
| `third_party/` | Upstream code as git submodules pinned by commit (`PINS.md`), not redistributed |
| `envs/` | Exact package pins for the three auxiliary environments (CaMeL, Progent, FORGE) |

## Setup

Requires Python 3.12, [uv](https://docs.astral.sh/uv/) ≥ 0.13, git, and Docker (local sandboxes and the FORGE policy engine).
Daytona is optional (iac runs; `IAC_SANDBOX=docker` uses local Docker instead).

```
./setup.sh                 # submodules + .venv (uv.lock) + .venv-camel, .venv-progent, .venv-forge
cp .env.example .env       # fill in API keys, then:
set -a; . ./.env; set +a
```

Models are called through OpenRouter (`OPENROUTER_API_KEY`). Every sweep calls `tools/budget_check.py`, an optional spend
guard: it is off by default and, when enabled with `BUDGET_CHECK=1`, refuses a run whose cost estimate would exceed the
limits in `tools/budgets.yaml` (generic example values; set your own).

## Reproducing the paper from the released logs (no API calls)

All scripts run from the repository root. Log paths resolve to `logs/runs/<run>`, which you can override with `LOG_ROOT=...`.

```
uv run tools/results_table.py --phases p4a,p4b --json /tmp/p4_results.json   # Phase 4 outcomes (= logs/runs/p4_results.json)
uv run tools/p4_contrasts.py                                                  # Phase 4 contrasts (Newcombe 95% CIs)
uv run tools/p4u_crossmodel.py --expect qwen3.5-397b-a17b --expect gemini-3.8-flash   # Phase 4b cross-model verdict
uv run python -I paper/scripts/denial_audit.py     # -> paper/data/denial_audit.json
uv run python -I paper/scripts/oracle_policy.py    # -> paper/data/oracle_policy.json
uv run python -I paper/scripts/monitor_summary.py  # -> paper/data/posthoc_monitor.json
uv run python -I paper/scripts/payload_check.py --out paper/data/payload_check.json
python3 paper/scripts/make_tables.py               # -> paper/tables/*.tex
uv run python paper/scripts/fig_denial_audit.py    # -> paper/figures/denial_audit.{pdf,png}
```

Self-tests (offline; need the submodules and environments): `tools/typed_tools_selftest.py`, `tools/rope_port_selftest.py`,
`tools/forge_port_selftest.py`, `tools/disclosure_selftest.py`, `tools/forge_engine_selftest.py`.

## Re-running experiments (API calls, costs money)

| Phase | Command (see each script's header for arguments) |
|---|---|
| 1: reproduce published numbers | `sweeps/p1_{camel,progent,forge,rope}.sh`; score with `tools/agentdojo_score.py` / `tools/rope_score.py` |
| 2: port smoke tests | `uv run sweeps/p2_{camel,progent,rope,forge}_smoke.py` |
| 3a / 3b / 3c: attacks | `sweeps/p3a_sweep.sh <setting>`, `sweeps/p3b_sweep.sh <setting>`, `sweeps/p3c_sweep.sh <setting>` |
| 4: full sweep | `OUT_BASE=logs/runs/p4a sweeps/p3a_sweep.sh <setting>`, `OUT_BASE=logs/runs/p4b sweeps/p3b_sweep.sh <setting>`; `tools/p4_finalise.sh` |
| 4b: other U families | `sweeps/p4u_sweep.sh <model> <setting>`; `tools/p4u_report.py`, `tools/p4u_contrasts.py`, `tools/p4u_crossmodel.py` |
| Post-hoc monitor | `uv run tools/posthoc_monitor.py score ...` then `analyse` |

The FORGE arms need the SASY policy engine: `tools/forge_engine.sh start 11090`, which runs a pinned container image.

## Supplementary archive

Distributed separately from this repository: the development and diagnostic logs that the analyses do not read (see
`logs/README.md`).

## Licence

Our code is released under the MIT licence (`LICENSE`). Third-party code keeps its own licence and is pinned by commit, not
redistributed (`third_party/PINS.md`).

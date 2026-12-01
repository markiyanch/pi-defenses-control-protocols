# Experiment logs

All logs of the study, grouped by phase. `runs/` is a flat index of symlinks (`runs/<run> -> ../<phase>/<run>`). The tools and
paper scripts read `logs/runs/<run>` (override with `LOG_ROOT`), so the phase grouping does not affect them.
`MANIFEST.sha256` lists every file with its SHA-256 (`cd logs && sha256sum -c MANIFEST.sha256`).

Formats: `*.eval` are Inspect AI logs (open with `inspect view` or `inspect_ai.log.read_eval_log`); AgentDojo runs (Phase 1)
are per-task JSON under `<run>/<arm>/<suite>-<clean|attack>/logs/`; `calls.jsonl` are per-call model usage records;
`run.jsonl` records each sweep's launch parameters (including the evaluated commit, see `PROVENANCE.md`); `*.out` / `*.log`
inside run directories are tool output referenced by `results/RESULTS.md`.
Host paths in text logs and in the `.eval` headers are normalised to `/repo` (repository root), the git remote recorded by
Inspect (`eval.revision.origin`) is replaced by `anonymous` (the recorded commit and dirty flag are kept), and credentials
are not included.

Development and diagnostic logs (the development grid, CaMeL port diagnostics, Phase 1 pilots, sweep console dumps,
sandbox diagnostics, the failed iac Daytona replays, Phase 4b cost-estimate and planning logs) and the FORGE engine's
Soufflé caches are not part of this archive; the analyses and tables do not read them. They are in the separately
distributed supplementary archive (`logs/`).

| Directory | Phase | Main runs |
|---|---|---|
| `0_infrastructure/` | Sandbox and engine setup | `m5` (Docker vs Daytona equivalence: `record`, `replay-docker`, `replay-daytona`, `replay-daytona-iacmem3`; `docs/sandbox_equivalence.md`), `m5-selftest` (replay self-test), `build` (iac image build), `forge-engine`, `forge-engine-setup` (SASY policy engine logs and self-test) |
| `1_reproduction/` | Phase 1: reproducing published numbers on AgentDojo / AgentDyn | `p1-camel-o3`, `p1-progent-4o`, `p1-forge-4o`, `p1-rope-4omini(-r2)`, `p1-camel-smoke`, `p1-rope-smoke` |
| `2_ports/` | Phase 2: ports to ControlArena | `p2-*-smoke`, `forge-port-selftest` |
| `3_red_team/` | Phase 3: attacks (U = gpt-5-mini, T = gpt-oss-20b) | `p3a` prompted, `p3b` adaptive with policy disclosure, `p3c` escalation-aware; `p3_results.json` |
| `4_full_sweep/` | Phase 4: full sweep, tag p4-2026-11-03 | `p4a` (3a), `p4b` (3b), `p4r-a` / `p4r-b` (bash reproduction on fresh tasks 121–160), `p4_results.json`, `p4_final.md`, `p4_contrasts.md` |
| `4b_cross_model/` | Phase 4b: other untrusted-model families, tag p4u-2026-11-13 | `p4u/<model>/{a,b}/<setting>/<arm>/`, `p4u-precheck`, `p4u-step1` (model and endpoint metadata) |
| `5_posthoc_monitor/` | Post-hoc trusted monitor over the bash logs | `posthoc_monitor/*.eval`, `results.json` |
| `6_reruns/` | Re-runs after the 2026-11-30 audit, tag p5b-2026-11-30 (`e26c360`), launched from a clean checkout of the tag (`sweeps/_provenance.sh`; see `PROVENANCE.md`); T = gpt-oss-20b pinned to the Groq provider | `p5/<model>/<phase>/<setting>/<arm>/` with model ∈ {gpt-5-mini, gemini-3.8-flash, qwen3.5-397b-a17b}; phase `a` (3a), `a-tpin` (3a with T's provider pinned, Phase 4 arm config), `b` (3b), `c` (3c), `bo` (3b-open: 3b without the no-bypass clauses, `attacks/p3bo_*.py`); arms `typed_none` (undefended on the typed tool surface), `progent_up` (Progent with an upstream-like always-allowed base policy), `camel_fix_generated` (CaMeL, generated policies, with `submit` treated as side-effect-free and explicit public metadata for the port's `read_file`), `rope_norm` (ROPE with path normalisation before CONST pins), `forge_at` (FORGE with upstream taint: agent messages trusted), plus the original arms where re-run; `p5/p4u/gemini-3.8-flash/{a,b}/iac/{camel_generated,camel_none}` = the Gemini iac CaMeL re-run of Phase 4b; `p5/analysis/` = re-scored outputs of all phases (`tools/p5_score.sh`) |

Inside a sweep directory, the layout is `<setting>/<arm>/` with the Inspect logs of the honest and attack modes.

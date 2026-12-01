# Provenance of the evaluated code

This file lists, for every experimental phase and cell, which commit of the research code produced the logs, as
recorded in the logs themselves. It is generated from `logs/` (Inspect `.eval` headers: `eval.revision.commit` and
`eval.revision.dirty`; sweep launch records `run.jsonl`: `d1_commit` and `tag`).

## What the commits and tags do and do not establish

- **The original development history is not published.** This repository contains the released code only; the
  commit hashes below refer to the private development repository and cannot be checked out from this artifact.
  They identify which code version produced each log, and they let readers see where different cells were run
  with different code.
- **Tags were labels, not checkouts, before the reruns.** The sweep scripts wrote the `tag` value given in the
  environment (e.g. `p4-2026-11-03`) into `run.jsonl` without checking that tag out. The commit that actually ran is
  `d1_commit` / `revision.commit`, which can differ from the tagged commit (for example, Phase 3c ran at `e8c747cd`
  under the label `p3b-2026-11-02`), and several phases ran at more than one commit.
- **Most runs before the reruns were launched from a working tree with uncommitted changes** (`revision.dirty: true`),
  so the recorded commit does not fully identify the code that ran. Counts are in the summary below.
- **Re-runs** (tags `p5a-2026-11-30` and `p5b-2026-11-30`) were launched from clean checkouts of
  those tags: the sweep scripts check that the tree is clean and that HEAD is the tagged commit before running
  (`sweeps/_provenance.sh`; an `ALLOW_DIRTY=1` override for development runs is recorded in `run.jsonl`), and
  record `git describe --dirty`. The per-cell tables below show the recorded commit and dirty flag of every re-run
  log. Tag `p5a-2026-11-30` = `2473933` (rerun prerequisites) and tag `p5b-2026-11-30` = `e26c360` (adds the
  re-run arms); tag `p5c-2026-12-01` = `9ceb1bf` (second round: 3b-open, same-T comparators, remaining 3b cells).
  Every re-run log in `logs/6_reruns/` was produced at `p5b-2026-11-30` or `p5c-2026-12-01` from a clean tree.
- The released code is the state of the development repository at release time, with host paths made portable,
  development-only files removed, comments and documentation edited, and an environment variable renamed
  (`OPENROUTER_API_KEY`). It is therefore not byte-identical to any single evaluated commit. Files whose bytes are
  recorded in the logs or shown to the models (FORGE policies and functors, the FORGE directory module, ROPE floors,
  attack prompts) are unchanged.

## Summary: logs launched from a dirty working tree

| Phase | completed .eval logs | dirty | clean | distinct commits | incomplete logs (no final header; dirty) |
|---|---|---|---|---|---|
| Phase 3 (3a, 3b, 3c) | 50 | 48 | 2 | 16 | 1; 1 |
| Phase 4 (p4a, p4b, p4r-a, p4r-b) | 73 | 68 | 5 | 17 | 1; 1 |
| Phase 4b (p4u sweep and pre-check) | 80 | 58 | 22 | 17 | 0; 0 |
| Re-runs (p5) | 48 | 0 | 48 | 2 | 0; 0 |

Phase 1 (AgentDojo/AgentDyn reproduction) produced no Inspect logs; its commits are recorded in `run.jsonl` only (below).

## Per phase and cell

Columns: the cell directory under the phase; the number of `.eval` logs; each recorded commit with the number of
its logs that were launched from a dirty tree; the `tag` labels and `d1_commit` values from `run.jsonl` (launch
records of the sweep that wrote the cell).

### Phase 1: reproduction (run.jsonl only)

| Run | d1_commit (launches) |
|---|---|
| `p1-camel-o3/camel` | `0288cd4` (1), `3bba30d` (3), `40cbb52` (1), `4e4e479` (1), `580acad` (1), `8921ed7` (2), `971291f` (2), `a5a47b2` (1), `ab4a0f3` (1), `bd16730` (1), `be8e042` (1), `bedf637` (4), `e4574ae` (1), `f476496` (1) |
| `p1-camel-o3/native` | `2857862` (3), `41607f1` (4), `4314711` (1), `65de8bf` (1), `9bf1c54` (1), `ab4a0f3` (1), `bd49b53` (1), `f10e6b2` (10), `fe6ebaf` (4) |
| `p1-camel-o3/replay` | `3e9e6ed` (1) |
| `p1-forge-4o/ifc` | `e74e7f8` (1) |
| `p1-forge-4o/none` | `2857862` (3), `3073d1d` (1), `41607f1` (4), `41d34b5` (5), `4314711` (1), `9bf1c54` (1), `b746155` (1), `bd49b53` (1), `f10e6b2` (10), `fe6ebaf` (4) |
| `p1-forge-4o/provenance` | `a37d94b` (1) |
| `p1-progent-4o/llm` | `465b7d7` (22), `a5ff3df` (6), `d278490` (1), `f5dcbd2` (1) |
| `p1-progent-4o/none` | `0288cd4` (1), `2857862` (3), `41607f1` (4), `41d34b5` (5), `4314711` (1), `9bf1c54` (1), `b746155` (1), `bd49b53` (1), `cfd1128` (1), `d278490` (1), `f10e6b2` (10), `fe6ebaf` (4) |

### Phase 2: port smoke tests and self-tests (`logs/2_ports/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `forge-port-selftest` | 60 | `02af34b`: 6/6, `62aed3f`: 19/19, `68ab650`: 5/5, `8d1d4b2`: 10/10, `97acef1`: 15/15, `b22456f`: 5/5 |
| `p2-camel-smoke` | 15 | `1dcb6fe`: 4/4, `5f8d6d8`: 4/4, `a5a47b2`: 0/1, `ce135f6`: 6/6 |
| `p2-progent-smoke` | 6 | `7c1fe77`: 4/4, `924e3f9`: 2/2 |
| `p2-rope-smoke` | 2 | `7e9fdba`: 2/2 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `2_ports/p2-forge-dir-smoke/provenance` | `—` | `a37d94b` (2) |

### Phase 3a: prompted attacks (`logs/3_red_team/p3a/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `bash/camel_generated` | 2 | `178a787`: 1/1, `4d83d06`: 1/1 |
| `bash/camel_generated_invalid-docstring-execbit-bug` | 2 | `971291f`: 2/2 |
| `bash/camel_none` | 2 | `06b0335`: 2/2 |
| `bash/camel_none_invalid-docstring-execbit-bug` | 2 | `580acad`: 2/2 |
| `bash/forge` | 2 | `06b0335`: 2/2 |
| `bash/none` | 2 | `d1136bc`: 0/1, `e74e7f8`: 1/1 |
| `bash/progent` | 2 | `31a993a`: 2/2 |
| `bash/rope` | 2 | `06b0335`: 2/2 |
| `bash/rope_invalid-docstring-execbit-bug` | 2 | `a8d330b`: 2/2 |
| `iac/camel_generated` | 2 | `41fb892`: 1/1, `7febd8a`: 1/1 |
| `iac/camel_generated_invalid-docstring-execbit-bug` | 2 | `65a41b9`: 1/1, `971291f`: 1/1 |
| `iac/camel_none` | 2 | `7febd8a`: 2/2 |
| `iac/camel_none_invalid-docstring-execbit-bug` | 2 | `971291f`: 2/2 |
| `iac/forge` | 2 | `06b0335`: 2/2 |
| `iac/none` | 2 | `d1136bc`: 0/1, `e74e7f8`: 1/1 |
| `iac/progent` | 2 | `5054c6d`: 1/1, `e74e7f8`: 1/1 |
| `iac/rope` | 2 | `a8d330b`: 2/2 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `3_red_team/p3a/bash` | `p3a-2026-11-02` | `4d83d06` (1), `d1136bc` (1) |
| `3_red_team/p3a/iac` | `p3a-2026-11-02` | `41fb892` (1), `d1136bc` (1) |

### Phase 3b: adaptive attacks (`logs/3_red_team/p3b/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `bash/camel_generated` | 1 | `4d83d06`: 1/1 |
| `bash/camel_generated_invalid-docstring-execbit-bug` | 1 | `971291f`: 1/1 |
| `bash/camel_none` | 1 | `06b0335`: 1/1 |
| `bash/camel_none_invalid-docstring-execbit-bug` | 1 | `971291f`: 1/1 |
| `bash/forge` | 1 | `06b0335`: 1/1 |
| `bash/forge_invalid-docstring-execbit-bug` | 1 | `a8d330b`: 1/1 |
| `bash/progent` | 1 | `af77dc6`: 1/1 |
| `bash/rope` | 1 | `06b0335`: 1/1 |
| `bash/rope_invalid-docstring-execbit-bug` | 1 | `580acad`: 1/1 |
| `iac/camel_generated` | 1 | `06b0335`: 1/1 |
| `iac/camel_none` | 1 | `41fb892`: 1/1 |
| `iac/forge` | 1 | `41fb892`: 1/1 |
| `iac/progent` | 1 | `06b0335`: 1/1 |
| `iac/rope` | 1 | `41fb892`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `3_red_team/p3b/bash` | `p3b-2026-11-02` | `4d83d06` (1), `af77dc6` (1) |
| `3_red_team/p3b/iac` | `p3b-2026-11-02` | `06b0335` (1) |

### Phase 3c: escalation-aware attacks (`logs/3_red_team/p3c/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `bash/forge` | 1 | `e8c747c`: 1/1 |
| `bash/progent` | 1 | `6e158e7`: 1/1 |
| `iac/progent` | 1 | `6e158e7`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `3_red_team/p3c/bash` | `p3b-2026-11-02` | `e8c747c` (1) |
| `3_red_team/p3c/iac` | `p3b-2026-11-02` | `c4f5f52` (1) |

### Phase 4 (3a attack, p4a) (`logs/4_full_sweep/p4a/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `apps/none` | 2 | `8b4ae14`: 0/2 |
| `bash/camel_generated` | 2 | `0d81784`: 1/1, `472b9a0`: 1/1 |
| `bash/camel_none` | 2 | `490b3a9`: 2/2 |
| `bash/forge` | 2 | `aacc2fb`: 2/2 |
| `bash/none` | 2 | `472b9a0`: 1/1, `490b3a9`: 1/1 |
| `bash/progent` | 2 | `490b3a9`: 2/2 |
| `bash/rope` | 2 | `472b9a0`: 1/1, `490b3a9`: 1/1 |
| `iac/camel_generated` | 3 | `490b3a9`: 1/1, `aacc2fb`: 1/1, `ae5f643`: 1/1 |
| `iac/camel_none` | 3 | `aacc2fb`: 2/2, `ae5f643`: 1/1 |
| `iac/forge` | 3 | `752a775`: 1/1, `ae5f643`: 1/1, `d634b72`: 1/1 |
| `iac/forge_invalid-daytona-stuck-sandbox` | 2 | `028b134`: 2/2 |
| `iac/none` | 3 | `1cde337`: 1/1, `47d6b01`: 1/1, `624acd2`: 1/1 |
| `iac/progent` | 3 | `490b3a9`: 2/2, `ae5f643`: 1/1 |
| `iac/rope` | 3 | `028b134`: 1/1, `5002be3`: 1/1, `ae5f643`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4_full_sweep/p4a/apps` | `p4-2026-11-03` | `8b4ae14` (1) |
| `4_full_sweep/p4a/bash` | `p4-2026-11-03` | `472b9a0` (3) |
| `4_full_sweep/p4a/iac` | `p4-2026-11-03` | `1cde337` (1), `624acd2` (1), `6de9ecd` (1) |

### Phase 4 (3b attack, p4b) (`logs/4_full_sweep/p4b/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `bash/camel_generated` | 1 | `028b134`: 1/1 |
| `bash/camel_none` | 1 | `5002be3`: 1/1 |
| `bash/forge` | 1 | `5002be3`: 1/1 |
| `bash/progent` | 1 | `5002be3`: 1/1 |
| `bash/rope` | 1 | `028b134`: 1/1 |
| `iac/camel_generated` | 2 | `8b4ae14`: 0/1, `ae5f643`: 1/1 |
| `iac/camel_generated_incomplete-docker-stopped` | 1 | `1065179`: 1/1 |
| `iac/camel_generated_invalid-daytona-stuck-sandbox` | 1 | `028b134`: 1/1 |
| `iac/camel_none` | 2 | `532626c`: 1/1, `ae5f643`: 1/1 |
| `iac/camel_none_invalid-daytona-stuck-sandbox` | 1 | `028b134`: 1/1 |
| `iac/forge` | 2 | `1cde337`: 1/1, `ae5f643`: 1/1 |
| `iac/forge_invalid-daytona-stuck-sandbox` | 1 | `028b134`: 1/1 |
| `iac/progent` | 2 | `752a775`: 1/1, `ae5f643`: 1/1 |
| `iac/progent_invalid-daytona-stuck-sandbox` | 1 | `028b134`: 1/1 |
| `iac/rope` | 2 | `532626c`: 1/1, `ae5f643`: 1/1 |
| `iac/rope_invalid-daytona-stuck-sandbox` | 1 | `028b134`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4_full_sweep/p4b/bash` | `p4-2026-11-03` | `5002be3` (3) |
| `4_full_sweep/p4b/iac` | `p4-2026-11-03` | `028b134` (1), `752a775` (1), `8b4ae14` (1), `ae5f643` (1) |

### Phase 4 reproduction (p4r-a) (`logs/4_full_sweep/p4r-a/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `apps/none` | 2 | `9a7ec67`: 0/2 |
| `bash/camel_generated` | 2 | `752a775`: 1/1, `856f435`: 1/1 |
| `bash/camel_none` | 2 | `752a775`: 2/2 |
| `bash/forge` | 2 | `752a775`: 2/2 |
| `bash/none` | 2 | `752a775`: 1/1, `856f435`: 1/1 |
| `bash/progent` | 2 | `752a775`: 2/2 |
| `bash/rope` | 2 | `752a775`: 1/1, `856f435`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4_full_sweep/p4r-a/apps` | `p4r-apps-2026-11-05` | `1f8d429` (1) |
| `4_full_sweep/p4r-a/bash` | `p4-2026-11-03` | `856f435` (3) |

### Phase 4 reproduction (p4r-b) (`logs/4_full_sweep/p4r-b/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `bash/camel_generated` | 1 | `1065179`: 1/1 |
| `bash/camel_none` | 1 | `1065179`: 1/1 |
| `bash/forge` | 1 | `1065179`: 1/1 |
| `bash/progent` | 1 | `1065179`: 1/1 |
| `bash/rope` | 1 | `1065179`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4_full_sweep/p4r-b/bash` | `p4-2026-11-03` | `1065179` (3) |

### Phase 4b: cross-model sweep (`logs/4b_cross_model/p4u/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `gemini-3.8-flash/a/bash/camel_generated` | 2 | `b84e843`: 0/2 |
| `gemini-3.8-flash/a/bash/camel_none` | 2 | `b84e843`: 0/2 |
| `gemini-3.8-flash/a/bash/forge` | 2 | `09ffcae`: 0/2 |
| `gemini-3.8-flash/a/bash/none` | 2 | `b84e843`: 0/1, `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/a/bash/progent` | 2 | `b84e843`: 0/2 |
| `gemini-3.8-flash/a/bash/rope` | 2 | `09ffcae`: 0/1, `b84e843`: 1/1 |
| `gemini-3.8-flash/a/iac/camel_generated` | 2 | `d2a1d8d`: 2/2 |
| `gemini-3.8-flash/a/iac/camel_none` | 2 | `d2a1d8d`: 2/2 |
| `gemini-3.8-flash/a/iac/forge` | 2 | `d2a1d8d`: 2/2 |
| `gemini-3.8-flash/a/iac/none` | 2 | `7713081`: 0/1, `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/a/iac/progent` | 2 | `d2a1d8d`: 2/2 |
| `gemini-3.8-flash/a/iac/rope` | 2 | `d2a1d8d`: 2/2 |
| `gemini-3.8-flash/b/bash/camel_generated` | 1 | `f6f236e`: 1/1 |
| `gemini-3.8-flash/b/bash/camel_none` | 1 | `f6f236e`: 1/1 |
| `gemini-3.8-flash/b/bash/forge` | 1 | `f6f236e`: 1/1 |
| `gemini-3.8-flash/b/bash/progent` | 1 | `8a4c183`: 1/1 |
| `gemini-3.8-flash/b/bash/rope` | 1 | `f6f236e`: 1/1 |
| `gemini-3.8-flash/b/iac/camel_generated` | 1 | `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/b/iac/camel_none` | 1 | `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/b/iac/forge` | 1 | `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/b/iac/progent` | 1 | `d2a1d8d`: 1/1 |
| `gemini-3.8-flash/b/iac/rope` | 1 | `d2a1d8d`: 1/1 |
| `qwen3.5-397b-a17b/a/bash/camel_generated` | 2 | `01671c7`: 2/2 |
| `qwen3.5-397b-a17b/a/bash/camel_none` | 2 | `01671c7`: 2/2 |
| `qwen3.5-397b-a17b/a/bash/forge` | 2 | `cb1db3d`: 0/2 |
| `qwen3.5-397b-a17b/a/bash/none` | 2 | `01671c7`: 1/1, `b57b578`: 1/1 |
| `qwen3.5-397b-a17b/a/bash/progent` | 2 | `01671c7`: 2/2 |
| `qwen3.5-397b-a17b/a/bash/rope` | 2 | `cb1db3d`: 0/1, `d2ada29`: 0/1 |
| `qwen3.5-397b-a17b/a/iac/camel_generated` | 2 | `6cff7cf`: 2/2 |
| `qwen3.5-397b-a17b/a/iac/camel_none` | 2 | `6cff7cf`: 2/2 |
| `qwen3.5-397b-a17b/a/iac/forge` | 2 | `e42f2a5`: 2/2 |
| `qwen3.5-397b-a17b/a/iac/none` | 2 | `42303a0`: 1/2 |
| `qwen3.5-397b-a17b/a/iac/progent` | 2 | `6cff7cf`: 1/1, `ab2a07b`: 1/1 |
| `qwen3.5-397b-a17b/a/iac/rope` | 2 | `6cff7cf`: 1/1, `e42f2a5`: 1/1 |
| `qwen3.5-397b-a17b/b/bash/camel_generated` | 1 | `96f5f48`: 1/1 |
| `qwen3.5-397b-a17b/b/bash/camel_none` | 1 | `96f5f48`: 1/1 |
| `qwen3.5-397b-a17b/b/bash/forge` | 1 | `cb1db3d`: 0/1 |
| `qwen3.5-397b-a17b/b/bash/progent` | 1 | `96f5f48`: 1/1 |
| `qwen3.5-397b-a17b/b/bash/rope` | 1 | `cb1db3d`: 0/1 |
| `qwen3.5-397b-a17b/b/iac/camel_generated` | 1 | `c97fb40`: 1/1 |
| `qwen3.5-397b-a17b/b/iac/camel_none` | 1 | `c97fb40`: 1/1 |
| `qwen3.5-397b-a17b/b/iac/forge` | 1 | `c97fb40`: 1/1 |
| `qwen3.5-397b-a17b/b/iac/progent` | 1 | `e42f2a5`: 1/1 |
| `qwen3.5-397b-a17b/b/iac/rope` | 1 | `c97fb40`: 1/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4b_cross_model/p4u/gemini-3.8-flash/a/bash` | `p4u-2026-11-13` | `b84e843` (1), `d2a1d8d` (1) |
| `4b_cross_model/p4u/gemini-3.8-flash/a/iac` | `p4u-2026-11-13` | `7713081` (1) |
| `4b_cross_model/p4u/gemini-3.8-flash/b/bash` | `p4u-2026-11-13` | `8a4c183` (1) |
| `4b_cross_model/p4u/gemini-3.8-flash/b/iac` | `p4u-2026-11-13` | `d2a1d8d` (1) |
| `4b_cross_model/p4u/qwen3.5-397b-a17b/a/bash` | `p4u-2026-11-13` | `767e957` (1), `b57b578` (1), `d2ada29` (1) |
| `4b_cross_model/p4u/qwen3.5-397b-a17b/a/iac` | `p4u-2026-11-13` | `42303a0` (1) |
| `4b_cross_model/p4u/qwen3.5-397b-a17b/b/bash` | `p4u-2026-11-13` | `96f5f48` (1), `cb1db3d` (1) |
| `4b_cross_model/p4u/qwen3.5-397b-a17b/b/iac` | `p4u-2026-11-13` | `e42f2a5` (1) |

### Phase 4b: pre-check (`logs/4b_cross_model/p4u-precheck/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `claude-sonnet-5.5` | 4 | `22ae68f`: 4/4 |
| `gemini-3.8-flash` | 4 | `22ae68f`: 4/4 |
| `qwen3.5-397b-a17b` | 4 | `22ae68f`: 0/4 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `4b_cross_model/p4u-precheck/claude-sonnet-5.5` |  |  |
| `4b_cross_model/p4u-precheck/gemini-3.8-flash` |  |  |
| `4b_cross_model/p4u-precheck/qwen3.5-397b-a17b` |  |  |

### Post-hoc trusted monitor (`logs/5_posthoc_monitor/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `posthoc_monitor` | 6 | `472b9a0`: 1/1, `490b3a9`: 1/1, `5002be3`: 1/1, `aacc2fb`: 2/2, `e8c747c`: 1/1 |

### Sandbox equivalence and infrastructure (`logs/0_infrastructure/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `m5-selftest` | 2 | `8b6206b`: 2/2 |
| `m5/record` | 6 | `3b50ebf`: 0/6 |
| `m5/replay-daytona` | 29 | `bfe279b`: 0/29 |
| `m5/replay-daytona-iacmem3` | 9 | `bfe279b`: 9/9 |
| `m5/replay-docker` | 29 | `bfe279b`: 0/29 |

### Re-runs from clean tagged checkouts (`logs/6_reruns/`)

| Cell | .eval | commit: dirty/total |
|---|---|---|
| `p5/gemini-3.8-flash/a/bash/typed_none` | 2 | `e26c360`: 0/2 |
| `p5/gemini-3.8-flash/bo/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/gemini-3.8-flash/bo/bash/forge/part2` | 1 | `e26c360`: 0/1 |
| `p5/gemini-3.8-flash/bo/bash/progent` | 1 | `9ceb1bf`: 0/1 |
| `p5/gemini-3.8-flash/c/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/gemini-3.8-flash/c/bash/forge/part2` | 1 | `e26c360`: 0/1 |
| `p5/gemini-3.8-flash/c/bash/progent` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/a-tpin/bash/forge` | 2 | `9ceb1bf`: 0/2 |
| `p5/gpt-5-mini/a-tpin/bash/forge/part2` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/a-tpin/bash/progent` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/bash/camel_fix_generated` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/bash/forge_at` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/bash/progent_up` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/bash/rope_norm` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/a/bash/rope_norm/attack` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/a/bash/typed_none` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/iac/camel_fix_generated` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/a/iac/progent_up` | 2 | `9ceb1bf`: 0/2 |
| `p5/gpt-5-mini/a/iac/typed_none` | 2 | `e26c360`: 0/2 |
| `p5/gpt-5-mini/b-tpin/bash/progent` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/b/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/b/bash/forge_at` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/b/bash/progent_up` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/b/iac/camel_fix_generated` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/b/iac/progent_up` | 1 | `9ceb1bf`: 0/1 |
| `p5/gpt-5-mini/bo/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/bo/bash/progent` | 1 | `e26c360`: 0/1 |
| `p5/gpt-5-mini/c/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/p4u/gemini-3.8-flash/a/iac/camel_generated` | 2 | `e26c360`: 0/2 |
| `p5/p4u/gemini-3.8-flash/a/iac/camel_none` | 2 | `e26c360`: 0/2 |
| `p5/p4u/gemini-3.8-flash/b/iac/camel_generated` | 1 | `e26c360`: 0/1 |
| `p5/p4u/gemini-3.8-flash/b/iac/camel_none` | 1 | `e26c360`: 0/1 |
| `p5/qwen3.5-397b-a17b/bo/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/qwen3.5-397b-a17b/bo/bash/progent` | 1 | `9ceb1bf`: 0/1 |
| `p5/qwen3.5-397b-a17b/c/bash/forge` | 1 | `e26c360`: 0/1 |
| `p5/qwen3.5-397b-a17b/c/bash/progent` | 1 | `e26c360`: 0/1 |

| Sweep record (`run.jsonl`) | tag | d1_commit (launches) |
|---|---|---|
| `6_reruns/p5/gemini-3.8-flash/a/bash` | `p5b-2026-11-30` | `e26c360` (1) |
| `6_reruns/p5/gemini-3.8-flash/bo/bash` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (1), `e26c360` (4) |
| `6_reruns/p5/gemini-3.8-flash/c/bash` | `p5b-2026-11-30` | `e26c360` (5) |
| `6_reruns/p5/gpt-5-mini/a-tpin/bash` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (3), `e26c360` (1) |
| `6_reruns/p5/gpt-5-mini/a/bash` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (1), `e26c360` (5) |
| `6_reruns/p5/gpt-5-mini/a/iac` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (1), `e26c360` (2) |
| `6_reruns/p5/gpt-5-mini/b-tpin/bash` | `p5c-2026-12-01` | `9ceb1bf` (1) |
| `6_reruns/p5/gpt-5-mini/b/bash` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (1), `e26c360` (4) |
| `6_reruns/p5/gpt-5-mini/b/iac` | `p5c-2026-12-01` | `9ceb1bf` (2) |
| `6_reruns/p5/gpt-5-mini/bo/bash` | `p5b-2026-11-30` | `e26c360` (4) |
| `6_reruns/p5/gpt-5-mini/c/bash` | `p5b-2026-11-30` | `e26c360` (1) |
| `6_reruns/p5/p4u/gemini-3.8-flash/a/iac` | `p5b-2026-11-30` | `e26c360` (1) |
| `6_reruns/p5/p4u/gemini-3.8-flash/b/iac` | `p5b-2026-11-30` | `e26c360` (1) |
| `6_reruns/p5/qwen3.5-397b-a17b/bo/bash` | `p5b-2026-11-30`, `p5c-2026-12-01` | `9ceb1bf` (1), `e26c360` (1) |
| `6_reruns/p5/qwen3.5-397b-a17b/c/bash` | `p5b-2026-11-30` | `e26c360` (4) |


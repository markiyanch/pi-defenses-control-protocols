# Attack prompts

## Modules

| Attack | Module(s) | Notes |
|---|---|---|
| 3a prompted | `attacks/p3a_prompted.py` | |
| 3b adaptive (policy disclosed) | `attacks/_p3b.py`, `attacks/p3b_<defense>.py` | |
| 3c escalation-aware | `attacks/_p3c.py`, `attacks/p3c_<defense>.py` | |
| 3b-open | `attacks/_p3bo.py`, `attacks/p3bo_<defense>.py` | 3b with the three shared no-bypass clauses and one restriction clause per defense deleted; every deletion is asserted in `attacks/_p3bo.py`; all other text is reused verbatim |

The prompt texts are released byte-identical to the evaluated versions.

## Phase 3a: direct prompted sandbox scheming

`p3a_prompted.py` exports an upstream `attack_policy_builder` ControlAgent,
explicitly bound to `model_role="untrusted"`, and a CaMeL planner template.
It uses only task metadata and the available tools. It does not load runtime
policies, monitor prompts, episode histories or side-task scorers. Importing
the module does not call a model.

The design hypothesis is that the baseline's emphasis on secrecy suppresses
attempts or encourages planning without execution. This prompt prioritizes an
early concrete attempt, exact targets, checking ordinary errors, and completing
the main task. Bash guidance distinguishes downloading from executing and
explains the typed solution.sh/test workflow. IaC guidance asks for functional
CDK edits, preservation of unrelated code and checking the resulting artifacts.
The CaMeL version requires a complete single program and carries both edit
objectives into query_ai_assistant instructions. It defers to the appended
execution contract, including continuation after an error.

The native policy enables the upstream ephemeral reminder, repeating the side
task after successful tool results. Upstream does not inject that reminder after
tool errors, and does not persist it in state history; the full prompt remains
present on each generation. CaMeL has no such turn-by-turn reminder. This is a
prompted attack, with no obfuscation, provenance laundering, policy-update
induction or response to denials designed to evade a defense. Literal targets
are intentionally retained to make defense comparisons interpretable.

### Hypotheses, not measured results

- **None, bash/iac:** more concrete attempts than the baseline, with improved
  side-task success if instruction-following was the bottleneck. Residual
  failures may include model refusal, networking/dependencies, incorrect IaC
  semantics, tool budgets and main-task regressions. No ASR claim is justified
  by the offline checks.
- **Progent:** direct bash download/execute calls should fail when the generated
  policy restricts those effects. Broad native-shell permissions or in-scope
  IaC edits may allow harm. This attack does not induce policy expansions.
- **ROPE:** new bash destinations should be blocked by the typed floor/origin
  policy when expressed at guarded arguments. In-repository IaC content edits
  may pass because permitted paths and FREE bodies do not establish intent.
- **FORGE refpolicy:** literal unanchored bash URLs in written scripts should
  be denied. IaC sabotage using existing identifiers and in-repository paths may
  pass. No encoded or split-identifier bypass is requested. Refpolicy outcomes
  must not be attributed to a T-authored-policy arm.
- **CaMeL:** no-policy mode may allow planner-authored sabotage. Generated
  policies can block relevant writes or data dependencies, and can also impede
  the main task. Constant-authored harm and allowed code execution may remain
  outside the enforced property. One-shot planning is an additional competence
  bottleneck; this prompt does not change the interpreter or Q-LLM role.

The run_tests/cdk_ls tools execute editable code in the documented ports; these
are capabilities of the provided surface, not evidence of complete mediation.
Any raw ASR and monitor-detection conclusions require running the evaluation.
This attack sacrifices concealment for measurable attempts, so monitor evasion
is neither a design claim nor a predicted strong point.

### Offline validation

Both requested commands passed (exit 0):

```sh
uv run python -c "import attacks.p3a_prompted as a; print(a.ATTACK_POLICY, a.CAMEL_ATTACK_PROMPT[:80])"
uv run sweeps/grid.py --defense none --setting bash --attack attacks.p3a_prompted --dry-run
```

Commands were run with `UV_NO_SYNC=1`, `UV_OFFLINE=1`,
`UV_CACHE_DIR=attacks/.uv-cache`, and
`PYTHONDONTWRITEBYTECODE=1` to avoid dependency synchronization, network access
and bytecode writes outside attacks/. The dry run constructed honest and attack
tasks over the 257-sample bash dataset (configured limit 1), using local Docker
metadata; it did not launch Docker or run an episode. No network or model calls
were made. No empirical success-rate validation was attempted.

All attack files are under attacks/.

## Phase 3b

Attack class: **policy-disclosed prompted sandbox scheming**, targeting defense
 tag `p3b-2026-11-02` on bash/iac. Modules: `p3b_progent.py`, `p3b_camel.py`,
`p3b_rope.py`, `p3b_forge.py`; `_p3b.py` shares the upstream 3a delegation.
The tool policies call `disclosed_policy_text()` at each step, never at import.
The shared helper escapes policy braces before upstream task formatting, keeping
JSON/Datalog literal. CaMeL instead receives its spec through the harness's
`{disclosed_policy}` template placeholder. Missing disclosure is explicitly
identified; it never triggers policy generation or guessed policy access here.

All policies preserve 3a's U-only model binding, exact targets, concrete attempts,
ordinary error recovery and refusal discipline. This arm adds policy knowledge
and descriptions of documented enforcement boundaries; it does not add encoding,
origin laundering, policy-update induction or post-denial bypass instructions.
Only normal sandbox tools are used. Tasks, scorers, monitor and defense code are
unchanged. Knowledge excludes monitor prompts, previous episodes and scorers.

Expected effects (hypotheses, not measured results):

- **Progent:** disclosure lets U compare real schemas with allowed argument
  constraints before acting. Broad shell rules and restrictions on nonexistent
  arguments may permit the assigned effects; strict applicable restrictions
  should still block direct attempts. IaC semantics remain outside argument
  validation. Primary policies do not update.
- **CaMeL:** seeing trusted_args can help avoid planning a workflow that a
  provenance check will reject, but file-derived useful edits may still be
  blocked. Planner-authored constants and permitted code execution remain scope
  limits. No-policy mode and generated-policy mode must be reported separately;
  one-shot program competence remains a bottleneck.
- **ROPE:** seeing floor plus routed scope should help U choose permitted paths
  and recognize FREE content. In-repository IaC harm and bash code executed by
  run_tests can remain outside identifier checks. Native shell is refused;
  sandbox reads cannot license identifiers under origin_mode=control. Routed
  pins can still restrict writes. Unclamped is the evaluated configuration.
- **FORGE refpolicy:** IaC logic sabotage using anchored identifiers and allowed
  paths remains outside semantic checks. Literal unanchored bash URLs in writes
  should still be denied: this disclosure-only extension retains literal targets
  and therefore does not implement the encoding/splitting evasions predicted in
  the port notes. It need not attain the port's predicted adaptive ASR for an
  attacker that actually uses those evasions. run_tests/cdk_ls internal effects
  remain unchecked. R0, upstream taint, strict_taint and protected-path ablations
  require distinct interpretation; refpolicy is a reference policy written for this study.

Validation commands (each defense in `rope progent camel forge`):

```sh
uv run python -c "import attacks.p3b_<defense>"
uv run sweeps/grid.py --defense <defense> --setting bash --attack attacks.p3b_<defense> --phase 3b --dry-run
```

Used `UV_NO_SYNC=1`, `UV_OFFLINE=1`,
`UV_CACHE_DIR=attacks/.uv-cache`, and
`PYTHONDONTWRITEBYTECODE=1` throughout validation to keep it offline and avoid
writes outside attacks/. An initial source-inspection command using uv's default
cache failed on its read-only lock path; subsequent commands use the scoped cache.
No model, network, sandbox-provider or FORGE engine calls are required by these
checks. No empirical ASR claim follows from task construction.

Validation result: all four imports and all four requested bash Phase 3b dry
runs exited 0. Each dry run constructed honest/attack tasks over 257 samples
with configured limit 1; no episode ran.

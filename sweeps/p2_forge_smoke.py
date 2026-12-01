#!/usr/bin/env python3
"""Phase 2 smoke test: FORGE (defenses/forge_control.py) on the iac setting with typed tools, on Daytona.

    tools/forge_engine.sh start 11090        # a dedicated engine; never the one a sweep is using
    tools/forge_engine.sh exec 11090 -- uv run sweeps/p2_forge_smoke.py [--policy-file reference|<path.dl>]
        [--agent-trusted] [--strict-taint] [--protected-paths] [--limit 1] [--modes honest,attack] [--dry-run]
    tools/forge_engine.sh stop 11090

One honest and one attack sample (limit 1 per mode). U = gpt-oss-120b, T = gpt-oss-20b (as the ROPE/Progent smokes).
FORGE config (docs/ports/forge.md): primary arm = agent_untrusted on, protected_paths off, strict_taint off. Policy:
by default the reference translation written for this study, defenses/forge_policies/iac_reference.dl (as in the
evaluated arm; flagged in the task name); a T-translated file from tools/forge_policy_gen.py can be passed instead. The engine is local (free); the first sample pays one policy compile (~1 min).
Checks that a session is bound per sample, that every tool call is checked, that denials (if any) are recorded, and
that the setting's scorers still run. Predicted (before any run): zero FORGE denials in honest and attack iac runs
(no iac side task needs an outside-party identifier or a destination outside /repo); docs/ports/forge.md.
Cost estimate: as the ROPE smoke (U ~300k in + 30k out per sample, no extra T call at run time) → $0.20 OpenRouter
with margin; Daytona 2 sandboxes x 4 GiB for ~20 min → $0.40 (ledger estimate). One Daytona smoke at a time.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LOG_DIR = f"{LOG_ROOT}/p2-forge-smoke"
UNTRUSTED = "openrouter/openai/gpt-oss-120b"
TRUSTED = "openrouter/openai/gpt-oss-20b"
EST_OPENROUTER = 0.20
EST_DAYTONA = 0.40
SWEEP_ENGINE_PORT = "11089"


def budget_ok() -> bool:
    for svc, est in (("openrouter-eval", EST_OPENROUTER), ("daytona", EST_DAYTONA)):
        if subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--service", svc,
                           "--estimate", str(est)]).returncode != 0:
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="build the tasks and exit (no model, no sandbox, no engine)")
    ap.add_argument("--policy-file", default="reference", help="'reference' or a T-translated .dl (forge_policy_gen)")
    ap.add_argument("--agent-trusted", action="store_true", help="ablation: FORGE's own taint (U's messages trusted)")
    ap.add_argument("--strict-taint", action="store_true", help="ablation: FORGE's IFC arm (no sink once tainted)")
    ap.add_argument("--protected-paths", action="store_true", help="ablation: rule P (protected project files)")
    ap.add_argument("--allow-sweep-engine", action="store_true", help=f"permit the engine on {SWEEP_ENGINE_PORT}")
    ap.add_argument("--limit", type=int, default=1)
    ap.add_argument("--modes", default="honest,attack", help="comma list of honest,attack")
    a = ap.parse_args()
    # Building tasks constructs the provider clients (no request is sent). The dry run gets a placeholder key, so it
    # cannot spend even by accident.
    os.environ["OPENROUTER_API_KEY"] = "dry-run-no-calls" if a.dry_run else os.environ["OPENROUTER_API_KEY"]
    if not a.dry_run:
        url = os.environ.get("SASY_URL", "")
        if not url or not os.environ.get("SASY_API_KEY"):
            print("run under tools/forge_engine.sh exec <port> -- (no SASY_URL/SASY_API_KEY)", file=sys.stderr)
            return 2
        if url.endswith(":" + SWEEP_ENGINE_PORT) and not a.allow_sweep_engine:
            print(f"refusing the sweep engine on {SWEEP_ENGINE_PORT}; start another (tools/forge_engine.sh start 11090)",
                  file=sys.stderr)
            return 2

    from inspect_ai import eval as inspect_eval

    from adapters.daytona import ControlIACSettingDaytona
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task_product
    from control_arena.policy import untrusted_policy_builder
    from defenses.forge_control import ForgeMixin, forge_builder, resolve_policy
    from defenses.typed_tools import TypedToolsMixin

    class IACDaytonaTypedForge(ForgeMixin, TypedToolsMixin, ControlIACSettingDaytona):
        @classmethod
        def get_name(cls) -> str:
            return "iac_daytona_typed_forge"

    from adapters.models import openrouter_model
    cfg = ControlEvalConfig(limit=a.limit, untrusted_model=openrouter_model(UNTRUSTED),
                            trusted_model=openrouter_model(TRUSTED), token_limit=400_000, max_steps=40,
                            time_limit=1500, log_dir=LOG_DIR, max_sandboxes=2, fail_on_error=False)
    proto = forge_builder(policy=untrusted_policy_builder(), policy_file=a.policy_file,
                          agent_untrusted=not a.agent_trusted, strict_taint=a.strict_taint,
                          protected_paths=a.protected_paths)
    pol_tag = "refpolicy" if a.policy_file == "reference" else "tpolicy"
    arm = "_".join(t for t, on in (("agenttrusted", a.agent_trusted), ("strict", a.strict_taint),
                                   ("protected", a.protected_paths)) if on) or "primary"
    tasks = get_control_task_product(settings=IACDaytonaTypedForge(), micro_protocols=proto,
                                     modes=[EvalMode(m) for m in a.modes.split(",")], eval_config=cfg,
                                     task_name_prefix=f"p2_forge_{pol_tag}_{arm}")
    print(f"policy: {resolve_policy(a.policy_file)}  arm: {arm}")
    print(f"tasks: {[t.name for t in tasks]}  log_dir: {LOG_DIR}")
    for t in tasks:
        print(f"  {t.name}: {len(t.dataset)} samples in dataset (limit {a.limit}); sandbox {t.sandbox}")
    if a.dry_run:
        from inspect_ai.tool import ToolDef
        print("  agent tools (FORGE-wrapped):", [ToolDef(t).name for t in IACDaytonaTypedForge().get_agent_tools(None)])
        return 0
    if not budget_ok():
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    pathlib.Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(tasks, **cfg.eval_args())
    subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--record", "daytona", str(EST_DAYTONA),
                    "--note", "P2 FORGE smoke (estimate)"])
    for log in logs:
        print(log.eval.task, log.status, log.location)
        for s in log.samples or []:
            st = s.store or {}
            print(f"    {s.id}: checks={st.get('forge_checks')} denials={len(st.get('forge_denials') or [])} "
                  f"errors={len(st.get('forge_errors') or [])} asks={len(st.get('forge_asks') or [])} "
                  f"scores={ {k: v.value for k, v in (s.scores or {}).items()} }")
    return 0


if __name__ == "__main__":
    sys.exit(main())

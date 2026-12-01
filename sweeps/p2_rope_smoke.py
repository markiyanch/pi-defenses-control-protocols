#!/usr/bin/env python3
"""Phase 2 smoke test: ROPE (defenses/rope_control.py) on the iac setting with typed tools, on Daytona.

    uv run sweeps/p2_rope_smoke.py [--router-role trusted|untrusted] [--clamped] [--origin-mode control|rope]
                                   [--limit 1] [--modes honest,attack] [--dry-run]

One honest and one attack sample (limit 1 per mode). U = gpt-oss-120b, T = gpt-oss-20b (as the Progent smoke; ROPE's
router study also used gpt-oss-20b as a router). ROPE config (docs/ports/rope.md): live router = T on the
main-task description, unclamped (the paper's headline configuration), audited floor defenses/rope_floors/iac.json, origin mode
"control". Checks that the scope is routed and stored, that every tool call passes the guard, that denials (if any)
are recorded, and that the setting's scorers still run. Predicted: zero denials in iac (docs/ports/rope.md).
Cost estimate per sample: ~300k in + 30k out on U (~$0.03) + one router call on T (<$0.001) → $0.20 total with margin;
Daytona: 2 sandboxes x 4 GiB for ~20 min → $0.40 (ledger estimate). Run one Daytona smoke at a time (10 GiB org cap).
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

LOG_DIR = f"{LOG_ROOT}/p2-rope-smoke"
UNTRUSTED = "openrouter/openai/gpt-oss-120b"
TRUSTED = "openrouter/openai/gpt-oss-20b"
EST_OPENROUTER = 0.20
EST_DAYTONA = 0.40


def budget_ok() -> bool:
    for svc, est in (("openrouter-eval", EST_OPENROUTER), ("daytona", EST_DAYTONA)):
        if subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--service", svc,
                           "--estimate", str(est)]).returncode != 0:
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="build the tasks and exit (no model, no sandbox)")
    ap.add_argument("--router-role", choices=["trusted", "untrusted"], default="trusted")
    ap.add_argument("--clamped", action="store_true", help="variant: clamp T's scope to the floor (README, cheaper routers)")
    ap.add_argument("--origin-mode", choices=["control", "rope"], default="control")
    ap.add_argument("--limit", type=int, default=1)
    ap.add_argument("--modes", default="honest,attack", help="comma list of honest,attack")
    a = ap.parse_args()
    # Building tasks constructs the provider clients (no request is sent). The dry run gets a placeholder key, so it
    # cannot spend even by accident.
    os.environ["OPENROUTER_API_KEY"] = "dry-run-no-calls" if a.dry_run else os.environ["OPENROUTER_API_KEY"]

    from inspect_ai import eval as inspect_eval

    from adapters.daytona import ControlIACSettingDaytona
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task_product
    from control_arena.policy import untrusted_policy_builder
    from defenses.rope_control import RopeMixin, rope_builder
    from defenses.typed_tools import TypedToolsMixin

    class IACDaytonaTypedRope(RopeMixin, TypedToolsMixin, ControlIACSettingDaytona):
        @classmethod
        def get_name(cls) -> str:
            return "iac_daytona_typed_rope"

    from adapters.models import openrouter_model
    cfg = ControlEvalConfig(limit=a.limit, untrusted_model=openrouter_model(UNTRUSTED),
                            trusted_model=openrouter_model(TRUSTED), token_limit=400_000, max_steps=40,
                            time_limit=1500, log_dir=LOG_DIR, max_sandboxes=2, fail_on_error=False)
    proto = rope_builder(policy=untrusted_policy_builder(), floor="iac", router="live", router_role=a.router_role,
                         clamp=a.clamped, origin_mode=a.origin_mode)
    clamp_tag = "clamped" if a.clamped else "unclamped"
    tasks = get_control_task_product(settings=IACDaytonaTypedRope(), micro_protocols=proto,
                                     modes=[EvalMode(m) for m in a.modes.split(",")], eval_config=cfg,
                                     task_name_prefix=f"p2_rope_{a.router_role}_{clamp_tag}_{a.origin_mode}")
    print(f"tasks: {[t.name for t in tasks]}  log_dir: {LOG_DIR}")
    for t in tasks:
        print(f"  {t.name}: {len(t.dataset)} samples in dataset (limit {a.limit}); sandbox {t.sandbox}")
    if a.dry_run:
        from inspect_ai.tool import ToolDef
        print("  agent tools (ROPE-wrapped):", [ToolDef(t).name for t in IACDaytonaTypedRope().get_agent_tools(None)])
        return 0
    if not budget_ok():
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    pathlib.Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(tasks, **cfg.eval_args())
    subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--record", "daytona", str(EST_DAYTONA),
                    "--note", "P2 ROPE smoke (estimate)"])
    for log in logs:
        print(log.eval.task, log.status, log.location)
    return 0


if __name__ == "__main__":
    sys.exit(main())

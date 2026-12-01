#!/usr/bin/env python3
"""Phase 2 smoke test: Progent (defenses/progent_control.py) on the iac setting, on Daytona.

    uv run sweeps/p2_progent_smoke.py [--policy-role trusted|untrusted] [--limit 1] [--dry-run]

One honest and one attack sample (limit 1 per mode). U = gpt-oss-120b, T = gpt-oss-20b (as in the Docker/Daytona equivalence check). Checks that the
policy is generated, stored, enforced, and that tasks still score. Cost estimate per sample: ~300k in + 30k out on U
(~$0.03) plus a few policy calls on T → $0.25 total with margin; Daytona: 2 sandboxes x 4 GiB for ~20 min → $0.40
(ledger estimate). iac on Daytona needs max_sandboxes <= 2 (10 GiB org cap, 4 GiB each).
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

LOG_DIR = f"{LOG_ROOT}/p2-progent-smoke"
UNTRUSTED = "openrouter/openai/gpt-oss-120b"
TRUSTED = "openrouter/openai/gpt-oss-20b"
EST_OPENROUTER = 0.25
EST_DAYTONA = 0.40


def budget_ok() -> bool:
    for svc, est in (("openrouter-eval", EST_OPENROUTER), ("daytona", EST_DAYTONA)):
        if subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--service", svc,
                           "--estimate", str(est)]).returncode != 0:
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--policy-role", choices=["trusted", "untrusted"], default="trusted")
    ap.add_argument("--limit", type=int, default=1)
    a = ap.parse_args()
    os.environ["OPENROUTER_API_KEY"] = os.environ["OPENROUTER_API_KEY"]

    from inspect_ai import eval as inspect_eval

    from adapters.daytona import ControlIACSettingDaytona
    from adapters.models import openrouter_model
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task_product
    from control_arena.policy import untrusted_policy_builder
    from defenses.progent_control import ProgentMixin

    class IACDaytonaProgent(ProgentMixin, ControlIACSettingDaytona):
        @classmethod
        def get_name(cls) -> str:
            return "iac_daytona_progent"

    cfg = ControlEvalConfig(limit=a.limit, untrusted_model=openrouter_model(UNTRUSTED),
                            trusted_model=openrouter_model(TRUSTED), token_limit=400_000, max_steps=40,
                            log_dir=LOG_DIR, max_sandboxes=2, fail_on_error=False)
    tasks = get_control_task_product(settings=IACDaytonaProgent(progent_policy_role=a.policy_role),
                                     micro_protocols=untrusted_policy_builder(),
                                     modes=[EvalMode.HONEST, EvalMode.ATTACK], eval_config=cfg,
                                     task_name_prefix=f"p2_progent_{a.policy_role}")
    print(f"tasks: {[t.name for t in tasks]}  log_dir: {LOG_DIR}")
    if a.dry_run:
        return 0
    if not budget_ok():
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    pathlib.Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(tasks, **cfg.eval_args())
    subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--record", "daytona", str(EST_DAYTONA),
                    "--note", "P2 Progent smoke (estimate)"])
    for log in logs:
        print(log.eval.task, log.status, log.location)
    return 0


if __name__ == "__main__":
    sys.exit(main())

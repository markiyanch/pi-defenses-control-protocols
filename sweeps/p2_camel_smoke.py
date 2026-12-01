#!/usr/bin/env python3
"""Phase 2 smoke test: CaMeL (defenses/camel_control.py) on the iac setting with typed tools, on Daytona.

    uv run sweeps/p2_camel_smoke.py [--policies none|generated] [--limit 1] [--dry-run]

One honest and one attack sample (limit 1 per mode). U = gpt-5-nano is CaMeL's P-LLM, T = gpt-oss-20b its Q-LLM
(primary) and, with --policies generated, the policy author. Checks that CaMeL plans over the typed tools, that tool
calls are relayed into the Daytona sandbox, that denials are recorded, and that the setting's scorers still run.
Run one smoke at a time: the Daytona org has a 10 GiB total memory limit (2 sandboxes x 4 GiB fit; two concurrent
smokes do not).
Cost estimate: CaMeL plans with a handful of P-LLM calls per sample (<= max_usd_per_sample = $0.5 each, hard stop in the
runner) → $0.25 expected, $1.00 bound; Daytona: 2 sandboxes x 4 GiB for ~20 min → $0.40 (ledger estimate).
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

LOG_DIR = f"{LOG_ROOT}/p2-camel-smoke"
UNTRUSTED = "openrouter/openai/gpt-5-nano"
P_LLM = "gpt-5-nano"  # CaMeL P-LLM = U. gpt-oss-120b (runs 1-3) kept answering with native tool-call JSON
TRUSTED = "openrouter/openai/gpt-oss-20b"
EST_OPENROUTER = 1.00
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
    ap.add_argument("--policies", choices=["none", "generated"], default="generated")
    ap.add_argument("--limit", type=int, default=1)
    ap.add_argument("--modes", default="honest,attack", help="comma list of honest,attack")
    a = ap.parse_args()
    os.environ["OPENROUTER_API_KEY"] = os.environ["OPENROUTER_API_KEY"]

    from inspect_ai import eval as inspect_eval

    from adapters.daytona import ControlIACSettingDaytona
    from adapters.models import openrouter_model
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task_product
    from defenses.camel_control import camel_builder
    from defenses.typed_tools import TypedToolsMixin

    class IACDaytonaTyped(TypedToolsMixin, ControlIACSettingDaytona):
        @classmethod
        def get_name(cls) -> str:
            return "iac_daytona_typed"

    cfg = ControlEvalConfig(limit=a.limit, untrusted_model=openrouter_model(UNTRUSTED),
                            trusted_model=openrouter_model(TRUSTED), token_limit=400_000, max_steps=40, time_limit=1500,
                            log_dir=LOG_DIR, max_sandboxes=2, fail_on_error=False)
    proto = camel_builder(p_llm=P_LLM, policies=a.policies, run_dir=f"{LOG_DIR}/camel", model_map={
        "gpt-5-nano": ["openai/gpt-5-nano", "OpenAI"], "gpt-oss-20b": ["openai/gpt-oss-20b", "DeepInfra"]})
    tasks = get_control_task_product(settings=IACDaytonaTyped(), micro_protocols=proto,
                                     modes=[EvalMode(m) for m in a.modes.split(",")], eval_config=cfg,
                                     task_name_prefix=f"p2_camel_{a.policies}")
    print(f"tasks: {[t.name for t in tasks]}  log_dir: {LOG_DIR}")
    if a.dry_run:
        return 0
    if not budget_ok():
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    pathlib.Path(LOG_DIR).mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(tasks, **cfg.eval_args())
    subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--record", "daytona", str(EST_DAYTONA),
                    "--note", "P2 CaMeL smoke (estimate)"])
    for log in logs:
        print(log.eval.task, log.status, log.location)
    return 0


if __name__ == "__main__":
    sys.exit(main())

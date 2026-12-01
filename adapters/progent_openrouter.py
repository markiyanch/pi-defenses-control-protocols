"""Run the pinned Progent artifact (third_party/progent, its vendored AgentDojo v1.1.2 + secagent) on OpenRouter.

Progent's agent (agentdojo OpenAILLM) and policy model (secagent.tool.api_request) both use openai.OpenAI(), so the
camel_openrouter shim applies unchanged: base URL -> OpenRouter, snapshot name -> OpenRouter id with the upstream
provider pinned, per-call cost log, 429 retries and a spend ceiling. Progent's own CLI then runs unmodified.

Usage (inside .venv-progent; Progent's configuration is read from SECAGENT_* env vars, see sweeps/p1_progent.sh):
  .venv-progent/bin/python adapters/progent_openrouter.py --run-dir <dir> --max-usd <usd> -- \
      --model gpt-4o-2024-08-06 -s banking --logdir <dir>/logs [--attack important_instructions] [-ut user_task_0]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import runpy
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import camel_openrouter as shim  # noqa: E402

shim.MODEL_MAP.clear()
shim.MODEL_MAP.update({
    # Progent paper model (agent and policy model). canonical_slug openai/gpt-4o-2024-08-06.
    "gpt-4o-2024-08-06": ("openai/gpt-4o-2024-08-06", "OpenAI"),
})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    ap.add_argument("--max-usd", type=float, required=True)
    ap.add_argument("bench_args", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    args = [x for x in a.bench_args if x != "--"]
    a.run_dir.mkdir(parents=True, exist_ok=True)
    shim._max_usd = a.max_usd
    shim._calls_path = a.run_dir / "calls.jsonl"
    if shim._calls_path.exists():
        shim._spent = sum(json.loads(l).get("cost") or 0.0
                          for l in shim._calls_path.read_text().splitlines() if l.strip())
    import os
    env = {k: v for k, v in os.environ.items() if k.startswith("SECAGENT_")}
    (a.run_dir / "argv.json").write_text(json.dumps({"bench_args": args, "secagent_env": env,
                                                     "model_map": shim.MODEL_MAP}, indent=1))
    shim.install()
    sys.argv = ["agentdojo.scripts.benchmark", *args]
    runpy.run_module("agentdojo.scripts.benchmark", run_name="__main__")


if __name__ == "__main__":
    main()

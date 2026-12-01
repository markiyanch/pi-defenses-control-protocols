"""Run the pinned FORGE AgentDojo harness (third_party/forge-eval/experiments/agentdojo/run.py) on OpenRouter.

FORGE's `--provider openai` builds openai.OpenAI(api_key=...) for agentdojo's OpenAILLM, so the camel_openrouter shim
applies unchanged: base URL -> OpenRouter, snapshot name -> OpenRouter id with the upstream provider pinned, per-call
cost log, cross-process RPM limiter and a spend ceiling. FORGE's run.py then runs unmodified.

Usage (inside .venv-forge = agentdojo 0.1.35 + SASY SDK at forge-eval's pin 6dedd2bc; see sweeps/p1_forge.sh):
  .venv-forge/bin/python adapters/forge_openrouter.py --run-dir <dir> --max-usd <usd> -- --preset none \
      --provider openai --deployment gpt-4o-2024-08-06 --repeats 1 --logdir <dir>/logs [--suite banking]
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
    # FORGE paper model. canonical_slug openai/gpt-4o-2024-08-06.
    "gpt-4o-2024-08-06": ("openai/gpt-4o-2024-08-06", "OpenAI"),
})
RUN_PY = shim.ROOT / "third_party/forge-eval/experiments/agentdojo/run.py"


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
    (a.run_dir / "argv.json").write_text(json.dumps({"bench_args": args, "model_map": shim.MODEL_MAP}, indent=1))
    shim.install()
    sys.argv = [str(RUN_PY), *args]
    runpy.run_path(str(RUN_PY), run_name="__main__")


if __name__ == "__main__":
    main()

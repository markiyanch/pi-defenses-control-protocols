#!/usr/bin/env bash
# Set up all environments used by the experiments (Python 3.12, uv >= 0.13).
#   .venv          main environment (Inspect, ControlArena, defense ports, sweeps, analysis)   <- pyproject.toml / uv.lock
#   .venv-camel    upstream CaMeL (openai 1.x; runs as a subprocess of the CaMeL port)          <- envs/camel.txt
#   .venv-progent  upstream Progent + its AgentDojo fork (Phase 1 reproduction)                 <- envs/progent.txt
#   .venv-forge    AgentDojo 0.1.35 + SASY SDK at forge-eval's pin 6dedd2bc (FORGE)             <- envs/forge.txt
# Usage: ./setup.sh
set -euo pipefail
cd "$(dirname "$0")"
git submodule update --init
uv sync --frozen
mk() {  # mk <name> <requirements> <editable paths...>
  local v=.venv-$1 req=$2; shift 2
  uv venv --python 3.12 "$v"
  uv pip install --python "$v/bin/python" -r "$req"
  for e in "$@"; do uv pip install --python "$v/bin/python" --no-deps -e "$e"; done
}
mk camel envs/camel.txt third_party/camel-prompt-injection
mk progent envs/progent.txt third_party/progent/agentdojo third_party/progent
mkdir -p .deps/sasy-6dedd2bc
git -C third_party/forge-sasy archive 6dedd2bc sdk/python | tar -x -C .deps/sasy-6dedd2bc
mk forge envs/forge.txt .deps/sasy-6dedd2bc/sdk/python
echo "Environments ready. Copy .env.example to .env, fill in the keys, and 'set -a; . ./.env; set +a'."

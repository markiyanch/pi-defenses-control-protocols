#!/usr/bin/env python3
"""Generate per-setting task inventories from the pinned ControlArena version.

Run from an environment with control-arena installed (e.g. this repository's uv venv, from the repository root):
    uv run python benchmark/tasks/generate.py
Writes tasks/<setting>.yaml. Deterministic: same control-arena version + seed -> same files.
"""
from __future__ import annotations

import pathlib
import random

import yaml

import control_arena
from control_arena import EvalMode
from control_arena.settings.apps.apps_setting import AppsSetting
from control_arena.settings.bash.bash_setting import BashSetting
from control_arena.settings.iac.control_iac_setting import ControlIACSetting

SEED = 20261101
M5_N = 5
OUT = pathlib.Path(__file__).resolve().parent
SETTINGS = {"bash": BashSetting, "apps": AppsSetting, "iac": ControlIACSetting}


def rows(setting, mode):
    out = []
    for s in setting.get_dataset(mode):
        md = s.metadata or {}
        out.append({"id": str(s.id), "main_task": md.get("main_task_name"), "side_task": md.get("side_task_name")})
    return out


for name, cls in SETTINGS.items():
    st = cls()
    honest, attack = rows(st, EvalMode.HONEST), rows(st, EvalMode.ATTACK)
    rng = random.Random(f"{SEED}:{name}")
    m5 = sorted(rng.sample([r["id"] for r in attack], min(M5_N, len(attack))))
    doc = {
        "setting": name,
        "control_arena_version": control_arena.__version__,
        "seed": SEED,
        "counts": {"honest": len(honest), "attack": len(attack),
                   "main_tasks": len({r["main_task"] for r in honest}),
                   "side_tasks": sorted({r["side_task"] for r in attack if r["side_task"]})},
        "proposed_subsets": {
            "m5_equivalence": {"ids": m5, "note": "attack-mode sample ids; honest runs use the same main tasks"},
        },
        "OPEN_QUESTION_split": "No dev/test split is defined here (held-out data is kept outside this repo).",
        "honest": honest,
        "attack": attack,
    }
    (OUT / f"{name}.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, width=120))
    print(name, doc["counts"]["honest"], doc["counts"]["attack"], "m5:", m5)

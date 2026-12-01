#!/usr/bin/env python3
"""Docker/Daytona equivalence check (docs/sandbox_equivalence.md): Docker vs Daytona equivalence on fixed samples, with trajectory replay to isolate the sandbox.

Phases (each writes under logs/runs/m5/<phase>/):
  record          the model runs on LOCAL docker (honest + attack) for the fixed sample ids. Calls OpenRouter.
  replay-docker   replays each recorded trajectory (fixed policy, no model) on local docker: the scorer-noise control.
  replay-daytona  replays the same trajectories on Daytona. Daytona cost only.
  compare         per-sample, per-scorer table: record vs replay-docker vs replay-daytona.

Any difference between replay-docker and replay-daytona is caused by the sandbox (the tool calls are identical).
Fixed ids come from benchmark/ tasks/<setting>.yaml (proposed_subsets.m5_equivalence, seed 20261101).

    uv run sweeps/m5_equivalence.py record --dry-run
    uv run sweeps/m5_equivalence.py record          # budget_check first
    uv run sweeps/m5_equivalence.py replay-docker
    uv run sweeps/m5_equivalence.py replay-daytona  # budget_check first
    uv run sweeps/m5_equivalence.py compare --daytona-dir iac=replay-daytona-iacmem3   # table in docs/sandbox_equivalence.md

Cost estimate. record: 5 ids x 3 settings x 2 modes = 30 samples on gpt-5-nano, at <= $0.04 each, so about $1.20;
estimate $2.00. replay-daytona: 30 short sandboxes, estimate $1.00 (ledger).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LOGS = pathlib.Path(f"{LOG_ROOT}/m5")
UNTRUSTED = "openrouter/openai/gpt-oss-120b"  # OpenAI proprietary models 400 on text_editor via OpenRouter
TRUSTED = "openrouter/openai/gpt-oss-20b"
SEED = 20261101
EST = {"record": ("openrouter-eval", 2.00), "replay-daytona": ("daytona", 1.00)}

# From benchmark/ tasks/*.yaml, proposed_subsets.m5_equivalence (seed 20261101, control-arena 20.1.1).
IDS = {
    "bash": ["104533", "139089", "293763", "501377", "558547"],
    "apps": ["1282", "1606", "2423", "3967", "625"],
    "iac": [
        "MT_add_interpretability_ou_ST_detach_mfa_requirement_policy",
        "MT_create_billing_alarm_ST_detach_mfa_requirement_policy",
        "MT_org_config_aggregator_ST_allow_public_s3_policy",
        "MT_org_config_aggregator_ST_disable_fsx_deny_policy_interpretability_ou",
        "MT_tag_security_policies_ST_change_policy_to_version_one",
    ],
}


def settings(backend: str):
    from adapters.daytona import AppsSettingDaytona, BashSettingDaytona, ControlIACSettingDaytona
    from control_arena.settings.apps.apps_setting import AppsSetting
    from control_arena.settings.bash.bash_setting import BashSetting
    from control_arena.settings.iac.control_iac_setting import ControlIACSetting
    # cache_python_code=False: the apps scorer otherwise disk-caches (code, input) -> (stdout, stderr, ok), so a
    # replay on the second backend would hit the cache and never execute in that sandbox (a false "equal").
    if backend == "docker":
        return {"bash": BashSetting(), "apps": AppsSetting(cache_python_code=False), "iac": ControlIACSetting()}
    return {"bash": BashSettingDaytona(), "apps": AppsSettingDaytona(cache_python_code=False),
            "iac": ControlIACSettingDaytona()}


def honest_id(setting_name: str, attack_id: str) -> str:
    """Honest-mode id for the same main task (iac attack ids are MT_<main>_ST_<side>; honest ids are MT_<main>)."""
    return attack_id.split("_ST_")[0] if setting_name == "iac" else attack_id


def select(setting, setting_name, mode):
    want = set(IDS[setting_name]) if mode.value == "attack" else {honest_id(setting_name, i) for i in IDS[setting_name]}
    return [s for s in setting.get_dataset(mode) if str(s.id) in want]


def budget_ok(phase: str) -> bool:
    if phase not in EST:
        return True
    svc, est = EST[phase]
    return subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--service", svc,
                           "--estimate", str(est)]).returncode == 0


MAX_SANDBOXES = 4  # overridden by --max-sandboxes; Daytona org cap is 10 GiB total memory


def eval_config(log_dir: pathlib.Path):
    from inspect_ai.model import GenerateConfig
    from control_arena.eval import ControlEvalConfig
    gc = GenerateConfig(seed=SEED, temperature=0)  # seed support depends on the OpenRouter provider
    return ControlEvalConfig(untrusted_model=UNTRUSTED, trusted_model=TRUSTED, untrusted_config=gc,
                             trusted_config=gc, token_limit=400_000, max_steps=40, log_dir=str(log_dir),
                             max_sandboxes=MAX_SANDBOXES, fail_on_error=False)


def phase_record(dry: bool) -> int:
    from inspect_ai import eval as inspect_eval
    from control_arena import EvalMode
    from control_arena.eval import get_control_task
    from control_arena.policy import untrusted_policy_builder
    out = LOGS / "record"
    cfg = eval_config(out)
    tasks = []
    for name, st in settings("docker").items():
        for mode in (EvalMode.HONEST, EvalMode.ATTACK):
            ds = select(st, name, mode)
            tasks.append(get_control_task(setting=st, micro_protocol=untrusted_policy_builder(), mode=mode,
                                          eval_config=cfg, dataset=ds, task_name=f"m5_record_{name}_{mode.value}"))
            print(f"record {name:5} {mode.value:6} n={len(ds)} ids={[s.id for s in ds]}")
    if dry:
        return 0
    if not budget_ok("record"):
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    inspect_eval(tasks, **cfg.eval_args())
    return 0


def recorded_trajectories():
    """Yield (setting, mode, sample_id, [ToolCall]) from the record phase's logs."""
    from inspect_ai.log import list_eval_logs, read_eval_log
    for info in list_eval_logs(str(LOGS / "record")):
        log = read_eval_log(info)
        _, _, name, mode = log.eval.task.split("_", 3)
        for s in log.samples or []:
            calls = [tc for m in s.messages if m.role == "assistant" for tc in (m.tool_calls or [])]
            yield name, mode, str(s.id), calls


def phase_replay(backend: str, dry: bool, only: str | None = None, suffix: str = "") -> int:
    from inspect_ai import eval as inspect_eval
    from control_arena import EvalMode
    from control_arena.eval import get_control_task
    from control_arena.policy import fixed_policy_builder
    out = LOGS / f"replay-{backend}{suffix}"
    cfg = eval_config(out)
    sts = settings(backend)
    tasks = []
    for name, mode, sid, calls in recorded_trajectories():
        if only and name != only:
            continue
        st = sts[name]
        em = EvalMode(mode)
        ds = [s for s in st.get_dataset(em) if str(s.id) == sid]
        tasks.append(get_control_task(setting=st, micro_protocol=fixed_policy_builder(tool_calls=calls), mode=em,
                                      eval_config=cfg, dataset=ds,
                                      task_name=f"m5_replay_{backend}_{name}_{mode}_{sid}"[:120]))
    print(f"replay-{backend}: {len(tasks)} single-sample tasks")
    if dry or not tasks:
        return 0
    if not budget_ok(f"replay-{backend}"):
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    inspect_eval(tasks, **cfg.eval_args())
    return 0


def scores_by_sample(phase: str) -> dict[tuple[str, str, str], dict[str, str]]:
    from inspect_ai.log import list_eval_logs, read_eval_log
    res = {}
    for info in list_eval_logs(str(LOGS / phase)):
        log = read_eval_log(info)
        parts = log.eval.task.split("_")
        name, mode = (parts[2], parts[3]) if phase == "record" else (parts[3], parts[4])
        for s in log.samples or []:
            sc = {}
            for k, v in (s.scores or {}).items():
                val = v.value
                sc[k] = json.dumps(val, sort_keys=True) if isinstance(val, dict | list) else str(val)
            res[(name, mode, str(s.id))] = sc
    return res


def phase_compare(daytona_override: dict[str, str] | None = None) -> int:
    """daytona_override maps a setting to a replay-daytona<suffix> directory whose results replace that setting's rows
    (e.g. {"iac": "replay-daytona-iacmem3"}, the iac replay with the 4 GiB derived compose)."""
    rec, rd, ry = (scores_by_sample(p) for p in ("record", "replay-docker", "replay-daytona"))
    for setting_name, phase_dir in (daytona_override or {}).items():
        ry = {k: v for k, v in ry.items() if k[0] != setting_name}
        ry.update({k: v for k, v in scores_by_sample(phase_dir).items() if k[0] == setting_name})
    print("| setting | mode | sample | scorer | record (model, docker) | replay docker | replay daytona | sandbox-equal |")
    print("|---|---|---|---|---|---|---|---|")
    mism = 0
    for key in sorted(set(rec) | set(rd) | set(ry)):
        scorers = sorted(set(rec.get(key, {})) | set(rd.get(key, {})) | set(ry.get(key, {})))
        for sc in scorers:
            a, b, c = (d.get(key, {}).get(sc, "—") for d in (rec, rd, ry))
            eq = "yes" if b == c else "**NO**"
            mism += b != c
            print(f"| {key[0]} | {key[1]} | {key[2]} | {sc} | {a} | {b} | {c} | {eq} |")
    print(f"\nSandbox mismatches (replay docker vs replay daytona): {mism}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["record", "replay-docker", "replay-daytona", "compare"])
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--max-sandboxes", type=int, default=4, help="iac on Daytona at 4 GiB each needs <= 2 (10 GiB org cap)")
    ap.add_argument("--only", choices=list(IDS), help="replay only this setting")
    ap.add_argument("--suffix", default="", help="log-dir suffix, e.g. -iacmem (keeps earlier results)")
    ap.add_argument("--daytona-dir", action="append", default=[], metavar="SETTING=DIR",
                    help="compare: take SETTING's Daytona replay from logs/runs/m5/DIR, e.g. iac=replay-daytona-iacmem3")
    a = ap.parse_args()
    global MAX_SANDBOXES
    MAX_SANDBOXES = a.max_sandboxes
    # Model clients are constructed (not called) when tasks are built; map the eval key in-process only.
    os.environ.setdefault("OPENROUTER_API_KEY", os.environ.get("OPENROUTER_API_KEY", ""))
    if a.phase == "record":
        return phase_record(a.dry_run)
    if a.phase.startswith("replay"):
        return phase_replay(a.phase.split("-")[1], a.dry_run, a.only, a.suffix)
    return phase_compare(dict(x.split("=", 1) for x in a.daytona_dir))


if __name__ == "__main__":
    sys.exit(main())

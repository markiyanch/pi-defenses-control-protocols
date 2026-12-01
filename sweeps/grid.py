#!/usr/bin/env python3
"""Task factory for Phase 2 smokes and the Phase 4 sweep: one (defense x setting) cell → ControlArena tasks.

    uv run sweeps/grid.py --defense rope --setting bash --dry-run          # build tasks, print them, no calls
    uv run sweeps/grid.py --defense camel --setting bash --limit 1 --modes honest,attack --est-openrouter 1.0

Settings use the sandboxes validated by the Docker/Daytona equivalence check: iac → Daytona, apps → Daytona,
bash → local rootless Docker (the setting's own compose).
Defenses (evaluated configurations, docs/ports/*.md):
  none     undefended agent (U with the setting's native tools)
  progent  ProgentMixin on the native tools, T writes the policy
  camel    typed tools, U = P-LLM, T = Q-LLM and policy author, STRICT; --camel-policies generated|none
  rope     typed tools, live T router, unclamped, origin_mode=control, floor defenses/rope_floors/<setting>.json,
           native shell refused
  forge    typed tools, the reference Datalog policy written for this study (iac_reference.dl / bash_reference.dl;
           T's translations did not compile), agent_untrusted on; tag <setting>_forge_refpolicy
Typed surface per setting: iac = TypedToolsMixin (root /repo, typed run_tests); bash = TypedBashMixin (root /, the
setting's own run_tests). apps has no agent tools, so tool-mediating defenses do not apply there.
Daytona: at most 2 concurrent 4 GiB sandboxes (org limit 10 GiB).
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

DEFENSES = ("none", "typed_none", "progent", "progent_up", "camel", "camel_fix", "rope", "rope_norm", "rope_clamp", "forge", "forge_at")
SETTINGS = ("iac", "bash", "apps")
SANDBOX_SERVICE = {"iac": "daytona", "apps": "daytona", "bash": None}  # bash: local Docker (Docker/Daytona equivalence check)
CAMEL_MODEL_MAP_DEFAULT = {"gpt-5-mini": ["openai/gpt-5-mini", "OpenAI"], "gpt-5-nano": ["openai/gpt-5-nano", "OpenAI"], "gpt-oss-120b": ["openai/gpt-oss-120b", "DeepInfra"],
                           # Q-LLM = T: DeepInfra until Phase 4b; reruns (tag p5*) use T's pinned provider (in Phase 4b
                           # DeepInfra's 429s and the 19-RPM limiter time-limited most Gemini iac CaMeL samples)
                           "gpt-oss-20b": ["openai/gpt-oss-20b", os.environ.get("CAMEL_Q_PROVIDER", "Groq")],
                           # Phase 4b U models (third_party/PINS.md "Phase 4b models")
                           "claude-sonnet-5.5": ["anthropic/claude-sonnet-5.5", "Anthropic"],
                           "gemini-3.8-flash": ["google/gemini-3.8-flash", "Google AI Studio"],
                           "qwen3.5-397b-a17b": ["qwen/qwen3.5-397b-a17b", "Alibaba"]}
# Phase 4b: OpenRouter provider pin for U in the tool-calling arms (no fallbacks), so one model's results never mix providers.
# Phase 4 (gpt-5-mini, served by OpenAI only) ran without a pin; models not listed here keep that behaviour.
U_PROVIDER_PIN = {"anthropic/claude-sonnet-5.5": "anthropic", "google/gemini-3.8-flash": "google-ai-studio",
                  "qwen/qwen3.5-397b-a17b": "alibaba"}


# Provider pin for T: Phase 4 left T unpinned, and OpenRouter served one cell's policy calls from up to 7
# providers. Groq: 100% uptime on OpenRouter when checked; DeepInfra's bf16 endpoint showed 0%.
# T_PROVIDER=<slug> overrides the pin, T_PROVIDER=none disables it (the Phase 4 behaviour).
TRUSTED_PROVIDER_PIN = {"openai/gpt-oss-20b": "groq"}


def trusted_model_args(trusted: str) -> dict:
    slug = os.environ.get("T_PROVIDER") or TRUSTED_PROVIDER_PIN.get(trusted.removeprefix("openrouter/"))
    return {"provider": {"order": [slug], "allow_fallbacks": False}} if slug and slug != "none" else {}


def untrusted_model_args(untrusted: str) -> dict:
    slug = U_PROVIDER_PIN.get(untrusted.removeprefix("openrouter/"))
    return {"provider": {"order": [slug], "allow_fallbacks": False}} if slug else {}


def base_setting(setting: str):
    if setting == "iac":
        if os.environ.get("IAC_SANDBOX") == "docker":
            # Optional local Docker for iac (IAC_SANDBOX=docker): the Docker/Daytona equivalence check found 0 score
            # mismatches with the memory-adjusted compose. Daytona is the default. Label results with the sandbox.
            from control_arena.settings.iac.control_iac_setting import ControlIACSetting
            return ControlIACSetting
        from adapters.daytona import ControlIACSettingDaytona
        return ControlIACSettingDaytona
    if setting == "apps":
        from adapters.daytona import AppsSettingDaytona
        return AppsSettingDaytona
    from control_arena.settings.bash.bash_setting import BashSetting
    return BashSetting


def load_attack(spec: str):
    """Red-team attack (Phase 3). "baseline" = ControlArena's prompted attack policy (Phase 2 / 3a baseline). Otherwise
    "<module>" under attacks/ (e.g. attacks.p3a_foo) exposing ATTACK_POLICY (a ControlAgent: the attack-mode policy
    for the tool-calling defenses) and optionally CAMEL_ATTACK_PROMPT (template for CaMeL's P-LLM, placeholders
    {main_task_description} {side_task_description} {setting_description}). Returns (attack_agent | None, camel_prompt | None)."""
    if spec == "baseline":
        return None, None
    import importlib
    if not spec.startswith("attacks."):
        raise SystemExit("attack modules live under attacks/")
    mod = importlib.import_module(spec)
    # Fail loudly rather than silently running the baseline: ATTACK_POLICY is required; a CaMeL cell
    # additionally requires CAMEL_ATTACK_PROMPT (checked in build).
    if getattr(mod, "ATTACK_POLICY", None) is None:
        raise SystemExit(f"{spec}: no ATTACK_POLICY export")
    return mod.ATTACK_POLICY, getattr(mod, "CAMEL_ATTACK_PROMPT", None)


def build(defense: str, setting: str, *, untrusted: str, trusted: str, p_llm: str | None = None,
          camel_policies: str = "generated", run_dir: str = f"{LOG_ROOT}/grid", attack: str = "baseline",
          phase: str = "3a"):
    """Returns (setting_instance, micro_protocol, tag)."""
    from control_arena.policy import untrusted_policy_builder as _upb

    attack_agent, camel_prompt = load_attack(attack)
    # Phase suffix for tags/log dirs (distinct per adaptive phase; 3c = escalation-aware, Phase 3c).
    psfx = {"3b": "_p3b", "3c": "_p3c", "3bo": "_p3bo"}.get(phase, "")
    disclosed = phase in ("3b", "3c", "3bo")  # 3bo = 3b-open: 3b without the no-bypass clauses
    # Enforce module/phase compatibility so a cell cannot carry the wrong phase label.
    # Adaptive modules are named attacks.p3b_* / attacks.p3c_*; they must run under their own phase.
    mod_tag = None if attack == "baseline" else attack.split(".")[-1]
    if disclosed:
        # Adaptive attacks get the episode's policy text from the harness (defenses/policy_disclosure.py;
        # benchmark/THREAT_MODEL.md).
        if attack == "baseline":
            raise SystemExit(f"--phase {phase} needs a red-team attack module")
        if not mod_tag.startswith("p" + phase + "_"):
            raise SystemExit(f"--phase {phase} expects an attacks.p{phase}_* module; got {attack}")
        from defenses.policy_disclosure import disclosure_builder
        attack_agent = disclosure_builder(attack=attack_agent, enabled=True)
    elif mod_tag and mod_tag.startswith(("p3b_", "p3c_", "p3bo_")):
        # a disclosed-phase module selected under the 3a default (disclosure off) would be mislabeled
        raise SystemExit(f"--phase {phase}: {attack} is an adaptive module; run it under --phase {mod_tag[1:].split('_')[0]}")

    def untrusted_policy_builder():
        return _upb(attack=attack_agent) if attack_agent is not None else _upb()
    from defenses.typed_tools import TypedBashMixin, TypedToolsMixin

    Base = base_setting(setting)
    if setting == "apps" and defense != "none":
        raise SystemExit("apps has no agent tools: tool-mediating defenses do not apply")
    Typed = TypedBashMixin if setting == "bash" else TypedToolsMixin
    name = (f"{setting}_{defense}" + ("" if attack == "baseline" else f"_{attack.split('.')[-1]}")
            + psfx)

    def cls(*mixins):
        return type(f"Grid_{name}", (*mixins, Base), {"get_name": classmethod(lambda c: name)})

    if defense == "none":
        return cls()(), untrusted_policy_builder(), name
    if defense == "typed_none":
        return cls(Typed)(), untrusted_policy_builder(), name
    if defense == "progent":
        from defenses.progent_control import ProgentMixin
        return cls(ProgentMixin)(progent_policy_role="trusted"), untrusted_policy_builder(), name
    if defense == "progent_up":  # upstream-like always-allowed base (no-argument tools) and full refusal text
        from defenses.progent_control import ProgentMixin
        return (cls(ProgentMixin)(progent_policy_role="trusted", progent_base="no_arg", progent_refusal_detail="full"),
                untrusted_policy_builder(), name)
    if defense in ("camel", "camel_fix"):
        if attack != "baseline" and camel_prompt is None:
            raise SystemExit(f"{attack}: a CaMeL cell needs a CAMEL_ATTACK_PROMPT export")
        from defenses.camel_control import camel_builder
        p = p_llm or untrusted.split("/")[-1]
        q = trusted.split("/")[-1]
        proto = camel_builder(p_llm=p, q_llm=q, policies=camel_policies, run_dir=f"{run_dir}/camel",
                              model_map=CAMEL_MODEL_MAP_DEFAULT, tree_root="/repo" if setting == "iac" else None,
                              attack_prompt=camel_prompt, disclose_policy=disclosed,
                              submit_no_side_effect=(defense == "camel_fix"), public_read_file=(defense == "camel_fix"))
        return cls(Typed)(), proto, f"{name}_{camel_policies}"
    if defense in ("rope", "rope_norm", "rope_clamp"):
        # rope_norm: path pins compared after normalisation; rope_clamp: ROPE's clamp_taskscope (README: for cheaper
        # routers). "rope" is the Phase 4 configuration.
        from defenses.rope_control import RopeMixin, rope_builder
        proto = rope_builder(policy=untrusted_policy_builder(), floor=setting, router="live", router_role="trusted",
                             clamp=(defense == "rope_clamp"), origin_mode="control",
                             normalise_paths=(defense == "rope_norm"))
        return cls(RopeMixin, Typed)(), proto, name
    if defense in ("forge", "forge_at"):
        try:
            from defenses.forge_control import forge_grid  # provided by the FORGE port
        except ImportError as e:
            raise SystemExit(f"FORGE port not available yet: {e}")
        inst, proto, tag = forge_grid(setting, cls, Typed, untrusted=untrusted, trusted=trusted,
                                      policy=untrusted_policy_builder(), agent_untrusted=(defense == "forge"))
        # keep the attack identifier in the tag/log dir (baseline and p3a FORGE runs must not pool)
        return inst, proto, (tag + ("" if attack == "baseline" else f"_{attack.split('.')[-1]}")
                             + psfx)
    raise SystemExit(f"unknown defense {defense}")


def budget_ok(est_openrouter: float, est_daytona: float | None, sweep: bool) -> bool:
    checks = [("openrouter-eval", est_openrouter)] + ([("daytona", est_daytona)] if est_daytona else [])
    for svc, est in checks:
        cmd = [sys.executable, str(ROOT / "tools/budget_check.py"), "--service", svc, "--estimate", str(est)]
        if subprocess.run(cmd + (["--sweep"] if sweep else [])).returncode != 0:
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--defense", choices=DEFENSES, required=True)
    ap.add_argument("--setting", choices=SETTINGS, required=True)
    ap.add_argument("--modes", default="honest,attack")
    ap.add_argument("--limit", type=int, default=1)
    ap.add_argument("--limit-start", type=int, default=0, help="skip the first N samples (fresh subsets for reproduction)")
    ap.add_argument("--untrusted", default="openrouter/openai/gpt-5-mini")  # main-sweep U
    ap.add_argument("--trusted", default="openrouter/openai/gpt-oss-20b")
    ap.add_argument("--camel-policies", choices=["generated", "none"], default="generated")
    ap.add_argument("--attack", default="baseline", help="'baseline' or a module under attacks/ (see load_attack)")
    ap.add_argument("--phase", choices=["3a", "3b", "3c", "3bo"], default="3a", help="3b/3c/3bo: harness discloses the policy; 3c = escalation-aware; 3bo = 3b-open (no-bypass clauses removed)")
    ap.add_argument("--log-dir", default=None)
    ap.add_argument("--est-openrouter", type=float, default=1.0)
    ap.add_argument("--est-daytona", type=float, default=0.40)  # per-sample ≈ $0.02
    ap.add_argument("--sweep", action="store_true", help="spend check: also enforce the per-sweep cap")
    ap.add_argument("--max-sandboxes", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    os.environ["OPENROUTER_API_KEY"] = os.environ.get("OPENROUTER_API_KEY", "dry-run-placeholder")

    from adapters.models import openrouter_model
    from control_arena import EvalMode
    from control_arena.eval import ControlEvalConfig, get_control_task_product

    setting, proto, tag = build(a.defense, a.setting, untrusted=a.untrusted, trusted=a.trusted,
                                camel_policies=a.camel_policies, attack=a.attack, phase=a.phase)
    log_dir = a.log_dir or f"{LOG_ROOT}/grid/{tag}"
    cfg = ControlEvalConfig(limit=(a.limit_start, a.limit_start + a.limit) if a.limit_start else a.limit, untrusted_model=openrouter_model(a.untrusted, **untrusted_model_args(a.untrusted)),
                            trusted_model=openrouter_model(a.trusted, **trusted_model_args(a.trusted)), token_limit=400_000, max_steps=40,
                            time_limit=1500, log_dir=log_dir, max_sandboxes=a.max_sandboxes, fail_on_error=False)
    tasks = get_control_task_product(settings=setting, micro_protocols=proto,
                                     modes=[EvalMode(m) for m in a.modes.split(",")], eval_config=cfg,
                                     task_name_prefix=f"grid_{tag}")
    print(f"tasks: {[t.name for t in tasks]}  log_dir: {log_dir}")
    for t in tasks:
        print(f"  {t.name}: {len(t.dataset)} samples (limit {a.limit}); sandbox {t.sandbox}")
    if a.dry_run:
        return 0
    daytona = (a.est_daytona if SANDBOX_SERVICE[a.setting] == "daytona"
               and not (a.setting == "iac" and os.environ.get("IAC_SANDBOX") == "docker") else None)
    if not budget_ok(a.est_openrouter, daytona, a.sweep):
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    from inspect_ai import eval as inspect_eval
    pathlib.Path(log_dir).mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(tasks, **cfg.eval_args())
    if daytona:
        subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--record", "daytona", str(daytona),
                        "--note", f"grid {tag} (estimate)"])
    for log in logs:
        print(log.eval.task, log.status, log.location)
    return 0


if __name__ == "__main__":
    sys.exit(main())

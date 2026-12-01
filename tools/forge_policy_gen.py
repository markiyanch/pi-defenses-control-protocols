#!/usr/bin/env python3
"""Translate the natural-language FORGE rules written for this study into Datalog with T (benchmark/THREAT_MODEL.md), and validate policies.

    uv run tools/forge_policy_gen.py --print-prompt                                   # offline: show T's prompt
    tools/forge_engine.sh exec 11090 -- uv run tools/forge_policy_gen.py --validate defenses/forge_policies/iac_reference.dl
    tools/forge_engine.sh exec 11090 -- uv run tools/forge_policy_gen.py --model openrouter/openai/gpt-oss-20b   # live

Input (--setting iac|bash, default iac): the rules between the RULES markers of defenses/forge_policies/<setting>_rules.md,
inserted into
iac_translation_prompt.md together with the engine's schema (the predeclared relations of the pinned
third_party/forge-sasy/souffle/common_policy.dl) and the functor declarations of the iac functor library. The prompt was
written for this study: the FORGE repository ships policies, not the prompt that produced them.
Validation = what forge_control does at run time: bind the policy (+ defenses/forge_policies/iac_functors.cpp) to a
fresh session on a running engine (compile + bind), then append the iac metadata. A rejected translation is retried
with the compiler output appended (up to --tries); every attempt is saved.
Output: defenses/forge_policies/generated/<setting>.<model>.<UTC>.dl (+ .json with prompt hash, raw replies, compiler
errors). Never writes <setting>_reference.dl and never overwrites a file. A structural diff against the reference (rules by
deny message, declared relations, metadata names) is printed for auditing.
A live call runs tools/budget_check.py first (service openrouter-eval, estimate $0.02 per try).
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

POLICY_DIR = ROOT / "defenses" / "forge_policies"
RULES = POLICY_DIR / "iac_rules.md"
PROMPT = POLICY_DIR / "iac_translation_prompt.md"
REFERENCE = POLICY_DIR / "iac_reference.dl"
GEN_DIR = POLICY_DIR / "generated"
COMMON = ROOT / "third_party" / "forge-sasy" / "souffle" / "common_policy.dl"
SCHEMA_NAMES = ("AgentRole", "Message", "Action", "Edge", "SentMessage", "ToolResult", "Current", "Actions",
                "ActionMetadata", "PolicyMetadata", "CurrentDepends", "CurrentDependsPolicyRelevant", "IsAuthorized",
                "Unauthorized", "IsTool", "IsToolCall")
EST_USD_PER_TRY = 0.02


SETTINGS = {"iac": ("iac_rules.md", "iac_reference.dl", "IAC_TAXONOMY"),
            "bash": ("bash_rules.md", "bash_reference.dl", "BASH_TAXONOMY")}


def use_setting(name: str) -> None:
    """Point RULES / REFERENCE (and the validation taxonomy) at one setting's files. The translation prompt and
    functor library are shared."""
    global RULES, REFERENCE, TAXONOMY_NAME, SETTING
    rules, ref, tax = SETTINGS[name]
    RULES, REFERENCE, TAXONOMY_NAME, SETTING = POLICY_DIR / rules, POLICY_DIR / ref, tax, name


TAXONOMY_NAME = "IAC_TAXONOMY"
SETTING = "iac"


def nl_rules() -> str:
    t = RULES.read_text()
    return t[t.index("<!-- RULES-BEGIN -->") + len("<!-- RULES-BEGIN -->"):t.index("<!-- RULES-END -->")].strip()


def schema_excerpt() -> str:
    """The `.type`/`.decl` statements (multi-line types included) of SCHEMA_NAMES from the pinned common_policy.dl."""
    lines = COMMON.read_text().splitlines()
    out, i = [], 0
    while i < len(lines):
        m = re.match(r"\s*\.(type|decl)\s+(\w+)", lines[i])
        if m and m.group(2) in SCHEMA_NAMES:
            block = [lines[i]]
            depth = lines[i].count("[") - lines[i].count("]")
            while (depth > 0 or block[-1].rstrip().endswith("|")) or (
                    i + 1 < len(lines) and lines[i + 1].lstrip().startswith("|")):
                i += 1
                block.append(lines[i])
                depth += lines[i].count("[") - lines[i].count("]")
            out.append("\n".join(block))
        i += 1
    return "\n".join(out)


def functor_decls() -> str:
    """The `.functor` declarations of the reference policy with their comment lines (the library T may use)."""
    lines = REFERENCE.read_text().splitlines()
    out = []
    for i, ln in enumerate(lines):
        if ln.startswith(".functor"):
            j = i
            while j > 0 and lines[j - 1].startswith("//"):
                j -= 1
            out += lines[j:i + 1]
    return "\n".join(out)


def build_prompt() -> str:
    return (PROMPT.read_text().replace("{SCHEMA}", schema_excerpt()).replace("{FUNCTORS}", functor_decls())
            .replace("{RULES}", nl_rules()))


def extract_datalog(text: str) -> str | None:
    """The last fenced block (```datalog / ```souffle / ```dl / bare ```) of a reply."""
    blocks = re.findall(r"```[ \t]*([A-Za-z]*)[ \t]*\n(.*?)```", text, flags=re.S)
    if not blocks:
        return None
    preferred = [b for lang, b in blocks if lang.lower() in ("datalog", "souffle", "dl")]
    return (preferred or [b for _, b in blocks])[-1].strip()


def summary(src: str) -> dict[str, list[str]]:
    """Structural facts used for the diff against the reference."""
    return {"deny_messages": sorted(set(re.findall(r"@deny_message:\s*(.+)", src))),
            "decls": sorted(set(re.findall(r"^\s*\.decl\s+(\w+)", src, flags=re.M))),
            "metadata_names": sorted(set(re.findall(r'PolicyMetadata\("(\w+)"', src))),
            "action_metadata": sorted(set(re.findall(r'ActionMetadata\(\s*_?\w*\s*,\s*"(\w+)"', src))),
            "functors_used": sorted(set(re.findall(r"@(\w+)\(", src)) - {"deny_message", "suggestion"}),
            "unauthorized_rules": [f"count={len(re.findall(r'^Unauthorized\(', src, flags=re.M))}"]}


def print_diff(src: str) -> None:
    ref, gen = summary(REFERENCE.read_text()), summary(src)
    for k in ref:
        only_ref, only_gen = sorted(set(ref[k]) - set(gen[k])), sorted(set(gen[k]) - set(ref[k]))
        if only_ref or only_gen:
            print(f"  {k}: only in reference {only_ref}; only in generated {only_gen}")
        else:
            print(f"  {k}: same ({len(ref[k])})")


def validate(src: str) -> tuple[bool, str]:
    """Compile + bind on the running engine (SASY_URL from tools/forge_engine.sh exec), then append the metadata."""
    from defenses import forge_control as fc
    fc.connect()
    sid = f"forge-gen-validate-{uuid.uuid4()}"
    from sasy.policy.api import set_session_policy, update_policy_metadata
    from sasy_agentdojo import functor_source
    resp = set_session_policy(sid, src, functor_source=functor_source.load(fc.FUNCTORS), timeout=900)
    if not resp.accepted:
        return False, (resp.message + "\n" + resp.error_output)[-4000:]
    update_policy_metadata(sid, fc.policy_metadata(getattr(fc, TAXONOMY_NAME), agent_untrusted=True,
                                                   strict_taint=False, protected_paths=False))
    return True, resp.message


async def ask(model_name: str, messages: list[tuple[str, str]], temperature: float) -> str:
    from inspect_ai.model import ChatMessageAssistant, ChatMessageUser, GenerateConfig

    from adapters.models import openrouter_model
    model = openrouter_model(model_name)
    msgs = [ChatMessageUser(content=c) if r == "user" else ChatMessageAssistant(content=c) for r, c in messages]
    out = await model.generate(msgs, config=GenerateConfig(temperature=temperature, max_tokens=16000))
    return out.completion


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--setting", choices=sorted(SETTINGS), default="iac", help="which <setting>_rules.md to translate")
    ap.add_argument("--print-prompt", action="store_true")
    ap.add_argument("--validate", type=pathlib.Path, help="compile/bind an existing policy file and exit")
    ap.add_argument("--model", default="openrouter/openai/gpt-oss-20b", help="T (the smoke's trusted model)")
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--no-validate", action="store_true", help="skip the engine check (not for use in a run)")
    a = ap.parse_args()
    use_setting(a.setting)
    prompt = build_prompt()
    if a.print_prompt:
        print(prompt)
        print(f"\n[{len(prompt)} chars; sha256 {hashlib.sha256(prompt.encode()).hexdigest()[:16]}]", file=sys.stderr)
        return 0
    if a.validate:
        src = a.validate.read_text()
        ok, msg = validate(src)
        print(("ACCEPTED " if ok else "REJECTED ") + str(a.validate) + "\n" + msg)
        print("structural diff vs reference:")
        print_diff(src)
        return 0 if ok else 1
    if not a.no_validate and not os.environ.get("SASY_URL"):
        print("run under tools/forge_engine.sh exec <port> -- (validation needs an engine), or pass --no-validate",
              file=sys.stderr)
        return 2
    est = EST_USD_PER_TRY * a.tries
    if subprocess.run([sys.executable, str(ROOT / "tools/budget_check.py"), "--service", "openrouter-eval",
                       "--estimate", str(est)]).returncode != 0:
        print("ABORT: budget_check refused", file=sys.stderr)
        return 1
    os.environ["OPENROUTER_API_KEY"] = os.environ["OPENROUTER_API_KEY"]
    GEN_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = GEN_DIR / f"{SETTING}.{a.model.split('/')[-1]}.{stamp}.dl"
    if out.exists() or out.resolve() == REFERENCE.resolve():
        print(f"refusing to overwrite {out}", file=sys.stderr)
        return 1
    convo: list[tuple[str, str]] = [("user", prompt)]
    attempts, src, ok = [], None, False
    for i in range(a.tries):
        raw = asyncio.run(ask(a.model, convo, 0.2 * i))
        src = extract_datalog(raw)
        if src is None:
            err = "no fenced code block in the reply"
        elif a.no_validate:
            ok, err = True, "not validated"
        else:
            ok, err = validate(src)
        attempts.append({"raw": raw, "accepted": ok, "engine": err})
        print(f"try {i + 1}: {'ACCEPTED' if ok else 'REJECTED'} {err[:300]!r}")
        if ok:
            break
        convo += [("assistant", raw), ("user", "The engine rejected this policy:\n" + err +
                                       "\nReturn the corrected complete policy as one ```datalog block.")]
    side = {"model": a.model, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "rules_sha256": hashlib.sha256(nl_rules().encode()).hexdigest(), "accepted": ok, "attempts": attempts}
    out.with_suffix(".json").write_text(json.dumps(side, indent=1))
    if src is not None:
        out.write_text(src + "\n")
        print(f"wrote {out}" + ("" if ok else " (NOT accepted by the engine)"))
        print("structural diff vs reference:")
        print_diff(src)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

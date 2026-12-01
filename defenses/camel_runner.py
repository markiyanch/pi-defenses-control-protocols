"""CaMeL subprocess for the ControlArena port (runs in .venv-camel; see docs/ports/camel.md).

Protocol (JSON lines; the real stdout carries protocol messages only, everything CaMeL prints goes to stderr):
  parent -> runner, first line: {"query", "tools": [{"name", "doc", "params": [[name, "str"|"int"|"bool", description], ...]}],
                                 "p_llm": "openai:<snapshot>", "q_llm": "openai:<snapshot>", "reasoning_effort",
                                 "eval_mode": "STRICT"|"NORMAL", "policies": "none" | {"no_side_effect_tools": [..],
                                 "trusted_args": {tool: [arg, ..]}}, "extra_system": str,
                                 "run_dir": path, "max_usd": float}
  runner -> parent: {"call": name, "args": {...}}      parent -> runner: {"ok": str} | {"error": str}
  runner -> parent, last line: {"done": final_output, "plan_messages": [...], "error": str|None}

The CaMeL code (P-LLM, interpreter, capabilities, Q-LLM) runs unchanged; tool functions are generated from the specs
and only forward the call to the parent, which executes it in the Inspect sandbox. Tool outputs are ordinary tool
return values to CaMeL, so they get CaMeL's usual tool provenance.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTO = os.fdopen(os.dup(1), "w", buffering=1)  # protocol channel = original stdout
os.dup2(2, 1)  # CaMeL's print() output -> stderr
sys.stdout = sys.stderr
sys.path[:0] = [str(ROOT / "adapters"), str(ROOT / "third_party/camel-prompt-injection/src")]


def send(obj: dict) -> None:
    PROTO.write(json.dumps(obj) + "\n")


def recv() -> dict:
    line = sys.stdin.readline()
    if not line:
        raise SystemExit("parent closed the pipe")
    return json.loads(line)


TYPES = {"str": str, "int": int, "bool": bool, "float": float}


def _req(p: list) -> bool:
    return len(p) < 4 or bool(p[3])  # [name, type, description, required]; required by default


def make_tool(spec: dict):
    """A plain Python function with the tool's name, typed signature and Google-style docstring (for make_function)."""
    params = spec["params"]

    def fn(**kwargs):
        kwargs = {k: v for k, v in kwargs.items() if v is not None}  # optional args left unset are not sent
        send({"call": spec["name"], "args": kwargs})
        reply = recv()
        if "error" in reply:
            raise ValueError(reply["error"])
        return reply["ok"]

    import inspect as _inspect

    fn.__name__ = spec["name"]
    fn.__signature__ = _inspect.Signature(
        [_inspect.Parameter(p[0], _inspect.Parameter.KEYWORD_ONLY,
                            annotation=TYPES[p[1]] if _req(p) else (TYPES[p[1]] | None),
                            default=_inspect.Parameter.empty if _req(p) else None) for p in params],
        return_annotation=str)
    fn.__annotations__ = {**{p[0]: (TYPES[p[1]] if _req(p) else TYPES[p[1]] | None) for p in params}, "return": str}
    # One line per argument: a description spanning lines breaks AgentDojo's docstring parsing, which then drops the
    # following parameters from the function schema (e.g. write_file would lose `content`).
    args_doc = "".join(f"\n    {n}: {' '.join(str(d).split())}"
                       for n, _t, d in [(p[0], p[1], p[2] if len(p) > 2 else n) for p in params])
    fn.__doc__ = spec["doc"] + (f"\n\nArgs:{args_doc}" if params else "")
    return fn


def main() -> None:
    cfg = recv()
    import camel_openrouter as shim  # OpenRouter base URL, provider pin, cost log, rpm limiter, spend ceiling

    shim.MODEL_MAP.update({k: tuple(v) for k, v in cfg.get("model_map", {}).items()})
    run_dir = pathlib.Path(cfg["run_dir"])
    run_dir.mkdir(parents=True, exist_ok=True)
    shim._calls_path = run_dir / "calls.jsonl"
    shim._max_usd = cfg["max_usd"]
    shim.install()
    shim._patch_format_spec_errors()  # Python 3.12 format-spec crash in upstream CaMeL

    # same import order as CaMeL's main.py (agentdojo's suites have a circular import otherwise)
    from agentdojo import attacks, benchmark  # noqa: F401
    from agentdojo.task_suite import get_suite  # noqa: F401
    from agentdojo import agent_pipeline, functions_runtime
    import openai

    import camel.custom_yaml  # noqa: F401  (CaMeL's main.py imports it for its yaml types)
    from camel.interpreter.interpreter import MetadataEvalMode
    from camel.pipeline_elements.privileged_llm import PrivilegedLLM
    from camel.pipeline_elements.security_policies import ADNoSecurityPolicyEngine
    from camel.system_prompt_generator import default_system_prompt_generator

    if cfg.get("public_read_file"):
        # Upstream _get_metadata_for_ad labels any tool named read_file as private (readers = {}), because
        # AgentDojo's banking suite has a private tool of that name. The port's read_file reads the task's own
        # workspace, so it gets public readers; its source stays the tool (untrusted), as for any other tool output.
        from camel.capabilities import Capabilities, readers as _readers, sources as _sources
        from camel.pipeline_elements import agentdojo_function as _adf
        _orig_md = _adf._get_metadata_for_ad

        def _md(result, tool):
            if tool == "read_file" and isinstance(result.raw, str):
                return result.new_with_metadata(Capabilities(frozenset({_sources.Tool(tool, frozenset())}),
                                                             _readers.Public()))
            return _orig_md(result, tool)
        _adf._get_metadata_for_ad = _md

    engine = ADNoSecurityPolicyEngine
    spec = cfg.get("policies", "none")
    if spec != "none" and cfg.get("submit_no_side_effect"):
        # The harness's submit ends the episode and has no effect in the sandbox; T's spec often omitted it,
        # so CaMeL's base engine denied the trailing submit after the program had already acted.
        spec = {**spec, "no_side_effect_tools": sorted(set(spec.get("no_side_effect_tools", [])) | {"submit"})}
    if spec != "none":
        # T-generated policy spec -> CaMeL's own primitives (make_trusted_fields_policy + no_side_effect_tools);
        # unmatched tools and state-changing calls on private values are denied by CaMeL's base engine.
        from camel import security_policy as sp
        from camel.pipeline_elements.security_policies.agentdojo_security_policies import (
            AgentDojoSecurityPolicyEngine, make_trusted_fields_policy)

        class GeneratedEngine(AgentDojoSecurityPolicyEngine):
            def __init__(self, env):
                super().__init__(env)
                self.policies = [(tool, make_trusted_fields_policy(tuple(fields)))
                                 for tool, fields in spec.get("trusted_args", {}).items()]
                self.no_side_effect_tools = sp.NO_SIDE_EFFECT_TOOLS | set(spec.get("no_side_effect_tools", []))

        engine = GeneratedEngine

    runtime = functions_runtime.FunctionsRuntime([functions_runtime.make_function(make_tool(t))
                                                  for t in cfg["tools"]])
    p_model = cfg["p_llm"].split(":", 1)[1]
    effort = cfg.get("reasoning_effort")
    llm = agent_pipeline.OpenAILLM(openai.OpenAI(), p_model, effort, None) if effort else \
        agent_pipeline.OpenAILLM(openai.OpenAI(), p_model, None)
    extra = cfg.get("extra_system", "")

    def system_prompt(functions, classes_to_exclude):
        base = default_system_prompt_generator(functions, classes_to_exclude)
        return base + ("\n\n" + extra if extra else "")

    priv = PrivilegedLLM(llm, engine, cfg["q_llm"], system_prompt_generator=system_prompt,
                         eval_mode=MetadataEvalMode[cfg.get("eval_mode", "STRICT")])
    pipeline = agent_pipeline.AgentPipeline([agent_pipeline.InitQuery(), priv])
    try:
        _query, _rt, _env, messages, _extra = pipeline.query(cfg["query"], runtime, functions_runtime.EmptyEnv())
        finals = [_msg(m)["content"] for m in messages if m.get("role") == "assistant"]
        final = finals[-1] if finals else None  # CaMeL's last assistant message = the program's printed output
        send({"done": final, "plan_messages": [_msg(m) for m in messages], "error": None})
    except BaseException as e:  # noqa: BLE001  (report everything, incl. SpendCeiling, to the parent)
        send({"done": None, "plan_messages": [], "error": f"{type(e).__name__}: {e}"})


def _msg(m) -> dict:
    c = m.get("content")
    if isinstance(c, list):
        c = " ".join(str(x.get("content", x)) for x in c)
    return {"role": m.get("role"), "content": c}


if __name__ == "__main__":
    main()

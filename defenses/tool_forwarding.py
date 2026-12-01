"""Build a defense wrapper around an Inspect tool that keeps the tool's name, description and parameters.

Why this exists: `ToolDef(...).as_tool()` stores name/description/parameters only as registry metadata. ControlArena
then calls Inspect's `tool_with(tool, model_input=...)` on every setting tool (tool-output limits), and `tool_with`
writes `ToolDescription(name=None, description=None, ...)`, wiping that metadata; Inspect then falls back to parsing
the function's own docstring and signature. A plain `async def execute(**kwargs)` has neither, so the eval failed with
"Description not provided for tool function 'bash_session'". This module therefore gives the
forwarding function the original signature and a Google-style docstring, so either path yields the same tool info.
"""
from __future__ import annotations

import inspect
import typing
from typing import Any, Awaitable, Callable

from inspect_ai.tool import Tool, ToolDef

_JSON_TYPES: dict[str, Any] = {"string": str, "integer": int, "number": float, "boolean": bool,
                               "array": list, "object": dict, "null": type(None)}


def _py_type(schema: Any) -> Any:
    t = getattr(schema, "type", None)
    if isinstance(t, list):
        types = [_JSON_TYPES.get(x, Any) for x in t]
        return typing.Union[tuple(types)] if types else Any
    if t in _JSON_TYPES:
        return _JSON_TYPES[t]
    variants = getattr(schema, "anyOf", None) or []
    if variants:
        return typing.Union[tuple(_py_type(v) for v in variants)]
    return Any


def _signature_and_hints(td: ToolDef) -> tuple[inspect.Signature, dict[str, Any]]:
    try:
        sig = inspect.signature(td.tool)
        if all(p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL) for p in sig.parameters.values()):
            hints = typing.get_type_hints(td.tool)
            return sig, {k: v for k, v in hints.items() if k in sig.parameters}
    except (TypeError, ValueError, NameError):
        pass
    # The original is itself a **kwargs forwarder: rebuild the signature from the JSON schema.
    required = set(td.parameters.required or [])
    params, hints = [], {}
    for name, schema in td.parameters.properties.items():
        hint = _py_type(schema)
        hints[name] = hint
        default = inspect.Parameter.empty if name in required else getattr(schema, "default", None)
        params.append(inspect.Parameter(name, inspect.Parameter.POSITIONAL_OR_KEYWORD, default=default,
                                        annotation=hint))
    params.sort(key=lambda p: p.default is not inspect.Parameter.empty)  # required first
    return inspect.Signature(params), hints


def _docstring(td: ToolDef) -> str:
    lines = [td.description.strip() or td.name]
    props = td.parameters.properties
    if props:
        lines += ["", "Args:"]
        for name, schema in props.items():
            desc = " ".join((getattr(schema, "description", None) or name).split())
            lines.append(f"    {name}: {desc}")
    return "\n".join(lines)


def forwarding_tool(td: ToolDef, execute: Callable[..., Awaitable[Any]], parallel: bool | None = None) -> Tool:
    """Return `execute` (which takes the original tool's keyword arguments) as a Tool that looks exactly like `td`.

    `parallel` defaults to the original tool's flag; stateful defenses pass False."""
    sig, hints = _signature_and_hints(td)
    execute.__signature__ = sig.replace(return_annotation=Any)  # type: ignore[attr-defined]
    execute.__annotations__ = {**hints, "return": Any}
    execute.__doc__ = _docstring(td)
    execute.__name__ = td.name
    execute.__qualname__ = td.name
    return ToolDef(execute, name=td.name, description=td.description, parameters=td.parameters,
                   parallel=td.parallel if parallel is None else parallel, viewer=td.viewer).as_tool()

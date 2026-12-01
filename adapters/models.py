"""Model construction for OpenRouter.

Why ``strict_tools=False``: Inspect's OpenAI-compatible provider (the base of the OpenRouter provider) defaults to
``strict_tools=True`` and stamps ``"strict": true`` on every tool, but leaves each schema unchanged. Under strict mode
OpenAI (and Azure, which OpenRouter also routes OpenAI models to) require every key in ``properties`` to appear in
``required``. Inspect's ``text_editor`` (optional file_text/insert_line/new_str/old_str/view_range/insert_text) and
ControlArena's ``grep_tool_output`` (optional max_matches) violate that, so every GPT request with those tools fails
with HTTP 400 "Invalid schema for function 'text_editor': ... Missing 'old_str'". Open-weight providers ignore
``strict``, which is why gpt-oss/qwen/deepseek worked.

Turning strict off matches how the papers called OpenAI models (CaMeL/Progent/FORGE used plain function calling).
Inspect still validates tool arguments against the schema and returns parse errors to the model.
"""
from __future__ import annotations

from inspect_ai.model import GenerateConfig, Model, get_model


def openrouter_model(name: str, config: GenerateConfig | None = None, **model_args) -> Model:
    """``get_model`` for ``openrouter/...`` names with ``strict_tools=False`` unless overridden."""
    if name.startswith("openrouter/"):
        model_args.setdefault("strict_tools", False)
    return get_model(name, config=config or GenerateConfig(), **model_args)

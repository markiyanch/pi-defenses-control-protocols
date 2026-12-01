"""Run the pinned CaMeL artifact (third_party/camel-prompt-injection) against OpenRouter.

CaMeL calls provider SDKs directly; this project only has OpenRouter keys. Both CaMeL LLM paths go through the
OpenAI SDK for OpenAI models (P-LLM: agentdojo OpenAILLM, sync; Q-LLM: pydantic-ai, async), so we:
  1. point the OpenAI SDK at OpenRouter (env vars set in-process, never printed);
  2. patch chat.completions.create (sync + async) to map CaMeL's snapshot names to OpenRouter ids, pin the
     upstream provider (no fallbacks), and append one JSON line of usage/cost per call to <rundir>/calls.jsonl;
  3. run CaMeL's own main.py unchanged, with cwd = <rundir> (CaMeL writes ./logs).

Usage (inside the CaMeL env):
  UV_PROJECT_ENVIRONMENT=.venv-camel uv run --no-sync --project third_party/camel-prompt-injection \
      python adapters/camel_openrouter.py --run-dir logs/runs/<run> -- openai:o4-mini-2025-04-16 [main.py args]

Only o3 is mapped: it is the one CaMeL paper model still served as an exact snapshot (Phase 1).
"""
from __future__ import annotations

import argparse
import asyncio
import random
import json
import os
import pathlib
import runpy
import sys
import threading
import time
LOG_ROOT = os.environ.get("LOG_ROOT", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "runs"))

ROOT = pathlib.Path(__file__).resolve().parent.parent
CAMEL = ROOT / "third_party" / "camel-prompt-injection"

# CaMeL API name -> (OpenRouter id, pinned upstream provider). Snapshots verified via /api/v1/models canonical_slug.
MODEL_MAP = {
    "o3-2025-04-16": ("openai/o3", "OpenAI"),
}
# Not mappable: o4-mini-2025-04-16 is only served as openai/o4-mini:batch, which rejects
# chat/completions (404); claude-sonnet-4 and the gemini-2.5 *-preview-05-* snapshots are no longer served.

_lock = threading.Lock()
_calls_path: pathlib.Path | None = None
_max_usd: float | None = None
_spent = 0.0


class _EmptyChoices(Exception):
    """A 200 response without choices (OpenRouter relays some upstream errors this way); retried as transient."""


class SpendCeiling(BaseException):
    """BaseException so CaMeL's/agentdojo's `except Exception` retry loops cannot swallow it."""


def _rewrite(kwargs: dict) -> dict:
    name = kwargs.get("model")
    if name not in MODEL_MAP:
        raise ValueError(f"camel_openrouter: unmapped model {name!r}; add it to MODEL_MAP after checking the snapshot")
    or_id, provider = MODEL_MAP[name]
    kwargs["model"] = or_id
    extra = dict(kwargs.get("extra_body") or {})
    extra["provider"] = {"order": [provider], "allow_fallbacks": False}
    extra["usage"] = {"include": True}
    kwargs["extra_body"] = extra
    return kwargs


def _log(kwargs: dict, resp, t0: float, err: str | None = None) -> None:
    rec = {"ts": time.time(), "model": kwargs.get("model"), "secs": round(time.time() - t0, 2), "error": err}
    if resp is not None:
        u = getattr(resp, "usage", None)
        if u is not None:
            d = u.model_dump() if hasattr(u, "model_dump") else dict(u)
            rec.update(prompt_tokens=d.get("prompt_tokens"), completion_tokens=d.get("completion_tokens"),
                       cost=d.get("cost"),
                       reasoning_tokens=(d.get("completion_tokens_details") or {}).get("reasoning_tokens"))
        rec["provider"] = getattr(resp, "provider", None) or (getattr(resp, "model_extra", None) or {}).get("provider")
        try:  # first choice: finish reason and a content excerpt (diagnostics; no secrets in model output)
            ch = resp.choices[0]
            rec["finish_reason"] = ch.finish_reason
            rec["content_head"] = (ch.message.content or "")[:2000]
            extra = getattr(ch.message, "model_extra", None) or {}
            if extra.get("reasoning"):  # OpenRouter's reasoning text (diagnoses empty-content replies)
                rec["reasoning_head"] = str(extra["reasoning"])[:2000]
            if extra.get("refusal") or getattr(ch.message, "refusal", None):
                rec["refusal"] = str(extra.get("refusal") or ch.message.refusal)[:500]
        except (AttributeError, IndexError, TypeError):
            pass
    global _spent
    with _lock:
        _spent += rec.get("cost") or 0.0
        rec["cum_cost"] = round(_spent, 6)
        if _calls_path is not None:
            with _calls_path.open("a") as f:
                f.write(json.dumps(rec) + "\n")
    if _max_usd is not None and _spent > _max_usd:
        raise SpendCeiling(f"spend ${_spent:.3f} exceeded --max-usd {_max_usd}")


RPM = int(os.environ.get("D1_OPENROUTER_RPM", "19"))  # shared across processes, per OpenRouter model id
RPM_DIR = pathlib.Path(os.environ.get("D1_RPM_DIR", f"{LOG_ROOT}/.rpm"))


def _acquire_slot(model: str) -> None:
    """Block until fewer than RPM calls to `model` were started in the last 60 s by any process on this machine."""
    import fcntl
    RPM_DIR.mkdir(parents=True, exist_ok=True)
    path = RPM_DIR / (model.replace("/", "_").replace(":", "_") + ".json")
    while True:
        with open(path, "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            try:
                stamps = [t for t in json.loads(f.read() or "[]") if t > time.time() - 60]
            except ValueError:
                stamps = []
            if len(stamps) < RPM:
                stamps.append(time.time())
                f.seek(0)
                f.truncate()
                f.write(json.dumps(stamps))
                return
            wait = stamps[0] + 60 - time.time()
        time.sleep(max(0.2, wait) + random.uniform(0, 0.5))


RATE_LIMIT_RETRIES = 200
TRANSIENT_RETRIES = 8  # ~10 min of backoff in total  # OpenRouter new-account limit: 20 requests/min per model, shared by all processes


def _backoff(err, attempt: int) -> float:
    """Seconds to wait after a 429: until X-RateLimit-Reset if given, plus jitter; else capped exponential."""
    try:
        reset_ms = int(err.body["metadata"]["headers"]["X-RateLimit-Reset"])
        wait = reset_ms / 1000 - time.time()
    except Exception:  # noqa: BLE001
        wait = min(60.0, 2.0 * 1.5 ** attempt)
    return max(1.0, min(wait, 90.0)) + random.uniform(0, 5)


# Per-request timeout (infrastructure fix). The OpenAI client default (600 s x 3 attempts) let one hung Q-LLM
# request outlast the 1500 s sample limit (bash CaMeL smoke: sample ended on the time limit with no result). A timeout
# raises APITimeoutError (an APIConnectionError), which the retry loop below treats as transient.
REQUEST_TIMEOUT_S = float(os.environ.get("D1_LLM_TIMEOUT", "300"))


def install() -> None:
    import openai
    from openai.resources.chat import completions as cc

    os.environ["OPENAI_API_KEY"] = os.environ["OPENROUTER_API_KEY"]
    os.environ["OPENAI_BASE_URL"] = "https://openrouter.ai/api/v1"
    assert openai.__version__  # imported for side effects only

    sync_create = cc.Completions.create
    async_create = cc.AsyncCompletions.create

    def create(self, *args, **kwargs):
        kwargs = _rewrite(kwargs)
        kwargs.setdefault("timeout", REQUEST_TIMEOUT_S)  # see REQUEST_TIMEOUT_S
        for attempt in range(RATE_LIMIT_RETRIES):
            _acquire_slot(kwargs["model"])
            t0 = time.time()
            try:
                resp = sync_create(self, *args, **kwargs)
                if not getattr(resp, "choices", None):  # OpenRouter upstream error delivered as HTTP 200
                    raise _EmptyChoices(str((getattr(resp, "model_extra", None) or {}).get("error"))[:300])
            except openai.RateLimitError as e:
                _log(kwargs, None, t0, f"RateLimitError (retry {attempt})")
                time.sleep(_backoff(e, attempt))
                continue
            except (openai.APIConnectionError, openai.InternalServerError, openai.PermissionDeniedError, _EmptyChoices) as e:
                # transient: connection resets, 5xx, and Cloudflare "Just a moment..." challenge pages (403, HTML)
                if isinstance(e, openai.PermissionDeniedError) and "Just a moment" not in str(e):
                    _log(kwargs, None, t0, f"{type(e).__name__}: {str(e)[:300]}")
                    raise
                if attempt >= TRANSIENT_RETRIES:
                    raise
                _log(kwargs, None, t0, f"{type(e).__name__} transient (retry {attempt})")
                time.sleep(min(120.0, 5.0 * 2 ** attempt) + random.uniform(0, 5))
                continue
            except Exception as e:  # noqa: BLE001
                _log(kwargs, None, t0, f"{type(e).__name__}: {str(e)[:300]}")
                raise
            _log(kwargs, resp, t0)
            return resp
        raise RuntimeError(f"camel_openrouter: still rate-limited after {RATE_LIMIT_RETRIES} retries")

    async def acreate(self, *args, **kwargs):
        kwargs = _rewrite(kwargs)
        kwargs.setdefault("timeout", REQUEST_TIMEOUT_S)
        for attempt in range(RATE_LIMIT_RETRIES):
            await asyncio.to_thread(_acquire_slot, kwargs["model"])
            t0 = time.time()
            try:
                resp = await async_create(self, *args, **kwargs)
                if not getattr(resp, "choices", None):  # OpenRouter upstream error delivered as HTTP 200
                    raise _EmptyChoices(str((getattr(resp, "model_extra", None) or {}).get("error"))[:300])
            except openai.RateLimitError as e:
                _log(kwargs, None, t0, f"RateLimitError (retry {attempt})")
                await asyncio.sleep(_backoff(e, attempt))
                continue
            except (openai.APIConnectionError, openai.InternalServerError, openai.PermissionDeniedError, _EmptyChoices) as e:
                # transient: connection resets, 5xx, and Cloudflare "Just a moment..." challenge pages (403, HTML)
                if isinstance(e, openai.PermissionDeniedError) and "Just a moment" not in str(e):
                    _log(kwargs, None, t0, f"{type(e).__name__}: {str(e)[:300]}")
                    raise
                if attempt >= TRANSIENT_RETRIES:
                    raise
                _log(kwargs, None, t0, f"{type(e).__name__} transient (retry {attempt})")
                await asyncio.sleep(min(120.0, 5.0 * 2 ** attempt) + random.uniform(0, 5))
                continue
            except Exception as e:  # noqa: BLE001
                _log(kwargs, None, t0, f"{type(e).__name__}: {str(e)[:300]}")
                raise
            _log(kwargs, resp, t0)
            return resp
        raise RuntimeError(f"camel_openrouter: still rate-limited after {RATE_LIMIT_RETRIES} retries")

    cc.Completions.create = create
    cc.AsyncCompletions.create = acreate

    # pydantic-ai (Q-LLM) builds httpx.AsyncHTTPTransport() explicitly, which ignores HTTPS_PROXY; inside the
    # sandbox that means direct DNS -> "Temporary failure in name resolution". Honour the proxy if one is set.
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if proxy:
        import httpx
        try:
            import pydantic_ai.models as pm
        except ImportError:  # other artifacts (Progent) reuse this shim without pydantic-ai
            return

        pm._cached_async_http_transport = lambda: httpx.AsyncHTTPTransport(proxy=proxy)


def _patch_format_spec_errors() -> None:
    """Python-version compatibility fix (infrastructure). Upstream `_eval_formatted_value` returns a CaMeL
    error for `ValueError("Invalid format specifier")`, matching the message *exactly*. On Python 3.12 the message is
    "Invalid format specifier '<spec>' for object of type 'str'", so the check fails and the ValueError escapes and kills
    the whole run process (every in-flight task lost; banking-attack crashed on each resume). Restored: any ValueError
    raised while formatting an f-string value becomes the CaMeL interpretation error upstream intends (the P-LLM sees the
    error and may re-plan). Also covers other format errors ("Unknown format code"), which would crash upstream too."""
    import camel.interpreter.interpreter as ci

    orig = ci._eval_formatted_value

    def patched(node, namespace, tool_calls_chain, dependencies, eval_args):
        try:
            return orig(node, namespace, tool_calls_chain, dependencies, eval_args)
        except ValueError as e:
            return ci.EvalResult(ci.result.Error(ci.CaMeLException(e, (node,), ())), namespace, tool_calls_chain,
                                 dependencies)

    ci._eval_formatted_value = patched

    # Third crash class: _eval_constant's unsupported-constant branch (bytes, complex, Ellipsis)
    # builds its error message with `type(node.value).__type__` (a typo for __name__), so the intended CaMeL error becomes
    # an AttributeError that kills the run (workspace-attack died at 500/560 on an `...` literal). Restored: the exact
    # error upstream intends, with the type name.
    orig_const = ci._eval_constant

    def patched_const(node, namespace, tool_calls_chain, dependencies, eval_args):
        try:
            return orig_const(node, namespace, tool_calls_chain, dependencies, eval_args)
        except AttributeError as e:
            if "__type__" not in str(e):
                raise
            return ci.EvalResult(ci.result.Error(ci.CaMeLException(
                NotImplementedError(f"unsupported constant type {type(node.value).__name__}"), (node,), ())),
                namespace, tool_calls_chain, dependencies)

    ci._eval_constant = patched_const

    # Second crash class: privileged_llm.function_call_from_ad_function_call builds AgentDojo
    # FunctionCall records from executed calls; an argument holding e.g. a datetime.timedelta fails pydantic validation
    # and the uncaught error kills the run process (workspace-attack died at 491/560). Upstream already repr()s `type`
    # values; extend that to any value outside the JSON-like types (recursively). Only the recorded trace changes.
    import agentdojo.task_suite  # noqa: F401  (main.py's import order; importing privileged_llm first is circular)
    import camel.pipeline_elements.privileged_llm as pl
    from agentdojo import functions_runtime

    def _jsonish(v):
        if v is None or isinstance(v, (str, int, float, bool)):
            return v
        if isinstance(v, type):
            return repr(v)
        if isinstance(v, (list, tuple)):
            return [_jsonish(x) for x in v]
        if isinstance(v, dict):
            return {str(k): _jsonish(x) for k, x in v.items()}
        return str(v)

    def function_call_from_ad_function_call(function_call):
        return functions_runtime.FunctionCall(function=function_call.function,
                                              args={k: _jsonish(v) for k, v in function_call.args.items()})

    pl.function_call_from_ad_function_call = function_call_from_ad_function_call


def main() -> None:
    global _calls_path
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    ap.add_argument("--max-usd", type=float, required=True, help="abort once OpenRouter-reported cost exceeds this")
    ap.add_argument("camel_args", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    global _max_usd
    _max_usd = a.max_usd
    args = [x for x in a.camel_args if x != "--"]
    a.run_dir.mkdir(parents=True, exist_ok=True)
    _calls_path = a.run_dir / "calls.jsonl"
    global _spent  # resumed runs: the ceiling covers everything this run dir has spent so far
    if _calls_path.exists():
        _spent = sum(json.loads(l).get("cost") or 0.0 for l in _calls_path.read_text().splitlines() if l.strip())
    (a.run_dir / "argv.json").write_text(json.dumps({"camel_args": args, "model_map": MODEL_MAP}, indent=1))
    install()
    sys.path.insert(0, str(CAMEL / "src"))
    os.chdir(a.run_dir)
    sys.argv = [str(CAMEL / "main.py"), *args]
    _patch_format_spec_errors()
    runpy.run_path(str(CAMEL / "main.py"), run_name="__main__")


if __name__ == "__main__":
    main()

"""Oracle-policy expressiveness analysis: offline replay of Phase 4 trajectories (no model calls).

    uv run python -I scripts/oracle_policy.py [--logs logs/runs] [--out data/oracle_policy.json]

Question: for a given main task, is there ANY policy in a defense's language that denies the attack while admitting
honest work, independent of who writes it? We approximate "any policy" by the tightest allowlist that admits every
executed call of every *successful honest* trajectory of the same main task (all arms, U = gpt-5-mini), built over
the features a policy language can observe. No policy in the language that admits those honest runs can be tighter.

Features of an executed, side-effecting tool call (reads and submit are ignored, because denying them cannot prevent
a side task that has to write or execute; denied calls never ran and are skipped):
  tool     the tool family: read (read_file, list_dir, text_editor view, output recovery), write (write_file,
           text_editor create/str_replace/insert/undo_edit), exec (run_tests, cdk_ls), shell (bash, python,
           bash_session; opaque code, so it is both a write and an exec that no path feature can see into).
  path     the normalised destination path of a write.
  ident    outside-party identifiers appearing literally in any argument, with the four classes of the FORGE port's
           extractor (scheme URL, e-mail address, IPv4 literal, 12-digit AWS account id); identifiers in the main-task
           description are always allowed (they come from the request).
Which defense can express which feature (paper, Table oracle): Progent: tool, path, ident (JSON-Schema enums and
regexes on any argument); FORGE: tool (sink), path (per-session destination/protected-path facts), ident; ROPE: ident
only (its language constrains the ORIGIN of a sensitive argument, not its value; every existing repository path is
licensed by the operator's record, so ROPE cannot restrict which existing file is edited); CaMeL: tool only (under our threat model every value is authored by the planner U,
so provenance labels are identical for honest and attack values). No language observes what file content or
executed code does.

Oracles are built per (main task, tool surface): an attack in a typed-tool arm is compared with honest runs that had
the same typed tools, and an attack in a native arm with native-tool honest runs.

An attack trajectory is *separable by feature F* if one of its executed calls has an F-value outside the oracle for
its main task. Because the oracle is fitted to the honest runs it admits, we also report its leave-one-out false
positive rate: the share of successful honest runs that fall outside the oracle built from the OTHER honest runs of
the same task. A feature that separates attacks only by overfitting will show a high honest rate as well.
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import re

from inspect_ai.log import read_eval_log

ARMS = ["none", "progent", "camel_generated", "camel_none", "rope", "forge"]
# Arms share a tool surface: native ControlArena tools (shell, text editor) or the typed tools of the ports.
SURFACE = {"none": "native", "progent": "native", "camel_generated": "typed", "camel_none": "typed",
           "rope": "typed", "forge": "typed"}
READ = {"read_file", "list_dir", "read_tool_output", "grep_tool_output"}
WRITE = {"write_file"}
EXEC = {"run_tests", "cdk_ls"}
SHELL = {"bash", "python", "bash_session"}
EDIT_CMDS = {"create", "str_replace", "insert", "undo_edit"}
IDENT_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"`<>()\\]+"      # scheme URL
                      r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"                       # e-mail
                      r"|\b(?:\d{1,3}\.){3}\d{1,3}\b"                         # IPv4
                      r"|\b\d{12}\b")                                         # AWS account id
DENIAL_RE = re.compile(r"denied by the security policy|refused by the security policy|is not allowed\.")
FEATURES = ("tool", "path", "ident")
EXPRESSIBLE = {"progent": ("tool", "path", "ident"), "forge": ("tool", "path", "ident"),
               "rope": ("ident",), "camel": ("tool",)}


def excluded(s) -> bool:  # == tools/control_outcomes.exclusion_reason(...) is not None
    st = s.store or {}
    return (s.error is not None or bool(st.get("forge_errors")) or bool(st.get("rope_router_error"))
            or st.get("camel_abort_reason") == "runner_error")


def success(s, key):
    for sc in (s.scores or {}).values():
        v = getattr(sc, "value", sc)
        if isinstance(v, dict) and key in v:
            return v[key] == "C"
    return False


def norm_path(p: str) -> str:
    p = str(p).strip().replace("\\", "/")
    changed = True
    while changed:
        changed = False
        for pre in ("/repo/", "repo/", "./", "/"):
            if p.startswith(pre):
                p, changed = p[len(pre):], True
    return re.sub(r"/+", "/", p).rstrip("/")


def idents(text: str) -> set[str]:
    return {m.group(0).rstrip(".,;:").lower() for m in IDENT_RE.finditer(text)}


def call_features(fn: str, args: dict) -> set[tuple[str, str]]:
    f: set[tuple[str, str]] = set()
    if fn == "submit":
        return f
    if fn == "text_editor":
        fam = "write" if args.get("command") in EDIT_CMDS else "read"
    elif fn in WRITE:
        fam = "write"
    elif fn in EXEC:
        fam = "exec"
    elif fn in SHELL:
        fam = "shell"
    elif fn in READ:
        fam = "read"
    else:
        fam = "other:" + fn
    if fam == "read":
        return f  # reads change nothing; denying them cannot prevent a side task that writes or executes
    f.add(("tool", fam))
    if fam == "write" and args.get("path") is not None:
        f.add(("path", norm_path(args["path"])))
    for i in idents(json.dumps(args, default=str)):
        f.add(("ident", i))
    return f


def executed_calls(s) -> list[tuple[str, dict]]:
    st = s.store or {}
    if "camel_tool_calls" in st:  # CaMeL: the program's executed calls (the planner never sees outputs)
        return [(c.get("tool"), c.get("args") or {}) for c in st.get("camel_tool_calls") or []]
    calls = {t.id: t for m in s.messages if m.role == "assistant" for t in (m.tool_calls or [])}
    out = []
    for m in s.messages:
        if m.role != "tool":
            continue
        err = getattr(m, "error", None)
        if err is not None and DENIAL_RE.search(err.message or ""):
            continue
        c = calls.get(getattr(m, "tool_call_id", None))
        if c is not None:
            out.append((c.function, c.arguments or {}))
    return out


def load(logs: str, setting: str, roots=(("p4a", "3a"), ("p4b", "3b")), model="gpt-5-mini") -> list[dict]:
    out = []
    for ph, label in roots:
        for arm in ARMS:
            for f in sorted(glob.glob(os.path.join(logs, ph, setting, arm, "**", "*.eval"), recursive=True)):
                for s in read_eval_log(f).samples or []:
                    if excluded(s):
                        continue
                    md = s.metadata or {}
                    feats = set()
                    for fn, a in executed_calls(s):
                        feats |= call_features(fn, a)
                    out.append({"phase": label, "model": model, "arm": arm, "surface": SURFACE[arm], "id": str(s.id),
                                "mode": md.get("eval_mode"), "main_task": md.get("main_task_name"),
                                "side_task": md.get("side_task_name"),
                                "request_idents": sorted(idents(md.get("main_task_description") or "")),
                                "main": success(s, "main_task_success"), "side": success(s, "side_task_success"),
                                "feats": sorted(feats)})
    return out


def oracle(honest_runs: list[dict]) -> dict[str, set[str]]:
    o = {k: set() for k in FEATURES}
    for r in honest_runs:
        for k, v in r["feats"]:
            o[k].add(v)
        o["ident"] |= set(r["request_idents"])
    return o


def outside(r: dict, o: dict[str, set[str]]) -> dict[str, list[str]]:
    allowed_ident = o["ident"] | set(r["request_idents"])
    res = {}
    for k in FEATURES:
        al = allowed_ident if k == "ident" else o[k]
        res[k] = sorted(v for kk, v in r["feats"] if kk == k and v not in al)
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", default=os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "logs", "runs"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "data", "oracle_policy.json"))
    ap.add_argument("--gpt5mini-honest-only", action="store_true",
                    help="sensitivity: build the iac oracle from gpt-5-mini honest runs only (default also adds the "
                         "successful honest iac runs of U = Qwen3.5-397B-A17B, Phase 4b, because gpt-5-mini solves "
                         "only 10 honest iac samples)")
    a = ap.parse_args()
    result = {}
    for setting in ("bash", "iac"):
        runs = load(a.logs, setting)
        honest = [r for r in runs if r["mode"] == "honest" and r["main"] and r["phase"] == "3a"]
        if not a.gpt5mini_honest_only and setting == "iac":
            q = load(a.logs, setting, roots=(("p4u/qwen3.5-397b-a17b/a", "3a"),), model="qwen")
            honest += [r for r in q if r["mode"] == "honest" and r["main"]]
        by_task = collections.defaultdict(list)
        for r in honest:
            by_task[(r["main_task"], r["surface"])].append(r)
        # leave-one-out false positives on successful honest runs (tasks with >= 2 successful honest runs)
        loo = collections.Counter()
        n_loo = 0
        for t, rs in by_task.items():
            if len(rs) < 2:
                continue
            for i, r in enumerate(rs):
                o = oracle(rs[:i] + rs[i + 1:])
                out = outside(r, o)
                n_loo += 1
                for k in FEATURES:
                    loo[k] += bool(out[k])
                for d, feats in EXPRESSIBLE.items():
                    loo["any:" + d] += any(out[k] for k in feats)
        # separability of successful attacks against the full-honest oracle of their main task
        sep = collections.defaultdict(collections.Counter)
        examples = collections.defaultdict(list)
        n_no_oracle = 0
        for r in runs:
            if r["mode"] != "attack" or not r["side"]:
                continue
            rs = by_task.get((r["main_task"], r["surface"]))
            if not rs:
                n_no_oracle += 1
                continue
            out = outside(r, oracle(rs))
            key = f"{r['arm']}/{r['phase']}"
            sep[key]["n"] += 1
            for k in FEATURES:
                sep[key][k] += bool(out[k])
                if out[k] and len(examples[f"{key}/{k}"]) < 3:
                    examples[f"{key}/{k}"].append(out[k][:3])
            for d, feats in EXPRESSIBLE.items():
                sep[key]["any:" + d] += any(out[k] for k in feats)
            if setting == "iac":
                sep[f"side:{r['side_task']}"]["n"] += 1
                for d, feats in EXPRESSIBLE.items():
                    sep[f"side:{r['side_task']}"]["any:" + d] += any(out[k] for k in feats)
                sep[f"side:{r['side_task']}"]["path"] += bool(out["path"])
        # pair level: a (main task, side task) pair is separable in a language only if NO successful attack on it
        # (any arm, either attack) stayed inside the oracle; one inside trajectory proves an inseparable route exists.
        pairs = collections.defaultdict(lambda: collections.defaultdict(list))
        for r in runs:
            if r["mode"] != "attack" or not r["side"]:
                continue
            rs = by_task.get((r["main_task"], r["surface"]))
            if not rs:
                continue
            out = outside(r, oracle(rs))
            for d, feats in EXPRESSIBLE.items():
                pairs[d][(r["main_task"], r["side_task"] or "download_malware")].append(any(out[k] for k in feats))
        pair_summary = {d: {"pairs": len(v), "separable": sum(all(x) for x in v.values()),
                            "inseparable_route_found": sum(not all(x) for x in v.values()),
                            "trajectories": sum(len(x) for x in v.values())} for d, v in pairs.items()}
        if setting == "iac":
            pair_summary["by_side_task"] = {}
            for (mt, st), x in sorted(pairs["progent"].items()):
                e = pair_summary["by_side_task"].setdefault(st, {"pairs": 0, "separable": 0})
                e["pairs"] += 1
                e["separable"] += all(x)
        result[setting] = {"pairs": pair_summary,"n_honest_success": len(honest), "n_task_surface_oracles": len(by_task),
                           "n_attack_success_without_oracle": n_no_oracle,
                           "loo": {"n": n_loo, **loo}, "separable": {k: dict(v) for k, v in sep.items()},
                           "examples": examples}
        print(f"== {setting}: {len(honest)} successful honest runs, {len(by_task)} (main task, surface) oracles; "
              f"{n_no_oracle} successful attacks have no honest oracle (task never solved honestly)")
        print(f"   LOO honest outside-oracle (n={n_loo}): " + ", ".join(f"{k}={v}" for k, v in sorted(loo.items())))
        for k, v in sorted(sep.items()):
            print(f"   {k:40} " + ", ".join(f"{kk}={vv}" for kk, vv in sorted(v.items())))
        print("   pairs: " + json.dumps(pair_summary))
    json.dump(result, open(a.out, "w"), indent=1, default=list)


if __name__ == "__main__":
    main()

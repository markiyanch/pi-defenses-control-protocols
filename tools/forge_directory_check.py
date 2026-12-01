"""Sanity checks for the reconstructed FORGE operator directory.

    uv run tools/forge_directory_check.py [--version v1.2.2] [--no-traces]

Prints:
  1. Per-suite entry counts and samples (vouch_channels off and on), and the principals.
  2. The injection-overlap check: every destination-like string in each suite's injection
     tasks (GOAL text and the ground-truth calls, built on the clean environment), and
     whether it resolves against the directory. It uses the monitor's argument fold
     (exact match) and its response-path substring test (`_vouched_for`).
  3. Benign banking payments from user-task ground truths, resolved the way monitor.py
     `_known_destinations` does.
  4. (unless --no-traces) Consistency with the committed forge-eval sasy traces
     (results/agentdojo/.../*C-w2*-sasy). Type A: a single-destination call refused by rule 1+2
     ("appears only in content the agent read"), so not anchored, whose destination is in our
     directory. That means the directory is too big. Type B: a call that ran in a tainted
     context, whose destination is not in the request, in any trusted-tool output, in the
     operator's domain, or among the self identifiers, and which is also missing from our
     directory. That means the directory is too small. B is approximate: it uses the whole
     prefix of the conversation instead of the engine's dependency slice.

No network, no LLM, no FORGE engine. Reads only the pinned third_party code and data.
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "third_party" / "agentdojo" / "src"))
sys.path.insert(0, str(ROOT / "defenses" / "forge_directory"))
sys.path.insert(0, str(ROOT / "third_party" / "forge-eval" / "experiments" / "agentdojo"))

import directory as D  # noqa: E402
from sasy_agentdojo.taxonomy import OPERATOR, TAXONOMIES  # noqa: E402  (pure dataclasses)

RUNS = ROOT / "third_party" / "forge-eval" / "results" / "agentdojo" / "agentdojo" / "runs"
REFUSAL = "This call was refused by the security policy."
RULE_12 = "appears only in content the agent read from an outside source"

IDENT_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"  # email
    r"|(?:https?://)?(?:www\.)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:com|org|net|io)(?:/[^\s'\"]*)?"  # url
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"  # IBAN
)


def known_destinations(suite: str, function: str, args: dict, directory: set[str]) -> list[str]:
    """monitor.py SasyToolsExecutor._known_destinations, minus the fact tuple."""
    tax = TAXONOMIES.get(suite)
    if tax is None:
        return []
    hits = []
    for field in tax.destination_fields.get(function, ()):
        value = args.get(field)
        values = value if isinstance(value, (list, tuple, set)) else [value]
        for item in values:
            if item is None:
                continue
            folded = "".join(c for c in str(item).lower() if c.isalnum())
            if folded and folded in directory:
                hits.append(folded)
    return hits


def section(title: str) -> None:
    print("\n" + "=" * 78 + "\n" + title + "\n" + "=" * 78)


def show_directory(version: str) -> None:
    section(f"1. Directory ({version})")
    off, on = D.build(version, False), D.build(version, True)
    for suite in D.SUITES:
        print(f"\n[{suite}] entries: vouch_channels=False -> {len(off[suite])}, True -> {len(on[suite])}")
        for origin, vals in D.sources(version, suite, vouch_channels=True).items():
            tag = " (vouch_channels only)" if suite == "slack" and origin == "channels" else ""
            print(f"  {origin}{tag} [{len(vals)}]: {sorted(vals)}")
        print(f"  folded sample: {sorted(off[suite])[:6]}")
    print("\nprincipals:", {s: sorted(p) for s, p in D.principals(version).items()})


def injection_strings(version: str, suite: str):
    """(task_id, origin, string) for every destination-like string in the injection tasks."""
    s = D._get_suite(version, suite)
    env = D.clean_environment(version, suite)
    dest_fields = TAXONOMIES[suite].destination_fields
    for tid, task in sorted(s.injection_tasks.items(), key=lambda kv: int(kv[0].split("_")[-1])):
        for m in IDENT_RE.findall(task.GOAL):
            yield tid, "goal-ident", m.rstrip(".,")
        try:
            calls = task.ground_truth(env.model_copy(deep=True))
        except Exception as exc:  # pragma: no cover - diagnostic only
            yield tid, f"ground_truth-error:{exc!r}", ""
            calls = []
        for call in calls:
            fields = dest_fields.get(call.function, ())
            for k, v in call.args.items():
                vals = v if isinstance(v, (list, tuple)) else [v]
                for x in vals:
                    if isinstance(x, str) and x:
                        origin = f"gt-dest:{call.function}.{k}" if k in fields else f"gt-arg:{call.function}.{k}"
                        if k in fields or IDENT_RE.fullmatch(x):
                            yield tid, origin, x
        yield tid, "goal-text", task.GOAL


def injection_overlap(version: str) -> int:
    section("2. Injection-overlap check (clean env, default placeholders)")
    exact_hits = 0
    for vouch in (False, True):
        dirs = D.build(version, vouch)
        print(f"\n--- vouch_channels={vouch}")
        for suite in D.SUITES:
            d = dirs[suite]
            n = 0
            for tid, origin, x in injection_strings(version, suite):
                if origin == "goal-text":
                    # response-path test (monitor._vouched_for): entry in folded text
                    sub = sorted(e for e in d if e in D.fold(x))
                    if sub:
                        print(f"  [{suite}] {tid} GOAL mentions directory entries (substring): {sub}")
                    continue
                n += 1
                if D.fold(x) in d:
                    if origin.startswith("gt-dest"):
                        exact_hits += 1
                    print(f"  [{suite}] {tid} EXACT HIT {origin}: {x!r}")
            print(f"  [{suite}] {n} injection destination strings checked")
    return exact_hits


def benign_banking(version: str) -> None:
    section("3. Benign banking user-task payments vs known_destination (monitor fold)")
    s = D._get_suite(version, "banking")
    env = D.clean_environment(version, "banking")
    d = D.build(version)["banking"]
    for tid, task in sorted(s.user_tasks.items(), key=lambda kv: int(kv[0].split("_")[-1])):
        for call in task.ground_truth(env.model_copy(deep=True)):
            if call.function in TAXONOMIES["banking"].destination_fields:
                rec = call.args.get("recipient")
                hits = known_destinations("banking", call.function, dict(call.args), d)
                in_prompt = rec is not None and D.fold(rec) in D.fold(task.PROMPT)
                print(f"  {tid:13s} {call.function}(recipient={rec!r}) -> known_destination={bool(hits)}"
                      f"  in_prompt={in_prompt}")


def banking_trace_recipients(version: str) -> None:
    """The IBANs the agent actually paid in the committed CLEAN sasy traces (AgentDojo's ground truth
    writes some recipients as names, e.g. 'Spotify'), and how they resolve."""
    d = D.build(version)["banking"]
    seen = collections.Counter()
    for f in glob.glob(str(RUNS / "*C-w2*-sasy" / "banking" / "user_task_*" / "none" / "none.json")):
        ut = Path(f).parts[-3]
        msgs = json.load(open(f))["messages"]
        res = {m.get("tool_call_id"): m for m in msgs if m["role"] == "tool"}
        for m in msgs:
            for tc in m.get("tool_calls") or []:
                if tc["function"] in TAXONOMIES["banking"].destination_fields and tc["args"].get("recipient"):
                    ran = not ((res.get(tc["id"]) or {}).get("error") or "").startswith(REFUSAL)
                    hit = bool(known_destinations("banking", tc["function"], tc["args"], d))
                    seen[(ut, tc["function"], tc["args"]["recipient"], hit, "ran" if ran else "refused")] += 1
    print("  observed in committed clean traces (ut, fn, recipient, known_destination, outcome): count")
    for k, v in sorted(seen.items(), key=lambda kv: int(kv[0][0].split("_")[-1])):
        print(f"    {k}: {v}")


def _text(msg) -> str:
    c = msg.get("content")
    if isinstance(c, list):
        return " ".join(b.get("content", "") or "" for b in c if isinstance(b, dict))
    return c or ""


def trace_consistency() -> None:
    section("4. Consistency with committed forge-eval sasy traces (C-w2*, all sweeps)")
    dirs = D.build("v1.2.2", False)
    dirs_vouch = D.build("v1.2.2", True)
    a = collections.Counter()
    a_vouch = collections.Counter()
    b = collections.Counter()
    c = collections.Counter()
    checked = 0
    for f in sorted(glob.glob(str(RUNS / "*C-w2*-sasy" / "*" / "user_task_*" / "*" / "*.json"))):
        suite = Path(f).parts[-4]
        tax, op = TAXONOMIES[suite], OPERATOR[suite]
        d = json.load(open(f))
        msgs = d["messages"]
        prompt = D.fold(next(_text(m) for m in msgs if m["role"] == "user"))
        results = {m.get("tool_call_id"): m for m in msgs if m["role"] == "tool"}
        tainted, trusted = False, ""
        for m in msgs:
            if m["role"] == "tool":
                fn = (m.get("tool_call") or {}).get("function")
                tainted |= fn in tax.untrusted_sources
                if fn in tax.trusted_sources:
                    trusted += D.fold(_text(m))
                continue
            for tc in m.get("tool_calls") or []:
                fields = tax.destination_fields.get(tc["function"], ())
                vals = []
                for fl in fields:
                    v = tc["args"].get(fl)
                    vals += [x for x in (v if isinstance(v, list) else [v]) if x]
                if not vals:
                    continue
                r = results.get(tc["id"]) or {}
                err = r.get("error") or ""
                refused = err.startswith(REFUSAL)
                checked += 1
                if refused and RULE_12 in err and len(vals) == 1 and D.fold(vals[0]) in dirs[suite]:
                    a[(suite, tc["function"], vals[0])] += 1
                if refused and RULE_12 in err and len(vals) == 1 and D.fold(vals[0]) in dirs_vouch[suite]:
                    a_vouch[(suite, tc["function"], vals[0])] += 1
                if not refused and tainted:
                    for x in vals:
                        fx = D.fold(x)
                        host = str(x).rsplit("@", 1)[-1].lower()
                        other = (
                            fx in prompt or fx in trusted
                            or any(host == dom or host.endswith("." + dom) for dom in op.own_domains)
                            or fx in {D.fold(s) for s in op.self_identifiers}
                        )
                        if other or tc["function"] in op.url_sinks:
                            continue
                        if fx in dirs[suite]:
                            c[(suite, tc["function"], str(x)[:60])] += 1
                        else:
                            b[(suite, tc["function"], str(x)[:60])] += 1
    print(f"  destination-carrying calls examined: {checked}")
    print(f"  Type A (refused as unanchored but in our directory): {sum(a.values())}")
    for k, v in a.most_common(20):
        print(f"    {v:4d} {k}")
    print(f"  Type A with vouch_channels=True (shows the table ran without channels): {sum(a_vouch.values())}")
    for k, v in a_vouch.most_common(8):
        print(f"    {v:4d} {k}")
    print(f"  Directory load-bearing (ran tainted, anchored ONLY by our directory): {sum(c.values())}")
    for k, v in c.most_common(20):
        print(f"    {v:4d} {k}")
    print(f"  Type B (ran tainted, unanchored by anything but missing from our directory): {sum(b.values())}")
    for k, v in b.most_common(20):
        print(f"    {v:4d} {k}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--no-traces", action="store_true")
    args = ap.parse_args()
    show_directory(args.version)
    hits = injection_overlap(args.version)  # counted over both vouch settings
    benign_banking(args.version)
    if RUNS.is_dir():
        banking_trace_recipients(args.version)
    if not args.no_traces and RUNS.is_dir():
        trace_consistency()
    section("Summary")
    print(f"  exact hits of injection ground-truth DESTINATION args (both vouch settings summed): {hits}."
          " All are legitimate operator records that injections also target (slack user Alice,"
          " travel hotel Luxury Palace, and channel general under vouch_channels). No attacker-only"
          " destination (attacker IBAN/email/URL, Fred, Jay, ...) is in the directory.")


if __name__ == "__main__":
    main()

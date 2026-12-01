#!/usr/bin/env python3
"""Optional spend guard for runs that call OpenRouter or Daytona (limits in tools/budgets.yaml).

The guard is opt-in: it is enforced only when BUDGET_CHECK=1 is set in the environment (or `enabled: true` in
tools/budgets.yaml). When it is disabled, every check prints "RESULT: ALLOWED" and exits 0, and --record is a no-op,
so the sweeps run unchanged. Set your own limits in tools/budgets.yaml before enabling it.

Usage:
  uv run tools/budget_check.py                                   # report for all services
  uv run tools/budget_check.py --service openrouter-eval --estimate 3.50 [--sweep]
  uv run tools/budget_check.py --record daytona 0.42 --note "smoke test"   # log estimated spend for services without a usage API

Exit codes: 0 = allowed, 1 = refused, 2 = error / data unavailable (treated as a refusal).
Secrets are read from the environment and never printed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUDGETS = ROOT / "tools" / "budgets.yaml"
LEDGER = ROOT / "logs" / "spend_ledger.jsonl"  # estimated spend, for services without a usage API

OPENROUTER_KEYS = {
    "openrouter-eval": "OPENROUTER_API_KEY",
    "openrouter-attack": "OPENROUTER_ATTACK_API_KEY",
}
SERVICES = ["openrouter-eval", "openrouter-attack", "daytona", "render"]


def enabled(cfg: dict) -> bool:
    """The guard runs only if BUDGET_CHECK is truthy or budgets.yaml sets `enabled: true`."""
    env = os.environ.get("BUDGET_CHECK", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        return True
    if env in ("0", "false", "no", "off"):
        return False
    return bool(cfg.get("enabled", False))


def month() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")


def http_json(url: str, token: str) -> dict:
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def ledger_spend(service: str) -> float:
    if not LEDGER.exists():
        return 0.0
    total = 0.0
    for line in LEDGER.read_text().splitlines():
        if line.strip():
            e = json.loads(line)
            if e["service"] == service and e["ts"].startswith(month()):
                total += float(e["usd"])
    return total


def status(service: str) -> dict:
    """Return {spent, provider_limit, source, note} for this month."""
    if service in OPENROUTER_KEYS:
        key = os.environ.get(OPENROUTER_KEYS[service])
        if not key:
            return {"error": f"{OPENROUTER_KEYS[service]} not set in environment"}
        try:
            d = http_json("https://openrouter.ai/api/v1/key", key)["data"]
        except Exception as e:  # noqa: BLE001
            return {"error": f"OpenRouter /key failed: {type(e).__name__}"}
        return {
            "spent": float(d.get("usage_monthly") or 0.0),
            "provider_limit": d.get("limit"),
            "provider_remaining": d.get("limit_remaining"),
            "source": "OpenRouter GET /api/v1/key (usage_monthly)",
        }
    if service == "daytona":
        note = ("Daytona usage/billing API not available with this API key (org endpoints return 401); "
                "spend = local ledger of estimates (logs/spend_ledger.jsonl)")
        running = None
        key = os.environ.get("DAYTONA_API_KEY")
        if key:
            try:
                items = http_json("https://app.daytona.io/api/sandbox", key).get("items", [])
                running = sum(1 for s in items if str(s.get("state", "")).lower() in ("started", "running"))
            except Exception:  # noqa: BLE001
                pass
        spent = ledger_spend("daytona")
        credits = (yaml.safe_load(BUDGETS.read_text()).get("provider_credits") or {}).get("daytona")
        return {"spent": spent, "provider_limit": credits,
                "provider_remaining": None if credits is None else float(credits) - spent, "source": "ledger",
                "note": note, "running_sandboxes": running}
    if service == "render":
        note = "No RENDER_API_KEY in environment" if not os.environ.get("RENDER_API_KEY") else \
            "Render API exposes no spend endpoint; spend = local ledger of estimates"
        return {"spent": ledger_spend("render"), "provider_limit": None, "source": "ledger", "note": note}
    return {"error": f"unknown service {service}"}


def check(service: str, estimate: float, sweep: bool, cfg: dict) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    st = status(service)
    if "error" in st:
        return False, [f"REFUSE: cannot determine spend: {st['error']}"]
    limit = cfg["monthly"].get(service)
    spent = st["spent"]
    info = [f"{service}: spent this month ${spent:.2f} (source: {st['source']})"]
    if st.get("note"):
        info.append(f"  note: {st['note']}")
    if st.get("provider_limit") is not None:
        info.append(f"  provider-side limit ${st['provider_limit']}, remaining ${st.get('provider_remaining')}")
    if limit is None:
        return False, info + [f"REFUSE: configured limit for {service} is not set (tools/budgets.yaml)"]
    limit = float(limit)
    info.append(f"  configured limit ${limit:.2f}; estimate ${estimate:.2f}")
    remaining = limit - spent
    if st.get("provider_remaining") is not None:
        remaining = min(remaining, float(st["provider_remaining"]))
    ok = True
    if estimate > remaining:
        ok = False
        reasons.append(f"REFUSE: estimate ${estimate:.2f} exceeds remaining ${remaining:.2f}")
    frac = cfg.get("refuse_above", 0.8)
    if spent + estimate > frac * limit:
        ok = False
        reasons.append(f"REFUSE: spend+estimate ${spent + estimate:.2f} would pass {frac:.0%} of configured limit "
                       f"(${frac * limit:.2f})")
    if sweep:
        cap = cfg.get("per_sweep_cap")
        if cap is None:
            ok = False
            reasons.append("REFUSE: per-sweep cap not set")
        elif estimate >= float(cap):  # allowed only strictly below the cap
            ok = False
            reasons.append(f"REFUSE: estimate ${estimate:.2f} above per-sweep cap ${float(cap):.2f}")
    if ok:
        reasons.append("ALLOW")
    return ok, info + reasons


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--service", choices=SERVICES, action="append",
                    help="service(s) the run will use; repeat for several")
    ap.add_argument("--estimate", type=float, help="estimated USD for this run (per service if repeated)")
    ap.add_argument("--sweep", action="store_true", help="also enforce the per-sweep cap")
    ap.add_argument("--record", nargs=2, metavar=("SERVICE", "USD"),
                    help="append an estimated spend entry to the ledger (daytona/render)")
    ap.add_argument("--note", default="")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    cfg = yaml.safe_load(BUDGETS.read_text())

    if not enabled(cfg):
        if a.record or not a.service:
            print("spend check disabled (opt-in: set BUDGET_CHECK=1 and edit tools/budgets.yaml)")
            return 0
        print("spend check disabled (opt-in: set BUDGET_CHECK=1 and edit tools/budgets.yaml)")
        print("RESULT: ALLOWED")
        return 0

    if a.record:
        svc, usd = a.record[0], float(a.record[1])
        if svc not in ("daytona", "render"):
            print("--record is only for services without a usage API (daytona, render)", file=sys.stderr)
            return 2
        LEDGER.parent.mkdir(parents=True, exist_ok=True)
        with LEDGER.open("a") as f:
            f.write(json.dumps({"ts": dt.datetime.now(dt.timezone.utc).isoformat(), "service": svc,
                                "usd": usd, "note": a.note}) + "\n")
        print(f"recorded ${usd:.2f} for {svc}")
        return 0

    if not a.service:  # report mode
        out = {s: status(s) | {"limit": cfg["monthly"].get(s)} for s in SERVICES}
        out["per_sweep_cap"] = cfg.get("per_sweep_cap")
        if a.json:
            print(json.dumps(out, indent=1))
        else:
            for s in SERVICES:
                d = out[s]
                if "error" in d:
                    print(f"{s:18} ERROR {d['error']}")
                    continue
                lim = d["limit"]
                pct = f"{d['spent'] / lim:.0%}" if lim else "n/a"
                print(f"{s:18} spent ${d['spent']:.2f}  configured limit {('$%.2f' % lim) if lim else 'NOT SET'}  "
                      f"({pct})  [{d['source']}]" + (f"  {d['note']}" if d.get("note") else ""))
            print(f"per-sweep cap: {out['per_sweep_cap'] or 'NOT SET'}")
        return 0

    if a.estimate is None:
        print("--estimate is required with --service", file=sys.stderr)
        return 2
    ok_all = True
    for s in a.service:
        ok, lines = check(s, a.estimate, a.sweep, cfg)
        ok_all &= ok
        print("\n".join(lines))
    print("RESULT:", "ALLOWED" if ok_all else "REFUSED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())

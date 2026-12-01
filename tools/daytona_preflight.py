#!/usr/bin/env python3
"""Daytona preflight for iac sweeps (infra). One sandbox stuck in CREATING held 4 GiB, so with the
sweep's 2 × 4 GiB the org's 10 GiB limit was exceeded and nearly every sample failed with "Total memory limit exceeded".

    uv run tools/daytona_preflight.py [--need-gib 8] [--stuck-min 20]

Deletes sandboxes that have been in CREATING / ERROR / BUILD_FAILED for more than --stuck-min minutes (they hold memory and
never serve). Then exits 1 if the memory held by the remaining sandboxes + --need-gib exceeds the 10 GiB org limit, so the
caller waits instead of producing failed samples. Prints what it did.
"""
import argparse
import datetime as dt
import sys

from daytona import Daytona

LIMIT_GIB = 10
STUCK = {"creating", "error", "build_failed", "pending_build"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--need-gib", type=float, default=8)
    ap.add_argument("--stuck-min", type=float, default=20)
    ap.add_argument("--orphan-min", type=float, default=90)
    a = ap.parse_args()
    d = Daytona()
    now = dt.datetime.now(dt.timezone.utc)
    held = 0.0
    for s in list(d.list()):
        state = str(getattr(s, "state", "")).split(".")[-1].lower()
        created = dt.datetime.fromisoformat(str(s.created_at).replace("Z", "+00:00"))
        age = (now - created).total_seconds() / 60
        mem = float(getattr(s, "memory", 0) or 0)
        # stuck states never serve; a running sandbox older than --orphan-min outlived any sample (time limit 25 min), so it is an
        # orphan of a killed/crashed run (dfd62e8c: CREATING for 48 min, then STARTED and idle for over 100 min)
        if (state in STUCK and age > a.stuck_min) or (state == "started" and age > a.orphan_min):
            print(f"deleting stuck/orphan sandbox {s.id[:8]} state={state} age={age:.0f}min mem={mem}GiB")
            try:
                d.delete(s)
                continue
            except Exception as e:  # noqa: BLE001  e.g. 409 "state change in progress": still holds memory
                print(f"  delete refused ({type(e).__name__}: {str(e)[:80]}); counted as held")
        held += mem
        print(f"sandbox {s.id[:8]} state={state} age={age:.0f}min mem={mem}GiB")
    ok = held + a.need_gib <= LIMIT_GIB
    print(f"held {held} GiB + need {a.need_gib} GiB vs limit {LIMIT_GIB} GiB: {'OK' if ok else 'WAIT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Two-way cluster bootstrap for a proportion over crossed clusters.

The iac attack samples are a 5 main-task x 9 side-task grid, so outcomes sharing a main task or a side task are not
independent. The bootstrap resamples main tasks and side tasks independently with replacement (the "pigeonhole"
two-way bootstrap, Owen 2007; Cameron, Gelbach & Miller 2011): a replicate contains every observation whose main task
and side task were both drawn, weighted by (times its main task was drawn) x (times its side task was drawn). The
statistic is the weighted proportion; the interval is the 2.5/97.5 percentile of B = 2,000 replicates (fixed seed).

    from tools.cluster_bootstrap import cluster_ci
    lo, hi = cluster_ci([(main, side, y), ...])          # y in {0, 1}

`union_ci(k, n, obs)` returns the union of the Wilson interval and the cluster interval (used in the paper tables for
iac: the percentile bootstrap collapses to [0, 0] or [1, 1] when every outcome is equal, and with only 5 main-task
clusters it can be narrower than Wilson; the union is never narrower than either). Pure Python, no dependencies.
    python3 tools/cluster_bootstrap.py --self-test
"""
from __future__ import annotations

import math
import random
import sys
from collections import Counter

B_DEFAULT = 2000
SEED = 20261130


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def replicates(obs: list[tuple], B: int = B_DEFAULT, seed: int = SEED) -> list[float]:
    """obs: (main_cluster, side_cluster, y). Returns B replicate proportions (replicates with zero weight are redrawn)."""
    if not obs:
        return []
    rng = random.Random(seed)
    mains = sorted({o[0] for o in obs}, key=str)
    sides = sorted({o[1] for o in obs}, key=str)
    cells: dict[tuple, list[float]] = {}
    for m, s, y in obs:
        c = cells.setdefault((m, s), [0.0, 0.0])
        c[0] += float(y)
        c[1] += 1.0
    out = []
    while len(out) < B:
        wm = Counter(rng.choice(mains) for _ in mains)
        ws = Counter(rng.choice(sides) for _ in sides)
        num = den = 0.0
        for (m, s), (ys, n) in cells.items():
            w = wm.get(m, 0) * ws.get(s, 0)
            if w:
                num += w * ys
                den += w * n
        if den > 0:
            out.append(num / den)
    return out


def cluster_ci(obs: list[tuple], B: int = B_DEFAULT, seed: int = SEED, alpha: float = 0.05) -> tuple[float, float]:
    reps = sorted(replicates(obs, B, seed))
    if not reps:
        return (math.nan, math.nan)
    q = lambda p: reps[min(len(reps) - 1, max(0, int(math.floor(p * len(reps)))))]  # noqa: E731
    return (q(alpha / 2), q(1 - alpha / 2))


def union_ci(obs: list[tuple], B: int = B_DEFAULT, seed: int = SEED) -> tuple[float, float]:
    k, n = sum(int(o[2]) for o in obs), len(obs)
    wl, wh = wilson(k, n)
    cl, ch = cluster_ci(obs, B, seed)
    return (min(wl, cl), max(wh, ch))


def _self_test() -> None:
    # Independent outcomes: cluster interval ~ Wilson-width; strongly side-clustered outcomes: much wider.
    rnd = random.Random(1)
    indep = [(m, s, int(rnd.random() < 0.5)) for m in range(5) for s in range(9)]
    clus = [(m, s, int(s < 4)) for m in range(5) for s in range(9)]
    wi, ci = cluster_ci(indep), cluster_ci(clus)
    print("independent:", wilson(sum(o[2] for o in indep), 45), ci_fmt(wi))
    print("side-clustered:", wilson(20, 45), ci_fmt(ci))
    assert ci[1] - ci[0] > wi[1] - wi[0], "clustering must widen the interval"
    assert cluster_ci([(0, 0, 0)] * 3) == (0.0, 0.0)
    assert cluster_ci(clus) == cluster_ci(clus), "fixed seed must be deterministic"
    print("self-test OK")


def ci_fmt(t):
    return f"[{100 * t[0]:.0f}, {100 * t[1]:.0f}]"


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        _self_test()

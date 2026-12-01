"""Shared statistics for the contrast tools: Newcombe (method 10) difference CI, its p-value, Holm correction.

newcombe_p inverts the Newcombe interval: p = 2(1 - Phi(z*)), where z* is the critical value at which the interval's
bound touches 0, so p < 0.05 exactly when the 95% interval excludes 0 (the "*" in the tables). holm() applies the
Holm-Bonferroni step-down correction within one family. Pure Python.
"""
from __future__ import annotations

import math


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def newcombe(k1, n1, k2, n2, z: float = 1.96):
    """CI for p1 - p2 (Newcombe 1998, method 10)."""
    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = wilson(k1, n1, z)
    l2, u2 = wilson(k2, n2, z)
    d = p1 - p2
    return d, d - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2), d + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)


def _phi(x: float) -> float:
    return 0.5 * (1 + math.erf(x / math.sqrt(2)))


def newcombe_p(k1, n1, k2, n2) -> float:
    """Two-sided p-value matching the Newcombe interval (bisection on the critical value)."""
    d = k1 / n1 - k2 / n2
    if d == 0:
        return 1.0
    excl = lambda z: (newcombe(k1, n1, k2, n2, z)[1] > 0) if d > 0 else (newcombe(k1, n1, k2, n2, z)[2] < 0)  # noqa: E731
    lo, hi = 1e-9, 12.0
    if not excl(lo):
        return 1.0
    if excl(hi):
        return 2 * (1 - _phi(hi))
    for _ in range(80):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if excl(mid) else (lo, mid)
    return 2 * (1 - _phi(lo))


def holm(pvals: list[float]) -> list[float]:
    """Holm-adjusted p-values (same order as the input)."""
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj, run = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * pvals[i]))
        adj[i] = run
    return adj


def holm_table(tests: list[dict], alpha: float = 0.05) -> list[dict]:
    """tests: dicts with key 'p'; adds 'p_holm', 'sig_raw', 'sig_holm' in place and returns the list."""
    for t, ph in zip(tests, holm([t["p"] for t in tests])):
        t["p_holm"] = ph
        t["sig_raw"] = t["p"] < alpha
        t["sig_holm"] = ph < alpha
    return tests

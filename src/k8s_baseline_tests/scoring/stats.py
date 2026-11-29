"""Statistics (DESIGN §6.6): two-stage cluster bootstrap, paired permutation, Holm.

Pure Python with a seeded random.Random so results are byte-for-byte reproducible.
"""

from __future__ import annotations

import math
import random
from collections import defaultdict
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

T = TypeVar("T")


def ratio(num: int | float, den: int | float) -> float | None:
    """num/den, or None (reported as N/A) when the denominator is 0."""
    return None if den == 0 else num / den


def f1(p: float | None, r: float | None) -> float | None:
    if p is None or r is None:
        return None
    return 0.0 if p + r == 0 else 2 * p * r / (p + r)


def two_stage_bootstrap(items: Sequence[T], cluster: Callable[[T], str], subcluster: Callable[[T], str],
                        stat: Callable[[list[T]], float | None], *, n_boot: int, seed: int,
                        alpha: float = 0.05) -> dict[str, Any]:
    """Percentile CI from resampling clusters, then sub-clusters within each drawn cluster.

    Replicates whose statistic is N/A are dropped and counted.
    """
    tree: dict[str, dict[str, list[T]]] = defaultdict(lambda: defaultdict(list))
    for it in items:
        tree[cluster(it)][subcluster(it)].append(it)
    clusters = sorted(tree)
    rng = random.Random(seed)
    values: list[float] = []
    na = 0
    for _ in range(n_boot):
        sample: list[T] = []
        for _c in range(len(clusters)):
            sub = tree[clusters[rng.randrange(len(clusters))]]
            keys = sorted(sub)
            for _s in range(len(keys)):
                sample.extend(sub[keys[rng.randrange(len(keys))]])
        v = stat(sample)
        if v is None:
            na += 1
        else:
            values.append(v)
    point = stat(list(items))
    if not values:
        return {"point": point, "lo": None, "hi": None, "n_boot": n_boot, "na_replicates": na,
                "clusters": len(clusters)}
    values.sort()
    lo = values[max(0, math.floor(alpha / 2 * len(values)))]
    hi = values[min(len(values) - 1, math.ceil((1 - alpha / 2) * len(values)) - 1)]
    return {"point": point, "lo": lo, "hi": hi, "n_boot": n_boot, "na_replicates": na,
            "clusters": len(clusters)}


def paired_permutation(groups: dict[str, tuple[int, int, int]], *, n_perm: int, seed: int) -> dict[str, Any]:
    """Paired permutation test for a recall difference between two tools.

    groups: group_id -> (hits_tool_a, hits_tool_b, positives). Under H0 the two
    tools' labels are exchangeable within a group, so each group's
    (a, b) is swapped with probability 1/2. Two-sided p-value with +1 smoothing.
    """
    keys = sorted(groups)
    total = sum(groups[k][2] for k in keys)
    if total == 0:
        return {"diff": None, "p_value": None, "n_perm": n_perm, "groups": len(keys)}
    obs = sum(groups[k][0] - groups[k][1] for k in keys) / total
    rng = random.Random(seed)
    extreme = 0
    for _ in range(n_perm):
        d = 0
        for k in keys:
            a, b, _n = groups[k]
            d += (a - b) if rng.random() < 0.5 else (b - a)
        if abs(d / total) >= abs(obs) - 1e-12:
            extreme += 1
    return {"diff": obs, "p_value": (extreme + 1) / (n_perm + 1), "n_perm": n_perm, "groups": len(keys)}


def holm(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    """Holm step-down adjusted p-values (None stays None)."""
    present = sorted(((p, k) for k, p in pvalues.items() if p is not None))
    m = len(present)
    out: dict[str, float | None] = {k: None for k in pvalues}
    running = 0.0
    for i, (p, k) in enumerate(present):
        running = max(running, min(1.0, (m - i) * p))
        out[k] = running
    return out


def agreement(a: int, b: int, c: int, d: int) -> dict[str, float | None]:
    """2x2 agreement: a=both positive, b=static only, c=runtime only, d=both negative.

    Returns Cohen's kappa, PABAK (2*p_o - 1), positive and negative agreement.
    """
    n = a + b + c + d
    if n == 0:
        return {"kappa": None, "pabak": None, "pa": None, "na": None, "p_o": None}
    p_o = (a + d) / n
    p_e = ((a + b) * (a + c) + (c + d) * (b + d)) / (n * n)
    kappa = None if p_e == 1 else (p_o - p_e) / (1 - p_e)
    return {
        "kappa": kappa,
        "pabak": 2 * p_o - 1,
        "pa": ratio(2 * a, 2 * a + b + c),
        "na": ratio(2 * d, 2 * d + b + c),
        "p_o": p_o,
    }

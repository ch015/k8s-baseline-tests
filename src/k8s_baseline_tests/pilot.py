"""Pilot estimates for the sample-size plan (DESIGN §6.6, §7.5).

From a finished `kbt run` output directory:
  p_d   share of target (case, control) violation pairs where two tools disagree
        (detected by one, missed by the other); the paired-recall McNemar input
  rho   intra-cluster correlation (one-way ANOVA estimator) of a per-pair
        indicator within mutation groups (base x operator; members differ in
        path and resource kind): computed for the discordance indicator used
        with p_d and for each tool's detection indicator
  n     (z_{0.975} + z_{0.8})^2 * p_d / delta^2 independent pairs for delta = 0.1,
        times DEFF = 1 + (m - 1) * rho with m = mean pairs per group
  time  seconds per runtime job by resource kind (and per gate check), from
        runtime/observations.jsonl and manifest.json

Each estimate is computed on the whole run and on one base fixture (the
"one base chart" pilot of DESIGN §12 v0.1), so the two can be compared.
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

Z2 = (1.959964 + 0.841621) ** 2  # alpha = 0.05 two-sided, power 0.8
DELTA = 0.1
PILOT_BASE = "restricted-base-web"


def icc_anova(groups: dict[str, list[int]]) -> float | None:
    """One-way ANOVA ICC; None when undefined (fewer than 2 groups or no variance)."""
    gs = [v for v in groups.values() if v]
    k = len(gs)
    n = sum(len(v) for v in gs)
    if k < 2 or n <= k:
        return None
    grand = sum(sum(v) for v in gs) / n
    msb = sum(len(v) * (sum(v) / len(v) - grand) ** 2 for v in gs) / (k - 1)
    msw = sum((y - sum(v) / len(v)) ** 2 for v in gs for y in v) / (n - k)
    n0 = (n - sum(len(v) ** 2 for v in gs) / n) / (k - 1)
    den = msb + (n0 - 1) * msw
    if den == 0:
        return None
    return (msb - msw) / den


def _pairs(out: Path, tools: list[str], base: str | None) -> list[dict[str, Any]]:
    recs = [json.loads(ln) for ln in (out / "cases.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    s = {t: json.loads((out / "static" / f"{t}.json").read_text(encoding="utf-8"))["s"] for t in tools}
    rows = []
    for r in recs:
        c = r.get("target_control")
        if not c or r["labels"].get(c) != "violate" or (base and r["base"] != base):
            continue
        rows.append({"group": r["group"], "case": r["id"],
                     **{t: int(s[t][r["id"]].get(c) == "flag") for t in tools}})
    return rows


def _static_estimate(rows: list[dict[str, Any]], tools: list[str]) -> dict[str, Any]:
    a, b = tools
    n = len(rows)
    disc = [int(x[a] != x[b]) for x in rows]
    p_d = sum(disc) / n if n else None
    by_g: dict[str, list[int]] = defaultdict(list)
    for x, d in zip(rows, disc):
        by_g[x["group"]].append(d)
    rho = icc_anova(by_g)
    m = n / len(by_g) if by_g else None
    rho_tool = {}
    for t in tools:
        g: dict[str, list[int]] = defaultdict(list)
        for x in rows:
            g[x["group"]].append(x[t])
        rho_tool[t] = icc_anova(g)
    n_ind = Z2 * p_d / DELTA ** 2 if p_d else None
    deff = 1 + (m - 1) * rho if (m is not None and rho is not None) else None
    return {"pairs": n, "groups": len(by_g), "mean_pairs_per_group": round(m, 3) if m else None,
            "recall": {t: sum(x[t] for x in rows) / n if n else None for t in tools},
            "p_d": p_d, "rho_discordance": rho, "rho_detection": rho_tool,
            "n_independent_pairs_delta_0.1": round(n_ind, 1) if n_ind else None,
            "deff": deff, "n_pairs_with_deff": round(n_ind * deff, 1) if (n_ind and deff) else None,
            "groups_needed": round(n_ind * deff / m, 1) if (n_ind and deff and m) else None}


def _times(out: Path) -> dict[str, Any]:
    res: dict[str, Any] = {}
    obs_file = out / "runtime" / "observations.jsonl"
    if obs_file.is_file():
        obs = [json.loads(ln) for ln in obs_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        by: dict[str, list[float]] = defaultdict(list)
        for o in obs:
            by[o["kind"]].append(float(o["seconds"]))
        res["job_seconds_by_kind"] = {k: {"n": len(v), "median": statistics.median(v), "mean": round(statistics.fmean(v), 3),
                                          "p95": sorted(v)[int(0.95 * (len(v) - 1))], "max": max(v)}
                                      for k, v in sorted(by.items())}
        allv = [float(o["seconds"]) for o in obs]
        res["job_seconds_all"] = {"n": len(allv), "median": statistics.median(allv) if allv else None,
                                  "mean": round(statistics.fmean(allv), 3) if allv else None}
    man = out / "manifest.json"
    if man.is_file():
        m = json.loads(man.read_text(encoding="utf-8"))
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        res["wall_seconds_run"] = (datetime.strptime(m["finished_utc"], fmt)
                                   - datetime.strptime(m["started_utc"], fmt)).total_seconds()
        rt = m.get("runtime") or {}
        for k in ("jobs", "completed", "skipped_after_time_limit", "time_limit_minutes"):
            if k in rt:
                res[f"runtime_{k}"] = rt[k]
    return res


def estimate(root: Path, out: Path, *, tools: list[str]) -> dict[str, Any]:
    del root
    return {"tools": tools, "delta": DELTA, "z2": round(Z2, 4),
            "all_bases": _static_estimate(_pairs(out, tools, None), tools),
            f"base_{PILOT_BASE}": _static_estimate(_pairs(out, tools, PILOT_BASE), tools),
            "time": _times(out)}

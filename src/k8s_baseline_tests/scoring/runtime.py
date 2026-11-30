"""Runtime enforcement (DESIGN §6.2) and static-runtime gap (DESIGN §6.3) metrics.

Inputs are runtime observations: one record per (case, env, repeat) with
result in {deny, deferred-deny, allow, invalid, error} and a deny reason.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .stats import agreement, ratio

DENIED = ("deny", "deferred-deny")
RESULTS = ("deny", "deferred-deny", "allow", "invalid", "error")


def majority(observations: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """r_e(t) by majority over the repeats that produced a result; ties resolve to the earliest repeat.

    A repeat whose result is "error" (harness or API transport failure) says
    nothing about the platform, so it is left out of the vote and of the
    flakiness flag (IMPL-REVIEW v0.2 M-2). Only when every repeat is an error is
    the case "error". Returns {(case, env): {"result", "reason", "repeats",
    "valid_repeats", "errors", "flaky", "repeat"}}; "repeat" is the earliest
    repeat with the majority result (the observation whose texts are parsed).
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for o in observations:
        if o["result"] not in RESULTS:
            raise ValueError(f"bad runtime result {o['result']}")
        grouped[(o["case"], o["env"])].append(o)
    out = {}
    for key in sorted(grouped):
        obs = sorted(grouped[key], key=lambda o: o.get("repeat", 0))
        valid = [o for o in obs if o["result"] != "error"] or obs
        counts = Counter(o["result"] for o in valid)
        best = max(counts.values())
        first = next(o for o in valid if counts[o["result"]] == best)
        n_valid = sum(o["result"] != "error" for o in obs)
        out[key] = {"result": first["result"], "reason": first.get("reason"), "repeats": len(obs),
                    "valid_repeats": n_valid, "errors": len(obs) - n_valid,
                    "flaky": n_valid > 1 and len(counts) > 1, "repeat": first.get("repeat", 0)}
    return out


def representative(observations: list[dict[str, Any]], r: dict[tuple[str, str], dict[str, Any]] | None = None
                   ) -> dict[tuple[str, str], dict[str, Any]]:
    """The observation behind r_e(t): the earliest repeat whose result equals the majority result."""
    r = majority(observations) if r is None else r
    by = {(o["case"], o["env"], o.get("repeat", 0)): o for o in observations}
    return {k: by[(k[0], k[1], v.get("repeat", 0))] for k, v in r.items() if (k[0], k[1], v.get("repeat", 0)) in by}


def score_runtime(cases: list[dict[str, Any]], envs: dict[str, Any], r: dict[tuple[str, str], dict[str, Any]]
                  ) -> dict[str, Any]:
    """Runtime metrics over the given cases.

    The caller passes only cases that passed the validity gate (DESIGN §5.2) when
    gate results exist. Invalid Rate is defined only for gate-verified cases:
    it is N/A when no case has validity.dry_run_server == "pass".
    """
    by_id = {c["id"]: c for c in cases}
    out: dict[str, Any] = {}
    for env_name, env in envs.items():
        rows = [(by_id[cid], v) for (cid, e), v in r.items() if e == env_name and cid in by_id]
        if not rows:
            continue
        p = env.get("enforce_profile")
        res: dict[str, Any] = {"observed_cases": len(rows),
                               "results": dict(sorted(Counter(v["result"] for _, v in rows).items()))}
        if p:
            viol = [(c, v) for c, v in rows if c["profile_labels"][p] == "violate" and v["result"] not in ("invalid", "error")]
            res["enforcement_rate"] = ratio(sum(v["result"] in DENIED for _, v in viol), len(viol))
        denied = [(c, v) for c, v in rows if v["result"] in DENIED]
        res["deferred_failure_rate"] = ratio(sum(v["result"] == "deferred-deny" for _, v in denied), len(denied))
        res["deferred_failure_by_kind"] = {
            k: ratio(sum(v["result"] == "deferred-deny" for c, v in denied if c["kind"] == k),
                     sum(1 for c, _ in denied if c["kind"] == k))
            for k in sorted({c["kind"] for c, _ in denied})
        }
        gated = [(c, v) for c, v in rows if (c.get("validity") or {}).get("dry_run_server") == "pass"]
        res["invalid_rate"] = ratio(sum(v["result"] == "invalid" for _, v in gated), len(gated))
        # error = no measurement: left out of expectation accuracy and of the adjudication form,
        # reported on its own (measurement_errors) and re-run instead (IMPL-REVIEW v0.2 M-2)
        measured = [(c, v) for c, v in rows if v["result"] != "error"]
        res["expectation_accuracy"] = ratio(
            sum(v["result"] == c["expected_runtime"].get(env_name) for c, v in measured), len(measured))
        res["expectation_mismatches"] = sorted(
            c["id"] for c, v in measured if v["result"] != c["expected_runtime"].get(env_name))[:200]
        jobs = sum(v.get("repeats", 1) for _, v in rows)
        err_jobs = sum(v.get("errors", int(v["result"] == "error")) for _, v in rows)
        res["measurement_errors"] = {"cases": sorted(c["id"] for c, v in rows if v["result"] == "error")[:200],
                                     "case_count": len(rows) - len(measured), "jobs": err_jobs, "of_jobs": jobs,
                                     "job_error_rate": ratio(err_jobs, jobs)}
        res["deny_reasons"] = dict(Counter(v["reason"] or "none" for _, v in denied))
        repeated = [(c, v) for c, v in rows if v.get("valid_repeats", v["repeats"]) > 1]
        res["flakiness"] = ratio(sum(v["flaky"] for _, v in repeated), len(repeated))
        res["repeated_cases"] = len(repeated)
        out[env_name] = res
    return out


def score_gap(cases: list[dict[str, Any]], envs: dict[str, Any], r: dict[tuple[str, str], dict[str, Any]],
              shat: dict[str, dict[str, int]]) -> dict[str, Any]:
    """D, BS, EG, kappa, PABAK, PA, NA for one tool across enforce environments.

    Profile match: the tool judgement is ŝ_k(t, p_e), i.e. only the scored
    controls of the environment's enforce profile (DESIGN §6.3).
    """
    by_id = {c["id"]: c for c in cases}
    out = {}
    for env_name, env in envs.items():
        p = env.get("enforce_profile")
        if not p:
            continue
        a = b = c_ = d = 0
        eg_tool_fp = 0
        bs_cases: list[str] = []
        eg_cases: list[str] = []
        for (cid, e), v in sorted(r.items()):
            if e != env_name or cid not in by_id or v["result"] in ("invalid", "error"):
                continue
            s1 = shat[cid][p]
            r1 = int(v["result"] in DENIED)
            if s1 and r1:
                a += 1
            elif s1 and not r1:
                b += 1
                eg_cases.append(cid)
                if by_id[cid]["profile_labels"][p] == "comply":
                    eg_tool_fp += 1
            elif not s1 and r1:
                c_ += 1
                bs_cases.append(cid)
            else:
                d += 1
        n = a + b + c_ + d
        if n == 0:
            continue
        out[env_name] = {
            "n": n, "table": {"a_both": a, "b_static_only": b, "c_runtime_only": c_, "d_neither": d},
            "disagreement_rate": ratio(b + c_, n),
            "blind_spot_rate": ratio(c_, a + c_),
            "enforcement_gap_rate": ratio(b, a + b),
            "enforcement_gap_subtypes": {"tool_false_positive": eg_tool_fp, "unclassified_v0_5": b - eg_tool_fp},
            **agreement(a, b, c_, d),
            "blind_spot_cases": bs_cases[:200],
            "enforcement_gap_cases": eg_cases[:200],
        }
    return out

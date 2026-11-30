"""Static vs runtime mismatch listing for PSS (DESIGN §6.3, adjudication §5.4).

One row per (tool, enforce env, case) where the profile-matched static
judgement ŝ_k(t, p_e) differs from the runtime result r̂_e(t). Each row says
which controls PSA reported (parsed from the denial, psa_diff.py) and how the
tool scored them, so the cause can be read off without re-running:

  blind-spot (ŝ=0, r̂=1)       per PSA-reported control: tool status
                               flag | pass (missed) | unsupported (no rule) |
                               excluded (declared criteria mismatch) | error
  enforcement-gap (ŝ=1, r̂=0)  tool_false_positive if y(t, p_e) = comply,
                               else implementation_gap_candidate (PSA allowed a
                               labelled violation)

The `cause` column is a mechanical first reading, not an adjudication; the
`verdict` column is left empty for a person (see docs/adjudication.md).
"""

from __future__ import annotations

from typing import Any

from ..runtime import psa_diff
from .runtime import DENIED, representative


def rows(records: list[dict[str, Any]], envs: dict[str, Any], r: dict[tuple[str, str], dict[str, Any]],
         observations: list[dict[str, Any]], tools_s: dict[str, dict[str, dict[str, str]]],
         shats: dict[str, dict[str, dict[str, int]]], excluded: dict[str, dict[str, str]],
         checks: dict[str, Any]) -> list[dict[str, Any]]:
    by_id = {x["id"]: x for x in records}
    # parse the observation that produced the majority result r (IMPL-REVIEW v0.2 m-1)
    first = representative(observations, r)
    out = []
    for tid in sorted(shats):
        for env_name, env in sorted(envs.items()):
            p = env.get("enforce_profile")
            if not p:
                continue
            for (cid, e), v in sorted(r.items()):
                if e != env_name or cid not in by_id or v["result"] in ("invalid", "error"):
                    continue
                s1 = shats[tid][cid][p]
                r1 = int(v["result"] in DENIED)
                if s1 == r1:
                    continue
                rec = by_id[cid]
                row: dict[str, Any] = {"tool": tid, "env": env_name, "case": cid, "kind": rec["kind"],
                                       "operator": rec["operator"], "static": s1, "runtime": v["result"],
                                       "label": rec["profile_labels"][p], "verdict": ""}
                if r1 and not s1:
                    o = first.get((cid, env_name)) or {}
                    got, _unk = psa_diff.parse([o.get("message", ""), *(o.get("warnings") or [])], p, checks)
                    per = {}
                    for ctl in sorted(got or []):
                        base_ctls = [c for c, ov in checks["restricted_overrides"].items() if ov == ctl] if p == "restricted" else []
                        cands = [ctl, *base_ctls]
                        st = [tools_s[tid][cid].get(c) for c in cands if tools_s[tid][cid].get(c)]
                        # a declared criteria mismatch is excluded from ŝ even when the rule fired,
                        # so it is checked before "flag"
                        status = "excluded" if any(c in excluded[tid] for c in cands) else \
                            "flag" if "flag" in st else "error" if "error" in st else \
                            "pass" if "pass" in st else "unsupported"
                        per[ctl] = status
                    row["type"] = "blind-spot"
                    row["psa_controls"] = per
                    kinds = set(per.values())
                    row["cause"] = ("tool_missed" if "pass" in kinds else "criteria_mismatch" if "excluded" in kinds
                                    else "no_rule" if kinds == {"unsupported"} else "eval_error" if "error" in kinds
                                    else "unparsed_psa_message")
                else:
                    row["type"] = "enforcement-gap"
                    row["cause"] = ("tool_false_positive" if rec["profile_labels"][p] == "comply"
                                    else "implementation_gap_candidate")
                out.append(row)
    return out


def summary(rs: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for x in rs:
        k = f"{x['tool']} | {x['env']} | {x['type']}"
        out.setdefault(k, {})
        out[k][x["cause"]] = out[k].get(x["cause"], 0) + 1
    return dict(sorted(out.items()))

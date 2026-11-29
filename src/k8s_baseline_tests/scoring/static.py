"""Static accuracy metrics (DESIGN §6.1) at the (case, control) level."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..specs import Controls
from .stats import f1, ratio, two_stage_bootstrap

Pair = dict[str, Any]


def criteria_mismatch(cases: list[dict[str, Any]], s: dict[str, dict[str, str]],
                      declared: set[str]) -> dict[str, str]:
    """Controls excluded for this tool, with the reason (DESIGN §6 "기준선 잡음").

    A control is excluded when it is declared as a criteria mismatch in the tool
    spec, or when the tool flags it on an unmutated base case whose label is
    comply (baseline noise that a base-fixture fix cannot remove).
    """
    out = {c: "declared in specs/tools" for c in sorted(declared)}
    for rec in cases:
        if rec["operator_kind"] != "base":
            continue
        for ctl, v in s[rec["id"]].items():
            if v == "flag" and rec["labels"][ctl] == "comply" and ctl not in out:
                out[ctl] = f"fires on compliant base case {rec['id']}"
    return out


def build_pairs(cases: list[dict[str, Any]], s: dict[str, dict[str, str]], excluded: dict[str, str]) -> list[Pair]:
    pairs = []
    for rec in cases:
        for ctl, label in rec["labels"].items():
            sv = s[rec["id"]][ctl]
            pairs.append({
                "case": rec["id"], "base": rec["base"], "group": rec["group"], "control": ctl,
                "kind": rec["kind"], "path": rec["path"], "operator_kind": rec["operator_kind"],
                "target": rec["target_control"], "y": label, "s": sv,
                "scored": sv != "unsupported" and ctl not in excluded,
            })
    return pairs


def confusion(pairs: list[Pair]) -> dict[str, int]:
    tp = fp = fn = tn = 0
    for p in pairs:
        if not p["scored"]:
            continue
        flag = p["s"] == "flag"
        if p["y"] == "violate":
            tp += flag
            fn += not flag
        else:
            fp += flag
            tn += not flag
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def _cell(p: Pair) -> str:
    flag = p["s"] == "flag"
    if p["y"] == "violate":
        return "tp" if flag else "fn"
    return "fp" if flag else "tn"


def prf(cm: dict[str, int]) -> dict[str, float | None]:
    p = ratio(cm["tp"], cm["tp"] + cm["fp"])
    r = ratio(cm["tp"], cm["tp"] + cm["fn"])
    return {"precision": p, "recall": r, "f1": f1(p, r)}


def profile_flags(controls: Controls, s: dict[str, dict[str, str]], excluded: dict[str, str]
                  ) -> dict[str, dict[str, int]]:
    """ŝ_k(t, p) = 1 iff a scored control of profile p is flagged (DESIGN §6.1)."""
    out = {}
    for cid, row in s.items():
        out[cid] = {
            p: int(any(row[c] == "flag" and c not in excluded for c in controls.of_profile(p)))
            for p in ("baseline", "restricted")
        }
    return out


def score_tool(controls: Controls, cases: list[dict[str, Any]], s: dict[str, dict[str, str]],
               extra: dict[str, dict[str, int]], scope: set[str], declared_mismatch: set[str],
               *, n_boot: int, seed: int) -> dict[str, Any]:
    excluded = criteria_mismatch(cases, s, declared_mismatch & scope)
    pairs = build_pairs(cases, s, excluded)
    cm = confusion(pairs)
    res: dict[str, Any] = {
        "control_coverage": ratio(len(scope), len(controls.all)),
        "scope": sorted(scope),
        "criteria_mismatch": excluded,
        "confusion": cm,
        **prf(cm),
    }
    # FP sources: (a) negative-control/base cases, (b) non-target controls of mutated cases.
    fp_neg = sum(1 for p in pairs if p["scored"] and p["y"] == "comply" and p["s"] == "flag"
                 and p["operator_kind"] in ("negative", "base"))
    res["fp_sources"] = {"negative_or_base_cases": fp_neg, "other_controls_of_mutants": cm["fp"] - fp_neg}
    all_viol = sum(1 for p in pairs if p["y"] == "violate")
    res["end_to_end_recall"] = ratio(cm["tp"], all_viol)

    # Two-stage cluster bootstrap (base -> mutation group). Pairs are aggregated to
    # per-group confusion counts first; resampling groups keeps their pairs together.
    agg: dict[str, dict[str, Any]] = {}
    for p in pairs:
        if not p["scored"]:
            continue
        g = agg.setdefault(p["group"], {"base": p["base"], "group": p["group"], "tp": 0, "fp": 0, "fn": 0, "tn": 0})
        g[_cell(p)] += 1
    units = [agg[k] for k in sorted(agg)]

    def _stat(name: str):
        def fn(sample: list[dict[str, Any]]) -> float | None:
            tot = {k: sum(u[k] for u in sample) for k in ("tp", "fp", "fn", "tn")}
            return prf(tot)[name]
        return fn

    res["ci95"] = {
        name: two_stage_bootstrap(units, lambda u: u["base"], lambda u: u["group"], _stat(name),
                                  n_boot=n_boot, seed=seed)
        for name in ("precision", "recall", "f1")
    } if units else {}

    # Path robustness over mutation groups whose target control is in scope.
    groups: dict[str, list[Pair]] = defaultdict(list)
    for p in pairs:
        if p["operator_kind"] in ("violation", "casing") and p["control"] == p["target"]:
            groups[p["group"]].append(p)
    eligible = {g: ps for g, ps in groups.items() if ps[0]["target"] in scope and ps[0]["target"] not in excluded}
    robust = sum(1 for ps in eligible.values() if all(p["s"] == "flag" for p in ps))
    res["path_robustness"] = {"value": ratio(robust, len(eligible)), "robust_groups": robust,
                              "eligible_groups": len(eligible), "all_groups": len(groups)}

    casing = [p for p in pairs if p["operator_kind"] == "casing" and p["control"] == p["target"]]
    res["casing_accuracy"] = {
        "value": ratio(sum(p["s"] == "flag" for p in casing if p["scored"]), sum(p["scored"] for p in casing)),
        "cases": len(casing),
    }

    res["by_control"] = {}
    for ctl in controls.all:
        sub = [p for p in pairs if p["control"] == ctl]
        c2 = confusion(sub)
        res["by_control"][ctl] = {**c2, **prf(c2), "in_scope": ctl in scope, "excluded": ctl in excluded,
                                  "violations": sum(p["y"] == "violate" for p in sub)}
    for dim in ("kind", "path", "base"):
        res[f"recall_by_{dim}"] = {}
        for val in sorted({p[dim] for p in pairs}):
            c2 = confusion([p for p in pairs if p[dim] == val])
            res[f"recall_by_{dim}"][val] = {"recall": prf(c2)["recall"], "tp": c2["tp"], "fn": c2["fn"]}
    totals: dict[str, int] = defaultdict(int)
    for row in extra.values():
        for rule, n in row.items():
            totals[rule] += n
    res["out_of_mapping_fires"] = dict(sorted(totals.items()))
    return res

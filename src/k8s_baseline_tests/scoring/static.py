"""Static accuracy metrics (DESIGN §6.1) at the (case, control) level."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..specs import Controls
from .stats import f1, ratio, two_stage_bootstrap

Pair = dict[str, Any]


def criteria_mismatch(declared: dict[str, str]) -> dict[str, str]:
    """Controls excluded for this tool: only mismatches declared, with a reason, in the
    tool spec (DESIGN §6 "기준 불일치"). Nothing is excluded automatically."""
    return dict(sorted(declared.items()))


def baseline_noise(cases: list[dict[str, Any]], s: dict[str, dict[str, str]]) -> dict[str, list[str]]:
    """Controls the tool flags on unmutated, compliant base cases (DESIGN §6 "기준선 잡음").

    Reported as a warning; the resulting false positives stay in the FP counts.
    """
    out: dict[str, list[str]] = {}
    for rec in cases:
        if rec["operator_kind"] != "base":
            continue
        for ctl, v in s[rec["id"]].items():
            if v == "flag" and rec["labels"][ctl] == "comply":
                out.setdefault(ctl, []).append(rec["id"])
    return dict(sorted(out.items()))


def build_pairs(cases: list[dict[str, Any]], s: dict[str, dict[str, str]], excluded: dict[str, str]) -> list[Pair]:
    pairs = []
    for rec in cases:
        eff_only = set(rec.get("effective_only") or ())
        for ctl, label in rec["labels"].items():
            sv = s[rec["id"]][ctl]
            pairs.append({
                "case": rec["id"], "base": rec["base"], "group": rec["group"], "control": ctl,
                "kind": rec["kind"], "path": rec["path"], "operator_kind": rec["operator_kind"],
                "target": rec["target_control"], "y": label, "s": sv,
                "scored": sv not in ("unsupported", "error") and ctl not in excluded,
                "is_target": ctl == rec["target_control"] and rec["operator_kind"] in ("violation", "casing", "negative"),
                "effective_only": ctl in eff_only,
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


def _group_units(pairs: list[Pair]) -> list[dict[str, Any]]:
    agg: dict[str, dict[str, Any]] = {}
    for p in pairs:
        if not p["scored"]:
            continue
        g = agg.setdefault(p["group"], {"base": p["base"], "group": p["group"], "tp": 0, "fp": 0, "fn": 0, "tn": 0})
        g[_cell(p)] += 1
    return [agg[k] for k in sorted(agg)]


def _stat(name: str):
    def fn(sample: list[dict[str, Any]]) -> float | None:
        tot = {k: sum(u[k] for u in sample) for k in ("tp", "fp", "fn", "tn")}
        return prf(tot)[name]
    return fn


def score_tool(controls: Controls, cases: list[dict[str, Any]], s: dict[str, dict[str, str]],
               extra: dict[str, dict[str, int]], scope: set[str], declared_mismatch: dict[str, str] | set[str],
               *, n_boot: int, seed: int) -> dict[str, Any]:
    declared = declared_mismatch if isinstance(declared_mismatch, dict) else {c: "declared in specs/tools"
                                                                              for c in declared_mismatch}
    excluded = criteria_mismatch({c: why for c, why in declared.items() if c in scope})
    pairs = build_pairs(cases, s, excluded)
    cm = confusion(pairs)
    # Noise on scored controls only; declared mismatches are already excluded with a reason.
    noise = {c: ids for c, ids in baseline_noise(cases, s).items() if c in scope and c not in excluded}
    res: dict[str, Any] = {
        "control_coverage": ratio(len(scope), len(controls.all)),
        "effective_coverage": ratio(len(scope - set(excluded)), len(controls.all)),
        "scope": sorted(scope),
        "criteria_mismatch": excluded,
        "baseline_noise": noise,
        "warnings": ([f"baseline noise: flags compliant base cases on {sorted(noise)}; these FPs are counted"]
                     if noise else []),
        "eval_errors": sum(1 for row in s.values() for v in row.values() if v == "error"),
        "confusion": cm,
        **prf(cm),
    }
    # Target-control metrics (M-6): c = c_target of violation/casing/negative operators.
    # Non-target pairs are mostly violations inherited from the base fixture.
    tcm = confusion([p for p in pairs if p["is_target"]])
    ncm = confusion([p for p in pairs if not p["is_target"]])
    res["target"] = {"confusion": tcm, **prf(tcm)}
    res["non_target"] = {"confusion": ncm, **prf(ncm)}
    # Submitted-manifest view (m-5): drop labels that only hold after API defaulting.
    scm = confusion([p for p in pairs if not p["effective_only"]])
    res["submitted_manifest"] = {"confusion": scm, **prf(scm),
                                 "dropped_pairs": sum(1 for p in pairs if p["effective_only"])}
    # FP sources: (a) negative-control/base cases, (b) non-target controls of mutated cases.
    fp_neg = sum(1 for p in pairs if p["scored"] and p["y"] == "comply" and p["s"] == "flag"
                 and p["operator_kind"] in ("negative", "base"))
    res["fp_sources"] = {"negative_or_base_cases": fp_neg, "other_controls_of_mutants": cm["fp"] - fp_neg}
    all_viol = sum(1 for p in pairs if p["y"] == "violate")
    res["end_to_end_recall"] = ratio(cm["tp"], all_viol)

    # Primary CI (M-8, DESIGN §6.6: fewer than 5 base fixtures): bootstrap over mutation
    # groups. The two-stage cluster bootstrap (base -> group) is auxiliary only.
    units = _group_units(pairs)
    tunits = _group_units([p for p in pairs if p["is_target"]])
    if units:
        res["ci95"] = {"method": "group-bootstrap", "units": len(units)}
        for name in ("precision", "recall", "f1"):
            res["ci95"][name] = two_stage_bootstrap(units, lambda u: "all", lambda u: u["group"], _stat(name),
                                                    n_boot=n_boot, seed=seed)
        res["target"]["ci95"] = {
            name: two_stage_bootstrap(tunits, lambda u: "all", lambda u: u["group"], _stat(name),
                                      n_boot=n_boot, seed=seed)
            for name in ("recall", "f1")
        } if tunits else {}
        bases = len({u["base"] for u in units})
        res["ci95_two_stage"] = {
            "note": f"auxiliary: only {bases} base fixtures as clusters (DESIGN §6.6); coverage not guaranteed",
            **{name: two_stage_bootstrap(units, lambda u: u["base"], lambda u: u["group"], _stat(name),
                                         n_boot=n_boot, seed=seed) for name in ("precision", "recall", "f1")},
        }
    else:
        res["ci95"], res["ci95_two_stage"] = {}, {}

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

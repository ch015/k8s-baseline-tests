"""Markdown report rendered only from score.json (deterministic)."""

from __future__ import annotations

from typing import Any


def _f(v: float | None, digits: int = 3) -> str:
    return "N/A" if v is None else f"{v:.{digits}f}"


def _ci(ci: dict[str, Any] | None) -> str:
    if not ci or ci.get("lo") is None:
        return "N/A"
    return f"[{ci['lo']:.3f}, {ci['hi']:.3f}]"


def render(res: dict[str, Any]) -> str:
    L: list[str] = []
    c = res["cases"]
    L.append(f"# k8s-baseline-tests report: {res['experiment']}")
    L.append("")
    L.append(f"PSS policy version: {res['policy_version']}. Cases: {c['cases']} in {c['groups']} mutation groups; "
             f"by kind of operator {c['by_operator_kind']}; negative-control share {_f(c['negative_share'])}.")
    L.append(f"Profile violations: baseline {c['profile_violations']['baseline']}, "
             f"restricted {c['profile_violations']['restricted']}.")
    L.append("")
    L.append("## Static accuracy (case x control, DESIGN §6.1)")
    L.append("")
    L.append("| tool | role | coverage | TP | FP | FN | precision | recall | F1 | F1 95% CI | e2e recall | path robustness | casing acc. |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    skipped = []
    for tid, m in res["static"].items():
        if m.get("status") != "ok":
            skipped.append(f"- `{tid}`: {m['status']} ({m.get('why')})")
            continue
        cm = m["confusion"]
        pr = m["path_robustness"]
        L.append(f"| `{tid}` | {m['role']} | {_f(m['control_coverage'], 2)} | {cm['tp']} | {cm['fp']} | {cm['fn']} | "
                 f"{_f(m['precision'])} | {_f(m['recall'])} | {_f(m['f1'])} | {_ci(m['ci95'].get('f1'))} | "
                 f"{_f(m['end_to_end_recall'])} | {_f(pr['value'])} ({pr['robust_groups']}/{pr['eligible_groups']}) | "
                 f"{_f(m['casing_accuracy']['value'])} |")
    if skipped:
        L.append("")
        L.append("Not run:")
        L.extend(skipped)
    L.append("")
    L.append("`ref-pss` is the in-repo reference evaluator (sanity only, not a comparison target). "
             "Coverage = share of the 19 PSS controls with at least one mapped rule. "
             "CI = two-stage cluster bootstrap (base fixture, then mutation group).")
    for tid, m in res["static"].items():
        if m.get("status") != "ok":
            continue
        if m["criteria_mismatch"]:
            L.append("")
            L.append(f"Excluded control(s) for `{tid}` (criteria mismatch / baseline noise): " +
                     "; ".join(f"`{k}`: {v}" for k, v in m["criteria_mismatch"].items()))
    L.append("")
    L.append("### Recall by control (scored pairs only)")
    L.append("")
    ok = [(t, m) for t, m in res["static"].items() if m.get("status") == "ok"]
    L.append("| control | violations | " + " | ".join(f"`{t}`" for t, _ in ok) + " |")
    L.append("|---|---|" + "---|" * len(ok))
    if ok:
        for ctl in ok[0][1]["by_control"]:
            row = [f"`{ctl}`", str(ok[0][1]["by_control"][ctl]["violations"])]
            for _t, m in ok:
                b = m["by_control"][ctl]
                row.append("unsupported" if not b["in_scope"] else "excluded" if b["excluded"] else
                           f"{_f(b['recall'], 2)} (FP {b['fp']})")
            L.append("| " + " | ".join(row) + " |")
    L.append("")
    L.append("## Runtime enforcement (DESIGN §6.2)")
    L.append("")
    if not res["runtime"]:
        L.append(f"Not measured: {res.get('runtime_status')}. Runtime and gap metrics (§6.2, §6.3) need the "
                 "opt-in kind stage; see README.")
    else:
        L.append("| env | cases | enforcement rate | deferred failure rate | invalid rate | expectation accuracy | flakiness | deny reasons |")
        L.append("|---|---|---|---|---|---|---|---|")
        for env, m in res["runtime"].items():
            L.append(f"| {env} | {m['observed_cases']} | {_f(m.get('enforcement_rate'))} | {_f(m['deferred_failure_rate'])} | "
                     f"{_f(m['invalid_rate'])} | {_f(m['expectation_accuracy'])} | {_f(m['flakiness'])} | {m['deny_reasons']} |")
        L.append("")
        L.append("## Static vs runtime (profile-matched, DESIGN §6.3)")
        L.append("")
        L.append("| tool | env | n | D | blind-spot | enforcement-gap | kappa | PABAK | PA | NA |")
        L.append("|---|---|---|---|---|---|---|---|---|---|")
        for tid, by_env in (res["gap"] or {}).items():
            for env, g in by_env.items():
                L.append(f"| `{tid}` | {env} | {g['n']} | {_f(g['disagreement_rate'])} | {_f(g['blind_spot_rate'])} | "
                         f"{_f(g['enforcement_gap_rate'])} | {_f(g['kappa'])} | {_f(g['pabak'])} | {_f(g['pa'])} | {_f(g['na'])} |")
    L.append("")
    return "\n".join(L)

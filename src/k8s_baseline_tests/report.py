"""Markdown report rendered only from score.json (deterministic)."""

from __future__ import annotations

from typing import Any


WARN_NOTE = "PSA warns on the workload's pod template before API defaulting"


def _f(v: float | None, digits: int = 3) -> str:
    return "N/A" if v is None else f"{v:.{digits}f}"


def _ci(ci: dict[str, Any] | None) -> str:
    if not ci or ci.get("lo") is None:
        return "N/A"
    return f"[{ci['lo']:.3f}, {ci['hi']:.3f}]"


def partial_runtime(res: dict[str, Any]) -> str:
    """One line describing why the runtime results are partial, or "" (IMPL-REVIEW v0.2 M-1, m-7)."""
    parts = []
    comp = res.get("runtime_completion") or {}
    short = {e: v for e, v in sorted(comp.items()) if v["completed"] < v["planned"]}
    if short:
        parts.append("Jobs completed (time limit or stop): " +
                     ", ".join(f"{e} {v['completed']}/{v['planned']}" for e, v in short.items()) + ".")
    cov = {e: v for e, v in sorted((res.get("runtime_coverage") or {}).items()) if not v["complete"]}
    if cov:
        parts.append("Cases with a measured result: " +
                     ", ".join(f"{e} {v['measured']}/{v['of']}" for e, v in cov.items()) + ".")
    return " ".join(parts)


def _coverage_note(res: dict[str, Any]) -> str | None:
    cov = {e: v for e, v in sorted((res.get("runtime_coverage") or {}).items()) if not v["complete"]}
    if not cov:
        return None
    return ("Partial: computed on " + ", ".join(f"{e} {v['measured']}/{v['of']} cases" for e, v in cov.items())
            + " (the rest not run or measurement error); environments may cover different cases.")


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
    partial = partial_runtime(res)
    if partial:
        L.append("> **Partial runtime run.** " + partial)
        L.append("> Runtime and static-vs-runtime numbers below are computed on the measured subset only; "
                 "they are not comparable with a complete run.")
        L.append("")
    ok_tools = [(t, m) for t, m in res["static"].items() if m.get("status") == "ok"]
    warn = [f"- `{t}`: {w}" for t, m in ok_tools for w in m.get("warnings") or []]
    if warn:
        L.append("> **Warnings**")
        L.extend("> " + w for w in warn)
        L.append("")
    L.append("## Static accuracy: target controls (primary, DESIGN §6.1)")
    L.append("")
    L.append("Pairs (case, c) with c = the operator's target control; FP come from negative controls. "
             "This isolates what each mutation tests from violations inherited from the base fixture.")
    L.append("")
    L.append("| tool | role | coverage (effective) | target TP | target FP | target FN | target recall | target F1 | target F1 95% CI |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for tid, m in ok_tools:
        t = m["target"]
        L.append(f"| `{tid}` | {m['role']} | {_f(m['control_coverage'], 2)} ({_f(m['effective_coverage'], 2)}) | "
                 f"{t['confusion']['tp']} | {t['confusion']['fp']} | {t['confusion']['fn']} | {_f(t['recall'])} | "
                 f"{_f(t['f1'])} | {_ci((t.get('ci95') or {}).get('f1'))} |")
    L.append("")
    L.append("## Static accuracy: all (case, control) pairs")
    L.append("")
    L.append("| tool | TP | FP | FN | precision | recall | F1 | F1 95% CI | non-target TP/FN | submitted-manifest recall | e2e recall | path robustness | casing acc. | eval errors |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    skipped = []
    for tid, m in res["static"].items():
        if m.get("status") != "ok":
            skipped.append(f"- `{tid}`: {m['status']} ({m.get('why')})")
            continue
        cm = m["confusion"]
        pr = m["path_robustness"]
        nt = m["non_target"]["confusion"]
        L.append(f"| `{tid}` | {cm['tp']} | {cm['fp']} | {cm['fn']} | "
                 f"{_f(m['precision'])} | {_f(m['recall'])} | {_f(m['f1'])} | {_ci(m['ci95'].get('f1'))} | "
                 f"{nt['tp']}/{nt['fn']} | {_f(m['submitted_manifest']['recall'])} | "
                 f"{_f(m['end_to_end_recall'])} | {_f(pr['value'])} ({pr['robust_groups']}/{pr['eligible_groups']}) | "
                 f"{_f(m['casing_accuracy']['value'])} | {m['eval_errors']} |")
    if skipped:
        L.append("")
        L.append("Not run:")
        L.extend(skipped)
    L.append("")
    L.append("`ref-pss` is the in-repo reference evaluator (sanity only, not a comparison target). "
             "Coverage = share of the 19 PSS controls with at least one mapped rule; effective coverage also "
             "drops declared criteria mismatches. Non-target pairs are mostly violations inherited from the "
             "base fixture. Submitted-manifest recall drops labels that hold only after API defaulting "
             "(hostPort under hostNetwork). CI = bootstrap over mutation groups (primary, DESIGN §6.6: fewer "
             "than 5 base fixtures); a two-stage (base, group) bootstrap is in score.json as auxiliary only.")
    for tid, m in ok_tools:
        if m["criteria_mismatch"]:
            L.append("")
            L.append(f"Excluded control(s) for `{tid}` (declared criteria mismatch): " +
                     "; ".join(f"`{k}`: {v}" for k, v in m["criteria_mismatch"].items()))
    L.append("")
    L.append("### Recall by control (scored pairs only)")
    L.append("")
    ok = ok_tools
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
    g = res.get("gate") or {}
    if g.get("status") == "ran":
        L.append(f"Validity gate (dry-run=server): {g['pass']} pass, {len(g['fail'])} fail, {len(g['error'])} error; "
                 "failed cases are excluded from all runtime metrics.")
    else:
        L.append("Validity gate: not run, so Invalid Rate is N/A and cases are unverified.")
    L.append("")
    comp = res.get("runtime_completion")
    if comp:
        L.append("Runtime job completion per env: " + ", ".join(
            f"{e} {v['completed']}/{v['planned']}" for e, v in sorted(comp.items())))
        L.append("")
    if not res["runtime"]:
        L.append(f"Not measured: {res.get('runtime_status')}. Runtime and gap metrics (§6.2, §6.3) need the "
                 "opt-in kind stage; see README.")
    else:
        note = _coverage_note(res)
        if note:
            L.append(note)
            L.append("")
        L.append("| env | cases | enforcement rate | deferred failure rate | invalid rate | expectation accuracy | flakiness | "
                 "measurement errors (jobs) | deny reasons |")
        L.append("|---|---|---|---|---|---|---|---|---|")
        for env, m in res["runtime"].items():
            me = m.get("measurement_errors") or {}
            L.append(f"| {env} | {m['observed_cases']} | {_f(m.get('enforcement_rate'))} | {_f(m['deferred_failure_rate'])} | "
                     f"{_f(m['invalid_rate'])} | {_f(m['expectation_accuracy'])} | {_f(m['flakiness'])} | "
                     f"{me.get('jobs', 'N/A')}/{me.get('of_jobs', 'N/A')} | {m['deny_reasons']} |")
        L.append("")
        L.append("Flakiness counts only repeats that produced a result; an `error` repeat (API transport or harness "
                 "failure, retried first) is a measurement error, reported in its own column and left out of "
                 "expectation accuracy and the adjudication form.")
        L.append("")
        L.append("## Static vs runtime (profile-matched, DESIGN §6.3)")
        L.append("")
        if note:
            L.append(note)
            L.append("")
        L.append("| tool | env | n | D | blind-spot | enforcement-gap | kappa | PABAK | PA | NA |")
        L.append("|---|---|---|---|---|---|---|---|---|---|")
        for tid, by_env in (res["gap"] or {}).items():
            for env, g in by_env.items():
                L.append(f"| `{tid}` | {env} | {g['n']} | {_f(g['disagreement_rate'])} | {_f(g['blind_spot_rate'])} | "
                         f"{_f(g['enforcement_gap_rate'])} | {_f(g['kappa'])} | {_f(g['pabak'])} | {_f(g['pa'])} | {_f(g['na'])} |")
        ms = res.get("mismatch_summary") or {}
        if ms:
            L.append("")
            L.append("### Static vs runtime mismatches by mechanical cause (mismatches.jsonl, adjudication.csv)")
            L.append("")
            L.append("blind-spot causes: tool_missed (tool scored a PSA-reported control as pass), no_rule (no "
                     "mapped rule), criteria_mismatch (declared exclusion). enforcement-gap causes: "
                     "tool_false_positive (label comply), implementation_gap_candidate (label violate, PSA allowed). "
                     "Causes are a first reading; verdicts are left to a person.")
            L.append("")
            L.append("| tool / env / type | causes |")
            L.append("|---|---|")
            for k, v in ms.items():
                L.append(f"| {k} | {v} |")
        pd = res.get("psa_differential") or {}
        if pd:
            L.append("")
            L.append("## PSA differential: labels vs the checks PSA reports (DESIGN §5.4)")
            L.append("")
            L.append("| level | source env | cases | agree | agreement | disagreements | unknown PSA summaries |")
            L.append("|---|---|---|---|---|---|---|")
            for level, d in sorted(pd.items()):
                L.append(f"| {level} | {d['env']} | {d['cases']} | {d['agree']} | {_f(d['agreement'])} | "
                         f"{len(d['disagreements'])} | {d['unknown_summaries'] or '-'} |")
            for level, d in sorted(pd.items()):
                w = d.get("warning_only")
                if w:
                    kinds = sorted({x["kind"] for x in w["disagreements"]})
                    L.append("")
                    L.append(f"Warning text alone ({level}, {WARN_NOTE}): {w['agree']}/{w['cases']} agree; "
                             f"{len(w['disagreements'])} differ (kinds {kinds}, checks "
                             f"{sorted({c for x in w['disagreements'] for c in x['missing_in_warning']})} missing).")
            dis = [x for d in pd.values() for x in d["disagreements"]]
            if dis:
                L.append("")
                L.append("First disagreements (all in score.json):")
                for x in dis[:10]:
                    L.append(f"- `{x['case']}` ({x['level']}): missing in PSA {x['missing_in_psa']}, "
                             f"extra in PSA {x['extra_in_psa']}")
    L.append("")
    return "\n".join(L)

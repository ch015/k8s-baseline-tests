"""NetworkPolicy metrics (DESIGN §6.2) and static-vs-runtime comparison (§6.3).

Per CNI over the defined cells Ω of M*(case):
  MA = |M_e = M*| / |Ω|,  FO = |M*=deny, M_e=allow| / |M*=deny|,
  FC = |M*=allow, M_e=deny| / |M*=allow|.
A cell's observed value is the majority over repeats; a cell measured "error"
in the majority, or with no majority, is left out and counted.
Flakiness = share of (case, cell) with more than one distinct value over repeats.
"refused" (TCP RST) is kept apart from "deny" (timeout) in the observations.
The runner checks that every port listens inside each pod before measuring, so
an RST between pods comes from the dataplane, not a closed port; it is scored
as closed and counted in refused_cells so a rejecting CNI stays visible.

Static vs runtime, per case: ŝ = 1 if the static check reports a finding;
runtime "secure" = no cell the intent closes is observed open. Mismatches are
listed one per row for adjudication (DESIGN §5.4); nothing is auto-resolved.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ..scoring.stats import ratio


def majority_cells(obs: list[dict[str, Any]]) -> tuple[dict[tuple[str, str], dict[str, str]], dict[str, Any]]:
    by: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    status = Counter()
    for o in obs:
        status[o["status"]] += 1
        if o["status"] != "ok":
            continue
        for cell, r in o["cells"].items():
            by[(o["case"], o["cni"], cell)].append(r)
    out: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)
    flaky = 0
    repeated = 0
    for (case, cni, cell), vals in sorted(by.items()):
        cnt = Counter(vals).most_common()
        if len(vals) > 1:
            repeated += 1
            flaky += int(len(cnt) > 1)
        top = cnt[0]
        tie = len(cnt) > 1 and cnt[1][1] == top[1]
        out[(case, cni)][cell] = "error" if tie else top[0]
    return dict(out), {"runs": dict(status), "flaky_cells": flaky, "repeated_cells": repeated,
                       "flakiness": ratio(flaky, repeated) if repeated else None}


def score_cni(cases: list[dict[str, Any]], cells: dict[tuple[str, str], dict[str, str]], cni: str) -> dict[str, Any]:
    agree = fo_n = fo_d = fc_n = fc_d = n = refused = 0
    excluded_error = excluded_undefined = 0
    per_case = {}
    undefined_obs: dict[str, dict[str, str]] = {}
    for c in cases:
        m = cells.get((c["id"], cni))
        if m is None:
            per_case[c["id"]] = None
            continue
        ca = cn = 0
        for cell, want in sorted(c["expected_matrix"].items()):
            got = m.get(cell, "error")
            if want == "undefined":
                excluded_undefined += 1
                undefined_obs.setdefault(c["id"], {})[cell] = got
                continue
            if got == "error":
                excluded_error += 1
                continue
            if got == "refused":
                refused += 1
                got = "deny"
            n += 1
            cn += 1
            agree += int(got == want)
            ca += int(got == want)
            if want == "deny":
                fo_d += 1
                fo_n += int(got == "allow")
            else:
                fc_d += 1
                fc_n += int(got == "deny")
        per_case[c["id"]] = ratio(ca, cn)
    return {"cells": n, "matrix_accuracy": ratio(agree, n), "false_open_rate": ratio(fo_n, fo_d),
            "false_closed_rate": ratio(fc_n, fc_d), "false_open": fo_n, "false_closed": fc_n,
            "excluded_error_cells": excluded_error, "excluded_undefined_cells": excluded_undefined,
            "refused_cells": refused,
            "undefined_observed": undefined_obs, "per_case_accuracy": per_case}


def runtime_secure(case: dict[str, Any], observed: dict[str, str]) -> int | None:
    """1 if no intent-closed cell is observed open; None if any such cell was not measured."""
    vals = [observed.get(cell, "error") for cell, v in case["intent_matrix"].items() if v == "deny"]
    if any(v == "error" for v in vals):
        return None
    return int(all(v != "allow" for v in vals))


def static_vs_runtime(cases: list[dict[str, Any]], cells: dict[tuple[str, str], dict[str, str]], cni: str,
                      static: dict[str, dict[str, int]]) -> dict[str, Any]:
    """Per static check k: precision of "no finding" as a predictor of runtime-secure (H2), and rows."""
    out: dict[str, Any] = {}
    rows = []
    for tid, flags in sorted(static.items()):
        tp = fp = 0
        for c in cases:
            sec = runtime_secure(c, cells.get((c["id"], cni), {}))
            if sec is None or c["id"] not in flags:
                continue
            s = flags[c["id"]]
            if s == 0:
                tp += int(sec == 1)
                fp += int(sec == 0)
            if (s == 0 and sec == 0) or (s == 1 and sec == 1):
                rows.append({"tool": tid, "cni": cni, "case": c["id"], "static_flag": s, "runtime_secure": sec,
                             "label_violates": c["labels"]["violates"],
                             "type": "static-pass, runtime-open" if s == 0 else "static-finding, runtime-closed",
                             "opened_cells_observed": sorted(k for k, v in c["intent_matrix"].items()
                                                             if v == "deny" and cells[(c["id"], cni)].get(k) == "allow")})
        out[tid] = {"no_finding_cases": tp + fp, "no_finding_and_secure": tp,
                    "precision_no_finding_secure": ratio(tp, tp + fp)}
    return {"by_tool": out, "mismatches": rows}

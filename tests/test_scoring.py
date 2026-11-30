"""Metric definitions (DESIGN §6) on small hand-computed inputs."""

from __future__ import annotations

import math

from k8s_baseline_tests.scoring import runtime as rt
from k8s_baseline_tests.scoring import static as st
from k8s_baseline_tests.scoring import stats
from k8s_baseline_tests.specs import load_controls


def test_ratio_and_f1_na():
    assert stats.ratio(1, 0) is None
    assert stats.f1(None, 1.0) is None
    assert stats.f1(0.0, 0.0) == 0.0
    assert math.isclose(stats.f1(0.5, 1.0), 2 / 3)


def test_agreement_known_values():
    # a=40, b=10, c=5, d=45: p_o=0.85, p_e=(50*45+55*50)/100^2=0.5 -> kappa=0.7
    g = stats.agreement(40, 10, 5, 45)
    assert math.isclose(g["kappa"], 0.7)
    assert math.isclose(g["pabak"], 0.7)
    assert math.isclose(g["pa"], 80 / 95)
    assert math.isclose(g["na"], 90 / 105)


def test_kappa_paradox_is_visible():
    # High raw agreement, skewed prevalence: kappa low, PABAK high (Feinstein & Cicchetti 1990).
    g = stats.agreement(90, 5, 5, 0)
    assert g["p_o"] == 0.9 and g["pabak"] > 0.79 and g["kappa"] < 0


def test_holm():
    adj = stats.holm({"a": 0.01, "b": 0.04, "c": 0.03, "d": None})
    assert math.isclose(adj["a"], 0.03) and math.isclose(adj["c"], 0.06) and math.isclose(adj["b"], 0.06)
    assert adj["d"] is None


def test_bootstrap_is_seeded_and_brackets_point():
    items = [{"b": f"b{i % 3}", "g": f"g{i % 7}", "v": i % 2} for i in range(60)]
    stat = lambda xs: sum(x["v"] for x in xs) / len(xs)  # noqa: E731
    one = stats.two_stage_bootstrap(items, lambda x: x["b"], lambda x: x["g"], stat, n_boot=300, seed=7)
    two = stats.two_stage_bootstrap(items, lambda x: x["b"], lambda x: x["g"], stat, n_boot=300, seed=7)
    assert one == two
    assert one["lo"] <= one["point"] <= one["hi"] and one["clusters"] == 3


def test_permutation_identical_tools_not_significant():
    groups = {f"g{i}": (3, 3, 5) for i in range(20)}
    res = stats.paired_permutation(groups, n_perm=500, seed=1)
    assert res["diff"] == 0 and res["p_value"] == 1.0


def test_permutation_clear_difference_is_significant():
    groups = {f"g{i}": (5, 0, 5) for i in range(20)}
    res = stats.paired_permutation(groups, n_perm=2000, seed=1)
    assert res["diff"] == 1.0 and res["p_value"] < 0.01


def _rec(cid, labels, kind="Pod", opk="violation", target=None, group="g", base="b"):
    return {"id": cid, "labels": labels, "kind": kind, "path": "containers", "operator_kind": opk,
            "target_control": target, "group": group, "base": base,
            "profile_labels": {"baseline": "violate" if labels.get("privileged") == "violate" else "comply",
                               "restricted": "violate" if "violate" in labels.values() else "comply"},
            "expected_runtime": {}}


def test_confusion_with_declared_mismatch_and_reported_noise():
    recs = [
        _rec("base", {"privileged": "comply", "runAsUser": "comply"}, opk="base"),
        _rec("t1", {"privileged": "violate", "runAsUser": "comply"}, target="privileged"),
        _rec("t2", {"privileged": "violate", "runAsUser": "comply"}, target="privileged"),
        _rec("n1", {"privileged": "comply", "runAsUser": "comply"}, opk="negative"),
    ]
    s = {
        "base": {"privileged": "pass", "runAsUser": "flag"},   # baseline noise: reported, still an FP
        "t1": {"privileged": "flag", "runAsUser": "flag"},
        "t2": {"privileged": "pass", "runAsUser": "pass"},
        "n1": {"privileged": "flag", "runAsUser": "pass"},
    }
    assert st.baseline_noise(recs, s) == {"runAsUser": ["base"]}
    cm = st.confusion(st.build_pairs(recs, s, {}))
    assert cm == {"tp": 1, "fp": 3, "fn": 1, "tn": 3}
    excluded = st.criteria_mismatch({"runAsUser": "declared"})
    cm = st.confusion(st.build_pairs(recs, s, excluded))
    assert cm == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    assert st.prf(cm) == {"precision": 0.5, "recall": 0.5, "f1": 0.5}


def test_unsupported_controls_are_not_scored():
    recs = [_rec("t1", {"privileged": "violate"}, target="privileged")]
    cm = st.confusion(st.build_pairs(recs, {"t1": {"privileged": "unsupported"}}, {}))
    assert cm == {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    assert st.prf(cm)["recall"] is None


def test_profile_flags_ignore_excluded(root):
    controls = load_controls(root)
    row = {c: "pass" for c in controls.all}
    row["runAsUser"] = "flag"
    out = st.profile_flags(controls, {"t": row}, {"runAsUser": "x"})
    assert out["t"] == {"baseline": 0, "restricted": 0}
    out = st.profile_flags(controls, {"t": row}, {})
    assert out["t"] == {"baseline": 0, "restricted": 1}


ENVS = {"restricted-enforce": {"enforce_profile": "restricted"}, "none": {"enforce_profile": None}}


def test_majority_and_flakiness():
    obs = [{"case": "a", "env": "none", "repeat": i, "result": r, "reason": None}
           for i, r in enumerate(["allow", "error", "allow"])]
    m = rt.majority(obs)
    # an error repeat is not a result: allow/error/allow is not flaky (v0.2 review M-2)
    assert m[("a", "none")]["result"] == "allow" and not m[("a", "none")]["flaky"]
    assert m[("a", "none")]["errors"] == 1
    obs[1]["result"] = "deny"
    assert rt.majority(obs)[("a", "none")]["flaky"]


def test_runtime_and_gap_metrics():
    recs = []
    for i, (prof, kind) in enumerate([("violate", "Pod"), ("violate", "Deployment"), ("comply", "Pod"),
                                      ("violate", "Job")]):
        recs.append({"id": f"c{i}", "kind": kind, "profile_labels": {"baseline": "comply", "restricted": prof},
                     "expected_runtime": {"restricted-enforce": ("deny" if kind == "Pod" else "deferred-deny")
                                          if prof == "violate" else "allow"}})
    obs = [
        {"case": "c0", "env": "restricted-enforce", "result": "deny", "reason": "psa"},
        {"case": "c1", "env": "restricted-enforce", "result": "deferred-deny", "reason": "psa"},
        {"case": "c2", "env": "restricted-enforce", "result": "allow", "reason": None},
        {"case": "c3", "env": "restricted-enforce", "result": "allow", "reason": None},  # gap
    ]
    r = rt.majority(obs)
    m = rt.score_runtime(recs, ENVS, r)["restricted-enforce"]
    assert math.isclose(m["enforcement_rate"], 2 / 3)
    assert m["deferred_failure_rate"] == 0.5
    assert m["expectation_accuracy"] == 0.75 and m["expectation_mismatches"] == ["c3"]
    assert m["deny_reasons"] == {"psa": 2}
    shat = {"c0": {"restricted": 1}, "c1": {"restricted": 0}, "c2": {"restricted": 1}, "c3": {"restricted": 1}}
    g = rt.score_gap(recs, ENVS, r, shat)["restricted-enforce"]
    assert g["table"] == {"a_both": 1, "b_static_only": 2, "c_runtime_only": 1, "d_neither": 0}
    assert g["blind_spot_cases"] == ["c1"]
    assert g["blind_spot_rate"] == 0.5 and math.isclose(g["enforcement_gap_rate"], 2 / 3)
    assert g["enforcement_gap_subtypes"] == {"tool_false_positive": 1, "unclassified_v0_5": 1}
    assert "none" not in rt.score_gap(recs, ENVS, r, shat)


def test_invalid_and_error_leave_denominators():
    recs = [{"id": "c0", "kind": "Pod", "profile_labels": {"restricted": "violate", "baseline": "comply"},
             "expected_runtime": {"restricted-enforce": "deny"}, "validity": {"dry_run_server": "pass"}}]
    r = rt.majority([{"case": "c0", "env": "restricted-enforce", "result": "invalid", "reason": "invalid"}])
    m = rt.score_runtime(recs, ENVS, r)["restricted-enforce"]
    assert m["enforcement_rate"] is None and m["invalid_rate"] == 1.0
    assert rt.score_gap(recs, ENVS, r, {"c0": {"restricted": 1}}) == {}

"""Regression tests for the v0.1 implementation review (IDs M-n / m-n).

Each test was written before its fix and failed on commit 7aca86e.
Runtime tests use a fake kubectl (no cluster, no Docker).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from k8s_baseline_tests import cases as cases_mod
from k8s_baseline_tests import pipeline
from k8s_baseline_tests.runtime import observe, runner
from k8s_baseline_tests.scoring import runtime as rt
from k8s_baseline_tests.scoring import static as st
from k8s_baseline_tests.specs import load_controls
from k8s_baseline_tests.static import tools

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ENVS4 = ["none", "baseline-enforce", "restricted-enforce", "restricted-warn-audit"]


@pytest.fixture(scope="module")
def rules(root):
    return observe.load_reason_rules(root)


# ------------------------------------------------------------------ M-2

@pytest.mark.parametrize("msg", [
    "The connection to the server 127.0.0.1:6443 was refused - did you specify the right host or port?",
    'Error from server (Forbidden): unable to create new content in namespace kbt-x because it is being terminated',
    "error: timed out waiting for the condition",
    'Error from server (NotFound): cronjobs.batch "w" not found',
])
def test_M2_non_admission_failures_are_errors_not_denies(rules, msg):
    result, _reason = observe.decide_apply_failure(msg, rules)
    assert result == "error"


def test_M2_admission_failures_still_deny(rules):
    psa = 'pods "w" is forbidden: violates PodSecurity "restricted:latest": runAsNonRoot != true'
    assert observe.decide_apply_failure(psa, rules) == ("deny", "psa")
    hook = 'admission webhook "x.example.org" denied the request: no'
    assert observe.decide_apply_failure(hook, rules) == ("deny", "other-admission")


def test_M2_failedcreate_without_admission_reason_is_error(rules):
    ev = {"items": [{"type": "Warning", "reason": "FailedCreate",
                     "message": 'Error creating: pods "w-" is forbidden: exceeded quota: q'}]}
    assert observe.decide_workload({"items": []}, ev, rules)[0] == "error"


# ------------------------------------------------------------------ M-3

def test_M3_runtime_namespaces_unique_per_env_and_repeat():
    names = {runner.runtime_namespace("kbt-0123456789ab", e, r) for e in ENVS4 for r in range(3)}
    assert len(names) == len(ENVS4) * 3
    assert all(len(n) <= 63 and n.replace("-", "").isalnum() and n == n.lower() for n in names)


class FakeKube:
    """Scripted stand-in for runner.Kube: maps argv substrings to CompletedProcess or exceptions."""

    def __init__(self, script=None, ns_present_polls=0):
        self.calls: list[list[str]] = []
        self.script = script or {}
        self.ns_present_polls = ns_present_polls

    def kubectl(self, *args, stdin=None, timeout=120):
        argv = list(args)
        self.calls.append(argv)
        joined = " ".join(argv)
        if argv[:2] == ["get", "namespace"]:
            if self.ns_present_polls > 0:
                self.ns_present_polls -= 1
                return subprocess.CompletedProcess(argv, 0, "found", "")
            return subprocess.CompletedProcess(argv, 1, "", "NotFound")
        for key, val in self.script.items():
            if key in joined or (stdin and key in stdin):
                if isinstance(val, BaseException):
                    raise val
                return val
        return subprocess.CompletedProcess(argv, 0, "", "")

    def get_json(self, *args):
        p = self.kubectl("get", *args, "-o", "json")
        return json.loads(p.stdout or '{"items": []}')


def _case(sample_cases, kind="Pod"):
    return next(c for c in sample_cases if c.record["kind"] == kind)


def test_M3_run_case_waits_for_terminating_namespace(root, sample_cases, rules, monkeypatch):
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)
    kube = FakeKube(ns_present_polls=2)
    obs = runner.run_case(kube, _case(sample_cases), "none", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert obs["result"] == "allow"
    assert sum(1 for c in kube.calls if c[:2] == ["get", "namespace"]) == 3


# ------------------------------------------------------------------ M-4

def test_M4_exception_in_case_is_recorded_as_error(sample_cases, rules, monkeypatch):
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)  # a timeout is retried (v0.2 review M-1)
    kube = FakeKube(script={"kind: Pod": subprocess.TimeoutExpired(["kubectl"], 120)})
    obs = runner.run_case(kube, _case(sample_cases), "none", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert obs["result"] == "error" and "TimeoutExpired" in obs["message"]


def test_M4_results_streamed_and_resumable(root, sample_cases, tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "ensure_safe", lambda kube: None)
    pods = [c for c in sample_cases if c.record["kind"] == "Pod"][:3]
    out = tmp_path / "obs.jsonl"
    bad = pods[1].record["namespace"]
    kube = FakeKube(script={bad: RuntimeError("boom")})
    res, meta = runner.run_runtime(root, pods, ["none"], kube=kube, out_file=out, workers=1)
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(lines) == 3 and sum(o["result"] == "error" for o in lines) == 1
    kube2 = FakeKube()
    res2, meta2 = runner.run_runtime(root, pods, ["none"], kube=kube2, out_file=out, workers=1, resume=True)
    assert meta2["resumed_skipped"] == 3 and not kube2.calls
    assert len(out.read_text().splitlines()) == 3


# ------------------------------------------------------------------ M-5

def _obs_from_expected(cases, envs=("restricted-enforce",)):
    return [{"case": c.id, "env": e, "repeat": 0, "result": c.record["expected_runtime"][e],
             "reason": None if c.record["expected_runtime"][e] == "allow" else "psa"}
            for c in cases for e in envs]


def test_M5_gate_failures_leave_runtime_denominators(root, tmp_path, sample_cases):
    exp = pipeline.load_experiment(root / "experiments" / "sample.yaml")
    cases_mod.write_cases(tmp_path, sample_cases)
    failed = sample_cases[0].id
    gate = [{"case": c.id, "dry_run_server": "fail" if c.id == failed else "pass", "message": ""}
            for c in sample_cases]
    obs = _obs_from_expected(sample_cases)
    obs[0]["result"] = "invalid"
    res = pipeline.score(root, exp, tmp_path, {"ref-pss": {"status": "skipped"}}, obs, gate=gate)
    m = res["runtime"]["restricted-enforce"]
    assert m["observed_cases"] == len(sample_cases) - 1
    assert m["invalid_rate"] == 0.0
    assert res["gate"]["fail"] == [failed]


def test_M5_invalid_rate_na_without_gate(root, tmp_path, sample_cases):
    exp = pipeline.load_experiment(root / "experiments" / "sample.yaml")
    cases_mod.write_cases(tmp_path, sample_cases)
    res = pipeline.score(root, exp, tmp_path, {}, _obs_from_expected(sample_cases), gate=None)
    assert res["runtime"]["restricted-enforce"]["invalid_rate"] is None
    assert res["gate"]["status"] == "not run"


def test_M5_runtime_runs_gate_first_and_skips_failures(root, tmp_path, monkeypatch):
    seen = {}

    def fake_gate(root_, cs, **kw):
        return [{"case": c.id, "dry_run_server": "fail" if i == 0 else "pass", "message": ""}
                for i, c in enumerate(cs)]

    def fake_runtime(root_, cs, envs, **kw):
        seen["ids"] = [c.id for c in cs]
        obs = _obs_from_expected(cs, tuple(envs))
        return obs, {"jobs": len(obs), "completed": len(obs), "skipped_after_time_limit": 0, "per_env": {}}

    monkeypatch.setattr(runner, "run_gate", fake_gate)
    monkeypatch.setattr(runner, "run_runtime", fake_runtime)
    pipeline.run_experiment(root, root / "experiments" / "ci-mini.yaml", tmp_path, runtime=True)
    recs = [json.loads(x) for x in (tmp_path / "cases.jsonl").read_text().splitlines()]
    assert recs[0]["validity"]["dry_run_server"] == "fail"
    assert all(r["validity"]["dry_run_server"] == "pass" for r in recs[1:])
    assert recs[0]["id"] not in seen["ids"] and len(seen["ids"]) == len(recs) - 1
    assert (tmp_path / "gate.jsonl").is_file()


# ------------------------------------------------------------------ M-6, M-7, M-8, m-5

def _rec(cid, labels, opk="violation", target=None, group="g", base="b", effective_only=()):
    return {"id": cid, "labels": labels, "kind": "Pod", "path": "containers", "operator_kind": opk,
            "target_control": target, "group": group, "base": base, "effective_only": list(effective_only)}


def test_M6_target_and_inherited_metrics_are_separate(root):
    controls = load_controls(root)
    labels_t = {c: "comply" for c in controls.all}
    labels_t.update(privileged="violate", runAsNonRoot="violate")
    recs = [_rec("t1", labels_t, target="privileged"),
            _rec("n1", {c: "comply" for c in controls.all} | {"runAsNonRoot": "violate"},
                 opk="negative", target="hostPorts", group="g2")]
    s = {"t1": {c: "pass" for c in controls.all} | {"runAsNonRoot": "flag"},
         "n1": {c: "pass" for c in controls.all} | {"runAsNonRoot": "flag", "hostPorts": "flag"}}
    m = st.score_tool(controls, recs, s, {"t1": {}, "n1": {}}, set(controls.all), set(), n_boot=50, seed=1)
    assert m["target"]["confusion"] == {"tp": 0, "fn": 1, "fp": 1, "tn": 0}
    assert m["target"]["recall"] == 0.0
    assert m["non_target"]["confusion"]["tp"] == 2


def test_M7_noise_on_base_is_not_silently_excluded(root):
    controls = load_controls(root)
    comply = {c: "comply" for c in controls.all}
    recs = [_rec("b", comply, opk="base", group="gb"),
            _rec("n", comply, opk="negative", target="hostPorts", group="gn"),
            _rec("v", comply | {"hostPorts": "violate"}, target="hostPorts", group="gv")]
    s = {r["id"]: {c: "pass" for c in controls.all} | {"hostPorts": "flag"} for r in recs}
    m = st.score_tool(controls, recs, s, {r["id"]: {} for r in recs}, {"hostPorts"}, set(), n_boot=50, seed=1)
    assert m["criteria_mismatch"] == {}
    assert m["confusion"]["fp"] == 2 and m["precision"] == pytest.approx(1 / 3)
    assert "hostPorts" in m["baseline_noise"]


def test_M7_effective_coverage_drops_declared_mismatch(root):
    controls = load_controls(root)
    comply = {c: "comply" for c in controls.all}
    recs = [_rec("b", comply, opk="base")]
    s = {"b": {c: "unsupported" for c in controls.all} | {"privileged": "pass", "runAsUser": "pass"}}
    m = st.score_tool(controls, recs, s, {"b": {}}, {"privileged", "runAsUser"}, {"runAsUser"}, n_boot=10, seed=1)
    assert m["control_coverage"] == pytest.approx(2 / 19)
    assert m["effective_coverage"] == pytest.approx(1 / 19)


def test_M8_primary_ci_is_group_bootstrap(root):
    controls = load_controls(root)
    recs, s = [], {}
    for i in range(12):
        lab = {c: "comply" for c in controls.all} | {"privileged": "violate"}
        recs.append(_rec(f"t{i}", lab, target="privileged", group=f"g{i}", base=f"b{i % 4}"))
        s[f"t{i}"] = {c: "pass" for c in controls.all} | {"privileged": "flag" if i % 3 else "pass"}
    m = st.score_tool(controls, recs, s, {r["id"]: {} for r in recs}, set(controls.all), set(), n_boot=200, seed=1)
    assert m["ci95"]["method"] == "group-bootstrap" and m["ci95"]["units"] == 12
    assert m["ci95_two_stage"]["f1"]["clusters"] == 4


def test_m5_effective_only_pairs_reported_separately(root, sample_cases):
    controls = load_controls(root)
    hn = [c for c in sample_cases if c.record["operator"] == "pss.hostNamespaces.hostNetwork"]
    assert hn and all(c.record["effective_only"] == ["hostPorts"] for c in hn)
    spec = tools.load_tool(root, "kyverno-pss-vpol")
    raw = (FIXTURES / "tool-outputs" / "kyverno-pss-vpol.json").read_text()
    s, extra = tools.normalize(spec, tools.parse_kyverno(raw), sample_cases, controls.all)
    m = st.score_tool(controls, [c.record for c in sample_cases], s, extra, spec.scope(controls.all), set(),
                      n_boot=20, seed=1)
    assert m["recall"] < 1.0
    assert m["submitted_manifest"]["recall"] == 1.0


# ------------------------------------------------------------------ m-1, m-2

def test_m1_flakiness_na_without_repeats():
    recs = [{"id": "c0", "kind": "Pod", "profile_labels": {"restricted": "comply", "baseline": "comply"},
             "expected_runtime": {"none": "allow"}}]
    r = rt.majority([{"case": "c0", "env": "none", "repeat": 0, "result": "allow", "reason": None}])
    assert rt.score_runtime(recs, {"none": {"enforce_profile": None}}, r)["none"]["flakiness"] is None


def test_m1_m2_job_plan_samples_repeats_and_interleaves_envs(sample_cases):
    jobs = runner.plan_jobs(sample_cases, ENVS4, repeats=1, extra_repeats=2, extra_sample=0.1, seed=7)
    assert jobs == runner.plan_jobs(sample_cases, ENVS4, repeats=1, extra_repeats=2, extra_sample=0.1, seed=7)
    base = [j for j in jobs if j[2] == 0]
    extra = [j for j in jobs if j[2] > 0]
    assert len(base) == len(sample_cases) * 4
    n_sampled = len({j[0].id for j in extra})
    assert n_sampled == max(1, round(0.1 * len(sample_cases))) and len(extra) == n_sampled * 4 * 2
    first = [j[1] for j in jobs[:20]]
    assert len(set(first)) > 1  # not all jobs of one env first


def test_m2_completion_per_env_in_report(root, tmp_path, monkeypatch):
    def fake_gate(root_, cs, **kw):
        return [{"case": c.id, "dry_run_server": "pass", "message": ""} for c in cs]

    def fake_runtime(root_, cs, envs, **kw):
        obs = _obs_from_expected(cs[:5], tuple(envs))
        return obs, {"jobs": len(cs), "completed": 5, "skipped_after_time_limit": len(cs) - 5,
                     "per_env": {e: {"planned": len(cs), "completed": 5} for e in envs}}

    monkeypatch.setattr(runner, "run_gate", fake_gate)
    monkeypatch.setattr(runner, "run_runtime", fake_runtime)
    res = pipeline.run_experiment(root, root / "experiments" / "ci-mini.yaml", tmp_path, runtime=True)
    assert res["runtime_completion"]["restricted-enforce"]["completed"] == 5
    assert "completion" in (tmp_path / "report.md").read_text()


# ------------------------------------------------------------------ m-3

def test_m3_kyverno_error_is_not_a_flag(root, sample_cases):
    controls = load_controls(root)
    c = sample_cases[0]
    out = json.dumps({"results": [{"policy": "disallow-privileged-containers", "result": "error",
                                   "resources": [{"namespace": c.record["namespace"], "kind": c.record["kind"]}]}]})
    spec = tools.load_tool(root, "kyverno-pss-vpol")
    s, _ = tools.normalize(spec, tools.parse_kyverno(out), [c], controls.all)
    assert s[c.id]["privileged"] == "error"
    pairs = st.build_pairs([c.record], s, {})
    assert not next(p for p in pairs if p["control"] == "privileged")["scored"]


# ------------------------------------------------------------------ m-7

def test_m7_stale_outputs_are_removed(root, tmp_path):
    stale = tmp_path / "static" / "old-tool.json"
    stale.parent.mkdir(parents=True)
    stale.write_text("{}")
    (tmp_path / "gate.jsonl").write_text("{}\n")
    (tmp_path / "unrelated.txt").write_text("keep")
    pipeline.run_experiment(root, root / "experiments" / "sample.yaml", tmp_path)
    assert not stale.exists() and not (tmp_path / "gate.jsonl").exists()
    assert (tmp_path / "unrelated.txt").exists()


# ------------------------------------------------------------------ m-9

def test_m9_sandbox_failure_is_not_failedcreate(rules):
    ev = {"items": [{"type": "Warning", "reason": "FailedCreatePodSandBox", "message": "rpc error"}]}
    assert observe.decide_workload({"items": []}, ev, rules) is None


def test_M5_standalone_runtime_requires_gate(root, tmp_path, sample_cases, capsys):
    from k8s_baseline_tests.cli import main

    cases_mod.write_cases(tmp_path, sample_cases)  # all cases still "unverified"
    rc = main(["--root", str(root), "runtime", str(root / "experiments" / "sample.yaml"), "--out", str(tmp_path)])
    assert rc == 1 and "kbt gate" in capsys.readouterr().err

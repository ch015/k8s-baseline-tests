"""Regression tests for the v0.2 implementation review (IDs M-1 .. m-10). Offline.

Each test names the review item it covers. They were written before the fixes
and failed on commit bc4e7db.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from k8s_baseline_tests import pilot, pipeline, report
from k8s_baseline_tests.netpol import cases as npc
from k8s_baseline_tests.netpol import evaluator as ev
from k8s_baseline_tests.netpol import runner as nprun
from k8s_baseline_tests.netpol import score as nps
from k8s_baseline_tests.runtime import observe, psa_diff, runner, safety
from k8s_baseline_tests.scoring import mismatch
from k8s_baseline_tests.scoring import runtime as rt

FIX = Path(__file__).resolve().parent / "fixtures" / "kind-v1.37.0"
OPENAPI_ERR = ('error: error validating "STDIN": error validating data: failed to download openapi: '
               'Get "https://127.0.0.1:41234/openapi/v2?timeout=32s": net/http: TLS handshake timeout; '
               'if you choose to ignore these errors, turn validation off with --validate=false')
SA_ERR = ('Error from server (Forbidden): error when creating "STDIN": pods "a" is forbidden: error looking up '
          'service account kbt-np-0-x/default: serviceaccount "default" not found')
PSA_DENY = ('Error from server (Forbidden): error when creating "STDIN": pods "w" is forbidden: violates '
            'PodSecurity "baseline:latest": privileged (container "c" must not set securityContext.privileged=true)')


@pytest.fixture(scope="module")
def rules(root):
    return observe.load_reason_rules(root)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)


class ScriptedKube:
    """kubectl fake: `script` maps a predicate on (argv, stdin) to a list of results consumed in order."""

    def __init__(self, script):
        self.script = script
        self.calls: list[tuple[tuple[str, ...], str | None]] = []

    def kubectl(self, *args, stdin=None, timeout=120):
        self.calls.append((args, stdin))
        if args[:2] == ("get", "namespace"):
            return subprocess.CompletedProcess(args, 1, "", "")
        for pred, results in self.script:
            if pred(args, stdin) and results:
                rc, err = results.pop(0) if len(results) > 1 else results[0]
                if rc == "timeout":
                    raise subprocess.TimeoutExpired(list(args), timeout)
                return subprocess.CompletedProcess(args, rc, "", err)
        return subprocess.CompletedProcess(args, 0, "", "")

    def get_json(self, *args):
        return {"items": []}


def _is_pod(args, stdin):
    return args[0] == "apply" and stdin is not None and "kind: Pod" in stdin


def _pod_case(sample_cases):
    return next(c for c in sample_cases if c.record["kind"] == "Pod")


# ------------------------------------------------------------ M-1 transport errors


def test_m1_runtime_apply_skips_client_openapi_validation(root, sample_cases, rules):
    kube = ScriptedKube([])
    runner.run_case(kube, _pod_case(sample_cases), "baseline-enforce", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    pod_applies = [a for a, s in kube.calls if _is_pod(a, s)]
    assert pod_applies and all("--validate=false" in a for a in pod_applies)


def test_m1_transient_openapi_error_is_retried_then_decided(root, sample_cases, rules):
    kube = ScriptedKube([(_is_pod, [(1, OPENAPI_ERR), (1, PSA_DENY)])])
    o = runner.run_case(kube, _pod_case(sample_cases), "baseline-enforce", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert o["result"] == "deny" and o["reason"] == "psa"
    assert o["retries"] == 1


def test_m1_subprocess_timeout_is_retried(root, sample_cases, rules):
    kube = ScriptedKube([(_is_pod, [("timeout", ""), (0, "")])])
    o = runner.run_case(kube, _pod_case(sample_cases), "baseline-enforce", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert o["result"] == "allow" and o["retries"] == 1


def test_m1_transient_error_that_persists_is_error_with_retry_count(root, sample_cases, rules):
    kube = ScriptedKube([(_is_pod, [(1, OPENAPI_ERR)])])
    o = runner.run_case(kube, _pod_case(sample_cases), "baseline-enforce", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert o["result"] == "error" and o["retries"] == runner.RETRY_ATTEMPTS - 1


def test_m1_admission_denial_is_not_retried(root, sample_cases, rules):
    kube = ScriptedKube([(_is_pod, [(1, PSA_DENY)])])
    o = runner.run_case(kube, _pod_case(sample_cases), "baseline-enforce", {"namespace_labels": {}}, {"Pod": 60}, rules, 0)
    assert o["result"] == "deny" and o["retries"] == 0
    assert sum(1 for a, s in kube.calls if _is_pod(a, s)) == 1


def test_m1_report_warns_at_top_when_runtime_is_incomplete(root, tmp_path):
    res = _score_with(root, tmp_path, [_o("c1", "baseline-enforce", 0, "allow")],
                      completion={"baseline-enforce": {"planned": 4, "completed": 1}})
    text = report.render(res)
    first = text.split("## Static accuracy")[0]
    assert "Partial runtime run" in first and "baseline-enforce 1/4" in first


# ------------------------------------------------------------ M-2 error is not a result for flakiness


def _o(case, env, rep, result, reason=None, message="", warnings=None):
    return {"case": case, "env": env, "repeat": rep, "result": result, "reason": reason,
            "message": message, "warnings": warnings or []}


def test_m2_error_repeats_do_not_make_a_case_flaky():
    obs = [_o("c", "e", 0, "error"), _o("c", "e", 1, "deny", "psa"), _o("c", "e", 2, "deny", "psa")]
    r = rt.majority(obs)[("c", "e")]
    assert r["result"] == "deny" and r["flaky"] is False and r["errors"] == 1 and r["valid_repeats"] == 2


def test_m2_error_majority_still_resolves_to_valid_result():
    obs = [_o("c", "e", 0, "error"), _o("c", "e", 1, "error"), _o("c", "e", 2, "allow")]
    assert rt.majority(obs)[("c", "e")]["result"] == "allow"
    assert rt.majority([_o("c", "e", 0, "error")])[("c", "e")]["result"] == "error"


def test_m2_flakiness_counts_only_real_result_changes():
    cases = [{"id": i, "kind": "Pod", "profile_labels": {"baseline": "violate"}, "expected_runtime": {"e": "deny"},
              "validity": {}} for i in ("a", "b")]
    obs = [_o("a", "e", 0, "error"), _o("a", "e", 1, "deny", "psa"), _o("a", "e", 2, "deny", "psa"),
           _o("b", "e", 0, "allow"), _o("b", "e", 1, "deny", "psa"), _o("b", "e", 2, "deny", "psa")]
    m = rt.score_runtime(cases, {"e": {"enforce_profile": "baseline"}}, rt.majority(obs))["e"]
    assert m["flakiness"] == 0.5 and m["repeated_cases"] == 2
    assert m["measurement_errors"]["jobs"] == 1 and m["measurement_errors"]["job_error_rate"] == pytest.approx(1 / 6)


def test_m2_expectation_accuracy_and_form_leave_out_error_cases(root):
    cases = [{"id": i, "kind": "Pod", "profile_labels": {"baseline": "violate"}, "expected_runtime": {"e": "deny"},
              "validity": {}} for i in ("ok", "err")]
    r = rt.majority([_o("ok", "e", 0, "deny", "psa"), _o("err", "e", 0, "error")])
    m = rt.score_runtime(cases, {"e": {"enforce_profile": "baseline"}}, r)["e"]
    assert m["expectation_accuracy"] == 1.0 and m["expectation_mismatches"] == []
    assert m["measurement_errors"]["cases"] == ["err"]
    form = pipeline.adjudication_form({"runtime": {"e": m}}, [])
    assert "err" not in form


# ------------------------------------------------------------ m-1 representative observation


def test_m1minor_mismatch_parses_observation_that_matches_majority(root):
    checks = psa_diff.load_checks(root)
    envs = {"baseline-enforce": {"enforce_profile": "baseline"}}
    recs = [{"id": "c", "kind": "DaemonSet", "operator": "o", "profile_labels": {"baseline": "violate"}}]
    msg = 'Create Pod failed: pods "w-x" is forbidden: violates PodSecurity "baseline:latest": privileged (c)'
    obs = [_o("c", "baseline-enforce", 0, "error", message=OPENAPI_ERR),
           _o("c", "baseline-enforce", 1, "deferred-deny", "psa", msg),
           _o("c", "baseline-enforce", 2, "deferred-deny", "psa", msg)]
    r = rt.majority(obs)
    rows = mismatch.rows(recs, envs, r, obs, {"t": {"c": {"privileged": "pass"}}}, {"t": {"c": {"baseline": 0}}},
                         {"t": {}}, checks)
    assert rows[0]["cause"] == "tool_missed" and rows[0]["psa_controls"] == {"privileged": "pass"}


def test_m1minor_psa_compare_uses_observation_that_matches_majority(root):
    checks = psa_diff.load_checks(root)
    profiles = yaml.safe_load((root / "specs" / "controls.yaml").read_text())["profiles"]
    rec = {"id": "c", "labels": {"privileged": "violate"}}
    msg = 'pods "w" is forbidden: violates PodSecurity "baseline:latest": privileged (c)'
    obs = [_o("c", "baseline-enforce", 0, "error", message=OPENAPI_ERR),
           _o("c", "baseline-enforce", 1, "deny", "psa", msg), _o("c", "baseline-enforce", 2, "deny", "psa", msg)]
    res = psa_diff.compare([rec], obs, profiles, checks)
    assert res["baseline"]["cases"] == 1 and res["baseline"]["agree"] == 1


# ------------------------------------------------------------ m-2 safety timeout


def test_m2minor_safety_timeout_becomes_a_problem_not_a_traceback(monkeypatch):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 60)

    monkeypatch.setattr(safety.subprocess, "run", slow)
    problems = safety.check_local_kind("kbt-v01", run=safety.default_run)
    assert problems and "timed out" in problems[0]


# ------------------------------------------------------------ m-3 scope-matched p_d


def _pilot_out(tmp_path):
    out = tmp_path / "run"
    (out / "static").mkdir(parents=True)
    recs, s_a, s_b = [], {}, {}
    # control x: both tools have a rule; control y: tool b has none (unsupported)
    for i, (ctl, a, b) in enumerate([("x", "flag", "flag"), ("x", "flag", "pass"), ("x", "flag", "flag"),
                                     ("y", "flag", "unsupported"), ("y", "flag", "unsupported"),
                                     ("y", "flag", "unsupported")]):
        cid = f"c{i}"
        recs.append({"id": cid, "group": f"g{i % 2}", "base": "bse", "target_control": ctl, "labels": {ctl: "violate"}})
        s_a[cid] = {ctl: a}
        s_b[cid] = {ctl: b}
    (out / "cases.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs))
    (out / "static" / "ta.json").write_text(json.dumps({"s": s_a}))
    (out / "static" / "tb.json").write_text(json.dumps({"s": s_b}))
    return out


def test_m3_pilot_reports_scope_matched_p_d(root, tmp_path):
    est = pilot.estimate(root, _pilot_out(tmp_path), tools=["ta", "tb"])
    assert est["all_bases"]["p_d"] == pytest.approx(4 / 6)          # scope difference counted as discordance
    assert est["scope_matched"]["p_d"] == pytest.approx(1 / 3)      # only control x, where both have a rule
    assert est["scope_matched"]["pairs"] == 3
    assert "planning_p_d" in est and est["planning_p_d"]["value"] == pytest.approx(0.15)


# ------------------------------------------------------------ m-4 ipBlock on pod IPs is undefined


def _topo():
    return ev.Topology(namespaces={"x": {}, "y": {}},
                       pods={"a": ev.Pod("a", "x", {"app": "a"}, {"http": 80}),
                             "c": ev.Pod("c", "y", {"app": "c"}, {"http": 80})},
                       ports=(80,), protocol="TCP")


def test_m4_ip_block_all_is_undefined_for_pod_peers():
    pol = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "p", "namespace": "x"},
           "spec": {"podSelector": {"matchLabels": {"app": "a"}}, "ingress": [{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}
    assert ev.matrix([pol], _topo())["c>a:80"] == "undefined"


def test_m4_ip_block_case_is_implementation_defined_not_a_violation(root):
    c = next(x for x in npc.generate(root) if x["operator"] == "np.ipBlockAll")
    assert c["kind"] == "implementation-defined"
    assert c["labels"]["violates"] is False and c["labels"]["undefined_cells"] == ["d>a:80"]


def test_m4_undefined_cells_are_reported_as_observations(root):
    c = next(x for x in npc.generate(root) if x["operator"] == "np.ipBlockAll")
    cells = {(c["id"], "k"): {**{k: v for k, v in c["expected_matrix"].items() if v != "undefined"}, "d>a:80": "allow"}}
    m = nps.score_cni([c], cells, "k")
    assert m["matrix_accuracy"] == 1.0 and m["undefined_observed"] == {c["id"]: {"d>a:80": "allow"}}


# ------------------------------------------------------------ m-5 REFUSED kept apart, ports checked


class _K:
    def __init__(self, rc, out):
        self.rc, self.out = rc, out

    def kubectl(self, *a, **k):
        return subprocess.CompletedProcess(a, self.rc, "", self.out)


def test_m5_refused_is_its_own_value():
    assert nprun.probe(_K(1, "REFUSED"), "n", "a", "1.2.3.4", 80)[0] == "refused"
    assert nprun.probe(_K(1, "TIMEOUT"), "n", "a", "1.2.3.4", 80)[0] == "deny"


def test_m5_refused_cells_are_counted_and_scored_as_closed(root):
    c = next(x for x in npc.generate(root) if x["operator"] == "base")
    obs_cells = {k: ("refused" if v == "deny" else v) for k, v in c["expected_matrix"].items()}
    cells, meta = nps.majority_cells([{"case": c["id"], "cni": "k", "repeat": 0, "status": "ok", "cells": obs_cells}])
    m = nps.score_cni([c], cells, "k")
    assert m["refused_cells"] == sum(v == "deny" for v in c["expected_matrix"].values())
    assert m["false_open"] == 0 and m["matrix_accuracy"] == 1.0


class NetFake:
    """kubectl fake for run_np_case; local (127.0.0.1) connects fail for `closed_local` ports."""

    def __init__(self, mstar, ips, *, closed_local=(), sa_missing_polls=0):
        self.mstar, self.ips, self.closed_local = mstar, ips, set(closed_local)
        self.sa_missing = sa_missing_polls
        self.calls: list[list[str]] = []
        self.sa_ready = False

    def kubectl(self, *args, stdin=None, timeout=120):
        argv = list(args)
        self.calls.append(argv)
        if argv[:2] == ["get", "namespace"]:
            return subprocess.CompletedProcess(argv, 1, "", "NotFound")
        if argv[:2] == ["get", "serviceaccount"]:
            if self.sa_missing > 0:
                self.sa_missing -= 1
                return subprocess.CompletedProcess(argv, 1, "", 'Error from server (NotFound): serviceaccounts "default" not found')
            self.sa_ready = True
            return subprocess.CompletedProcess(argv, 0, "serviceaccount/default", "")
        if argv[0] == "apply":
            if stdin and "kind: Pod" in stdin:
                self.calls[-1] = ["apply-pods"]
                if not self.sa_ready:  # the ServiceAccount admission plugin refuses the Pod
                    return subprocess.CompletedProcess(argv, 1, "", SA_ERR)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "get" and argv[1] == "pods":
            ns = argv[3]
            items = [{"metadata": {"name": n}, "status": {"podIP": ip}} for n, (pns, ip) in self.ips.items() if pns == ns]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"items": items}), "")
        if argv[0] == "exec":
            src = argv[3]
            ip, port = argv[7].split(":")
            if ip == "127.0.0.1":
                return subprocess.CompletedProcess(argv, 1 if int(port) in self.closed_local else 0, "",
                                                   "REFUSED" if int(port) in self.closed_local else "")
            dst = next(n for n, (_ns, i) in self.ips.items() if i == ip)
            v = self.mstar.get(f"{src}>{dst}:{port}", "deny")
            return subprocess.CompletedProcess(argv, 0 if v == "allow" else 1, "", "" if v == "allow" else "TIMEOUT")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def get_json(self, *args):
        return json.loads(self.kubectl("get", *args, "-o", "json").stdout or '{"items": []}')


def _np_setup(root, op="base"):
    tspec, _b, _o = npc.load_specs(root)
    case = next(c for c in npc.generate(root) if c["operator"] == op)
    prefix = f"{case['namespace_prefix']}-0"
    ips = {n: (npc.ns_name(prefix, p["ns"]), f"10.0.0.{i + 1}") for i, (n, p) in enumerate(sorted(tspec["pods"].items()))}
    return tspec, case, ips


def test_m5_np_runner_checks_every_port_is_listening_before_measuring(root, monkeypatch):
    monkeypatch.setattr(nprun.time, "sleep", lambda s: None)
    tspec, case, ips = _np_setup(root)
    o = nprun.run_np_case(NetFake(case["expected_matrix"], ips, closed_local={81}), case, tspec, "fake", 0)
    assert o["status"] == "error" and "not listening" in o["message"]
    ok = nprun.run_np_case(NetFake(case["expected_matrix"], ips), case, tspec, "fake", 0)
    assert ok["status"] == "ok" and ok["ports_checked"] is True


# ------------------------------------------------------------ m-6 Calico pod subnet


def test_m6_calico_pod_subnet_avoids_192_168(root):
    import ipaddress
    cfg = yaml.safe_load((root / "kind" / "cluster-calico.yaml").read_text())
    net = ipaddress.ip_network(cfg["networking"]["podSubnet"])
    assert not net.overlaps(ipaddress.ip_network("192.168.0.0/16"))
    spec = yaml.safe_load((root / "specs" / "envs" / "cni.yaml").read_text())["cnis"]["calico"]
    assert spec["pod_subnet"] == str(net)


# ------------------------------------------------------------ m-7 partial-run marking


def _score_with(root, tmp_path, obs, completion=None):
    exp = pipeline.load_experiment(root / "experiments" / "sample.yaml")
    out = tmp_path / "o"
    out.mkdir()
    cs, _ = pipeline.generate_into(root, exp, out)
    st = pipeline.run_static(root, exp, cs, out)
    first = cs[0].id
    obs = [{**o, "case": first} for o in obs]
    res = pipeline.score(root, exp, out, st, obs)
    res["runtime_completion"] = completion
    return res


def test_m7_score_records_runtime_case_coverage_per_env(root, tmp_path):
    res = _score_with(root, tmp_path, [_o("x", "baseline-enforce", 0, "allow")])
    cov = res["runtime_coverage"]["baseline-enforce"]
    assert cov["observed"] == 1 and cov["of"] > 1 and cov["complete"] is False


def test_m7_report_marks_runtime_and_gap_tables_as_partial(root, tmp_path):
    text = report.render(_score_with(root, tmp_path, [_o("x", "baseline-enforce", 0, "allow")]))
    rt_part = text.split("## Runtime enforcement")[1]
    assert rt_part.count("Partial: computed on") >= 2  # above the runtime table and above the gap table


# ------------------------------------------------------------ m-8 real agnhost connect output


def test_m8_probe_classification_on_real_agnhost_output():
    data = json.loads((FIX / "agnhost-connect.json").read_text())
    want = {"open": "allow", "policy-blocked": "deny", "port-closed": "refused"}
    assert set(data) == set(want)
    for name, rec in data.items():
        assert nprun.probe(_K(rec["rc"], rec["stdout"] + rec["stderr"]), "n", "a", "1.2.3.4", 80)[0] == want[name], name


# ------------------------------------------------------------ m-10 default ServiceAccount race


def test_m10_np_runner_waits_for_default_serviceaccount_before_pods(root, monkeypatch):
    monkeypatch.setattr(nprun.time, "sleep", lambda s: None)
    tspec, case, ips = _np_setup(root)
    kube = NetFake(case["expected_matrix"], ips, sa_missing_polls=2)
    o = nprun.run_np_case(kube, case, tspec, "fake", 0)
    assert o["status"] == "ok"
    first_pod = kube.calls.index(["apply-pods"])
    last_sa = max(i for i, c in enumerate(kube.calls) if c[:2] == ["get", "serviceaccount"])
    assert last_sa < first_pod


def test_m10_np_runner_retries_pod_apply_on_serviceaccount_forbidden(root, monkeypatch):
    monkeypatch.setattr(nprun.time, "sleep", lambda s: None)
    tspec, case, ips = _np_setup(root)
    kube = NetFake(case["expected_matrix"], ips)
    pods_tries = {"n": 0}
    orig = kube.kubectl

    def kubectl(*args, stdin=None, timeout=120):
        if args[0] == "apply" and stdin and "kind: Pod" in stdin:
            pods_tries["n"] += 1
            if pods_tries["n"] == 1:
                return subprocess.CompletedProcess(args, 1, "", SA_ERR)
        return orig(*args, stdin=stdin, timeout=timeout)

    kube.kubectl = kubectl
    o = nprun.run_np_case(kube, case, tspec, "fake", 0)
    assert o["status"] == "ok" and pods_tries["n"] == 2


def test_m10_serviceaccount_failedcreate_event_does_not_decide_a_workload(rules):
    events = {"items": [{"type": "Warning", "reason": "FailedCreate",
                         "message": 'Error creating: pods "w-1" is forbidden: error looking up service account '
                                    'ns/default: serviceaccount "default" not found'}]}
    assert observe.decide_workload({"items": []}, events, rules) is None


def test_m6_calico_manifest_pool_cidr_is_set_from_spec():
    upstream = ('            # - name: CALICO_IPV4POOL_CIDR\n            #   value: "192.168.0.0/16"\n'
                '            - name: CALICO_DISABLE_FILE_LOGGING\n')
    out = runner.set_pool_cidr(upstream, "10.244.0.0/16")
    assert '            - name: CALICO_IPV4POOL_CIDR\n              value: "10.244.0.0/16"\n' in out
    with pytest.raises(runner.KbtError, match="found 0"):
        runner.set_pool_cidr("no pool here", "10.244.0.0/16")

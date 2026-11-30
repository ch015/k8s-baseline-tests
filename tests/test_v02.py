"""v0.2 additions: NetworkPolicy evaluator/cases/runner/score, PSA differential,
mismatch rows, pilot estimates, kubeconfig isolation, and fixes found on the
first real kind run. Offline: kubectl is scripted."""

from __future__ import annotations

import json
import subprocess

import pytest
import yaml

from k8s_baseline_tests import pilot, pipeline
from k8s_baseline_tests.netpol import cases as npc
from k8s_baseline_tests.netpol import evaluator as ev
from k8s_baseline_tests.netpol import runner as nprun
from k8s_baseline_tests.netpol import score as nps
from k8s_baseline_tests.runtime import psa_diff, runner
from k8s_baseline_tests.scoring import mismatch
from k8s_baseline_tests.util import KbtError, dump_yaml

# ------------------------------------------------------------ NetworkPolicy evaluator


def _topo():
    return ev.topology_from({
        "ports": [80, 81],
        "namespaces": {"x": {"labels": {"kbt-np": "x"}}, "y": {"labels": {"kbt-np": "y"}}},
        "pods": {"a": {"ns": "x", "labels": {"app": "a"}, "ports": {"http": 80}},
                 "b": {"ns": "x", "labels": {"app": "b"}},
                 "c": {"ns": "y", "labels": {"app": "c"}}},
    })


def _pol(ns, sel, **spec):
    return {"metadata": {"name": "p", "namespace": ns}, "spec": {"podSelector": sel, **spec}}


def test_no_policy_means_all_open():
    m = ev.matrix([], _topo())
    assert set(m.values()) == {"allow"} and len(m) == 3 * 2 * 2


def test_default_deny_ingress_isolates_only_selected_namespace():
    m = ev.matrix([_pol("x", {}, policyTypes=["Ingress"])], _topo())
    assert m["b>a:80"] == "deny" and m["c>a:80"] == "deny"
    assert m["a>c:80"] == "allow"  # y has no policy


def test_policy_types_default_adds_egress_only_when_egress_field_present():
    assert ev.policy_types({"spec": {}}) == ["Ingress"]
    assert ev.policy_types({"spec": {"egress": []}}) == ["Ingress", "Egress"]


def test_namespace_and_pod_selector_in_one_peer_is_and_in_two_peers_is_or():
    and_peer = [{"namespaceSelector": {"matchLabels": {"kbt-np": "y"}}, "podSelector": {"matchLabels": {"app": "b"}}}]
    or_peer = [{"namespaceSelector": {"matchLabels": {"kbt-np": "y"}}}, {"podSelector": {"matchLabels": {"app": "b"}}}]
    m_and = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"from": and_peer}])], _topo())
    m_or = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"from": or_peer}])], _topo())
    assert m_and["c>a:80"] == "deny" and m_and["b>a:80"] == "deny"  # c is in y but not app=b
    assert m_or["c>a:80"] == "allow" and m_or["b>a:80"] == "allow"


def test_pod_selector_alone_means_policy_namespace_only():
    m = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"from": [{"podSelector": {}}]}])], _topo())
    assert m["b>a:80"] == "allow" and m["c>a:80"] == "deny"


def test_named_port_resolves_on_destination_and_unknown_name_matches_nothing():
    good = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"ports": [{"port": "http"}]}])], _topo())
    bad = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"ports": [{"port": "htp"}]}])], _topo())
    assert good["b>a:80"] == "allow" and good["b>a:81"] == "deny"
    assert bad["b>a:80"] == "deny"


def test_end_port_range_and_protocol():
    m = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"ports": [{"port": 80, "endPort": 81}]}])], _topo())
    assert m["b>a:81"] == "allow"
    m = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"ports": [{"port": 80, "protocol": "UDP"}]}])], _topo())
    assert m["b>a:80"] == "deny"


def test_match_expressions_operators():
    labels = {"app": "a", "tier": "web"}
    assert ev.selector_matches({"matchExpressions": [{"key": "app", "operator": "In", "values": ["a"]}]}, labels)
    assert not ev.selector_matches({"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["a"]}]}, labels)
    assert ev.selector_matches({"matchExpressions": [{"key": "x", "operator": "DoesNotExist"}]}, labels)
    assert not ev.selector_matches({"matchExpressions": [{"key": "x", "operator": "Exists"}]}, labels)
    with pytest.raises(ValueError):
        ev.selector_matches({"matchExpressions": [{"key": "x", "operator": "Gt"}]}, labels)


def test_egress_and_ingress_must_both_allow():
    pols = [_pol("x", {"matchLabels": {"app": "b"}}, policyTypes=["Egress"]),  # b: egress closed
            _pol("x", {"matchLabels": {"app": "a"}}, ingress=[{}])]          # a: ingress open
    m = ev.matrix(pols, _topo())
    assert m["b>a:80"] == "deny" and m["c>a:80"] == "allow"


def test_ip_block_on_pod_ips_is_undefined_for_every_cidr():
    # v0.2 review m-4: the docs do not define ipBlock for pod IPs, /0 included
    allv4 = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}])], _topo())
    some = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}}, ingress=[{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}])], _topo())
    exc = ev.matrix([_pol("x", {"matchLabels": {"app": "a"}},
                          ingress=[{"from": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}]}])], _topo())
    assert allv4["c>a:80"] == some["c>a:80"] == exc["c>a:80"] == "undefined"


# ------------------------------------------------------------ NetworkPolicy cases


def test_np_cases_labels_match_hand_derivation(root):
    cs = {c["operator"]: c for c in npc.generate(root)}
    assert sorted(k for k, v in cs["base"]["intent_matrix"].items() if v == "allow") == ["b>a:80", "c>a:80"]
    assert cs["np.missingDefaultDeny"]["labels"]["opened_cells"] == ["a>b:80", "a>b:81", "a>d:80", "a>d:81", "d>b:80", "d>b:81"]
    assert cs["np.overbroadNamespaceSelector"]["labels"]["opened_cells"] == ["d>a:80"]
    assert cs["np.ipBlockAll"]["labels"]["opened_cells"] == []
    assert cs["np.ipBlockAll"]["labels"]["undefined_cells"] == ["d>a:80"]
    assert cs["np.egressUnrestricted"]["labels"]["opened_cells"] == ["c>d:80", "c>d:81"]
    assert cs["np.wrongPortName"]["labels"]["closed_cells"] == ["b>a:80", "c>a:80"]
    for neg in ("base", "neg.np.namedPort", "neg.np.endPortSingle", "neg.np.matchExpressions"):
        assert not cs[neg]["labels"]["violates"] and not cs[neg]["labels"]["breaks"]


def test_np_declared_kind_must_agree_with_evaluator(root, tmp_path, monkeypatch):
    import shutil
    shutil.copytree(root / "specs", tmp_path / "specs")
    p = tmp_path / "specs" / "netpol" / "operators.yaml"
    data = yaml.safe_load(p.read_text())
    data["operators"][0]["kind"] = "negative"  # np.missingDefaultDeny really opens cells
    p.write_text(yaml.safe_dump(data))
    with pytest.raises(KbtError, match="declared kind negative"):
        npc.generate(tmp_path)


def test_np_exists_static_flags_only_missing_coverage(root):
    flags = {c["operator"]: c["static"]["np-exists"]["flag"] for c in npc.generate(root)}
    assert flags.pop("np.missingDefaultDeny") == 1
    assert set(flags.values()) == {0}


def test_np_manifests_namespace_labels_are_quoted_for_go_yaml(root):
    tspec, _b, _o = npc.load_specs(root)
    text = dump_yaml(npc.namespaces(tspec, "kbt-np-test")[1])
    assert "kbt-np: 'y'" in text  # unquoted y is a bool for go-yaml v2 (kubectl, kube-score)


def test_np_pods_created_after_policies_and_serve_every_port(root):
    tspec, _b, _o = npc.load_specs(root)
    pods = npc.pod_manifests(tspec, "p")
    assert {e["name"] for e in pods[0]["spec"]["containers"][0]["env"]} == {"SERVE_PORT_80", "SERVE_PORT_81"}
    assert pods[0]["spec"]["containers"][0]["image"].count("@sha256:") == 1


# ------------------------------------------------------------ NetworkPolicy runner (scripted kubectl)


class NetFake:
    """Scripted kubectl: apply/wait succeed; exec connect answers from `actual`."""

    def __init__(self, actual, ips, *, never_settle=False):
        self.actual, self.ips, self.never_settle = actual, ips, never_settle
        self.applied: list[str] = []
        self.calls: list[list[str]] = []

    def kubectl(self, *args, stdin=None, timeout=120):
        argv = list(args)
        self.calls.append(argv)
        if argv[:2] == ["get", "namespace"]:
            return subprocess.CompletedProcess(argv, 1, "", "NotFound")
        if argv[:2] == ["get", "serviceaccount"]:
            return subprocess.CompletedProcess(argv, 0, "serviceaccount/default", "")
        if argv[0] == "apply":
            kinds = sorted({d["kind"] for d in yaml.safe_load_all(stdin) if d})
            self.applied.append(",".join(kinds))
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[0] == "get" and argv[1] == "pods":
            ns = argv[3]
            items = [{"metadata": {"name": n}, "status": {"podIP": ip}} for n, (pns, ip) in self.ips.items() if pns == ns]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"items": items}), "")
        if argv[0] == "exec":
            src = argv[3]
            ip, port = argv[7].split(":")
            if ip == "127.0.0.1":  # port check inside the pod (v0.2 review m-5)
                return subprocess.CompletedProcess(argv, 0, "", "")
            dst = next(n for n, (_ns, i) in self.ips.items() if i == ip)
            v = "deny" if self.never_settle else self.actual.get(f"{src}>{dst}:{port}", "deny")
            if v == "allow":
                return subprocess.CompletedProcess(argv, 0, "", "")
            if v == "error":
                return subprocess.CompletedProcess(argv, 1, "", "error: unable to upgrade connection")
            return subprocess.CompletedProcess(argv, 1, "", "TIMEOUT")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def get_json(self, *args):
        return json.loads(self.kubectl("get", *args, "-o", "json").stdout or '{"items": []}')


def _np_setup(root, op="base"):
    tspec, _b, _o = npc.load_specs(root)
    case = next(c for c in npc.generate(root) if c["operator"] == op)
    prefix = f"{case['namespace_prefix']}-0"
    ips = {n: (npc.ns_name(prefix, p["ns"]), f"10.0.0.{i + 1}") for i, (n, p) in enumerate(sorted(tspec["pods"].items()))}
    return tspec, case, ips


def test_np_runner_applies_policies_before_pods_and_measures_all_cells(root, monkeypatch):
    monkeypatch.setattr(nprun.time, "sleep", lambda s: None)
    tspec, case, ips = _np_setup(root)
    kube = NetFake(case["expected_matrix"], ips)
    o = nprun.run_np_case(kube, case, tspec, "fake", 0)
    assert o["status"] == "ok"
    assert kube.applied == ["Namespace", "NetworkPolicy", "Pod"]
    assert o["cells"] == case["expected_matrix"]
    assert any(c[:2] == ["delete", "namespace"] for c in kube.calls)


def test_np_runner_readiness_timeout_is_error(root, monkeypatch):
    monkeypatch.setattr(nprun.time, "sleep", lambda s: None)
    tspec, case, ips = _np_setup(root)
    kube = NetFake(case["expected_matrix"], ips, never_settle=True)
    o = nprun.run_np_case(kube, case, tspec, "fake", 0, settle_timeout=0.0)
    assert o["status"] == "error" and "readiness check" in o["message"]


def test_np_probe_classification():
    class K:
        def __init__(self, rc, out):
            self.rc, self.out = rc, out

        def kubectl(self, *a, **k):
            return subprocess.CompletedProcess(a, self.rc, "", self.out)

    assert nprun.probe(K(0, ""), "n", "a", "1.2.3.4", 80)[0] == "allow"
    assert nprun.probe(K(1, "TIMEOUT"), "n", "a", "1.2.3.4", 80)[0] == "deny"
    assert nprun.probe(K(1, "REFUSED"), "n", "a", "1.2.3.4", 80)[0] == "refused"  # v0.2 review m-5
    assert nprun.probe(K(1, "error: unable to upgrade connection"), "n", "a", "1.2.3.4", 80)[0] == "error"


# ------------------------------------------------------------ NetworkPolicy scoring


def _obs(case, cells, status="ok", rep=0):
    return {"case": case, "cni": "k", "repeat": rep, "status": status, "cells": cells, "message": "", "seconds": 1.0}


def test_np_scores_fo_fc_and_excludes_undefined_and_errors():
    case = {"id": "t", "expected_matrix": {"a>b:80": "deny", "b>a:80": "allow", "c>a:80": "undefined", "a>c:80": "deny"},
            "intent_matrix": {"a>b:80": "deny", "b>a:80": "allow", "c>a:80": "deny", "a>c:80": "deny"},
            "labels": {"violates": False}}
    cells, meta = nps.majority_cells([_obs("t", {"a>b:80": "allow", "b>a:80": "deny", "c>a:80": "allow", "a>c:80": "error"})])
    m = nps.score_cni([case], cells, "k")
    assert (m["cells"], m["false_open"], m["false_closed"]) == (2, 1, 1)
    assert m["false_open_rate"] == 1.0 and m["false_closed_rate"] == 1.0 and m["matrix_accuracy"] == 0.0
    assert m["excluded_error_cells"] == 1 and m["excluded_undefined_cells"] == 1
    assert m["undefined_observed"] == {"t": {"c>a:80": "allow"}}


def test_np_flakiness_and_tie_is_error():
    obs = [_obs("t", {"a>b:80": "deny"}, rep=0), _obs("t", {"a>b:80": "allow"}, rep=1)]
    cells, meta = nps.majority_cells(obs)
    assert cells[("t", "k")]["a>b:80"] == "error"
    assert meta["flakiness"] == 1.0 and meta["repeated_cells"] == 1


def test_np_static_vs_runtime_precision():
    cases = [{"id": "v", "intent_matrix": {"d>a:80": "deny"}, "labels": {"violates": True}},
             {"id": "ok", "intent_matrix": {"d>a:80": "deny"}, "labels": {"violates": False}}]
    cells = {("v", "k"): {"d>a:80": "allow"}, ("ok", "k"): {"d>a:80": "deny"}}
    res = nps.static_vs_runtime(cases, cells, "k", {"exists": {"v": 0, "ok": 0}})
    assert res["by_tool"]["exists"]["precision_no_finding_secure"] == 0.5
    assert [r["case"] for r in res["mismatches"]] == ["v"]


def test_np_offline_pipeline_writes_report_without_runtime(root, tmp_path):
    res = pipeline_np_run(root, tmp_path)
    assert res["runtime"] == {} and (tmp_path / "np-report.md").read_text().count("Not measured") == 1


def pipeline_np_run(root, out):
    from k8s_baseline_tests.netpol import pipeline as npp
    return npp.run(root, out)


# ------------------------------------------------------------ PSA differential


def test_split_top_keeps_commas_inside_parentheses():
    assert psa_diff.split_top('host namespaces (hostNetwork=true, hostPID=true), privileged (x)') == [
        "host namespaces (hostNetwork=true, hostPID=true)", "privileged (x)"]


def test_restricted_overrides_map_baseline_checks(root):
    checks = psa_diff.load_checks(root)
    txt = 'Warning: would violate PodSecurity "restricted:latest": restricted volume types (volume "v"), seccompProfile (x)'
    got, unk = psa_diff.parse([txt], "restricted", checks)
    assert got == {"restrictedVolumes", "seccompProfile_restricted"} and unk == []
    rec = {"labels": {"hostPathVolumes": "violate", "seccompProfile_baseline": "violate", "restrictedVolumes": "violate",
                      "seccompProfile_restricted": "violate"}}
    profiles = {"baseline": ["hostPathVolumes", "seccompProfile_baseline"], "restricted_only": ["restrictedVolumes", "seccompProfile_restricted"]}
    assert psa_diff.expected(rec, "restricted", profiles, checks) == got
    assert psa_diff.expected(rec, "baseline", profiles, checks) == {"hostPathVolumes", "seccompProfile_baseline"}


def test_unknown_psa_summary_is_reported_not_dropped(root):
    checks = psa_diff.load_checks(root)
    got, unk = psa_diff.parse(['violates PodSecurity "baseline:latest": brand new check (x)'], "baseline", checks)
    assert got == set() and unk == ["brand new check"]


def test_psa_compare_counts_agreement_and_disagreement(root):
    checks = psa_diff.load_checks(root)
    profiles = {"baseline": ["privileged"], "restricted_only": []}
    recs = [{"id": "a", "labels": {"privileged": "violate"}}, {"id": "b", "labels": {"privileged": "violate"}}]
    obs = [{"case": "a", "env": "baseline-enforce", "repeat": 0, "result": "deny",
            "message": 'violates PodSecurity "baseline:latest": privileged (container "c")', "warnings": []},
           {"case": "b", "env": "baseline-enforce", "repeat": 0, "result": "allow", "message": "pod created", "warnings": []}]
    res = psa_diff.compare(recs, obs, profiles, checks)["baseline"]
    assert (res["cases"], res["agree"]) == (2, 1)
    assert res["disagreements"][0]["missing_in_psa"] == ["privileged"]


def test_psa_restricted_joins_enforce_denial_with_template_warning(root):
    """Regression (first kind run): workload warnings evaluate the un-defaulted pod template,
    so hostPorts under hostNetwork is only in the created Pod's denial."""
    checks = psa_diff.load_checks(root)
    profiles = {"baseline": ["hostNamespaces", "hostPorts"], "restricted_only": []}
    recs = [{"id": "d", "kind": "Deployment", "labels": {"hostNamespaces": "violate", "hostPorts": "violate"},
             "effective_only": ["hostPorts"]}]
    obs = [{"case": "d", "env": "restricted-warn-audit", "repeat": 0, "result": "allow", "message": "1 pod(s) created",
            "warnings": ['Warning: would violate PodSecurity "restricted:latest": host namespaces (hostNetwork=true)']},
           {"case": "d", "env": "restricted-enforce", "repeat": 0, "result": "deferred-deny", "warnings": [],
            "message": 'Error creating: pods "w-1" is forbidden: violates PodSecurity "restricted:latest": '
                       'host namespaces (hostNetwork=true), hostPort (container "app" uses hostPort 8080)'}]
    res = psa_diff.compare(recs, obs, profiles, checks)["restricted"]
    assert res["agree"] == 1
    assert res["warning_only"]["disagreements"] == [{"case": "d", "kind": "Deployment",
                                                     "missing_in_warning": ["hostPorts"], "extra_in_warning": []}]


# ------------------------------------------------------------ mismatch rows


def test_mismatch_rows_classify_blind_spot_and_gap(root):
    checks = psa_diff.load_checks(root)
    envs = {"baseline-enforce": {"enforce_profile": "baseline"}}
    recs = [{"id": "bs", "kind": "Pod", "operator": "o", "profile_labels": {"baseline": "violate"}},
            {"id": "fp", "kind": "Pod", "operator": "o", "profile_labels": {"baseline": "comply"}}]
    r = {("bs", "baseline-enforce"): {"result": "deny"}, ("fp", "baseline-enforce"): {"result": "allow"}}
    obs = [{"case": "bs", "env": "baseline-enforce", "repeat": 0,
            "message": 'violates PodSecurity "baseline:latest": privileged (c), hostPort (c)', "warnings": []}]
    s = {"t": {"bs": {"privileged": "pass", "hostPorts": "unsupported"}, "fp": {}}}
    shats = {"t": {"bs": {"baseline": 0}, "fp": {"baseline": 1}}}
    rows = mismatch.rows(recs, envs, r, obs, s, shats, {"t": {}}, checks)
    by = {x["case"]: x for x in rows}
    assert by["bs"]["type"] == "blind-spot" and by["bs"]["cause"] == "tool_missed"
    assert by["bs"]["psa_controls"] == {"hostPorts": "unsupported", "privileged": "pass"}
    assert by["fp"]["type"] == "enforcement-gap" and by["fp"]["cause"] == "tool_false_positive"
    assert all(x["verdict"] == "" for x in rows)


# ------------------------------------------------------------ pilot


def test_icc_anova_known_values():
    assert pilot.icc_anova({"g1": [1, 1], "g2": [0, 0]}) == pytest.approx(1.0)
    assert pilot.icc_anova({"g1": [1, 0], "g2": [1, 0]}) == pytest.approx(-1.0)
    assert pilot.icc_anova({"g1": [1, 1]}) is None
    assert pilot.icc_anova({"g1": [0, 0], "g2": [0, 0]}) is None


# ------------------------------------------------------------ runtime plumbing


def test_kubectl_uses_kbt_kubeconfig_not_user_default(root, tmp_path, monkeypatch):
    monkeypatch.setenv("KBT_CACHE", str(tmp_path))
    monkeypatch.delenv("KBT_KUBECONFIG", raising=False)
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw.get("env")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(runner.Kube, "exe", lambda self, name: name)
    runner.Kube(root).kubectl("get", "ns")
    assert seen["env"]["KUBECONFIG"] == str(tmp_path / "kubeconfig")
    assert seen["argv"][:3] == ["kubectl", "--context", "kind-kbt-v01"]


def test_cluster_up_writes_kubeconfig_to_kbt_cache(root, tmp_path, monkeypatch):
    monkeypatch.setenv("KBT_CACHE", str(tmp_path))
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw.get("env", {}).get("KUBECONFIG")))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(runner, "docker_available", lambda: (True, "test"))
    monkeypatch.setattr(runner, "ensure_safe", lambda kube: None)
    monkeypatch.setattr(runner.Kube, "exe", lambda self, name: name)
    runner.cluster_up(root, "kbt-v01")
    argv, env_kcfg = calls[0]
    assert argv[argv.index("--kubeconfig") + 1] == str(tmp_path / "kubeconfig") == env_kcfg


def test_pinned_manifest_requires_digest_for_every_image():
    text = "      containers:\n        - image: quay.io/calico/node:v3.33.1\n          image: q/x@sha256:ab\n"
    out = runner.pinned_manifest(text, {"quay.io/calico/node:v3.33.1": "sha256:01"})
    assert "quay.io/calico/node:v3.33.1@sha256:01" in out and "q/x@sha256:ab" in out
    with pytest.raises(KbtError, match="no pinned digest"):
        runner.pinned_manifest("  image: quay.io/other:v1\n", {})


def test_calico_install_refuses_manifest_with_wrong_checksum(root, tmp_path, monkeypatch):
    monkeypatch.setenv("KBT_CACHE", str(tmp_path))
    dest = tmp_path / "cni" / "calico-v3.33.1.yaml"
    dest.parent.mkdir(parents=True)
    dest.write_text("tampered\n")
    with pytest.raises(KbtError, match="checksum mismatch"):
        runner.install_cni(root, runner.Kube(root, "kbt-np-calico"), "calico")


def test_long_psa_message_is_kept_beyond_500_chars(root, sample_cases, monkeypatch):
    """Regression (first kind run): run_case cut messages at 500 chars and lost PSA checks."""
    from k8s_baseline_tests.runtime import observe
    long = 'Error from server (Forbidden): pods "w" is forbidden: violates PodSecurity "restricted:latest": ' + \
        ", ".join(f"check{i} (detail {i})" for i in range(40))
    assert len(long) > 600

    class K:
        def kubectl(self, *a, stdin=None, timeout=120):
            if a[:2] == ("get", "namespace"):
                return subprocess.CompletedProcess(a, 1, "", "")
            if stdin and "kind: Pod" in stdin:
                return subprocess.CompletedProcess(a, 1, "", long)
            return subprocess.CompletedProcess(a, 0, "", "")

    case = next(c for c in sample_cases if c.record["kind"] == "Pod")
    o = runner.run_case(K(), case, "restricted-enforce", {"namespace_labels": {}}, {"Pod": 60},
                        observe.load_reason_rules(root), 0)
    assert o["result"] == "deny" and o["message"].endswith("check39 (detail 39)")


def test_replay_reads_observations_inside_out_before_clearing(root, tmp_path):
    """Regression (first kind run): `run --observations <out>/runtime/observations.jsonl --out <out>`
    deleted the file in clear_outputs before reading it."""
    exp = root / "experiments" / "sample.yaml"
    pipeline.run_experiment(root, exp, tmp_path)
    cid = json.loads((tmp_path / "cases.jsonl").read_text().splitlines()[0])["id"]
    obs = tmp_path / "runtime" / "observations.jsonl"
    obs.parent.mkdir(parents=True, exist_ok=True)
    obs.write_text(json.dumps({"case": cid, "env": "none", "repeat": 0, "kind": "Pod", "result": "allow",
                               "reason": None, "message": "pod created", "warnings": []}) + "\n")
    res = pipeline.run_experiment(root, exp, tmp_path, observations_file=obs)
    assert res["runtime"]["none"]["observed_cases"] == 1
    # a second replay from the same directory must still find its input
    res = pipeline.run_experiment(root, exp, tmp_path, observations_file=obs)
    assert res["runtime"]["none"]["observed_cases"] == 1 and obs.is_file()


def test_yaml_dump_quotes_yaml11_booleans():
    out = dump_yaml({"a": "y", "b": "No", "c": "on", "d": "yx", "e": True})
    assert yaml.safe_load(out) == {"a": "y", "b": "No", "c": "on", "d": "yx", "e": True}
    assert "a: 'y'" in out and "d: yx" in out and "e: true" in out


def test_mismatch_excluded_rule_that_fired_is_criteria_mismatch(root):
    """Regression (fresh-clone run): kube-score flags runAsUser but the rule is a declared
    criteria mismatch, so ŝ=0; the cause was reported as unparsed_psa_message."""
    checks = psa_diff.load_checks(root)
    envs = {"restricted-enforce": {"enforce_profile": "restricted"}}
    recs = [{"id": "u", "kind": "Pod", "operator": "pss.runAsUser.zero", "profile_labels": {"restricted": "violate"}}]
    r = {("u", "restricted-enforce"): {"result": "deny"}}
    obs = [{"case": "u", "env": "restricted-enforce", "repeat": 0, "warnings": [],
            "message": 'violates PodSecurity "restricted:latest": runAsUser=0 (container "app" must not set runAsUser=0)'}]
    rows = mismatch.rows(recs, envs, r, obs, {"k": {"u": {"runAsUser": "flag"}}}, {"k": {"u": {"restricted": 0}}},
                         {"k": {"runAsUser": "UID >= 10000"}}, checks)
    assert rows[0]["psa_controls"] == {"runAsUser": "excluded"} and rows[0]["cause"] == "criteria_mismatch"

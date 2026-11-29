"""Runtime decision rules and the safety interlock, without a cluster.

Message strings follow the formats confirmed in DESIGN §7.4 (PSA admission.go
"violates PodSecurity %q: %s", controller FailedCreate events); they are
synthetic examples, not captured cluster output.
"""

from __future__ import annotations

import pytest

from k8s_baseline_tests.runtime import observe, safety

PSA_DENY = ('Error from server (Forbidden): error when creating "STDIN": pods "w" is forbidden: '
            'violates PodSecurity "restricted:latest": allowPrivilegeEscalation != false '
            '(container "app" must set securityContext.allowPrivilegeEscalation=false)')
INVALID = 'The Pod "w" is invalid: spec.containers[0].securityContext: Invalid value: true: cannot set ...'
KYVERNO = ('admission webhook "validate.kyverno.svc-fail" denied the request: resource Pod/ns/w was blocked')


@pytest.fixture(scope="module")
def rules(root):
    return observe.load_reason_rules(root)


def test_classify(rules):
    assert observe.classify(PSA_DENY, rules) == "psa"
    assert observe.classify(INVALID, rules) == "invalid"
    assert observe.classify(KYVERNO, rules) == "kyverno"
    assert observe.classify('admission webhook "x.example" denied', rules) == "other-admission"
    assert observe.classify("connection refused", rules) == "other"


def test_apply_failure(rules):
    assert observe.decide_apply_failure(PSA_DENY, rules) == ("deny", "psa")
    assert observe.decide_apply_failure(INVALID, rules) == ("invalid", "invalid")


def _events(*msgs, reason="FailedCreate", type_="Warning"):
    return {"items": [{"type": type_, "reason": reason, "message": m} for m in msgs]}


def test_decide_workload_deferred_deny(rules):
    rs = 'Error creating: pods "w-5d9f-" is forbidden: violates PodSecurity "baseline:latest": privileged'
    assert observe.decide_workload({"items": []}, _events(rs), rules) == ("deferred-deny", "psa", rs)
    sts = ('create Pod w-0 in StatefulSet w failed error: pods "w-0" is forbidden: '
           'violates PodSecurity "restricted:latest": runAsNonRoot != true')
    assert observe.decide_workload({"items": []}, _events(sts), rules)[0] == "deferred-deny"


def test_decide_workload_allow_and_undecided(rules):
    assert observe.decide_workload({"items": [{"metadata": {"name": "w-0"}}]}, _events(), rules)[0] == "allow"
    assert observe.decide_workload({"items": []}, _events("x", reason="Scheduled", type_="Normal"), rules) is None


class FakeRun:
    def __init__(self, **over):
        self.out = {
            "get-contexts": "kind-kbt-v01\n",
            "get clusters": "kbt-v01\nother\n",
            "view": "https://127.0.0.1:43210",
            "get nodes": "kbt-v01-control-plane",
            "docker ps": "kbt-v01-control-plane\n",
            **over,
        }

    def __call__(self, argv):
        joined = " ".join(argv)
        for key, val in self.out.items():
            if key in joined:
                if isinstance(val, Exception):
                    raise val
                return val
        raise AssertionError(joined)


def test_safety_ok():
    assert safety.check_local_kind("kbt-v01", run=FakeRun()) == []


def test_safety_renamed_context_pointing_elsewhere():
    run = FakeRun(**{"view": "https://203.0.113.10:6443", "docker ps": ""})
    problems = safety.check_local_kind("kbt-v01", run=run)
    assert any("loopback" in p for p in problems) and any("node names" in p for p in problems)


def test_safety_wrong_context_and_missing_cluster():
    run = FakeRun(**{"get-contexts": "prod-admin\n", "get clusters": "other\n"})
    problems = safety.check_local_kind("kbt-v01", run=run)
    assert any("no context 'kind-kbt-v01'" in p for p in problems) and any("not found" in p for p in problems)


def test_safety_second_local_cluster_does_not_need_current_context():
    """Regression (first real run): with kbt-v01 and kbt-np-calico in kbt's kubeconfig the
    interlock refused kbt-v01 because the current context was the newer cluster."""
    run = FakeRun(**{"get-contexts": "kind-kbt-np-calico\nkind-kbt-v01\n"})
    assert safety.check_local_kind("kbt-v01", run=run) == []


def test_safety_hostname_is_not_trusted():
    problems = safety.check_local_kind("kbt-v01", run=FakeRun(view="https://localhost:6443"))
    assert any("loopback" in p for p in problems)  # only literal 127.0.0.1 / ::1 are accepted


def test_safety_ipv6_loopback_ok():
    assert safety.check_local_kind("kbt-v01", run=FakeRun(view="https://[::1]:6443")) == []


def test_safety_kubectl_failure():
    problems = safety.check_local_kind("kbt-v01", run=FakeRun(**{"get-contexts": RuntimeError("no config")}))
    assert problems and "kubeconfig" in problems[0]

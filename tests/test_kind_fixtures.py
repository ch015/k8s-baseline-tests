"""Runtime decision rules (DESIGN §7.4) checked on real kubectl / kind output.

The fixtures in tests/fixtures/kind-v1.37.0/ were captured from kind v0.33.0
(kindest/node v1.37.0) with scripts/capture_kind_fixtures.py. Offline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from k8s_baseline_tests.runtime import observe, psa_diff

FIX = Path(__file__).resolve().parent / "fixtures" / "kind-v1.37.0"
CMD = json.loads((FIX / "commands.json").read_text())
WORKLOADS = ["Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"]


@pytest.fixture(scope="module")
def rules(root):
    return observe.load_reason_rules(root)


def _load(kind: str, what: str) -> dict:
    return json.loads((FIX / f"{kind.lower()}-{what}.json").read_text())


def test_real_pod_denial_is_psa_deny(rules):
    rec = CMD["Pod"]
    assert rec["apply_rc"] != 0
    assert observe.decide_apply_failure(rec["apply_stderr"], rules) == ("deny", "psa")


@pytest.mark.parametrize("kind", WORKLOADS)
def test_real_workload_events_give_deferred_deny(rules, kind):
    assert CMD[kind]["apply_rc"] == 0  # the workload object itself is admitted (warning only)
    decided = observe.decide_workload(_load(kind, "pods"), _load(kind, "events"), rules)
    assert decided is not None
    result, reason, msg = decided
    assert (result, reason) == ("deferred-deny", "psa")
    assert "violates PodSecurity" in msg


def test_real_statefulset_event_reason_is_exactly_failedcreate():
    # StatefulSet records "Failed" + "Create" (DESIGN §7.4); the text differs from ReplicaSet's
    evs = _load("StatefulSet", "events")["items"]
    assert [e["reason"] for e in evs] == ["FailedCreate"]
    assert evs[0]["message"].startswith("Create Pod w-0 in StatefulSet w failed error:")


def test_real_cronjob_unexpectedjob_warning_is_not_a_decision(rules):
    # `kubectl create job --from=cronjob` makes the CronJob controller warn "UnexpectedJob";
    # only the Job's FailedCreate may decide.
    evs = _load("CronJob", "events")
    assert {e["reason"] for e in evs["items"]} == {"FailedCreate", "UnexpectedJob"}
    assert observe.failed_create_events(evs) and all("violates PodSecurity" in m for m in observe.failed_create_events(evs))


def test_real_api_validation_is_invalid(rules):
    assert observe.decide_apply_failure(CMD["error-invalid"]["apply_stderr"], rules) == ("invalid", "invalid")


def test_real_terminating_namespace_is_error_not_deny(rules):
    msg = CMD["error-terminating-namespace"]["apply_stderr"]
    assert "Forbidden" in msg and "being terminated" in msg
    result, _reason = observe.decide_apply_failure(msg, rules)
    assert result == "error"


def test_real_missing_cronjob_is_error(rules):
    result, _reason = observe.decide_apply_failure(CMD["error-missing-cronjob"]["stderr"], rules)
    assert result == "error"


def test_real_psa_text_parses_to_checks(root):
    checks = psa_diff.load_checks(root)
    got, unknown = psa_diff.parse([CMD["Pod"]["apply_stderr"]], "restricted", checks)
    assert unknown == []
    # baseline-base-web is privileged-free but not restricted-hardened
    assert {"allowPrivilegeEscalation", "capabilities_restricted", "runAsNonRoot", "seccompProfile_restricted"} <= got
    # the same text says nothing at level baseline
    assert psa_diff.parse([CMD["Pod"]["apply_stderr"]], "baseline", checks) == (None, [])


def test_real_workload_warning_has_same_checks_as_pod_denial(root):
    checks = psa_diff.load_checks(root)
    pod, _ = psa_diff.parse([CMD["Pod"]["apply_stderr"]], "restricted", checks)
    for kind in WORKLOADS:
        got, _ = psa_diff.parse([CMD[kind]["apply_stderr"]], "restricted", checks)
        assert got == pod, kind

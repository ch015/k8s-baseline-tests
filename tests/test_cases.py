"""Case generation: structure, labels by construction, expected runtime, schema."""

from __future__ import annotations

import copy
import json

import jsonschema
import pytest

from k8s_baseline_tests import cases
from k8s_baseline_tests.specs import load_bases, load_controls, load_operators
from k8s_baseline_tests.util import KbtError
from k8s_baseline_tests.workloads import KINDS, pod_parts, wrap


@pytest.fixture(scope="module")
def all_cases(root):
    return cases.generate(root)


def test_full_generation_is_consistent(root, all_cases):
    summary = cases.check_cases(root, all_cases)  # raises on any label/evaluator disagreement
    assert summary["cases"] == len(all_cases) == 1104
    assert summary["negative_share"] >= 0.25
    assert summary["by_operator_kind"]["base"] == 4 * len(KINDS)


def test_generation_is_deterministic(root, all_cases):
    again = cases.generate(root)
    assert [c.record for c in again] == [c.record for c in all_cases]


def test_restricted_only_operators_skip_baseline_bases(all_cases, root):
    controls = load_controls(root)
    ops = {o.id: o for o in load_operators(root, controls)}
    for c in all_cases:
        op = ops.get(c.record["operator"])
        if op and op.bases == "restricted":
            assert c.record["base_profile"] == "restricted"


def test_init_path_only_for_bases_with_init(all_cases):
    for c in all_cases:
        if c.record["path"] == "initContainers":
            assert c.record["shape"] == "worker"


def test_hostnetwork_labels_include_hostports(all_cases):
    hn = [c for c in all_cases if c.record["operator"] == "pss.hostNamespaces.hostNetwork"]
    assert hn and all(c.record["labels"]["hostPorts"] == "violate" for c in hn)
    _meta, spec = pod_parts(hn[0].manifest)
    assert all("hostPort" not in p for c in spec["containers"] for p in c.get("ports") or [])


def test_privileged_aux_removes_allow_privilege_escalation(all_cases):
    c = next(c for c in all_cases if c.id == "restricted-base-web--pss.privileged--containers--Pod")
    sc = c.manifest["spec"]["containers"][0]["securityContext"]
    assert sc["privileged"] is True and "allowPrivilegeEscalation" not in sc
    assert c.record["labels"]["allowPrivilegeEscalation"] == "violate"
    assert c.record["aux_changes"]


def test_expected_runtime_rules(all_cases):
    for c in all_cases:
        er, prof, kind = c.record["expected_runtime"], c.record["profile_labels"], c.record["kind"]
        assert er["none"] == "allow" and er["restricted-warn-audit"] == "allow"
        blocked = "deny" if kind == "Pod" else "deferred-deny"
        assert er["baseline-enforce"] == (blocked if prof["baseline"] == "violate" else "allow")
        assert er["restricted-enforce"] == (blocked if prof["restricted"] == "violate" else "allow")


def test_restricted_bases_comply_and_negatives_keep_base_labels(all_cases):
    for c in all_cases:
        if c.record["base_profile"] == "restricted" and c.record["operator_kind"] in ("base", "negative"):
            assert c.record["profile_labels"] == {"baseline": "comply", "restricted": "comply"}, c.id


def test_namespaces_unique_and_valid(all_cases):
    ns = [c.record["namespace"] for c in all_cases]
    assert len(set(ns)) == len(ns)
    assert all(len(n) <= 63 for n in ns)


def test_offline_precheck_catches_known_api_rejections():
    bad = {"containers": [{"name": "a", "securityContext": {"privileged": True, "allowPrivilegeEscalation": False}}]}
    assert cases.offline_precheck(bad)
    bad = {"containers": [{"name": "a", "securityContext": {"procMount": "Unmasked"}}]}
    assert cases.offline_precheck(bad)
    bad = {"hostUsers": False, "hostPID": True, "containers": [{"name": "a"}]}
    assert cases.offline_precheck(bad)
    bad = {"initContainers": [{"name": "i", "livenessProbe": {}}], "containers": [{"name": "a"}]}
    assert cases.offline_precheck(bad)
    ok = {"initContainers": [{"name": "i", "restartPolicy": "Always", "livenessProbe": {}}], "containers": [{"name": "a"}]}
    assert cases.offline_precheck(ok) == []


def test_check_cases_rejects_wrong_label(root, all_cases):
    broken = copy.deepcopy(all_cases[:3])
    broken[1].record["labels"]["privileged"] = "violate"
    with pytest.raises(KbtError, match="reference evaluator"):
        cases.check_cases(root, broken)


def test_schema_rejects_unknown_field(root, all_cases):
    schema = json.loads((root / "specs" / "schemas" / "case.schema.json").read_text())
    rec = dict(all_cases[0].record, surprise=1)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(rec, schema)


def test_write_and_read_roundtrip(tmp_path, sample_cases):
    cases.write_cases(tmp_path, sample_cases)
    back = cases.read_cases(tmp_path)
    assert [c.record for c in back] == [c.record for c in sample_cases]
    assert [c.manifest for c in back] == [c.manifest for c in sample_cases]


def test_wrap_and_extract_every_kind(root):
    controls = load_controls(root)
    base = load_bases(root, controls)[0]
    for kind in KINDS:
        m = wrap(kind, "ns1", base.pod_template)
        meta, spec = pod_parts(m)
        assert spec["containers"] == base.pod_template["spec"]["containers"]
        assert spec["restartPolicy"] == ("Never" if kind in ("Job", "CronJob") else "Always")
        assert m["metadata"]["namespace"] == "ns1"


def test_unknown_selection_raises(root):
    with pytest.raises(KbtError):
        cases.generate(root, operators=["pss.nope"])
    with pytest.raises(KbtError):
        cases.generate(root, kinds=("ReplicaSet",))

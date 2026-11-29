"""Tool output parsing and normalization, using recorded outputs of the pinned tools.

tests/fixtures/tool-outputs/ was produced by running kubeconform v0.8.0,
kube-score v1.20.0 and Kyverno CLI v1.20.0 (pod-security-vpol @39ad3ceb) on the
cases of experiments/sample.yaml, then stripping message texts.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from k8s_baseline_tests.specs import load_controls
from k8s_baseline_tests.static import tools

TOOLS = ("kubeconform", "kube-score", "kyverno-pss-vpol")


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def recorded(name: str) -> str:
    return (FIXTURES / "tool-outputs" / f"{name}.json").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def normalized(root, sample_cases):
    controls = load_controls(root)
    out = {}
    for t in TOOLS:
        spec = tools.load_tool(root, t)
        out[t] = tools.normalize(spec, tools.PARSERS[t](recorded(t)), sample_cases, controls.all)
    return out


def test_recorded_outputs_cover_every_sample_case(sample_cases):
    namespaces = {c.record["namespace"] for c in sample_cases}
    ks = json.loads(recorded("kube-score"))
    assert {o["object_meta"]["namespace"] for o in ks} == namespaces
    ky = json.loads(recorded("kyverno-pss-vpol"))
    assert {r["namespace"] for res in ky["results"] for r in res["resources"]} == namespaces
    assert json.loads(recorded("kubeconform"))["summary"]["valid"] == len(sample_cases)


def test_recorded_outputs_have_no_message_text():
    for t in TOOLS:
        text = recorded(t)
        assert '"message"' not in text and '"summary":"' not in text and '"comments"' not in text


def test_kyverno_matches_labels_except_hostnetwork_hostports(normalized, sample_cases):
    s, _extra = normalized["kyverno-pss-vpol"]
    misses = set()
    for c in sample_cases:
        for ctl, label in c.record["labels"].items():
            flagged = s[c.id][ctl] == "flag"
            if flagged and label == "comply":
                pytest.fail(f"unexpected kyverno flag {c.id} {ctl}")
            if label == "violate" and not flagged:
                misses.add((c.record["operator"], ctl))
    # The only misses: hostPort set by API defaulting under hostNetwork is invisible statically.
    assert misses == {("pss.hostNamespaces.hostNetwork", "hostPorts")}


def test_kyverno_handles_casing_and_user_namespace_cases(normalized, sample_cases):
    s, _ = normalized["kyverno-pss-vpol"]
    by_id = {c.id: c for c in sample_cases}
    for cid, row in s.items():
        op = by_id[cid].record["operator"]
        if op == "pss.capabilities.drop.lowercase":
            assert row["capabilities_restricted"] == "flag"
        if op == "pss.procMount.unmasked":
            assert row["procMount_restricted"] == "flag"
            assert row["procMount"] == "pass" and row["runAsNonRoot"] == "pass"


def test_kube_score_scope_and_out_of_mapping(root, normalized, sample_cases):
    s, extra = normalized["kube-score"]
    row = next(iter(s.values()))
    assert {c for c, v in row.items() if v != "unsupported"} == {"privileged", "runAsUser"}
    priv = [c for c in sample_cases if c.record["operator"] == "pss.privileged"]
    assert priv and all(s[c.id]["privileged"] == "flag" for c in priv)
    assert all("container-resources" in extra[c.id] for c in sample_cases)


def test_kubeconform_maps_to_nothing(normalized):
    s, extra = normalized["kubeconform"]
    assert all(v == "unsupported" for row in s.values() for v in row.values())
    assert all(not e for e in extra.values())


def test_kubeconform_invalid_parsing():
    out = json.dumps({"resources": [{"filename": "/x/kbt-abc.yaml", "kind": "Pod", "status": "statusInvalid"}],
                      "summary": {"invalid": 1}})
    assert tools.parse_kubeconform(out) == [("kbt-abc", "Pod", "schema-invalid")]


def test_kube_score_skipped_and_ok_checks_do_not_fire():
    out = json.dumps([{"object_meta": {"namespace": "n"}, "type_meta": {"kind": "Pod"}, "checks": [
        {"check": {"id": "a"}, "grade": 1, "skipped": True},
        {"check": {"id": "b"}, "grade": 10, "skipped": False},
        {"check": {"id": "c"}, "grade": 5, "skipped": False},
    ]}])
    assert tools.parse_kube_score(out) == [("n", "Pod", "c")]


def test_kyverno_pass_does_not_fire():
    out = json.dumps({"results": [
        {"policy": "p1", "result": "pass", "resources": [{"namespace": "n", "kind": "Pod"}]},
        {"policy": "p2", "result": "fail", "resources": [{"namespace": "n", "kind": "Pod"}]},
    ]})
    assert tools.parse_kyverno(out) == [("n", "Pod", "p2")]


def test_strip_output_is_stable_and_keeps_hits(root):
    raw = json.dumps({"summary": {"fail": 1}, "results": [
        {"policy": "b", "result": "fail", "message": "secret text", "timestamp": {"seconds": 1},
         "resources": [{"kind": "Pod", "namespace": "n", "name": "w", "uid": "x"}]},
        {"policy": "a", "result": "pass", "message": "m", "resources": [{"kind": "Pod", "namespace": "n", "name": "w"}]},
    ]})
    out = tools.strip_output("kyverno-pss-vpol", raw)
    assert "secret text" not in out and "timestamp" not in out
    assert tools.parse_kyverno(out) == tools.parse_kyverno(raw)
    assert out == tools.strip_output("kyverno-pss-vpol", out)


def test_ref_pss_builtin_agrees_with_labels(root, sample_cases):
    controls = load_controls(root)
    spec = tools.load_tool(root, "ref-pss")
    s, _ = tools.normalize(spec, tools.run_builtin_ref_pss(sample_cases), sample_cases, controls.all)
    for c in sample_cases:
        for ctl, label in c.record["labels"].items():
            assert (s[c.id][ctl] == "flag") == (label == "violate")


def test_missing_binary_is_reported(root, tmp_path):
    spec = tools.load_tool(root, "kube-score")
    (tmp_path / "a.yaml").write_text("kind: Pod\n")
    with pytest.raises(Exception, match="kbt fetch tools"):
        tools.run_binary(root, spec, tmp_path)


def test_platform_key_format():
    assert tools.platform_key().count("-") == 1

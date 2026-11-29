"""Opt-in tests that use real binaries or a real local kind cluster.

  KBT_TOOLS_TESTS=1  after `kbt fetch tools && kbt fetch data`
  KBT_KIND_TESTS=1   with Docker running and `kbt cluster up` done
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from k8s_baseline_tests.specs import load_controls
from k8s_baseline_tests.static import tools
from k8s_baseline_tests.util import dump_yaml, write_text

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "tool-outputs"


@pytest.mark.tools
@pytest.mark.parametrize("tool_id", ["kubeconform", "kube-score", "kyverno-pss-vpol"])
def test_real_tool_matches_recorded_output(root, tmp_path, sample_cases, tool_id):
    controls = load_controls(root)
    for c in sample_cases:
        write_text(tmp_path / f"{c.record['namespace']}.yaml", dump_yaml(c.manifest))
    spec = tools.load_tool(root, tool_id)
    live = tools.normalize(spec, tools.PARSERS[tool_id](tools.run_binary(root, spec, tmp_path)), sample_cases,
                           controls.all)
    rec = tools.normalize(spec, tools.PARSERS[tool_id]((FIXTURES / f"{tool_id}.json").read_text()), sample_cases,
                          controls.all)
    assert live == rec


@pytest.mark.kind
def test_ci_mini_runtime_on_local_kind(root, tmp_path):
    from k8s_baseline_tests import pipeline
    from k8s_baseline_tests.runtime import runner

    ok, why = runner.docker_available()
    if not ok:
        pytest.skip(f"Docker not available ({why}): runtime stage UNVERIFIED on this host")
    for exe in ("kind", "kubectl"):
        if tools.find_binary(root, exe) is None:
            pytest.skip(f"{exe} not installed (`kbt fetch runtime-tools`): runtime stage UNVERIFIED")

    res = pipeline.run_experiment(root, root / "experiments" / "ci-mini.yaml", tmp_path, runtime=True)
    rt = res["runtime"]["restricted-enforce"]
    assert rt["invalid_rate"] == 0.0
    assert rt["expectation_accuracy"] is not None
    obs = [json.loads(x) for x in (tmp_path / "runtime" / "observations.jsonl").read_text().splitlines()]
    assert obs and all(o["result"] != "error" for o in obs)

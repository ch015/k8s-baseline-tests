"""Shared fixtures. Default tests are offline: no network, Docker or cluster."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    gates = {"tools": "KBT_TOOLS_TESTS", "kind": "KBT_KIND_TESTS"}
    for item in items:
        for marker, env in gates.items():
            if marker in item.keywords and os.environ.get(env) != "1":
                item.add_marker(pytest.mark.skip(reason=f"opt-in: set {env}=1"))


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch,
                    request: pytest.FixtureRequest) -> None:
    """Point the tool cache at an empty directory unless a test opts into real tools."""
    if "tools" in request.keywords or "kind" in request.keywords:
        return
    monkeypatch.setenv("KBT_CACHE", str(tmp_path_factory.mktemp("empty-cache")))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")  # hide any locally installed kube-score/kyverno


@pytest.fixture(scope="session")
def sample_cases(root: Path):
    from k8s_baseline_tests import cases, pipeline

    exp = pipeline.load_experiment(root / "experiments" / "sample.yaml")
    sel = exp["cases"]
    return cases.generate(root, kinds=tuple(sel["kinds"]), bases=sel["bases"], operators=sel["operators"])

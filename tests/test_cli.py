"""End-to-end offline runs of the CLI (no tools installed, no cluster)."""

from __future__ import annotations

import json

from k8s_baseline_tests.cli import main


def test_lint_specs(root, capsys):
    assert main(["--root", str(root), "lint-specs"]) == 0
    assert json.loads(capsys.readouterr().out)["cases"] == 1104


def test_sample_run_offline_is_deterministic(root, tmp_path, capsys):
    exp = str(root / "experiments" / "sample.yaml")
    a, b = tmp_path / "a", tmp_path / "b"
    assert main(["--root", str(root), "run", exp, "--out", str(a)]) == 0
    assert main(["--root", str(root), "run", exp, "--out", str(b)]) == 0
    out = capsys.readouterr().out
    assert "ref-pss" in out and "skipped" in out
    for name in ("score.json", "report.md", "cases.jsonl", "static/ref-pss.json"):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name
    score = json.loads((a / "score.json").read_text())
    assert score["static"]["ref-pss"]["f1"] == 1.0
    assert score["static"]["kube-score"]["status"] == "skipped"
    assert score["runtime"] is None
    report = (a / "report.md").read_text()
    assert "Not measured" in report
    man = json.loads((a / "manifest.json").read_text())
    assert man["score_sha256"] and "specs/controls.yaml" in man["spec_hashes"]


def test_run_with_replayed_observations(root, tmp_path, sample_cases):
    """Gap metrics from a synthetic observation file: expected results with one injected gap."""
    obs_file = tmp_path / "obs.jsonl"
    lines = []
    for c in sample_cases:
        for env in ("baseline-enforce", "restricted-enforce"):
            result = c.record["expected_runtime"][env]
            if c.record["operator"] == "pss.runAsUser.zero" and env == "restricted-enforce":
                result = "allow"  # pretend enforcement gap
            lines.append(json.dumps({"case": c.id, "env": env, "repeat": 0, "result": result,
                                     "reason": "psa" if result != "allow" else None}))
    obs_file.write_text("\n".join(lines) + "\n")
    out = tmp_path / "r"
    assert main(["--root", str(root), "run", str(root / "experiments" / "sample.yaml"), "--out", str(out),
                 "--observations", str(obs_file)]) == 0
    score = json.loads((out / "score.json").read_text())
    gap = score["gap"]["ref-pss"]["restricted-enforce"]
    n_gap = sum(1 for c in sample_cases if c.record["operator"] == "pss.runAsUser.zero")
    assert gap["table"]["b_static_only"] == n_gap and gap["table"]["c_runtime_only"] == 0
    assert score["gap"]["ref-pss"]["baseline-enforce"]["disagreement_rate"] == 0.0
    assert score["runtime"]["restricted-enforce"]["expectation_accuracy"] < 1.0
    assert "Static vs runtime" in (out / "report.md").read_text()


def test_unknown_experiment_key_is_an_error(root, tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\n")
    assert main(["--root", str(root), "run", str(bad), "--out", str(tmp_path / "o")]) == 1
    assert "missing key" in capsys.readouterr().err


def test_cluster_check_without_docker_is_honest(root, capsys, monkeypatch):
    from k8s_baseline_tests.runtime import runner

    monkeypatch.setattr(runner, "docker_available", lambda: (False, "daemon not running"))
    assert main(["--root", str(root), "cluster", "check"]) == 0
    assert "NOT available" in capsys.readouterr().out

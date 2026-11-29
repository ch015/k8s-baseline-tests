"""Experiment orchestration: generate -> static -> (runtime) -> score -> report.

Outputs under --out (DESIGN §9.2):
  cases.jsonl, cases/, manifests/     generated cases (deterministic)
  static/<tool>.raw.json              raw tool output
  static/<tool>.json                  normalized s_k(t, c)
  runtime/observations.jsonl          runtime observations (opt-in stage only)
  score.json                          all metrics (deterministic, no timestamps)
  report.md                           human-readable summary of score.json
  manifest.json                       provenance: versions, hashes, git commit, times, host
"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, cases as cases_mod
from .scoring import runtime as rt_score
from .scoring import static as st_score
from .specs import load_controls
from .static import tools
from .util import KbtError, dump_json, dump_yaml, load_yaml, sha256_file, write_text
from .workloads import KINDS


def load_experiment(path: Path) -> dict[str, Any]:
    exp = load_yaml(path)
    for key in ("name", "seed", "bootstrap", "cases", "tools"):
        if key not in exp:
            raise KbtError(f"{path}: missing key {key}")
    return exp


def generate_into(root: Path, exp: dict[str, Any], out: Path) -> tuple[list[cases_mod.Case], dict[str, Any]]:
    sel = exp["cases"] or {}
    cs = cases_mod.generate(root, kinds=tuple(sel.get("kinds") or KINDS), bases=sel.get("bases"),
                            operators=sel.get("operators"))
    summary = cases_mod.check_cases(root, cs)
    cases_mod.write_cases(out, cs)
    return cs, summary


def run_static(root: Path, exp: dict[str, Any], cs: list[cases_mod.Case], out: Path) -> dict[str, Any]:
    controls = load_controls(root)
    status: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="kbt-static-") as td:
        indir = Path(td)
        for c in cs:
            write_text(indir / f"{c.record['namespace']}.yaml", dump_yaml(c.manifest))
        for entry in exp["tools"]:
            tid, required = entry["id"], bool(entry.get("required", False))
            spec = tools.load_tool(root, tid)
            t0 = time.monotonic()
            if spec.kind == "builtin":
                hits = tools.run_builtin_ref_pss(cs)
                raw = json.dumps(sorted(hits)) + "\n"
            else:
                if tools.find_binary(root, spec.binary or "") is None and not required:
                    status[tid] = {"status": "skipped", "why": f"binary {spec.binary} not installed (run `kbt fetch tools`)"}
                    continue
                raw = tools.run_binary(root, spec, indir)
                hits = tools.PARSERS[tid](raw)
            s, extra = tools.normalize(spec, hits, cs, controls.all)
            write_text(out / "static" / f"{tid}.raw.json", raw)
            write_text(out / "static" / f"{tid}.json", dump_json({"s": s, "out_of_mapping": extra}))
            status[tid] = {"status": "ok", "seconds": round(time.monotonic() - t0, 3), "hits": len(hits),
                           "version": tools.tool_version(root, spec)}
    return status


def read_observations(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def score(root: Path, exp: dict[str, Any], out: Path, static_status: dict[str, Any],
          observations: list[dict[str, Any]] | None) -> dict[str, Any]:
    controls = load_controls(root)
    cs = cases_mod.read_cases(out)
    recs = [c.record for c in cs]
    envs = load_yaml(root / "specs" / "envs" / "psa.yaml")["envs"]
    res: dict[str, Any] = {
        "experiment": exp["name"],
        "policy_version": controls.policy_version,
        "cases": cases_mod.check_cases(root, cs),
        "static": {},
        "runtime": None,
        "gap": None,
    }
    shats = {}
    for tid, st in sorted(static_status.items()):
        if st["status"] != "ok":
            res["static"][tid] = {"status": st["status"], "why": st.get("why")}
            continue
        spec = tools.load_tool(root, tid)
        data = json.loads((out / "static" / f"{tid}.json").read_text(encoding="utf-8"))
        declared = {c for _r, c in spec.declared_mismatch}
        scope = spec.scope(controls.all)
        m = st_score.score_tool(controls, recs, data["s"], data["out_of_mapping"], scope, declared,
                                n_boot=int(exp["bootstrap"]), seed=int(exp["seed"]))
        m["role"] = spec.role
        m["status"] = "ok"
        res["static"][tid] = m
        shats[tid] = st_score.profile_flags(controls, data["s"], m["criteria_mismatch"])
    if observations:
        r = rt_score.majority(observations)
        res["runtime"] = rt_score.score_runtime(recs, envs, r)
        res["gap"] = {tid: rt_score.score_gap(recs, envs, r, sh) for tid, sh in sorted(shats.items())}
    return res


def git_commit(root: Path) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10)
        dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return p.stdout.strip() + ("-dirty" if dirty.stdout.strip() else "")


def write_manifest(root: Path, exp_path: Path, out: Path, started: str, static_status: dict[str, Any],
                   runtime_meta: dict[str, Any] | None) -> None:
    hashes = {str(p.relative_to(root)): sha256_file(p)
              for d in ("specs", "fixtures") for p in sorted((root / d).rglob("*")) if p.is_file()}
    man = {
        "kbt_version": __version__,
        "experiment": str(exp_path),
        "experiment_sha256": sha256_file(exp_path),
        "git_commit": git_commit(root),
        "started_utc": started,
        "finished_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine()},
        "spec_hashes": hashes,
        "cases_sha256": sha256_file(out / "cases.jsonl"),
        "score_sha256": sha256_file(out / "score.json"),
        "static_tools": static_status,
        "runtime": runtime_meta,
    }
    write_text(out / "manifest.json", dump_json(man))


def run_experiment(root: Path, exp_path: Path, out: Path, *, runtime: bool = False,
                   observations_file: Path | None = None) -> dict[str, Any]:
    from .report import render  # local import keeps report optional for library users

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp = load_experiment(exp_path)
    out.mkdir(parents=True, exist_ok=True)
    cs, _summary = generate_into(root, exp, out)
    static_status = run_static(root, exp, cs, out)
    observations = None
    runtime_meta: dict[str, Any] | None = {"status": "not run (opt-in: --runtime)"}
    if runtime:
        from .runtime import runner

        rcfg = exp.get("runtime") or {}
        observations, runtime_meta = runner.run_runtime(
            root, cs, list(rcfg.get("envs") or []), repeats=int(rcfg.get("repeats", 1)),
            workers=int(rcfg.get("workers", 4)), max_minutes=float(rcfg.get("max_minutes", 30)))
        runtime_meta["status"] = "ran"
        write_text(out / "runtime" / "observations.jsonl",
                   "".join(json.dumps(o, sort_keys=True) + "\n" for o in observations))
    elif observations_file is not None:
        observations = read_observations(observations_file)
        runtime_meta = {"status": f"replayed from {observations_file}"}
    result = score(root, exp, out, static_status, observations)
    result["runtime_status"] = runtime_meta["status"] if runtime_meta else None
    write_text(out / "score.json", dump_json(result))
    write_text(out / "report.md", render(result))
    write_manifest(root, exp_path, out, started, static_status, runtime_meta)
    return result

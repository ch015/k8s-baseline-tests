"""Experiment orchestration: generate -> static -> (runtime) -> score -> report.

Outputs under --out (DESIGN §9.2):
  cases.jsonl, cases/, manifests/     generated cases (deterministic)
  static/<tool>.raw.json              raw tool output
  static/<tool>.json                  normalized s_k(t, c)
  runtime/observations.jsonl          runtime observations (opt-in stage only)
  score.json                          all metrics (deterministic, no timestamps)
  mismatches.jsonl                    static vs runtime disagreements, one row each (runtime only)
  adjudication.csv                    form for a person to adjudicate disagreements (runtime only)
  report.md                           human-readable summary of score.json
  manifest.json                       provenance: versions, hashes, git commit, times, host
"""

from __future__ import annotations

import csv
import io
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, cases as cases_mod
from .runtime import psa_diff
from .scoring import mismatch as mm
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


def apply_gate(recs: list[dict[str, Any]], gate: list[dict[str, Any]] | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Copy records with validity.dry_run_server from gate results (DESIGN §5.2).

    Returns (records, summary). Without gate results every case stays "unverified".
    """
    if gate is None:
        return recs, {"status": "not run", "pass": 0, "fail": [], "error": []}
    status = {g["case"]: g["dry_run_server"] for g in gate}
    out = []
    for r in recs:
        r2 = dict(r)
        r2["validity"] = {**r["validity"], "dry_run_server": status.get(r["id"], "unverified")}
        out.append(r2)
    summary = {
        "status": "ran",
        "pass": sum(1 for r in out if r["validity"]["dry_run_server"] == "pass"),
        "fail": sorted(r["id"] for r in out if r["validity"]["dry_run_server"] == "fail"),
        "error": sorted(r["id"] for r in out if r["validity"]["dry_run_server"] == "error"),
        "unverified": sum(1 for r in out if r["validity"]["dry_run_server"] == "unverified"),
    }
    return out, summary


def score(root: Path, exp: dict[str, Any], out: Path, static_status: dict[str, Any],
          observations: list[dict[str, Any]] | None, gate: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    controls = load_controls(root)
    cs = cases_mod.read_cases(out)
    recs, gate_summary = apply_gate([c.record for c in cs], gate)
    envs = load_yaml(root / "specs" / "envs" / "psa.yaml")["envs"]
    res: dict[str, Any] = {
        "experiment": exp["name"],
        "policy_version": controls.policy_version,
        "cases": cases_mod.check_cases(root, cs),
        "gate": gate_summary,
        "static": {},
        "runtime": None,
        "gap": None,
    }
    shats = {}
    tools_s: dict[str, Any] = {}
    excluded: dict[str, Any] = {}
    for tid, st in sorted(static_status.items()):
        if st["status"] != "ok":
            res["static"][tid] = {"status": st["status"], "why": st.get("why")}
            continue
        spec = tools.load_tool(root, tid)
        data = json.loads((out / "static" / f"{tid}.json").read_text(encoding="utf-8"))
        declared = {c: why for _r, c, why in spec.declared_mismatch}
        scope = spec.scope(controls.all)
        m = st_score.score_tool(controls, recs, data["s"], data["out_of_mapping"], scope, declared,
                                n_boot=int(exp["bootstrap"]), seed=int(exp["seed"]))
        m["role"] = spec.role
        m["status"] = "ok"
        res["static"][tid] = m
        shats[tid] = st_score.profile_flags(controls, data["s"], m["criteria_mismatch"])
        tools_s[tid] = data["s"]
        excluded[tid] = m["criteria_mismatch"]
    if observations:
        # Gate-failed (or gate-errored) cases are not test cases: they leave every runtime denominator.
        runtime_recs = [r for r in recs if r["validity"]["dry_run_server"] not in ("fail", "error")]
        r = rt_score.majority(observations)
        res["runtime_coverage"] = runtime_coverage(runtime_recs, r)
        res["runtime"] = rt_score.score_runtime(runtime_recs, envs, r)
        res["gap"] = {tid: rt_score.score_gap(runtime_recs, envs, r, sh) for tid, sh in sorted(shats.items())}
        checks = psa_diff.load_checks(root)
        profiles = load_yaml(root / "specs" / "controls.yaml")["profiles"]
        res["psa_differential"] = psa_diff.compare(runtime_recs, observations, profiles, checks)
        rows = mm.rows(runtime_recs, envs, r, observations, tools_s, shats, excluded, checks)
        res["mismatch_summary"] = mm.summary(rows)
        write_text(out / "mismatches.jsonl", "".join(json.dumps(x, sort_keys=True) + "\n" for x in rows))
        write_text(out / "adjudication.csv", adjudication_form(res, rows))
    return res


def runtime_coverage(recs: list[dict[str, Any]], r: dict[tuple[str, str], dict[str, Any]]) -> dict[str, Any]:
    """Per env: cases with an observation and with a measured (non-error) result, of all runtime cases.

    A time-limit cut or errors leave each env with a different subset, so runtime
    and gap metrics are then computed on different cases (IMPL-REVIEW v0.2 m-7).
    """
    ids = {x["id"] for x in recs}
    out = {}
    for env in sorted({e for _c, e in r}):
        got = [v for (c, e), v in r.items() if e == env and c in ids]
        measured = sum(v["result"] != "error" for v in got)
        out[env] = {"observed": len(got), "measured": measured, "of": len(ids), "complete": measured == len(ids)}
    return out


ADJ_COLUMNS = ["source", "case", "env", "tool", "detail", "mechanical_cause", "verdict", "reviewer", "note"]


def adjudication_form(res: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """CSV for a person (DESIGN §5.4). verdict: a=label wrong (fix the spec), b=platform differs
    from the docs (report as a finding), c=tool error, d=measurement error. Left empty here."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(ADJ_COLUMNS)
    for env, m in sorted((res.get("runtime") or {}).items()):
        for cid in m.get("expectation_mismatches") or []:
            w.writerow(["runtime-expectation", cid, env, "", "observed result differs from expected_runtime", "", "", "", ""])
    for level, d in sorted((res.get("psa_differential") or {}).items()):
        for x in d["disagreements"]:
            w.writerow(["psa-differential", x["case"], x["env"], "", f"{level}: missing_in_psa={x['missing_in_psa']} "
                        f"extra_in_psa={x['extra_in_psa']}", "", "", "", ""])
    for x in rows:
        w.writerow(["static-vs-runtime", x["case"], x["env"], x["tool"], f"{x['type']} static={x['static']} "
                    f"runtime={x['runtime']} label={x['label']}", x["cause"], "", "", ""])
    return buf.getvalue()


MANAGED_OUTPUTS = ("cases", "manifests", "static", "runtime", "cases.jsonl", "gate.jsonl", "score.json",
                   "report.md", "manifest.json", "mismatches.jsonl", "adjudication.csv")


def clear_outputs(out: Path) -> None:
    """Remove files a previous run left in --out (only the paths kbt writes)."""
    for name in MANAGED_OUTPUTS:
        p = out / name
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()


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
                   observations_file: Path | None = None, gate_file: Path | None = None,
                   resume: bool = False) -> dict[str, Any]:
    """Run one experiment.

    runtime=True runs the opt-in kind stage: validity gate first (gate.jsonl, failed
    cases are dropped), then the PSA runs. resume=True keeps an existing gate.jsonl
    and runtime/observations.jsonl and skips work already recorded there.
    """
    from .report import render  # local import keeps report optional for library users

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp = load_experiment(exp_path)
    out.mkdir(parents=True, exist_ok=True)
    # Replay inputs are read before outputs are cleared: they may live in --out.
    replay_obs = read_observations(observations_file) if observations_file is not None and not runtime else None
    replay_gate = read_observations(gate_file) if gate_file is not None and not runtime else None
    keep = {}
    if resume:
        for name in ("gate.jsonl", "runtime/observations.jsonl"):
            if (out / name).is_file():
                keep[name] = (out / name).read_bytes()
    clear_outputs(out)
    for name, data in keep.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(data)
    cs, _summary = generate_into(root, exp, out)
    static_status = run_static(root, exp, cs, out)
    observations = None
    gate = None
    runtime_meta: dict[str, Any] | None = {"status": "not run (opt-in: --runtime)"}
    if runtime:
        from .runtime import runner

        rcfg = exp.get("runtime") or {}
        gate_path = out / "gate.jsonl"
        if resume and gate_path.is_file():
            gate = read_observations(gate_path)
        else:
            gate = runner.run_gate(root, cs, workers=int(rcfg.get("workers", 4)))
            write_text(gate_path, "".join(json.dumps(g, sort_keys=True) + "\n" for g in gate))
        status = {g["case"]: g["dry_run_server"] for g in gate}
        for c in cs:
            c.record["validity"]["dry_run_server"] = status.get(c.id, "unverified")
        cases_mod.write_cases(out, cs)
        passed = [c for c in cs if c.record["validity"]["dry_run_server"] == "pass"]
        obs_path = out / "runtime" / "observations.jsonl"
        _new, runtime_meta = runner.run_runtime(
            root, passed, list(rcfg.get("envs") or []), repeats=int(rcfg.get("repeats", 1)),
            extra_repeats=int(rcfg.get("extra_repeats", 0)), extra_sample=float(rcfg.get("extra_sample", 0.0)),
            seed=int(exp["seed"]), workers=int(rcfg.get("workers", 4)),
            max_minutes=float(rcfg.get("max_minutes", 30)), out_file=obs_path, resume=resume)
        runtime_meta["status"] = "ran"
        observations = read_observations(obs_path) if obs_path.is_file() else _new
        if not obs_path.is_file():  # runners that do not stream (tests) still leave a file
            write_text(obs_path, "".join(json.dumps(o, sort_keys=True) + "\n" for o in observations))
    elif replay_obs is not None:
        observations = replay_obs
        runtime_meta = {"status": f"replayed from {observations_file}"}
        gate = replay_gate
        # keep --out self-contained: the replayed inputs are written back, so a later
        # replay from the same directory still finds them
        write_text(out / "runtime" / "observations.jsonl",
                   "".join(json.dumps(o, sort_keys=True) + "\n" for o in observations))
        if gate is not None:
            write_text(out / "gate.jsonl", "".join(json.dumps(g, sort_keys=True) + "\n" for g in gate))
    result = score(root, exp, out, static_status, observations, gate=gate)
    result["runtime_status"] = runtime_meta["status"] if runtime_meta else None
    result["runtime_completion"] = (runtime_meta or {}).get("per_env")
    write_text(out / "score.json", dump_json(result))
    write_text(out / "report.md", render(result))
    write_manifest(root, exp_path, out, started, static_status, runtime_meta)
    return result

"""Opt-in runtime stage: validity gate and PSA runs on a local kind cluster.

Nothing here runs unless the user calls `kbt cluster`, `kbt gate` or
`kbt runtime`; the default test suite never imports a live cluster. Every
entry point first passes the safety interlock (safety.py).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..cases import Case
from ..static.tools import find_binary
from ..util import KbtError, dump_yaml, load_yaml
from . import observe, safety

DEFAULT_CLUSTER = "kbt-v01"


@dataclass
class Kube:
    root: Path
    cluster: str = DEFAULT_CLUSTER

    def exe(self, name: str) -> str:
        found = find_binary(self.root, name)
        if found is None:
            raise KbtError(f"{name} not found; run `kbt fetch runtime-tools` (network) or install it")
        return str(found)

    @property
    def context(self) -> str:
        return f"kind-{self.cluster}"

    def kubectl(self, *args: str, stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return subprocess.run([self.exe("kubectl"), "--context", self.context, *args], input=stdin,
                              capture_output=True, text=True, timeout=timeout)

    def get_json(self, *args: str) -> dict[str, Any]:
        p = self.kubectl("get", *args, "-o", "json")
        if p.returncode != 0:
            raise KbtError(f"kubectl get {' '.join(args)}: {p.stderr.strip()[:300]}")
        return json.loads(p.stdout)


def docker_available() -> tuple[bool, str]:
    docker = shutil.which("docker")
    if docker is None:
        return False, "docker CLI not found"
    p = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        return False, (p.stderr.strip().splitlines() or ["docker daemon not reachable"])[-1]
    return True, p.stdout.strip()


def ensure_safe(kube: Kube) -> None:
    problems = safety.check_local_kind(kube.cluster, kubectl=kube.exe("kubectl"), kind=kube.exe("kind"))
    if problems:
        raise KbtError("safety interlock refused to run:\n  " + "\n  ".join(problems))


def cluster_up(root: Path, cluster: str = DEFAULT_CLUSTER) -> str:
    ok, why = docker_available()
    if not ok:
        raise KbtError(f"Docker is not available ({why}); the runtime stage cannot run here")
    env = load_yaml(root / "specs" / "envs" / "psa.yaml")["cluster"]
    kube = Kube(root, cluster)
    p = subprocess.run([kube.exe("kind"), "create", "cluster", "--name", cluster, "--image", env["node_image"],
                        "--config", str(root / env["kind_config"]), "--wait", "120s"],
                       capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        raise KbtError(f"kind create cluster failed: {p.stderr.strip()[-800:]}")
    ensure_safe(kube)
    return f"cluster {cluster} ready ({env['node_image']})"


def cluster_down(root: Path, cluster: str = DEFAULT_CLUSTER) -> str:
    kube = Kube(root, cluster)
    p = subprocess.run([kube.exe("kind"), "delete", "cluster", "--name", cluster],
                       capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        raise KbtError(f"kind delete cluster failed: {p.stderr.strip()[-500:]}")
    return f"cluster {cluster} deleted"


def _ns_manifest(name: str, labels: dict[str, str]) -> str:
    return dump_yaml({"apiVersion": "v1", "kind": "Namespace",
                      "metadata": {"name": name, "labels": {"app.kubernetes.io/part-of": "kbt", **labels}}})


def _cleanup(kube: Kube, ns: str) -> None:
    kube.kubectl("delete", "namespace", ns, "--wait=false", "--ignore-not-found")


def gate_case(kube: Kube, case: Case) -> dict[str, Any]:
    """Validity gate: server-side dry run in a namespace without PSA labels (DESIGN §5.2)."""
    ns = case.record["namespace"] + "-g"
    manifest = dict(case.manifest)
    manifest["metadata"] = {**manifest["metadata"], "namespace": ns}
    try:
        p = kube.kubectl("apply", "-f", "-", stdin=_ns_manifest(ns, {}))
        if p.returncode != 0:
            return {"case": case.id, "dry_run_server": "error", "message": p.stderr.strip()[:500]}
        p = kube.kubectl("apply", "--dry-run=server", "-f", "-", stdin=dump_yaml(manifest))
        status = "pass" if p.returncode == 0 else "fail"
        return {"case": case.id, "dry_run_server": status, "message": (p.stderr or "").strip()[:500]}
    finally:
        _cleanup(kube, ns)


def run_case(kube: Kube, case: Case, env_name: str, env: dict[str, Any], timeouts: dict[str, int],
             rules: list[observe.ReasonRule], repeat: int, poll: float = 2.0) -> dict[str, Any]:
    """Run one case in one environment (DESIGN §7.3 runtime 1-3, 6)."""
    ns = f"{case.record['namespace']}-{env_name[:1]}{repeat}"
    manifest = dict(case.manifest)
    manifest["metadata"] = {**manifest["metadata"], "namespace": ns}
    kind = case.record["kind"]
    obs: dict[str, Any] = {"case": case.id, "env": env_name, "repeat": repeat, "kind": kind}
    t0 = time.monotonic()
    try:
        p = kube.kubectl("apply", "-f", "-", stdin=_ns_manifest(ns, env.get("namespace_labels") or {}))
        if p.returncode != 0:
            return {**obs, "result": "error", "reason": None, "message": p.stderr.strip()[:500]}
        p = kube.kubectl("apply", "-f", "-", stdin=dump_yaml(manifest))
        obs["warnings"] = [ln for ln in (p.stderr or "").splitlines() if ln.startswith("Warning:")]
        if p.returncode != 0:
            result, reason = observe.decide_apply_failure(p.stderr, rules)
            return {**obs, "result": result, "reason": reason, "message": p.stderr.strip()[:500],
                    "seconds": round(time.monotonic() - t0, 2)}
        if kind == "CronJob":
            p = kube.kubectl("create", "job", "w-run", "--from=cronjob/w", "-n", ns)
            if p.returncode != 0:
                result, reason = observe.decide_apply_failure(p.stderr, rules)
                return {**obs, "result": result, "reason": reason, "message": p.stderr.strip()[:500],
                        "seconds": round(time.monotonic() - t0, 2)}
        if kind == "Pod":
            return {**obs, "result": "allow", "reason": None, "message": "pod created",
                    "seconds": round(time.monotonic() - t0, 2)}
        limit = timeouts.get(kind, timeouts.get("default", 120))
        while time.monotonic() - t0 < limit:
            decided = observe.decide_workload(kube.get_json("pods", "-n", ns), kube.get_json("events", "-n", ns), rules)
            if decided:
                result, reason, msg = decided
                return {**obs, "result": result, "reason": reason, "message": msg[:500],
                        "seconds": round(time.monotonic() - t0, 2)}
            time.sleep(poll)
        return {**obs, "result": "error", "reason": None, "message": f"undecided after {limit}s",
                "seconds": round(time.monotonic() - t0, 2)}
    finally:
        _cleanup(kube, ns)


def run_runtime(root: Path, cases: list[Case], env_names: list[str], *, cluster: str = DEFAULT_CLUSTER,
                repeats: int = 1, workers: int = 4, max_minutes: float = 30.0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run cases x envs x repeats. Stops scheduling new work after max_minutes."""
    kube = Kube(root, cluster)
    ensure_safe(kube)
    spec = load_yaml(root / "specs" / "envs" / "psa.yaml")
    envs = spec["envs"]
    unknown = set(env_names) - set(envs)
    if unknown:
        raise KbtError(f"unknown envs {sorted(unknown)}")
    rules = observe.load_reason_rules(root)
    jobs = [(c, e, r) for e in env_names for r in range(repeats) for c in cases]
    deadline = time.monotonic() + max_minutes * 60
    results: list[dict[str, Any]] = []
    skipped = 0

    def work(job: tuple[Case, str, int]) -> dict[str, Any] | None:
        if time.monotonic() > deadline:
            return None
        c, e, r = job
        return run_case(kube, c, e, envs[e], spec["timeouts"], rules, r)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(work, jobs):
            if res is None:
                skipped += 1
            else:
                results.append(res)
    meta = {"jobs": len(jobs), "completed": len(results), "skipped_after_time_limit": skipped,
            "time_limit_minutes": max_minutes, "cluster": cluster, "node_image": spec["cluster"]["node_image"]}
    return results, meta


def run_gate(root: Path, cases: list[Case], *, cluster: str = DEFAULT_CLUSTER, workers: int = 4) -> list[dict[str, Any]]:
    kube = Kube(root, cluster)
    ensure_safe(kube)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda c: gate_case(kube, c), cases))

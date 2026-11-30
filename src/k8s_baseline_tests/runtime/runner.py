"""Opt-in runtime stage: validity gate and PSA runs on a local kind cluster.

Nothing here runs unless the user calls `kbt cluster`, `kbt gate` or
`kbt runtime`; the default test suite never imports a live cluster. Every
entry point first passes the safety interlock (safety.py).
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..cases import Case
from ..static.tools import cache_dir, find_binary
from ..util import KbtError, dump_yaml, load_yaml, sha256_file
from . import observe, safety

DEFAULT_CLUSTER = "kbt-v01"
# Kept message length. A PSA denial lists every failed check in one line; with
# several checks it passes 500 characters, and a shorter cut loses checks the
# PSA differential (psa_diff.py) needs.
MAX_MESSAGE = 4000
# Transient API failures (observe.TRANSIENT_RE, subprocess timeouts) are retried
# with exponential backoff: RETRY_ATTEMPTS calls in all, waiting 2, 4, 8 s.
RETRY_ATTEMPTS = 4
RETRY_BACKOFF = 2.0


def kubeconfig_path(root: Path) -> Path:
    """kbt's own kubeconfig (never ~/.kube/config): KBT_KUBECONFIG or <cache>/kubeconfig.

    `kind create cluster` writes the new context here, and every kubectl call
    reads only this file, so other clusters in the user's kubeconfig are never
    visible to the runtime stage.
    """
    return Path(os.environ.get("KBT_KUBECONFIG") or cache_dir(root) / "kubeconfig")


def tool_env(root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["KUBECONFIG"] = str(kubeconfig_path(root))
    return env


def docker_exe() -> str | None:
    """Docker CLI: KBT_DOCKER, else `docker` on PATH (Rancher Desktop: ~/.rd/bin/docker)."""
    return os.environ.get("KBT_DOCKER") or shutil.which("docker")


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
                              capture_output=True, text=True, timeout=timeout, env=tool_env(self.root))

    def get_json(self, *args: str) -> dict[str, Any]:
        p = self.kubectl("get", *args, "-o", "json")
        if p.returncode != 0:
            raise KbtError(f"kubectl get {' '.join(args)}: {p.stderr.strip()[:300]}")
        return json.loads(p.stdout)


def docker_available() -> tuple[bool, str]:
    docker = docker_exe()
    if docker is None:
        return False, "docker CLI not found (set KBT_DOCKER or put docker on PATH)"
    p = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        return False, (p.stderr.strip().splitlines() or ["docker daemon not reachable"])[-1]
    return True, p.stdout.strip()


def ensure_safe(kube: Kube) -> None:
    env = tool_env(kube.root)
    problems = safety.check_local_kind(kube.cluster, kubectl=kube.exe("kubectl"), kind=kube.exe("kind"),
                                       docker=docker_exe() or "docker", run=lambda argv: safety.default_run(argv, env))
    if problems:
        raise KbtError("safety interlock refused to run:\n  " + "\n  ".join(problems))


def pinned_manifest(text: str, images: dict[str, str]) -> str:
    """Rewrite `image: <tag>` lines to `<tag>@<digest>`; every image must be pinned."""
    def sub(m: re.Match[str]) -> str:
        ref = m.group(2).strip().strip('"')
        if "@sha256:" in ref:
            return m.group(0)
        if ref not in images:
            raise KbtError(f"manifest image {ref} has no pinned digest in specs/envs/cni.yaml")
        return f"{m.group(1)}{ref}@{images[ref]}"
    return re.sub(r"^(\s*(?:-\s+)?image:\s*)(\S+)\s*$", sub, text, flags=re.M)


POOL_RE = re.compile(r'^(\s*)# - name: CALICO_IPV4POOL_CIDR\n\s*#   value: "[^"]*"$', re.M)


def set_pool_cidr(text: str, cidr: str) -> str:
    """Enable CALICO_IPV4POOL_CIDR=<cidr> in the upstream manifest (commented out there)."""
    new, n = POOL_RE.subn(lambda m: f'{m.group(1)}- name: CALICO_IPV4POOL_CIDR\n{m.group(1)}  value: "{cidr}"', text)
    if n != 1:
        raise KbtError(f"expected one commented CALICO_IPV4POOL_CIDR in the Calico manifest, found {n}")
    return new


def cni_spec(root: Path, cni: str) -> dict[str, Any]:
    spec = load_yaml(root / "specs" / "envs" / "cni.yaml")["cnis"]
    if cni not in spec:
        raise KbtError(f"unknown CNI {cni}; known: {sorted(spec)}")
    return spec[cni]


def install_cni(root: Path, kube: Kube, cni: str) -> str:
    spec = cni_spec(root, cni)
    if not spec.get("manifest"):
        return f"{cni}: built into the node image"
    item = load_yaml(root / "specs" / "downloads.yaml")["cni"][spec["manifest"]]
    path = cache_dir(root) / item["dest"]
    if not path.is_file():
        raise KbtError(f"{path} missing; run `kbt fetch cni` (network)")
    if sha256_file(path) != item["sha256"]:
        raise KbtError(f"{path}: checksum mismatch, run `kbt fetch cni` again")
    text = pinned_manifest(path.read_text(encoding="utf-8"), spec["images"])
    if spec.get("pod_subnet"):
        text = set_pool_cidr(text, spec["pod_subnet"])
    p = kube.kubectl("apply", "--server-side", "-f", "-", stdin=text, timeout=300)
    if p.returncode != 0:
        raise KbtError(f"{cni} install failed: {p.stderr.strip()[-800:]}")
    for ns, obj in spec.get("rollout") or []:
        p = kube.kubectl("rollout", "status", "-n", ns, obj, "--timeout=600s", timeout=660)
        if p.returncode != 0:
            raise KbtError(f"{cni}: {obj} not ready: {p.stderr.strip()[-500:]}")
    p = kube.kubectl("wait", "--for=condition=Ready", "nodes", "--all", "--timeout=300s", timeout=330)
    if p.returncode != 0:
        raise KbtError(f"{cni}: nodes not Ready: {p.stderr.strip()[-500:]}")
    if spec.get("pod_subnet"):
        p = kube.kubectl("get", "ippools.crd.projectcalico.org", "-o", "jsonpath={.items[*].spec.cidr}")
        if p.returncode != 0 or p.stdout.split() != [spec["pod_subnet"]]:
            raise KbtError(f"{cni}: IPPool is {p.stdout.strip() or p.stderr.strip()!r}, expected {spec['pod_subnet']}")
    return f"{cni} {item['version']} installed (images pinned by digest, pool {spec.get('pod_subnet', 'default')})"


def cluster_up(root: Path, cluster: str = DEFAULT_CLUSTER, cni: str = "kindnet") -> str:
    ok, why = docker_available()
    if not ok:
        raise KbtError(f"Docker is not available ({why}); the runtime stage cannot run here")
    env = load_yaml(root / "specs" / "envs" / "psa.yaml")["cluster"]
    kind_config = cni_spec(root, cni)["kind_config"]
    kube = Kube(root, cluster)
    kcfg = kubeconfig_path(root)
    kcfg.parent.mkdir(parents=True, exist_ok=True)
    p = subprocess.run([kube.exe("kind"), "create", "cluster", "--name", cluster, "--image", env["node_image"],
                        "--config", str(root / kind_config), "--kubeconfig", str(kcfg),
                        *(["--wait", "120s"] if cni == "kindnet" else [])],
                       capture_output=True, text=True, timeout=900, env=tool_env(root))
    if p.returncode != 0:
        raise KbtError(f"kind create cluster failed: {p.stderr.strip()[-800:]}")
    ensure_safe(kube)
    msg = install_cni(root, kube, cni)
    return f"cluster {cluster} ready ({env['node_image']}); {msg}"


def cluster_down(root: Path, cluster: str = DEFAULT_CLUSTER) -> str:
    kube = Kube(root, cluster)
    p = subprocess.run([kube.exe("kind"), "delete", "cluster", "--name", cluster,
                        "--kubeconfig", str(kubeconfig_path(root))],
                       capture_output=True, text=True, timeout=300, env=tool_env(root))
    if p.returncode != 0:
        raise KbtError(f"kind delete cluster failed: {p.stderr.strip()[-500:]}")
    return f"cluster {cluster} deleted"


def kubectl_retry(kube: Any, *args: str, stdin: str | None = None, timeout: int = 120,
                  attempts: int = RETRY_ATTEMPTS) -> tuple[subprocess.CompletedProcess[str], int]:
    """kubectl with retries for transient failures only. Returns (last result, retries used).

    An admission denial, a validation error or any other non-transient failure is
    returned at once. A subprocess timeout on the last attempt is re-raised.
    """
    for i in range(attempts):
        last = i == attempts - 1
        try:
            p = kube.kubectl(*args, stdin=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            if last:
                raise
            time.sleep(RETRY_BACKOFF * 2 ** i)
            continue
        if p.returncode == 0 or last or not observe.is_transient(p.stderr or ""):
            return p, i
        time.sleep(RETRY_BACKOFF * 2 ** i)
    raise AssertionError("unreachable")


# The runtime `apply` skips kubectl's client-side schema validation: the validity
# gate already validated the same manifest with a server dry run, and the
# client-side check downloads the OpenAPI document on every call, which failed
# under load on a real run (IMPL-REVIEW v0.2 M-1: 99 of 108 errors).
APPLY = ("apply", "--validate=false", "-f", "-")


def _ns_manifest(name: str, labels: dict[str, str]) -> str:
    return dump_yaml({"apiVersion": "v1", "kind": "Namespace",
                      "metadata": {"name": name, "labels": {"app.kubernetes.io/part-of": "kbt", **labels}}})


def runtime_namespace(case_ns: str, env_name: str, repeat: int) -> str:
    """Namespace for one (case, env, repeat): unique per env (full name hashed), DNS-1123 label."""
    code = hashlib.sha256(env_name.encode()).hexdigest()[:6]
    return f"{case_ns}-{code}-{repeat}"


def wait_namespace_absent(kube: Any, ns: str, *, timeout: float = 120.0, poll: float = 2.0) -> bool:
    """Wait until a (possibly Terminating) namespace of the same name is gone."""
    t0 = time.monotonic()
    while True:
        p = kube.kubectl("get", "namespace", ns, "--ignore-not-found", "-o", "name")
        if p.returncode != 0 or not (p.stdout or "").strip():
            return True
        if time.monotonic() - t0 > timeout:
            return False
        time.sleep(poll)


def _cleanup(kube: Any, ns: str) -> None:
    try:
        kube.kubectl("delete", "namespace", ns, "--wait=false", "--ignore-not-found")
    except Exception:  # noqa: BLE001 - best effort; a later run waits for leftovers
        pass  # best effort; a later run waits for leftovers in wait_namespace_absent


def _error(obs: dict[str, Any], exc: BaseException, t0: float) -> dict[str, Any]:
    return {**obs, "result": "error", "reason": None,
            "message": f"{type(exc).__name__}: {str(exc)[:400]}", "seconds": round(time.monotonic() - t0, 2)}


def gate_case(kube: Any, case: Case) -> dict[str, Any]:
    """Validity gate: server-side dry run in a namespace without PSA labels (DESIGN §5.2)."""
    ns = runtime_namespace(case.record["namespace"], "gate", 0)
    manifest = dict(case.manifest)
    manifest["metadata"] = {**manifest["metadata"], "namespace": ns}
    t0 = time.monotonic()
    try:
        if not wait_namespace_absent(kube, ns):
            return {"case": case.id, "dry_run_server": "error", "message": f"namespace {ns} still terminating"}
        p = kube.kubectl("apply", "-f", "-", stdin=_ns_manifest(ns, {}))
        if p.returncode != 0:
            return {"case": case.id, "dry_run_server": "error", "message": p.stderr.strip()[:MAX_MESSAGE]}
        p = kube.kubectl("apply", "--dry-run=server", "-f", "-", stdin=dump_yaml(manifest))
        status = "pass" if p.returncode == 0 else "fail"
        return {"case": case.id, "dry_run_server": status, "message": (p.stderr or "").strip()[:MAX_MESSAGE]}
    except Exception as exc:  # noqa: BLE001 - one case must not abort the gate run
        e = _error({}, exc, t0)
        return {"case": case.id, "dry_run_server": "error", "message": e["message"]}
    finally:
        _cleanup(kube, ns)


def run_case(kube: Any, case: Case, env_name: str, env: dict[str, Any], timeouts: dict[str, int],
             rules: list[observe.ReasonRule], repeat: int, poll: float = 2.0) -> dict[str, Any]:
    """Run one case in one environment (DESIGN §7.3 runtime 1-3, 6). Never raises."""
    ns = runtime_namespace(case.record["namespace"], env_name, repeat)
    manifest = dict(case.manifest)
    manifest["metadata"] = {**manifest["metadata"], "namespace": ns}
    kind = case.record["kind"]
    obs: dict[str, Any] = {"case": case.id, "env": env_name, "repeat": repeat, "kind": kind, "namespace": ns}
    t0 = time.monotonic()

    def done(result: str, reason: str | None, message: str) -> dict[str, Any]:
        return {**obs, "result": result, "reason": reason, "message": message[:MAX_MESSAGE],
                "seconds": round(time.monotonic() - t0, 2)}

    retries = 0

    def call(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        nonlocal retries
        p, n = kubectl_retry(kube, *args, stdin=stdin)
        retries += n
        obs["retries"] = retries
        return p

    obs["retries"] = 0
    try:
        if not wait_namespace_absent(kube, ns):
            return done("error", None, f"namespace {ns} still terminating")
        p = call(*APPLY, stdin=_ns_manifest(ns, env.get("namespace_labels") or {}))
        if p.returncode != 0:
            return done("error", None, p.stderr.strip())
        p = call(*APPLY, stdin=dump_yaml(manifest))
        obs["warnings"] = [ln for ln in (p.stderr or "").splitlines() if ln.startswith("Warning:")]
        if p.returncode != 0:
            result, reason = observe.decide_apply_failure(p.stderr, rules)
            return done(result, reason, p.stderr.strip())
        if kind == "CronJob":
            p = call("create", "job", "w-run", "--from=cronjob/w", "-n", ns)
            # a retried create may find the Job a lost response already created
            if p.returncode != 0 and not (retries and "AlreadyExists" in (p.stderr or "")):
                result, reason = observe.decide_apply_failure(p.stderr, rules)
                return done(result, reason, p.stderr.strip())
        if kind == "Pod":
            return done("allow", None, "pod created")
        limit = timeouts.get(kind, timeouts.get("default", 120))
        while time.monotonic() - t0 < limit:
            pods = call("get", "pods", "-n", ns, "-o", "json")
            events = call("get", "events", "-n", ns, "-o", "json")
            if pods.returncode == 0 and events.returncode == 0:
                decided = observe.decide_workload(json.loads(pods.stdout), json.loads(events.stdout), rules)
                if decided:
                    result, reason, msg = decided
                    return done(result, reason, msg)
            elif not (observe.is_transient(pods.stderr or "") or observe.is_transient(events.stderr or "")):
                return done("error", None, ((pods.stderr or "") + (events.stderr or "")).strip())
            time.sleep(poll)
        return done("error", None, f"undecided after {limit}s")
    except Exception as exc:  # noqa: BLE001 - recorded as result "error", the run continues
        return _error(obs, exc, t0)
    finally:
        _cleanup(kube, ns)


def plan_jobs(cases: list[Case], env_names: list[str], *, repeats: int = 1, extra_repeats: int = 0,
              extra_sample: float = 0.0, seed: int = 0) -> list[tuple[Case, str, int]]:
    """All (case, env, repeat) jobs in a seeded random order (DESIGN §7.5).

    Every case runs `repeats` times per env; a seeded sample of `extra_sample` of
    the cases gets `extra_repeats` more. Shuffling spreads a time-limit cut over
    all environments instead of dropping the last ones.
    """
    rng = random.Random(seed)
    ids = sorted(c.id for c in cases)
    n_extra = max(1, round(extra_sample * len(ids))) if extra_repeats and extra_sample > 0 else 0
    sampled = set(rng.sample(ids, min(n_extra, len(ids))))
    jobs = []
    for c in cases:
        n = repeats + (extra_repeats if c.id in sampled else 0)
        for e in env_names:
            for r in range(n):
                jobs.append((c, e, r))
    rng.shuffle(jobs)
    return jobs


def _done_keys(out_file: Path | None) -> set[tuple[str, str, int]]:
    if out_file is None or not out_file.is_file():
        return set()
    keys = set()
    for ln in out_file.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            o = json.loads(ln)
            keys.add((o["case"], o["env"], int(o.get("repeat", 0))))
    return keys


def run_runtime(root: Path, cases: list[Case], env_names: list[str], *, cluster: str = DEFAULT_CLUSTER,
                repeats: int = 1, extra_repeats: int = 0, extra_sample: float = 0.0, seed: int = 0,
                workers: int = 4, max_minutes: float = 30.0, out_file: Path | None = None,
                resume: bool = False, kube: Any = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run cases x envs x repeats; append each observation to out_file as it finishes.

    Stops scheduling new work after max_minutes. With resume=True, jobs already in
    out_file are skipped (the file is kept); otherwise out_file is truncated.
    """
    kube = kube if kube is not None else Kube(root, cluster)
    ensure_safe(kube)
    spec = load_yaml(root / "specs" / "envs" / "psa.yaml")
    envs = spec["envs"]
    unknown = set(env_names) - set(envs)
    if unknown:
        raise KbtError(f"unknown envs {sorted(unknown)}")
    rules = observe.load_reason_rules(root)
    all_jobs = plan_jobs(cases, env_names, repeats=repeats, extra_repeats=extra_repeats,
                         extra_sample=extra_sample, seed=seed)
    done = _done_keys(out_file) if resume else set()
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        if not resume:
            out_file.write_text("", encoding="utf-8")
    jobs = [j for j in all_jobs if (j[0].id, j[1], j[2]) not in done]
    deadline = time.monotonic() + max_minutes * 60
    results: list[dict[str, Any]] = []
    lock = threading.Lock()
    skipped = 0

    def work(job: tuple[Case, str, int]) -> dict[str, Any] | None:
        if time.monotonic() > deadline:
            return None
        c, e, r = job
        res = run_case(kube, c, e, envs[e], spec["timeouts"], rules, r)
        if out_file is not None:
            with lock, open(out_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(res, sort_keys=True) + "\n")
        return res

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for res in pool.map(work, jobs):
            if res is None:
                skipped += 1
            else:
                results.append(res)
    per_env = {e: {"planned": sum(1 for j in all_jobs if j[1] == e), "completed": 0} for e in env_names}
    for key in done:
        if key[1] in per_env:
            per_env[key[1]]["completed"] += 1
    for res in results:
        per_env[res["env"]]["completed"] += 1
    meta = {"jobs": len(all_jobs), "completed": len(results) + len(done), "resumed_skipped": len(done),
            "skipped_after_time_limit": skipped, "time_limit_minutes": max_minutes, "cluster": cluster,
            "node_image": spec["cluster"]["node_image"], "per_env": per_env, "seed": seed}
    return results, meta


def run_gate(root: Path, cases: list[Case], *, cluster: str = DEFAULT_CLUSTER, workers: int = 4,
             kube: Any = None) -> list[dict[str, Any]]:
    kube = kube if kube is not None else Kube(root, cluster)
    ensure_safe(kube)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda c: gate_case(kube, c), cases))

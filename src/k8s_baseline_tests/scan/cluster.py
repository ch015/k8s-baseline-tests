"""Read-only cluster snapshot for `kbt scan cluster`.

Every kubectl call goes through ReadOnlyKubectl, which refuses any verb other
than get / version / api-resources / `config view` / `auth can-i` before a
process is started. kubectl (not a Python client) is used so that every
kubeconfig auth method the user already has (exec plugins, OIDC, cloud
helpers) works unchanged.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .model import ClusterAccessError, Obj, WriteRefused

READ_VERBS = frozenset({"get", "version", "api-resources"})
SUB_VERBS = {"config": frozenset({"view", "current-context", "get-contexts"}), "auth": frozenset({"can-i"})}
# Flags that take a value, so the value is not mistaken for the verb.
VALUE_FLAGS = frozenset({"--context", "--kubeconfig", "-n", "--namespace", "--request-timeout", "-o", "--output",
                         "--chunk-size", "-l", "--selector", "--field-selector", "-c", "--cluster", "--user"})
FORBIDDEN_FLAGS = ("--watch", "-w", "--watch-only", "--raw", "--as", "--as-group", "--as-uid", "--edit")

# (resource, namespaced). Fetched with one `kubectl get` each.
RESOURCES: tuple[tuple[str, bool], ...] = (
    ("namespaces", False),
    ("pods", True),
    ("deployments.apps", True),
    ("statefulsets.apps", True),
    ("daemonsets.apps", True),
    ("replicasets.apps", True),
    ("replicationcontrollers", True),
    ("jobs.batch", True),
    ("cronjobs.batch", True),
    ("serviceaccounts", True),
    ("networkpolicies.networking.k8s.io", True),
    ("limitranges", True),
    ("roles.rbac.authorization.k8s.io", True),
    ("rolebindings.rbac.authorization.k8s.io", True),
    ("clusterroles.rbac.authorization.k8s.io", False),
    ("clusterrolebindings.rbac.authorization.k8s.io", False),
)

Runner = Callable[..., subprocess.CompletedProcess]


def verb_of(args: tuple[str, ...]) -> list[str]:
    """Positional words of a kubectl argument list (flags and their values removed)."""
    words, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in VALUE_FLAGS:
                skip = True
            continue
        words.append(a)
    return words


def check_read_only(args: tuple[str, ...]) -> None:
    words = verb_of(args)
    if not words:
        raise WriteRefused("kubectl call without a verb")
    verb = words[0]
    if verb in SUB_VERBS:
        if len(words) < 2 or words[1] not in SUB_VERBS[verb]:
            raise WriteRefused(f"kubectl {' '.join(words[:2])} is not a read-only call; kbt scan only reads")
        return
    if verb not in READ_VERBS:
        raise WriteRefused(f"kubectl {verb} refused: kbt scan cluster only uses get/list (read-only)")
    for a in args:
        if a in FORBIDDEN_FLAGS or a.split("=", 1)[0] in FORBIDDEN_FLAGS:
            raise WriteRefused(f"kubectl flag {a} refused in read-only mode")


@dataclass
class ReadOnlyKubectl:
    kubectl: str = "kubectl"
    context: str | None = None
    kubeconfig: str | None = None
    request_timeout: str = "60s"
    runner: Runner = subprocess.run
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def base(self) -> list[str]:
        cmd = [self.kubectl]
        if self.kubeconfig:
            cmd += ["--kubeconfig", self.kubeconfig]
        if self.context:
            cmd += ["--context", self.context]
        return cmd

    def run(self, *args: str, timeout: float = 300) -> subprocess.CompletedProcess:
        check_read_only(args)
        self.calls.append(args)
        try:
            return self.runner(self.base() + list(args), capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            raise ClusterAccessError(f"kubectl not found ({self.kubectl}); install kubectl or pass --kubectl PATH") from None
        except subprocess.TimeoutExpired:
            raise ClusterAccessError(f"kubectl {' '.join(args[:3])} timed out after {timeout:.0f}s") from None


def resolve_kubectl(explicit: str | None) -> str:
    if explicit:
        return explicit
    found = shutil.which("kubectl")
    if not found:
        raise ClusterAccessError("kubectl not found on PATH; install it or pass --kubectl PATH")
    return found


def target_info(kc: ReadOnlyKubectl) -> dict[str, Any]:
    """Context, server and user from the kubeconfig (local file only, no API call)."""
    p = kc.run("config", "view", "--minify", "-o", "json", timeout=30)
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip()
        raise ClusterAccessError(f"cannot resolve kubeconfig context {kc.context or '(current)'}: {msg}")
    cfg = json.loads(p.stdout or "{}")
    ctx = (cfg.get("contexts") or [{}])[0]
    cl = (cfg.get("clusters") or [{}])[0]
    return {"context": ctx.get("name") or cfg.get("current-context"),
            "cluster": (ctx.get("context") or {}).get("cluster"),
            "user": (ctx.get("context") or {}).get("user"),
            "server": (cl.get("cluster") or {}).get("server"),
            "default_namespace": (ctx.get("context") or {}).get("namespace")}


def server_version(kc: ReadOnlyKubectl) -> dict[str, Any]:
    p = kc.run("version", "-o", "json", f"--request-timeout={kc.request_timeout}", timeout=90)
    try:
        data = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        data = {}
    if not data.get("serverVersion"):
        msg = (p.stderr or "").strip() or "no serverVersion in `kubectl version` output"
        raise ClusterAccessError(f"cannot reach the API server: {msg}")
    sv = data["serverVersion"]
    return {"gitVersion": sv.get("gitVersion"), "platform": sv.get("platform")}


def _classify(stderr: str) -> str:
    s = stderr.lower()
    if "forbidden" in s:
        return "forbidden"
    if "doesn't have a resource type" in s or "the server could not find the requested resource" in s:
        return "absent"
    return "error"


@dataclass
class Snapshot:
    objects: list[Obj]
    coverage: dict[str, Any]
    seconds: float


def fetch(kc: ReadOnlyKubectl, *, namespaces: list[str] | None = None, chunk_size: int = 500,
          workers: int = 4) -> Snapshot:
    """List every resource in RESOURCES. Forbidden or unknown types are recorded, not fatal."""
    t0 = time.monotonic()
    jobs: list[tuple[str, str | None]] = []
    for res, namespaced in RESOURCES:
        if namespaced and namespaces:
            jobs += [(res, ns) for ns in namespaces]
        elif res == "namespaces" and namespaces:
            jobs += [(f"namespaces/{ns}", None) for ns in namespaces]
        else:
            jobs.append((res, None))

    def one(job: tuple[str, str | None]) -> tuple[str, str | None, subprocess.CompletedProcess]:
        res, ns = job
        scope = ["-n", ns] if ns else (["--all-namespaces"] if any(r == res and n for r, n in RESOURCES) else [])
        args = ("get", res, *scope, "-o", "json", f"--chunk-size={chunk_size}",
                f"--request-timeout={kc.request_timeout}")
        return res, ns, kc.run(*args, timeout=900)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(one, jobs))
    objects: list[Obj] = []
    counts: dict[str, int] = {}
    not_readable: dict[str, str] = {}
    not_available: list[str] = []
    errors: dict[str, str] = {}
    for res, ns, p in results:
        label = f"{res}" + (f" -n {ns}" if ns else "")
        if p.returncode != 0:
            why = _classify(p.stderr or "")
            msg = (p.stderr or "").strip().splitlines()[-1:] or [""]
            if why == "forbidden":
                not_readable[label] = msg[0][:300]
            elif why == "absent":
                not_available.append(label)
            else:
                errors[label] = msg[0][:300]
            continue
        data = json.loads(p.stdout or "{}")
        items = data.get("items") if "items" in data else [data]
        for it in items or []:
            objects.append(Obj(it, source="cluster"))
        counts[label] = len(items or [])
    if errors and not objects:
        first = next(iter(errors.values()))
        raise ClusterAccessError(f"could not list any resource: {first}")
    if not objects and not_readable and len(not_readable) == len(jobs):
        raise ClusterAccessError("every list call was forbidden; the credentials cannot list these resources "
                                 "cluster-wide. If they can read only some namespaces, pass -n <namespace> "
                                 "(repeatable); cluster-scoped objects are then reported as not readable.")
    cov = {"listed": counts, "not_readable": not_readable, "not_available": sorted(not_available),
           "errors": errors, "kubectl_calls": len(jobs)}
    return Snapshot(objects, cov, time.monotonic() - t0)

"""Opt-in runtime probe for `kbt scan cluster --probe`.

Creates one dedicated namespace (kbt-probe-<8 hex>, labelled
app.kubernetes.io/managed-by=kbt-probe), runs three checks in it and deletes
it. Nothing outside that namespace is written: every write goes through
ProbeKubectl, which checks the target namespace before running kubectl.

  psa-default    a privileged pod in the namespace without Pod Security labels
                 (admitted -> the cluster-wide default level is privileged)
  psa-enforce    the same pod after labelling enforce=restricted
                 (admitted -> Pod Security admission is not enforcing)
                 Both PSA checks use `create --dry-run=server`: admission runs
                 exactly as for a real create, but no privileged container is
                 ever started in the user's cluster.
  netpol         client -> server connection before and after a deny-all
                 ingress NetworkPolicy (still open -> the CNI ignores policies)
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any

import yaml

from .cluster import ReadOnlyKubectl
from .model import ClusterAccessError, Finding, Obj, WriteRefused
from .rules import BY_ID

# registry.k8s.io e2e test image (Apache-2.0), same pin as the NetworkPolicy benchmark.
DEFAULT_IMAGE = ("registry.k8s.io/e2e-test-images/agnhost:2.66.1"
                 "@sha256:6e2eef87d0dc77e070a7549bc5fdfa290c0fefe3359eb33c2ad1eda692fe66a4")
NS_RE = re.compile(r"^kbt-probe-[0-9a-f]{8}$")
MANAGED = {"app.kubernetes.io/managed-by": "kbt-probe"}
PSS_ENFORCE = "pod-security.kubernetes.io/enforce"


def new_namespace() -> str:
    return f"kbt-probe-{secrets.token_hex(4)}"


def _restricted_sc() -> dict[str, Any]:
    return {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "runAsNonRoot": True,
            "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}}


def pod(ns: str, name: str, image: str, args: list[str], *, privileged: bool = False,
        labels: dict[str, str] | None = None) -> dict[str, Any]:
    sc = {"privileged": True} if privileged else _restricted_sc()
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": ns, "labels": {**MANAGED, **(labels or {})}},
            "spec": {"automountServiceAccountToken": False, "terminationGracePeriodSeconds": 0,
                     "restartPolicy": "Never",
                     "containers": [{"name": "c", "image": image, "args": args, "securityContext": sc,
                                     "resources": {"requests": {"cpu": "10m", "memory": "16Mi"},
                                                   "limits": {"memory": "64Mi"}}}]}}


def deny_all(ns: str, selector: dict[str, str]) -> dict[str, Any]:
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "kbt-probe-deny-ingress", "namespace": ns, "labels": dict(MANAGED)},
            "spec": {"podSelector": {"matchLabels": selector}, "policyTypes": ["Ingress"]}}


@dataclass
class ProbeKubectl:
    """Writes only inside one kbt-probe-* namespace; reads go through the read-only guard."""

    ro: ReadOnlyKubectl
    namespace: str
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not NS_RE.match(self.namespace):
            raise WriteRefused(f"probe namespace {self.namespace!r} does not match {NS_RE.pattern}")

    def _run(self, args: list[str], *, stdin: str | None = None, timeout: float = 120) -> subprocess.CompletedProcess:
        self.calls.append(tuple(args))
        try:
            return self.ro.runner(self.ro.base() + args, capture_output=True, text=True, timeout=timeout,
                                  input=stdin)
        except subprocess.TimeoutExpired:
            # IMPL-REVIEW v0.3 m-4: a slow API server makes the check inconclusive, it must not
            # end the run with a traceback before the namespace is deleted.
            return subprocess.CompletedProcess(args, 124, "", f"kubectl {args[0]} timed out after {timeout:.0f}s")

    def check_object(self, o: dict[str, Any]) -> None:
        kind, meta = o.get("kind"), o.get("metadata") or {}
        if kind == "Namespace":
            if meta.get("name") != self.namespace:
                raise WriteRefused(f"probe may only create namespace {self.namespace}, not {meta.get('name')}")
        elif meta.get("namespace") != self.namespace:
            raise WriteRefused(f"probe object {kind}/{meta.get('name')} is outside namespace {self.namespace}")
        if kind not in ("Namespace", "Pod", "NetworkPolicy"):
            raise WriteRefused(f"probe does not create {kind}")

    def create(self, obj: dict[str, Any], *, dry_run: bool = False) -> subprocess.CompletedProcess:
        self.check_object(obj)
        extra = ["--dry-run=server"] if dry_run else []
        return self._run(["create", *extra, "-f", "-"], stdin=yaml.safe_dump(obj, sort_keys=False))

    def label_namespace(self, labels: dict[str, str | None]) -> subprocess.CompletedProcess:
        args = [f"{k}-" if v is None else f"{k}={v}" for k, v in labels.items()]
        return self._run(["label", "namespace", self.namespace, "--overwrite", *args])

    def delete_pod(self, name: str) -> subprocess.CompletedProcess:
        return self._run(["delete", "pod", name, "-n", self.namespace, "--wait=false", "--ignore-not-found"])

    def delete_namespace(self) -> subprocess.CompletedProcess:
        return self._run(["delete", "namespace", self.namespace, "--wait=false", "--ignore-not-found"])

    def exec(self, pod_name: str, *cmd: str, timeout: float = 30) -> subprocess.CompletedProcess:
        return self._run(["exec", "-n", self.namespace, pod_name, "--", *cmd], timeout=timeout)

    def wait_ready(self, pod_name: str, seconds: int = 180) -> subprocess.CompletedProcess:
        return self._run(["wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", self.namespace,
                          f"--timeout={seconds}s"], timeout=seconds + 30)

    def get_namespace(self) -> dict[str, Any]:
        p = self.ro.run("get", "namespace", self.namespace, "-o", "json")
        return json.loads(p.stdout) if p.returncode == 0 and p.stdout else {}

    def get_json(self, *args: str) -> dict[str, Any]:
        p = self.ro.run("get", *args, "-n", self.namespace, "-o", "json")
        return json.loads(p.stdout) if p.returncode == 0 and p.stdout else {}


def _out(p: subprocess.CompletedProcess) -> str:
    return ((p.stdout or "") + (p.stderr or "")).strip()


def _admission(p: subprocess.CompletedProcess) -> tuple[str, str]:
    out = _out(p)
    if p.returncode == 0:
        return "admitted", out
    if "violates PodSecurity" in out:
        return "rejected-by-pod-security", out
    if "forbidden" in out.lower() or "denied" in out.lower():
        return "rejected-by-other-admission", out
    return "error", out


def _connect(pk: ProbeKubectl, ip: str) -> tuple[str, str]:
    p = pk.exec("kbt-client", "/agnhost", "connect", f"{ip}:8080", "--timeout=2s")
    out = _out(p)
    if p.returncode == 0:
        return "open", out
    if "TIMEOUT" in out:
        return "blocked", out
    if "REFUSED" in out:
        return "refused", out
    return "error", out


def _wait_gone(ro: ReadOnlyKubectl, ns: str, sleep, seconds: float = 180) -> bool:
    """True once `get namespace` says NotFound (deletion finished, not just requested)."""
    deadline = time.monotonic() + seconds
    while True:
        p = ro.run("get", "namespace", ns, "-o", "name", "--ignore-not-found")
        if p.returncode == 0 and not (p.stdout or "").strip():
            return True
        if time.monotonic() > deadline:
            return False
        sleep(2)


def _wait_sa(pk: ProbeKubectl, seconds: float = 60) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < seconds:
        if pk.get_json("serviceaccount", "default"):
            return True
        time.sleep(1)
    return False


def run(ro: ReadOnlyKubectl, *, context_label: str, image: str = DEFAULT_IMAGE,
        namespace: str | None = None, settle_seconds: float = 30, sleep=time.sleep) -> tuple[dict[str, Any], list[Finding]]:
    ns = namespace or new_namespace()
    pk = ProbeKubectl(ro, ns)
    checks: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    cluster_obj = Obj({"apiVersion": "v1", "kind": "Cluster", "metadata": {"name": context_label}}, source="cluster")
    t0 = time.monotonic()
    cleaned = False
    try:
        p = pk.create({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": dict(MANAGED)}})
        if p.returncode != 0:
            return ({"namespace": ns, "cleaned_up": True, "checks": {"setup": {"result": "error", "evidence": _out(p)}},
                     "seconds": round(time.monotonic() - t0, 2)}, [])
        _wait_sa(pk)

        # 1. cluster default for unlabelled namespaces
        res, ev = _admission(pk.create(pod(ns, "kbt-priv-default", image, ["pause"], privileged=True), dry_run=True))
        checks["psa-default"] = {"result": res, "evidence": ev[:500]}
        if res == "admitted":
            r = BY_ID["KBT-PROBE-PSA-DEFAULT-PRIVILEGED"]
            findings.append(Finding(r.id, r.severity, cluster_obj, r.title, [f"namespace {ns} without labels: {ev[:200]}"]))

        # 2. enforce=restricted must reject the same pod. Only judged once the label is really on the
        # namespace: without patch rights the label call fails, and an unlabelled namespace admitting a
        # privileged pod says nothing about PSA (IMPL-REVIEW v0.3 M-2).
        lp = pk.label_namespace({PSS_ENFORCE: "restricted", f"{PSS_ENFORCE}-version": "latest"})
        labels = ((pk.get_namespace().get("metadata") or {}).get("labels") or {}) if lp.returncode == 0 else {}
        if lp.returncode != 0 or labels.get(PSS_ENFORCE) != "restricted":
            res, ev = "inconclusive", ("could not label the probe namespace enforce=restricted: "
                                       + (_out(lp) or f"labels after the call: {labels}"))
        else:
            res, ev = _admission(pk.create(pod(ns, "kbt-priv-enforced", image, ["pause"], privileged=True),
                                           dry_run=True))
        checks["psa-enforce"] = {"result": res, "evidence": ev[:500]}
        if res == "admitted":
            r = BY_ID["KBT-PROBE-PSA-NOT-ENFORCED"]
            findings.append(Finding(r.id, r.severity, cluster_obj, r.title, [f"enforce=restricted, still admitted: {ev[:200]}"]))

        # 3. NetworkPolicy enforcement (pods are restricted-compliant)
        checks["netpol"] = _netpol(pk, ns, image, settle_seconds, sleep)
        if checks["netpol"]["result"] == "not-enforced":
            r = BY_ID["KBT-PROBE-NETPOL-NOT-ENFORCED"]
            findings.append(Finding(r.id, r.severity, cluster_obj, r.title, [checks["netpol"]["evidence"][:300]]))
    finally:
        d = pk.delete_namespace()
        try:
            cleaned = d.returncode == 0 and _wait_gone(ro, ns, sleep)
        except ClusterAccessError:
            cleaned = False
    return ({"namespace": ns, "image": image, "cleaned_up": cleaned, "checks": checks,
             "seconds": round(time.monotonic() - t0, 2), "kubectl_calls": [list(c) for c in pk.calls]}, findings)


def _netpol(pk: ProbeKubectl, ns: str, image: str, settle: float, sleep) -> dict[str, Any]:
    sel = {"kbt-probe": "server"}
    for obj in (pod(ns, "kbt-server", image, ["netexec", "--http-port=8080"], labels=sel),
                pod(ns, "kbt-client", image, ["pause"])):
        p = pk.create(obj)
        if p.returncode != 0:
            return {"result": "inconclusive", "evidence": f"could not create probe pod: {_out(p)[:300]}"}
    for name in ("kbt-server", "kbt-client"):
        p = pk.wait_ready(name)
        if p.returncode != 0:
            return {"result": "inconclusive", "evidence": f"pod {name} not Ready (image pull?): {_out(p)[:300]}"}
    ip = ((pk.get_json("pod", "kbt-server").get("status") or {}).get("podIP")) or ""
    if not ip:
        return {"result": "inconclusive", "evidence": "server pod has no IP"}
    before, ev = "error", ""
    deadline = time.monotonic() + settle
    while time.monotonic() < deadline:
        before, ev = _connect(pk, ip)
        if before == "open":
            break
        sleep(2)
    if before != "open":
        return {"result": "inconclusive", "evidence": f"baseline connection not open: {before} {ev[:200]}"}
    p = pk.create(deny_all(ns, sel))
    if p.returncode != 0:
        return {"result": "inconclusive", "evidence": f"could not create NetworkPolicy: {_out(p)[:300]}"}
    after, ev2 = "open", ""
    deadline = time.monotonic() + settle
    while time.monotonic() < deadline:
        after, ev2 = _connect(pk, ip)
        if after in ("blocked", "refused"):
            return {"result": "enforced", "evidence": f"before: open; after deny-all: {after} ({ev2[:120]})"}
        sleep(2)
    return {"result": "not-enforced" if after == "open" else "inconclusive",
            "evidence": f"before: open; {settle:.0f}s after deny-all: {after} ({ev2[:120]})"}


def cleanup(ro: ReadOnlyKubectl) -> list[str]:
    """Delete leftover kbt-probe-* namespaces (label managed-by=kbt-probe and matching name only)."""
    p = ro.run("get", "namespaces", "-l", "app.kubernetes.io/managed-by=kbt-probe", "-o", "json")
    if p.returncode != 0:
        return []
    names = [i["metadata"]["name"] for i in json.loads(p.stdout or "{}").get("items") or []]
    done = []
    for n in names:
        if NS_RE.match(n):
            ProbeKubectl(ro, n).delete_namespace()
            done.append(n)
    return done

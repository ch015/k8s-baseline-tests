"""Capture real kubectl outputs from a local kind cluster as test fixtures.

Opt-in maintenance script (needs `kbt cluster up`). Writes
tests/fixtures/kind-v1.37.0/: per resource kind, the apply stderr, and the
pods/events JSON once the controller has decided, plus three error paths
(API validation, terminating namespace, missing CronJob). managedFields,
uids and timestamps are dropped; nothing else is edited.

`--agnhost` captures only agnhost-connect.json: real `agnhost connect` output
for an open port, a port blocked by a NetworkPolicy (kindnet enforces) and a
port nothing listens on. Pod IPs are replaced by POD_IP.

    uv run python scripts/capture_kind_fixtures.py [--agnhost]
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from k8s_baseline_tests import cases
from k8s_baseline_tests.runtime import runner
from k8s_baseline_tests.util import dump_yaml, find_root, write_text

ROOT = find_root()
OUT = ROOT / "tests" / "fixtures" / "kind-v1.37.0"
DROP = {"managedFields", "uid", "resourceVersion", "creationTimestamp", "firstTimestamp", "lastTimestamp",
        "eventTime", "generation", "selfLink"}


def scrub(o):
    if isinstance(o, dict):
        return {k: scrub(v) for k, v in o.items() if k not in DROP}
    if isinstance(o, list):
        return [scrub(v) for v in o]
    return o


def ns_yaml(name: str, labels: dict[str, str]) -> str:
    return dump_yaml({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}})


def capture_agnhost(kube: runner.Kube) -> None:
    from k8s_baseline_tests.netpol import cases as npc
    from k8s_baseline_tests.netpol import runner as nprun

    tspec, _b, _o = npc.load_specs(ROOT)
    ns = "kbt-fixture-np"
    kube.kubectl("delete", "namespace", ns, "--ignore-not-found", "--wait=true", timeout=180)
    kube.kubectl("apply", "-f", "-", stdin=ns_yaml(ns, {}))
    if not nprun.wait_serviceaccount(kube, ns):
        raise SystemExit("no default ServiceAccount")
    pods = []
    for name in ("srv", "cli"):
        pods.append({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": {"app": name}},
                     "spec": {"terminationGracePeriodSeconds": 0, "containers": [{
                         "name": "probe", "image": tspec["image"], "args": ["porter"],
                         "env": [{"name": "SERVE_PORT_80", "value": "80"}],
                         "readinessProbe": {"tcpSocket": {"port": 80}, "periodSeconds": 1}}]}})
    p = kube.kubectl("apply", "-f", "-", stdin="---\n".join(dump_yaml(x) for x in pods))
    assert p.returncode == 0, p.stderr
    kube.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", ns, "--timeout=120s", timeout=150)
    ip = kube.get_json("pod", "srv", "-n", ns)["status"]["podIP"]

    def connect(port: int) -> dict:
        q = kube.kubectl("exec", "-n", ns, "cli", "--", "/agnhost", "connect", f"{ip}:{port}",
                         f"--timeout={nprun.CONNECT_TIMEOUT}", timeout=30)
        return {"rc": q.returncode, "stdout": q.stdout.replace(ip, "POD_IP"), "stderr": q.stderr.replace(ip, "POD_IP"),
                "target": f"POD_IP:{port}"}

    out = {"open": connect(80), "port-closed": connect(82)}
    deny = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "deny-srv", "namespace": ns},
            "spec": {"podSelector": {"matchLabels": {"app": "srv"}}, "policyTypes": ["Ingress"]}}
    kube.kubectl("apply", "-f", "-", stdin=dump_yaml(deny))
    for _ in range(30):
        out["policy-blocked"] = connect(80)
        if out["policy-blocked"]["rc"] != 0:
            break
        time.sleep(1)
    kube.kubectl("delete", "namespace", ns, "--wait=false")
    write_text(OUT / "agnhost-connect.json", json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT / 'agnhost-connect.json'}")


def main() -> int:
    kube = runner.Kube(ROOT)
    runner.ensure_safe(kube)
    if "--agnhost" in sys.argv[1:]:
        capture_agnhost(kube)
        return 0
    cs = {c.id: c for c in cases.generate(ROOT, bases=["baseline-base-web"], operators=["pss.privileged"])}
    enforce = {"pod-security.kubernetes.io/enforce": "restricted",
               "pod-security.kubernetes.io/enforce-version": "latest"}
    index = {}
    for kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
        case = cs[f"baseline-base-web--base--none--{kind}"]
        ns = f"kbt-fixture-{kind.lower()}"
        kube.kubectl("delete", "namespace", ns, "--ignore-not-found", "--wait=true", timeout=180)
        kube.kubectl("apply", "-f", "-", stdin=ns_yaml(ns, enforce))
        m = dict(case.manifest)
        m["metadata"] = {**m["metadata"], "namespace": ns}
        p = kube.kubectl("apply", "-f", "-", stdin=dump_yaml(m))
        rec = {"case": case.id, "apply_rc": p.returncode, "apply_stderr": p.stderr}
        if kind == "CronJob":
            q = kube.kubectl("create", "job", "w-run", "--from=cronjob/w", "-n", ns)
            rec["create_job_rc"], rec["create_job_stderr"] = q.returncode, q.stderr
        if kind != "Pod":
            for _ in range(60):
                ev = kube.get_json("events", "-n", ns)
                if any(e.get("reason") == "FailedCreate" for e in ev.get("items") or []):
                    break
                time.sleep(2)
            write_text(OUT / f"{kind.lower()}-events.json", json.dumps(scrub(kube.get_json("events", "-n", ns)), indent=1, sort_keys=True) + "\n")
            write_text(OUT / f"{kind.lower()}-pods.json", json.dumps(scrub(kube.get_json("pods", "-n", ns)), indent=1, sort_keys=True) + "\n")
        index[kind] = rec
        kube.kubectl("delete", "namespace", ns, "--wait=false")
    # error paths
    ns = "kbt-fixture-errors"
    kube.kubectl("delete", "namespace", ns, "--ignore-not-found", "--wait=true", timeout=180)
    kube.kubectl("apply", "-f", "-", stdin=ns_yaml(ns, {}))
    bad = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "w", "namespace": ns},
           "spec": {"containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10",
                                    "securityContext": {"privileged": True, "allowPrivilegeEscalation": False}}]}}
    p = kube.kubectl("apply", "-f", "-", stdin=dump_yaml(bad))
    index["error-invalid"] = {"apply_rc": p.returncode, "apply_stderr": p.stderr}
    q = kube.kubectl("create", "job", "w-run", "--from=cronjob/missing", "-n", ns)
    index["error-missing-cronjob"] = {"rc": q.returncode, "stderr": q.stderr}
    # a pod with a finalizer keeps the namespace in Terminating while we try to create into it
    hold = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "hold", "namespace": ns,
                                                                  "finalizers": ["kbt.test/hold"]}}
    kube.kubectl("apply", "-f", "-", stdin=dump_yaml(hold))
    kube.kubectl("delete", "namespace", ns, "--wait=false")
    time.sleep(2)
    ok = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "w2", "namespace": ns},
          "spec": {"containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10"}]}}
    p = kube.kubectl("apply", "-f", "-", stdin=dump_yaml(ok))
    index["error-terminating-namespace"] = {"apply_rc": p.returncode, "apply_stderr": p.stderr}
    kube.kubectl("patch", "configmap", "hold", "-n", ns, "--type=merge", "-p", '{"metadata":{"finalizers":[]}}')
    write_text(OUT / "commands.json", json.dumps(index, indent=1, sort_keys=True) + "\n")
    write_text(OUT / "README.md", "Real kubectl v1.37.3 output against kind v0.33.0 / kindest/node v1.37.0, captured by\n"
               "`scripts/capture_kind_fixtures.py` (uids, timestamps and managedFields removed).\n"
               "Used by tests/test_kind_fixtures.py to check the runtime decision rules on real text.\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

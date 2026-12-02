"""Real-world validation of `kbt scan` against public Helm charts on a local kind cluster.

Steps (each writes into --out and is skipped when its done-marker exists; --force redoes it):

  render     helm template the pinned charts (specs/downloads.yaml `realworld`)
  manifests  kbt / Polaris / Kubescape on the rendered YAML (offline)
  cluster    kind cluster kbt-rw, helm install the charts, then kbt scan cluster (admin and a
             least-privilege reader), kbt --probe, Polaris, Kubescape, kube-bench (needs Docker)
  scale      add many objects to kbt-rw and time `kbt scan cluster` (needs Docker)
  throughput time `kbt scan manifests` on large inputs built from the rendered charts and from
             synthetic Deployments (throughput.json)
  compare    per-category comparison tables (compare.md, compare.json)
  down       delete the kind cluster

Prerequisites: `kbt fetch runtime-tools`, `kbt fetch realworld`, `kbt fetch compare-tools`.
Kubescape always runs with --use-artifacts-from (pinned regolibrary) and --keep-local; on
macOS it also runs inside `sandbox-exec` with outbound network limited to loopback, so it
cannot reach the ARMO backend. Nothing here talks to a remote cluster.

    uv run python scripts/realworld/run.py render manifests compare --out <dir>
    uv run python scripts/realworld/run.py cluster scale compare down --out <dir>
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from k8s_baseline_tests.runtime import runner  # noqa: E402
from k8s_baseline_tests.scan import loader  # noqa: E402
from k8s_baseline_tests.static.tools import cache_dir  # noqa: E402

CLUSTER = "kbt-rw"
CONTEXT = f"kind-{CLUSTER}"
KUBE_VERSION = "1.37.0"
CHART_VALUES: dict[str, list[str]] = {"cert-manager": ["--set", "crds.enabled=true"]}
BENCH_NS = "kbt-kube-bench"
SANDBOX = """(version 1)
(allow default)
(deny network-outbound)
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket))
"""


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True, timeout: float = 3600,
        stdin: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout, input=stdin)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(cmd[:6])}\n{p.stderr[-2000:]}")
    return p


def timed(cmd: list[str], **kw: Any) -> tuple[subprocess.CompletedProcess, float]:
    t0 = time.monotonic()
    p = run(cmd, **kw)
    return p, round(time.monotonic() - t0, 3)


def bin_(name: str) -> str:
    p = cache_dir(ROOT) / "bin" / name
    if not p.is_file():
        raise SystemExit(f"{p} missing; run `kbt fetch realworld` / `kbt fetch compare-tools` / `kbt fetch runtime-tools`")
    return str(p)


def downloads() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "specs" / "downloads.yaml").read_text())


def charts() -> dict[str, dict[str, Any]]:
    return downloads()["realworld"]["charts"]


def kbt_cmd(*args: str) -> list[str]:
    return [sys.executable, "-m", "k8s_baseline_tests.cli", *args]


def helm_env(out: Path) -> dict[str, str]:
    env = dict(os.environ)
    for k in ("HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"):
        env[k] = str(out / ".helm" / k.lower())
    return env


def kubescape_cmd(out: Path, args: list[str]) -> tuple[list[str], dict[str, str]]:
    env = dict(os.environ)
    home = out / ".kubescape-home"
    home.mkdir(parents=True, exist_ok=True)
    env.update({"HOME": str(home), "KS_CACHE_DIR": str(home / ".kubescape"), "KS_SKIP_UPDATE_CHECK": "true"})
    base = [bin_("kubescape"), *args, "--use-artifacts-from", str(cache_dir(ROOT) / "kubescape-artifacts"),
            "--keep-local", "--fail-on-degraded-config", "--logger", "error"]
    if platform.system() == "Darwin" and shutil.which("sandbox-exec"):
        prof = out / "kubescape-nonet.sb"
        prof.write_text(SANDBOX)
        return ["sandbox-exec", "-f", str(prof), *base], env
    return base, env


def done(out: Path, step: str) -> Path:
    return out / f".{step}.done"


# ------------------------------------------------------------------ render

def step_render(out: Path) -> None:
    helm = bin_("helm")
    mdir = out / "manifests"
    mdir.mkdir(parents=True, exist_ok=True)
    meta = {"helm": run([helm, "version", "--short"], env=helm_env(out)).stdout.strip(), "charts": {}}
    for name, c in sorted(charts().items()):
        tgz = cache_dir(ROOT) / "charts" / f"{name}-{c['version']}.tgz"
        p, sec = timed([helm, "template", name, str(tgz), "-n", c["namespace"], "--kube-version", KUBE_VERSION,
                        "--include-crds", *CHART_VALUES.get(name, [])], env=helm_env(out))
        (mdir / f"{name}.yaml").write_text(p.stdout)
        meta["charts"][name] = {"version": c["version"], "namespace": c["namespace"], "bytes": len(p.stdout.encode()),
                                "documents": p.stdout.count("\n---"), "values": CHART_VALUES.get(name, []),
                                "seconds": sec}
        log(f"rendered {name} {c['version']}: {meta['charts'][name]['bytes']} bytes")
    (out / "render.json").write_text(json.dumps(meta, indent=2))


# ------------------------------------------------------------------ manifests

def step_manifests(out: Path) -> None:
    mdir, sdir = out / "manifests", out / "manifests-scan"
    sdir.mkdir(parents=True, exist_ok=True)
    timing: dict[str, Any] = {}
    p, timing["kbt"] = timed(kbt_cmd("scan", "manifests", str(mdir), "--fail-on", "none", "--format", "json",
                                     "-o", str(sdir / "kbt.json"), "--out-dir", str(sdir / "kbt")))
    (sdir / "kbt.txt").write_text(p.stdout)
    for name in sorted(charts()):
        p, timing[f"kbt:{name}"] = timed(kbt_cmd("scan", "manifests", str(mdir / f"{name}.yaml"), "--fail-on", "none"))
        (sdir / f"kbt-{name}.txt").write_text(p.stdout)
    p, timing["polaris"] = timed([bin_("polaris"), "audit", "--audit-path", str(mdir), "--format", "json",
                                  "--output-file", str(sdir / "polaris.json"), "--log-level", "error"])
    # Same run without Polaris' built-in exemptions, to tell its default allow-list apart from rule differences.
    p, timing["polaris-noexempt"] = timed([bin_("polaris"), "audit", "--audit-path", str(mdir), "--format", "json",
                                           "--output-file", str(sdir / "polaris-noexempt.json"), "--log-level",
                                           "error", "--disallow-config-exemptions"])
    cmd, env = kubescape_cmd(out, ["scan", "framework", "allcontrols", str(mdir), "--format", "json",
                                   "--output", str(sdir / "kubescape.json")])
    p, timing["kubescape"] = timed(cmd, env=env)
    (sdir / "timing.json").write_text(json.dumps(timing, indent=2))
    log(f"manifests scanned: {timing}")


# ------------------------------------------------------------------ cluster

def kubectl(*args: str, stdin: str | None = None, check: bool = True, timeout: float = 600) -> subprocess.CompletedProcess:
    return run([bin_("kubectl"), "--kubeconfig", str(runner.kubeconfig_path(ROOT)), "--context", CONTEXT, *args],
               stdin=stdin, check=check, timeout=timeout)


def cluster_exists() -> bool:
    p = run([bin_("kind"), "get", "clusters"], check=False, env=runner.tool_env(ROOT))
    return CLUSTER in p.stdout.split()


def ensure_cluster(out: Path) -> None:
    if cluster_exists():
        log(f"cluster {CLUSTER} exists; reusing")
        runner.ensure_safe(runner.Kube(ROOT, CLUSTER))
        return
    t0 = time.monotonic()
    log(runner.cluster_up(ROOT, CLUSTER))
    (out / "cluster-up.json").write_text(json.dumps({"seconds": round(time.monotonic() - t0, 1)}))


def helm_install(out: Path) -> dict[str, Any]:
    helm = bin_("helm")
    res: dict[str, Any] = {}
    order = ["cert-manager", "ingress-nginx", "kube-prometheus-stack", "argo-cd"]
    for name in order:
        c = charts()[name]
        tgz = cache_dir(ROOT) / "charts" / f"{name}-{c['version']}.tgz"
        st = run([helm, "status", name, "-n", c["namespace"], "--kubeconfig", str(runner.kubeconfig_path(ROOT)),
                  "--kube-context", CONTEXT], env=helm_env(out), check=False)
        if st.returncode == 0:
            res[name] = {"status": "already installed"}
            continue
        p, sec = timed([helm, "install", name, str(tgz), "-n", c["namespace"], "--create-namespace",
                        "--kubeconfig", str(runner.kubeconfig_path(ROOT)), "--kube-context", CONTEXT,
                        "--timeout", "15m", *CHART_VALUES.get(name, [])], env=helm_env(out), check=False,
                       timeout=1800)
        res[name] = {"rc": p.returncode, "seconds": sec, "stderr": p.stderr[-500:]}
        log(f"helm install {name}: rc={p.returncode} {sec}s")
    for name in order:
        ns = charts()[name]["namespace"]
        p, sec = timed([bin_("kubectl"), "--kubeconfig", str(runner.kubeconfig_path(ROOT)), "--context", CONTEXT,
                        "wait", "--for=condition=Available", "deployment", "--all", "-n", ns, "--timeout=600s"],
                       check=False, timeout=700)
        res[name]["available"] = {"rc": p.returncode, "seconds": sec, "out": (p.stdout + p.stderr)[-800:]}
    pods = json.loads(kubectl("get", "pods", "-A", "-o", "json").stdout)
    phases: dict[str, int] = defaultdict(int)
    for it in pods["items"]:
        phases[(it.get("status") or {}).get("phase", "?")] += 1
    res["pod_phases"] = dict(phases)
    return res


READER_RBAC = ROOT / "examples" / "kbt-scan-reader-rbac.yaml"


def reader_kubeconfig(out: Path) -> Path:
    """A kubeconfig for ServiceAccount kbt-system/kbt-reader from examples/kbt-scan-reader-rbac.yaml."""
    kubectl("apply", "-f", "-", stdin=READER_RBAC.read_text())
    token = kubectl("create", "token", "kbt-reader", "-n", "kbt-system", "--duration=2h").stdout.strip()
    cfg = yaml.safe_load(runner.kubeconfig_path(ROOT).read_text())
    cluster = next(c for c in cfg["clusters"] if c["name"] == CONTEXT)
    kc = {"apiVersion": "v1", "kind": "Config", "current-context": "kbt-reader",
          "clusters": [cluster],
          "users": [{"name": "kbt-reader", "user": {"token": token}}],
          "contexts": [{"name": "kbt-reader", "context": {"cluster": CONTEXT, "user": "kbt-reader"}}]}
    path = out / "reader.kubeconfig"
    path.write_text(yaml.safe_dump(kc))
    os.chmod(path, 0o600)
    return path


def namespace_only_kubeconfig(out: Path) -> Path:
    """ServiceAccount that may only read inside `monitoring` (shows how forbidden lists are reported)."""
    objs = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "kbt-ns-reader", "namespace": "kbt-system"}},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
             "metadata": {"name": "kbt-ns-reader", "namespace": "monitoring"},
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
             "subjects": [{"kind": "ServiceAccount", "name": "kbt-ns-reader", "namespace": "kbt-system"}]}]
    kubectl("apply", "-f", "-", stdin="\n---\n".join(yaml.safe_dump(o) for o in objs))
    token = kubectl("create", "token", "kbt-ns-reader", "-n", "kbt-system", "--duration=2h").stdout.strip()
    cfg = yaml.safe_load((out / "reader.kubeconfig").read_text())
    cfg["users"] = [{"name": "kbt-reader", "user": {"token": token}}]
    path = out / "ns-reader.kubeconfig"
    path.write_text(yaml.safe_dump(cfg))
    os.chmod(path, 0o600)
    return path


def kube_bench(out: Path, sdir: Path) -> dict[str, Any]:
    url = downloads()["compare_tools"]["kube-bench-job"]
    import urllib.request
    import hashlib
    with urllib.request.urlopen(url["url"], timeout=60) as r:  # noqa: S310 - pinned https URL + sha256
        data = r.read()
    if hashlib.sha256(data).hexdigest() != url["sha256"]:
        raise SystemExit("kube-bench job.yaml checksum mismatch")
    job = yaml.safe_load(data)
    # Own namespace without Pod Security labels: kube-bench needs hostPID and hostPath, which the
    # restricted label on kbt-system (examples/kbt-scan-reader-rbac.yaml) rightly rejects.
    kubectl("create", "namespace", BENCH_NS, check=False)
    job["metadata"]["namespace"] = BENCH_NS
    c = job["spec"]["template"]["spec"]["containers"][0]
    c["image"] = url["image"]  # digest-pinned in specs/downloads.yaml
    c["command"] = ["kube-bench", "--json"]
    kubectl("delete", "job", "kube-bench", "-n", BENCH_NS, "--ignore-not-found", "--wait=true")
    kubectl("apply", "-f", "-", stdin=yaml.safe_dump(job))
    t0 = time.monotonic()
    w = kubectl("wait", "--for=condition=complete", "job/kube-bench", "-n", BENCH_NS, "--timeout=600s",
                check=False, timeout=700)
    logs = kubectl("logs", "job/kube-bench", "-n", BENCH_NS, check=False).stdout
    (sdir / "kube-bench.json").write_text(logs)
    kubectl("delete", "namespace", BENCH_NS, "--ignore-not-found")
    return {"rc": w.returncode, "seconds": round(time.monotonic() - t0, 1)}


def scope_namespaces() -> list[str]:
    return sorted(c["namespace"] for c in charts().values())


def step_cluster(out: Path) -> None:
    ensure_cluster(out)
    sdir = out / "cluster-scan"
    sdir.mkdir(parents=True, exist_ok=True)
    info: dict[str, Any] = {"install": helm_install(out)}
    log(f"install: {json.dumps(info['install'])[:600]}")
    kc = str(runner.kubeconfig_path(ROOT))
    common = ["--kubeconfig", kc, "--context", CONTEXT, "--kubectl", bin_("kubectl"), "--fail-on", "none"]
    timing: dict[str, Any] = {}

    p, timing["kbt-admin"] = timed(kbt_cmd("scan", "cluster", *common, "--format", "json", "-o",
                                           str(sdir / "kbt.json"), "--out-dir", str(sdir / "kbt")))
    (sdir / "kbt.txt").write_text(p.stdout + "\n--- stderr\n" + p.stderr)
    p, timing["kbt-include-system"] = timed(kbt_cmd("scan", "cluster", *common, "--include-system", "--format",
                                                    "json", "-o", str(sdir / "kbt-include-system.json")))
    rk = reader_kubeconfig(out)
    p, timing["kbt-reader"] = timed(kbt_cmd("scan", "cluster", "--kubeconfig", str(rk), "--kubectl", bin_("kubectl"),
                                            "--fail-on", "none", "--format", "json", "-o", str(sdir / "kbt-reader.json")))
    (sdir / "kbt-reader.txt").write_text(p.stdout + "\n--- stderr\n" + p.stderr)
    nk = namespace_only_kubeconfig(out)
    p = run(kbt_cmd("scan", "cluster", "--kubeconfig", str(nk), "--kubectl", bin_("kubectl"), "--fail-on", "none",
                    "--format", "json", "-o", str(sdir / "kbt-ns-reader.json")), check=False)
    (sdir / "kbt-ns-reader.txt").write_text(f"rc={p.returncode}\n" + p.stdout + "\n--- stderr\n" + p.stderr)
    p = run(kbt_cmd("scan", "cluster", "--kubeconfig", str(nk), "--kubectl", bin_("kubectl"), "--fail-on", "none",
                    "-n", "monitoring", "--format", "json", "-o", str(sdir / "kbt-ns-reader-n.json")), check=False)
    (sdir / "kbt-ns-reader-n.txt").write_text(f"rc={p.returncode}\n" + p.stdout + "\n--- stderr\n" + p.stderr)
    p, timing["kbt-probe"] = timed(kbt_cmd("scan", "cluster", *common, "--probe", "--yes", "-n", "kbt-system",
                                           "--format", "json", "-o", str(sdir / "kbt-probe.json"),
                                           "--out-dir", str(sdir / "kbt-probe")), check=False)
    (sdir / "kbt-probe.txt").write_text(f"rc={p.returncode}\n" + p.stdout + "\n--- stderr\n" + p.stderr)
    left = kubectl("get", "ns", "-l", "app.kubernetes.io/managed-by=kbt-probe", "-o", "name").stdout.strip()
    info["probe_leftover_namespaces"] = left.splitlines()

    env = dict(os.environ, KUBECONFIG=kc)
    p, timing["polaris"] = timed([bin_("polaris"), "audit", "--context", CONTEXT, "--format", "json",
                                  "--output-file", str(sdir / "polaris.json"), "--log-level", "error"], env=env)
    p, timing["polaris-noexempt"] = timed([bin_("polaris"), "audit", "--context", CONTEXT, "--format", "json",
                                           "--output-file", str(sdir / "polaris-noexempt.json"), "--log-level",
                                           "error", "--disallow-config-exemptions"], env=env)
    cmd, kenv = kubescape_cmd(out, ["scan", "framework", "allcontrols", "--kubeconfig", kc, "--kube-context", CONTEXT,
                                    "--host-scan=false", "--format", "json", "--output", str(sdir / "kubescape.json")])
    p, timing["kubescape"] = timed(cmd, env=kenv, check=False, timeout=3600)
    (sdir / "kubescape.err").write_text(p.stderr[-5000:])
    timing["kube-bench"] = kube_bench(out, sdir)
    info["timing"] = timing
    (sdir / "info.json").write_text(json.dumps(info, indent=2))
    log(f"cluster scanned: {timing}")


# ------------------------------------------------------------------ scale

def scale_objects(prefix: str, namespaces: int, per_ns: int) -> str:
    docs = []
    for i in range(namespaces):
        ns = f"{prefix}-{i:04d}"
        docs.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
        docs.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app", "namespace": ns}})
        docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "app", "namespace": ns},
                     "rules": [{"apiGroups": [""], "resources": ["configmaps", "secrets"], "verbs": ["get", "list"]}]})
        docs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                     "metadata": {"name": "app", "namespace": ns},
                     "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "app"},
                     "subjects": [{"kind": "ServiceAccount", "name": "app", "namespace": ns}]})
        if i % 2 == 0:
            docs.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                         "metadata": {"name": "default-deny", "namespace": ns},
                         "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}})
        for j in range(per_ns):
            labels = {"app": f"w{j}"}
            docs.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": f"w{j}", "namespace": ns},
                         "spec": {"replicas": 0, "selector": {"matchLabels": labels},
                                  "template": {"metadata": {"labels": {**labels, "kbt-scale": prefix}},
                                               "spec": {"serviceAccountName": "app",
                                                        "containers": [{"name": "c", "image": f"example.invalid/app:{j}",
                                                                        "securityContext": {"privileged": j % 10 == 0}}]}}}})
    return "\n---\n".join(yaml.safe_dump(d) for d in docs)


def step_scale(out: Path, sizes: list[tuple[int, int]]) -> None:
    ensure_cluster(out)
    sdir = out / "scale"
    sdir.mkdir(parents=True, exist_ok=True)
    results = json.loads((sdir / "scale.json").read_text()) if (sdir / "scale.json").exists() else []
    kc = str(runner.kubeconfig_path(ROOT))
    for nss, per in sizes:
        key = f"{nss}x{per}"
        if any(r["size"] == key for r in results):
            log(f"scale {key} already measured")
            continue
        text = scale_objects("kbt-scale", nss, per)
        t0 = time.monotonic()
        # server-side apply in batches of ~2,000 documents
        docs = text.split("\n---\n")
        for i in range(0, len(docs), 2000):
            kubectl("apply", "--server-side", "--field-manager=kbt-scale", "-f", "-",
                    stdin="\n---\n".join(docs[i:i + 2000]), timeout=1800)
        create_s = round(time.monotonic() - t0, 1)
        # Time the scan only after the deployment controller has created every ReplicaSet,
        # so repeated scans see the same object count.
        want = nss * per
        t1 = time.monotonic()
        while True:
            have = len(kubectl("get", "replicasets", "-A", "-l", "kbt-scale=kbt-scale", "-o", "name", timeout=600).stdout.split())
            if have >= want or time.monotonic() - t1 > 1800:
                break
            time.sleep(15)
        row: dict[str, Any] = {"size": key, "create_seconds": create_s, "replicasets": have,
                               "replicasets_wait_seconds": round(time.monotonic() - t1, 1)}
        for chunk in (500, 100):
            for rep in range(2):
                outfile = sdir / f"kbt-{key}-c{chunk}-{rep}.json"
                cmd = ["/usr/bin/time", "-l"] if platform.system() == "Darwin" else ["/usr/bin/time", "-v"]
                p, sec = timed(cmd + kbt_cmd("scan", "cluster", "--kubeconfig", kc, "--context", CONTEXT, "--kubectl",
                                             bin_("kubectl"), "--fail-on", "none", "--chunk-size", str(chunk),
                                             "--format", "json", "-o", str(outfile)))
                res = json.loads(outfile.read_text())
                rss = re.search(r"(\d+)\s+maximum resident set size", p.stderr) or \
                    re.search(r"Maximum resident set size \(kbytes\): (\d+)", p.stderr)
                rss_mb = None
                if rss:
                    v = int(rss.group(1))
                    rss_mb = round(v / 1048576, 1) if platform.system() == "Darwin" else round(v / 1024, 1)
                row[f"c{chunk}-{rep}"] = {"seconds": sec, "objects": res["target"]["objects"],
                                          "fetch": res["timing"]["fetch"], "analyze": res["timing"]["analyze"],
                                          "findings": res["summary"]["active"], "max_rss_mb": rss_mb}
                log(f"scale {key} chunk {chunk} rep {rep}: {row[f'c{chunk}-{rep}']}")
        env = dict(os.environ, KUBECONFIG=kc)
        _, row["polaris_seconds"] = timed([bin_("polaris"), "audit", "--context", CONTEXT, "--format", "score",
                                           "--log-level", "error"], env=env)
        results.append(row)
        (sdir / "scale.json").write_text(json.dumps(results, indent=2))


# ------------------------------------------------------------------ throughput

def _rss_mb(stderr: str) -> float | None:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr)
    if m:
        return round(int(m.group(1)) / 1048576, 1)
    m = re.search(r"Maximum resident set size \(kbytes\): (\d+)", stderr)
    return round(int(m.group(1)) / 1024, 1) if m else None


def step_throughput(out: Path) -> None:
    tdir = out / "throughput"
    tdir.mkdir(parents=True, exist_ok=True)
    charts_text = "\n---\n".join((out / "manifests" / f"{n}.yaml").read_text() for n in sorted(charts()))
    inputs = {
        "charts-x1": charts_text,
        "charts-x20": "\n---\n".join([charts_text] * 20),
        "deployments-20000": scale_objects("tp", 400, 50),
    }
    timer = ["/usr/bin/time", "-l"] if platform.system() == "Darwin" else ["/usr/bin/time", "-v"]
    rows = []
    for name, text in inputs.items():
        f = tdir / f"{name}.yaml"
        f.write_text(text)
        for rep in range(3):
            p, sec = timed(timer + kbt_cmd("scan", "manifests", str(f), "--fail-on", "none", "--format", "json",
                                           "-o", str(tdir / f"{name}.json")))
            res = json.loads((tdir / f"{name}.json").read_text())
            mb = f.stat().st_size / 1e6
            rows.append({"input": name, "rep": rep, "mb": round(mb, 1), "documents": res["target"]["documents"],
                         "objects": res["target"]["objects"], "workloads": res["inventory"]["workloads"],
                         "findings": res["summary"]["active"], "wall_seconds": sec,
                         "load_seconds": res["timing"]["load"], "analyze_seconds": res["timing"]["analyze"],
                         "mb_per_s": round(mb / sec, 1), "docs_per_s": round(res["target"]["documents"] / sec),
                         "max_rss_mb": _rss_mb(p.stderr)})
            log(f"throughput {rows[-1]}")
        f.unlink()  # large; keep only the numbers
    (tdir / "throughput.json").write_text(json.dumps({"python": sys.version.split()[0], "machine": platform.machine(),
                                                      "system": platform.system(), "rows": rows}, indent=2))


# ------------------------------------------------------------------ compare

KS_KINDS = frozenset({"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob",
                      "ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "Namespace",
                      "NetworkPolicy", "Service", "ConfigMap", "Secret", "Ingress", "User", "Group"})


def _ks_objects(resource_id: str) -> list[tuple[str, str, str]]:
    """Objects in a Kubescape resourceID: <ns>/<Kind>/<name> triples, possibly several (RBAC).

    File scans separate them with "/path=<n>/api=<group>/<version>/", cluster scans with
    "/<group>/<version>/", so the kind token is what anchors each triple.
    """
    toks = resource_id.split("/")
    out = []
    for i in range(1, len(toks) - 1):
        if toks[i] in KS_KINDS:
            out.append((toks[i], toks[i - 1], toks[i + 1]))
    return out


ROLE_KINDS = ("Role", "ClusterRole")
BINDING_KINDS = ("RoleBinding", "ClusterRoleBinding")


def _unit(level: str, objs: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    if level == "role":
        return [o for o in objs if o[0] in ROLE_KINDS]
    if level == "binding":
        return [o for o in objs if o[0] in BINDING_KINDS]
    if level == "namespace":
        return [("Namespace", "", o[1] if o[0] != "Namespace" else o[2]) for o in objs]
    return [o for o in objs if o[0] not in ("ServiceAccount",) + ROLE_KINDS + BINDING_KINDS] or objs


def load_kbt(path: Path) -> dict[str, set]:
    d = json.loads(path.read_text())
    hits: dict[str, set] = defaultdict(set)
    for f in d["findings"]:
        o = f["object"]
        key = (o["kind"], o["namespace"] or "", o["name"])
        hits[f["rule"]].add(key)
        for det in f["details"]:  # KBT-RBAC-WILDCARD lists the narrower rules it implies
            m = re.search(r"\(implies: ([A-Z0-9, -]+)\)", det)
            for rid in (m.group(1).split(", ") if m else []):
                hits[rid].add(key)
    return hits


def load_polaris(path: Path) -> dict[str, set]:
    d = json.loads(path.read_text())
    hits: dict[str, set] = defaultdict(set)
    for r in d.get("Results") or []:
        obj = (r["Kind"], r.get("Namespace") or "", r["Name"])
        res = dict(r.get("Results") or {})
        pr = r.get("PodResult") or {}
        groups = [res, pr.get("Results") or {}] + [c.get("Results") or {} for c in pr.get("ContainerResults") or []]
        for g in groups:
            for k, v in g.items():
                if not v.get("Success"):
                    hits[k].add(obj)
    return hits


def load_kubescape(path: Path) -> dict[str, list]:
    d = json.loads(path.read_text())
    hits: dict[str, list] = defaultdict(list)
    for r in d.get("results") or []:
        objs = _ks_objects(r["resourceID"])
        for c in r.get("controls") or []:
            if (c.get("status") or {}).get("status") == "failed":
                hits[c["controlID"]].append(objs)
    return hits


def in_scope(obj: tuple[str, str, str], namespaces: set[str], cluster_names: set[tuple[str, str]]) -> bool:
    kind, ns, name = obj
    if kind == "Namespace":
        return name in namespaces
    if ns:
        return ns in namespaces
    return (kind, name) in cluster_names


def compare(kbt: dict[str, set], pol: dict[str, set], ks: dict[str, list], mapping: dict[str, Any],
            namespaces: set[str], cluster_names: set[tuple[str, str]]) -> dict[str, Any]:
    rows = {}
    for cat, m in mapping["categories"].items():
        level = m["level"]
        sets: dict[str, set | None] = {}
        k = set()
        for rid in m["kbt"]:
            k |= set(_unit(level, list(kbt.get(rid, set()))))
        sets["kbt"] = k
        if m["polaris"]:
            p = set()
            for cid in m["polaris"]:
                p |= set(_unit(level, list(pol.get(cid, set()))))
            sets["polaris"] = p
        else:
            sets["polaris"] = None
        if m["kubescape"]:
            s = set()
            for cid in m["kubescape"]:
                for objs in ks.get(cid, []):
                    s |= set(_unit(level, objs))
            sets["kubescape"] = s
        else:
            sets["kubescape"] = None
        for tool, v in sets.items():
            if v is not None:
                sets[tool] = {o for o in v if in_scope(o, namespaces, cluster_names)}
        row: dict[str, Any] = {"level": level, "kbt": len(sets["kbt"])}
        for other in ("polaris", "kubescape"):
            o = sets[other]
            if o is None:
                row[other] = None
                continue
            kk = sets["kbt"]
            row[other] = {"count": len(o), "both": len(kk & o), "kbt_only": sorted("/".join(x) for x in kk - o),
                          "other_only": sorted("/".join(x) for x in o - kk)}
        rows[cat] = row
    return rows


def compare_md(title: str, rows: dict[str, Any]) -> str:
    L = [f"### {title}", "",
         "| category | unit | kbt | Polaris | both | kbt only | Polaris only | Kubescape | both | kbt only | Kubescape only |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for cat, r in rows.items():
        cells = [cat, r["level"], str(r["kbt"])]
        for other in ("polaris", "kubescape"):
            o = r[other]
            if o is None:
                cells += ["-", "-", "-", "-"]
            else:
                cells += [str(o["count"]), str(o["both"]), str(len(o["kbt_only"])), str(len(o["other_only"]))]
        L.append("| " + " | ".join(cells) + " |")
    return "\n".join(L) + "\n"


def kube_bench_summary(d: dict[str, Any]) -> dict[str, Any]:
    """Counts by section and status. Only check IDs are kept: CIS titles are not copied (DESIGN §3.3)."""
    sections: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    policies: dict[str, str] = {}
    for ctl in d.get("Controls") or []:
        for t in ctl.get("tests") or []:
            for r in t.get("results") or []:
                tid = str(r.get("test_number"))
                status = str(r.get("status"))
                sections[tid.split(".")[0]][status] += 1
                if tid.startswith("5."):
                    policies[tid] = status + ("" if r.get("scored") else " (manual)")
    return {"totals": d.get("Totals"), "by_section": {k: dict(v) for k, v in sorted(sections.items())},
            "section5": dict(sorted(policies.items(), key=lambda kv: [int(x) for x in kv[0].split(".")]))}


def kube_bench_md(kb: dict[str, Any]) -> str:
    L = ["### kube-bench v0.17.0 on the kind node (check IDs only)", "",
         f"Totals: {kb['totals']}", "", "| section | " + " | ".join(("PASS", "FAIL", "WARN", "INFO")) + " |",
         "|---|---|---|---|---|"]
    for sec, c in kb["by_section"].items():
        L.append(f"| {sec} | " + " | ".join(str(c.get(k, 0)) for k in ("PASS", "FAIL", "WARN", "INFO")) + " |")
    L += ["", "Section 5 (policies) results: " + ", ".join(f"{k} {v}" for k, v in kb["section5"].items()), ""]
    return "\n".join(L)


def step_compare(out: Path) -> None:
    mapping = yaml.safe_load((Path(__file__).parent / "mapping.yaml").read_text())
    namespaces = set(scope_namespaces())
    cluster_names: set[tuple[str, str]] = set()
    for o in loader.load([str(out / "manifests")]).objects:
        if not o.namespace:
            cluster_names.add((o.kind, o.name))
    result: dict[str, Any] = {}
    md = ["# kbt vs Polaris vs Kubescape on the pinned charts", ""]
    for mode, d in (("manifests", out / "manifests-scan"), ("cluster", out / "cluster-scan")):
        if not (d / "kbt.json").exists():
            continue
        rows = compare(load_kbt(d / "kbt.json"), load_polaris(d / "polaris.json"), load_kubescape(d / "kubescape.json"),
                       mapping, namespaces, cluster_names)
        result[mode] = rows
        md.append(compare_md(f"{mode} mode", rows))
        if (d / "polaris-noexempt.json").exists():
            rows2 = compare(load_kbt(d / "kbt.json"), load_polaris(d / "polaris-noexempt.json"),
                            load_kubescape(d / "kubescape.json"), mapping, namespaces, cluster_names)
            result[f"{mode}-polaris-noexempt"] = rows2
            md.append(compare_md(f"{mode} mode, Polaris with --disallow-config-exemptions "
                                 "(Kubescape columns unchanged)", rows2))
    kb = out / "cluster-scan" / "kube-bench.json"
    if kb.exists() and kb.read_text().strip().startswith("{"):
        result["kube-bench"] = kube_bench_summary(json.loads(kb.read_text()))
        md.append(kube_bench_md(result["kube-bench"]))
    (out / "compare.json").write_text(json.dumps(result, indent=2))
    (out / "compare.md").write_text("\n".join(md))
    log(f"wrote {out / 'compare.md'}")


def step_down(out: Path) -> None:
    if cluster_exists():
        log(runner.cluster_down(ROOT, CLUSTER))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("steps", nargs="+", choices=["render", "manifests", "cluster", "scale", "throughput", "compare", "down"])
    ap.add_argument("--out", default=str(ROOT / "results" / "realworld"))
    ap.add_argument("--force", action="store_true", help="redo steps that already finished")
    ap.add_argument("--sizes", default="100x20,400x25", help="scale step: <namespaces>x<deployments per ns>,...")
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for step in args.steps:
        marker = done(out, step)
        if marker.exists() and not args.force and step not in ("compare", "down"):
            log(f"{step}: done earlier ({marker}); --force to redo")
            continue
        log(f"{step}: start")
        if step == "render":
            step_render(out)
        elif step == "manifests":
            step_manifests(out)
        elif step == "cluster":
            step_cluster(out)
        elif step == "scale":
            step_scale(out, [tuple(int(x) for x in s.split("x")) for s in args.sizes.split(",")])  # type: ignore[misc]
        elif step == "throughput":
            step_throughput(out)
        elif step == "compare":
            step_compare(out)
        elif step == "down":
            step_down(out)
        marker.write_text(time.strftime("%F %T"))
        log(f"{step}: done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

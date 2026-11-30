"""Local-kind-only safety interlock (DESIGN §11.1). All three checks must pass.

1. kbt's kubeconfig has a context `kind-<name>` and `kind get clusters` lists <name>.
   (Every kubectl call passes `--context kind-<name>`, so the *current* context
   does not matter; requiring it made a second local cluster unusable.)
2. The API server host is a loopback address (127.0.0.1 or ::1).
3. The cluster's node names equal the local kind node containers of <name>.

A context name can be renamed by anyone, so check 1 alone is not enough.
"""

from __future__ import annotations

import ipaddress
import subprocess
from collections.abc import Callable
from urllib.parse import urlsplit

Run = Callable[[list[str]], str]


def default_run(argv: list[str], env: dict[str, str] | None = None) -> str:
    """Run one check command; a failure or a timeout is a RuntimeError, so it is reported as a problem."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=env)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{' '.join(argv[:3])} timed out after 60s (is Docker responding?)") from None
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(argv[:3])} failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_local_kind(cluster: str, *, kubectl: str = "kubectl", kind: str = "kind",
                     docker: str = "docker", run: Run = default_run) -> list[str]:
    """Return a list of problems; empty means it is safe to run against this cluster."""
    problems = []
    context = f"kind-{cluster}"
    try:
        contexts = run([kubectl, "config", "get-contexts", "-o", "name"]).split()
    except RuntimeError as e:
        return [f"cannot read kubeconfig contexts: {e}"]
    if context not in contexts:
        problems.append(f"kubeconfig has no context {context!r} (has {sorted(contexts)})")
    try:
        clusters = run([kind, "get", "clusters"]).split()
    except RuntimeError as e:
        clusters = []
        problems.append(f"cannot list kind clusters: {e}")
    if cluster not in clusters:
        problems.append(f"kind cluster {cluster!r} not found in `kind get clusters`")
    try:
        server = run([kubectl, "--context", context, "config", "view", "--minify",
                      "-o", "jsonpath={.clusters[0].cluster.server}"]).strip()
        host = urlsplit(server).hostname or ""
        if not _is_loopback(host):
            problems.append(f"API server {server!r} is not on a loopback address")
    except RuntimeError as e:
        problems.append(f"cannot read API server address: {e}")
    try:
        nodes = set(run([kubectl, "--context", context, "get", "nodes",
                         "-o", "jsonpath={.items[*].metadata.name}"]).split())
        containers = set(run([docker, "ps", "--filter", f"label=io.x-k8s.kind.cluster={cluster}",
                              "--format", "{{.Names}}"]).split())
        if not nodes or nodes != containers:
            problems.append(f"node names {sorted(nodes)} do not match local kind containers {sorted(containers)}")
    except RuntimeError as e:
        problems.append(f"cannot compare nodes with local containers: {e}")
    return problems

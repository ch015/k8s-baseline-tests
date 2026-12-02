# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/);
before 1.0 a minor version may change command-line flags and output formats.

## [0.3.0] - 2026-12-02

### Added
- `kbt scan manifests <file|dir|->`: checks plain YAML/JSON, `kubectl kustomize` output and
  `helm template` output. One bad document is reported with file and line instead of hiding the rest.
- `kbt scan cluster --context <ctx>`: reads a live cluster with `kubectl get` only (a code-level
  guard refuses every other verb) and prints the target context and server first. Forbidden
  resource types are reported as coverage gaps instead of failing the scan. kbt never reads
  Secrets or ConfigMaps.
- `kbt scan cluster --probe`: opt-in runtime probe in a temporary `kbt-probe-*` namespace
  (Pod Security admission default and enforcement via server dry-run, NetworkPolicy enforcement
  with two pods), deleted afterwards; `kbt scan probe-cleanup` removes leftovers.
- 41 rules: all 19 Pod Security Standards controls (baseline and restricted), namespace Pod
  Security labels, missing NetworkPolicy per namespace and per workload, service account token
  automount, RBAC (wildcards, escalate/bind, impersonate, Secrets read, nodes/proxy, pods/exec,
  token creation, anonymous and cluster-admin bindings), image tag and digest pinning, memory
  limits and requests, read-only root filesystem, and 3 probe results. Each rule has a severity,
  a rationale, a fix and references (`kbt scan rules`).
- Output: terminal text, Markdown, single-file HTML, JSON (schema in
  `src/k8s_baseline_tests/scan/scan-result.schema.json`) and SARIF 2.1.0; `--out-dir` writes all four.
- Exit codes: 0 pass, 1 findings at or above `--fail-on` (default `high`), 2 input or usage error
  (including input with no Kubernetes objects, e.g. a failed `helm template` in a pipe; `--allow-empty`
  to accept it), 3 cluster access error.
- Exceptions file (`--exceptions`): rule/kind/namespace/name globs, required reason, optional
  expiry; suppressed findings stay in JSON/SARIF with the reason; unused and expired entries are warned.
- Real-world validation (`scripts/realworld/run.py`, `docs/realworld-validation.md`): four pinned
  public Helm charts rendered and installed on kind, scanned in both modes, compared with
  Polaris v10.2.7 and Kubescape v4.0.21 (offline rules) and run next to kube-bench v0.17.0;
  throughput and large-cluster timings.
- `kbt fetch realworld` (Helm v4.3.2 and the charts) and `kbt fetch compare-tools`, pinned by SHA-256.
- `examples/` (insecure and hardened app, exceptions file, least-privilege reader RBAC), `Dockerfile`,
  `SECURITY.md`, this file.

### Found and fixed during the real-world validation
- PyYAML read a bare `=` (YAML 1.1 value tag) as an error; real CRDs in kube-prometheus-stack use
  it. The scanner's loader now reads it as the string `=` like Kubernetes does.
- A namespace whose NetworkPolicies select only some pods (argo-cd) was reported as covered; the
  new rule `KBT-NETPOL-POD-UNSELECTED` reports the workloads no Ingress policy selects.
- kind/kubeadm's `kubeadm:cluster-admins` binding was reported as a cluster-admin finding; `kubeadm:*`
  objects are now treated as distribution defaults like `system:*`.
- The probe reported its namespace as cleaned up while it was still terminating; it now waits
  until the namespace is gone.
- Empty input (e.g. a failed `helm template` in a pipe) passed with exit 0; it is now exit 2
  unless `--allow-empty`. Objects defined more than once in the input are warned.
- Reports said "PASS" under `--fail-on none`.

### Changed after the independent v0.3 review (before release)
- RBAC defaults are recognised by exact name (captured from Kubernetes v1.37/kubeadm), no longer by a
  `system:` prefix or the bootstrapping label; the terminal summary shows how many objects were skipped.
- cluster-admin, or any `*/*/*` role, bound to a service account, `system:serviceaccount:*` user or
  `system:serviceaccounts[:ns]` group is reported (critical for groups), also on modified default
  bindings; `system:serviceaccounts` is reported by `KBT-RBAC-ANONYMOUS-BINDING` (high).
- Impersonation and token creation narrowed with `resourceNames` are reported one severity lower.
- `--probe` reports PSA enforcement as inconclusive when it could not label its namespace, and kubectl
  timeouts as inconclusive; the context shown before the scan is pinned for every call.
- Markdown reports escape all text from scanned objects; JSON `result` is `not-evaluated` under
  `--fail-on none`; scans that could not list some resource types say INCOMPLETE, list them in JSON
  `incomplete`, and `--fail-on-incomplete` exits 3; unwritable output paths exit 2.

### Unchanged
- The research benchmark (PSS static vs PSA, NetworkPolicy vs CNI, pilot) and its tests.

## [0.2.0] - 2026-11-30

- PSA runtime stage on a local kind cluster with a validity gate, PSA differential check,
  mismatch rows and adjudication form; NetworkPolicy cases with a reference evaluator measured on
  kindnet and Calico; pilot estimates; retries for transient API errors; partial-run warnings.

## [0.1.0] - 2026-11-29

- PSS mutation cases (1,104), static tool runners (kubeconform, kube-score, Kyverno CLI), scoring
  with bootstrap confidence intervals, reports, offline test suite.

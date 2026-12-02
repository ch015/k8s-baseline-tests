# Security policy

## Reporting a vulnerability

Please report security problems **privately** through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/ch015/k8s-baseline-tests/security/advisories/new>).
Do not open a public issue for a vulnerability.

Include what you ran (command, kbt version from `kbt --version`, OS), what happened, and what you
expected. A minimal manifest or a description of the cluster setup helps. Do not send real
secrets, kubeconfigs or tokens.

You can expect an acknowledgement within 7 days. This is a single-maintainer project, so fixes are
best effort; the advisory will credit you unless you ask otherwise.

## Supported versions

Only the latest release (currently 0.3.x) receives fixes.

## Scope

In scope, for example:
- `kbt scan cluster` performing any write, or reading anything beyond the documented resource
  types. Without `--probe` it may only call `kubectl get`, `version`, `api-resources`,
  `config view|current-context|get-contexts` and `auth can-i` (a real scan uses `get`, `version`
  and `config view`), and it must never read Secrets or ConfigMaps;
- `kbt scan cluster --probe` writing outside its own `kbt-probe-*` namespace or leaving objects
  behind after a normal run;
- report output (HTML/Markdown/SARIF) that lets content from scanned manifests inject markup or
  script;
- `kbt fetch` accepting a download whose SHA-256 does not match `specs/downloads.yaml`.

Out of scope: findings that kbt misses or reports wrongly (open a normal issue with the manifest),
and vulnerabilities in the third-party tools and charts listed in NOTICE (report those upstream).

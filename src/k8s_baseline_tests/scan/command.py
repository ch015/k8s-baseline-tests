"""`kbt scan ...` command handlers (argument parsing lives in k8s_baseline_tests.cli)."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path
from typing import Any

from ..util import write_text
from . import cluster as cl
from . import engine, exceptions, loader, output
from . import probe as pr
from .model import (EXIT_CLUSTER, EXIT_FINDINGS, EXIT_INPUT, EXIT_OK, ClusterAccessError, ScanInputError,
                    WriteRefused)
from .rules import RULES

FORMATS = ("text", "md", "html", "json", "sarif")
OUT_DIR_FILES = {"md": "report.md", "html": "report.html", "json": "findings.json", "sarif": "findings.sarif"}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def _finish(args: argparse.Namespace, objects: list, *, mode: str, target: dict[str, Any], warnings: list[str],
            coverage: dict[str, Any], timing: dict[str, float], started: str,
            probe: dict[str, Any] | None = None, extra: list | None = None) -> output.ScanResult:
    t0 = time.monotonic()
    inv = engine.Inventory.build(objects, mode=mode, include_system=args.include_system)
    findings = engine.run_rules(inv, profile=args.profile, disabled=args.disable or ())
    findings += extra or []
    if args.exceptions:
        active, warn = exceptions.load(Path(args.exceptions))
        warnings += warn
        warnings += exceptions.apply(findings, active)
    timing["analyze"] = round(time.monotonic() - t0, 3)
    inventory = {"objects": len(objects), "workloads": len(inv.workloads), "kinds": dict(sorted(inv.kinds.items())),
                 "skipped_system": inv.skipped_system, "skipped_owned": inv.skipped_owned}
    return output.ScanResult(mode=mode, target=target, profile=args.profile, fail_on=args.fail_on, findings=findings,
                             warnings=warnings, inventory=inventory, coverage=coverage, timing=timing, probe=probe,
                             started_at=started)


def _write(path: Path, text: str) -> None:
    try:
        write_text(path, text)
    except OSError as e:  # IMPL-REVIEW v0.3 m-4: an output error is a usage error (2), not "findings" (1)
        raise ScanInputError(f"cannot write {path}: {e.strerror or e}") from None


def _emit(args: argparse.Namespace, r: output.ScanResult) -> int:
    if args.out_dir:
        d = Path(args.out_dir)
        for fmt, name in OUT_DIR_FILES.items():
            _write(d / name, output.render(r, fmt))
        print(f"wrote {', '.join(str(d / n) for n in OUT_DIR_FILES.values())}", file=sys.stderr)
    text = output.render(r, args.format)
    if args.output:
        _write(Path(args.output), text)
        print(f"wrote {args.output}", file=sys.stderr)
        if args.format != "text":
            sys.stdout.write(output.to_text(r))
    else:
        sys.stdout.write(text)
    if r.failing():
        return EXIT_FINDINGS
    if getattr(args, "fail_on_incomplete", False) and r.incomplete:
        print(f"error: {len(r.incomplete)} resource type(s) could not be listed: {', '.join(r.incomplete)} "
              "(--fail-on-incomplete)", file=sys.stderr)
        return EXIT_CLUSTER
    return EXIT_OK


def _guard(fn):
    def wrapped(args: argparse.Namespace) -> int:
        try:
            return fn(args)
        except ScanInputError as e:
            print(f"error: {e}", file=sys.stderr)
            return EXIT_INPUT
        except (ClusterAccessError, WriteRefused) as e:
            print(f"error: {e}", file=sys.stderr)
            return EXIT_CLUSTER
    return wrapped


@_guard
def cmd_manifests(args: argparse.Namespace) -> int:
    started = _now()
    t0 = time.monotonic()
    res = loader.load(args.paths)
    load_s = round(time.monotonic() - t0, 3)
    if not res.objects and not args.allow_empty:
        # An empty pipe usually means the renderer failed (`helm template ... | kbt scan manifests -`
        # without pipefail); passing it would hide that in CI.
        raise ScanInputError(f"no Kubernetes objects found in {', '.join(args.paths)} ({res.documents} "
                             f"document(s), {res.skipped} skipped); pass --allow-empty if that is expected")
    target = {"inputs": list(args.paths), "files": res.files, "documents": res.documents, "bytes": res.bytes,
              "objects": len(res.objects)}
    res.warnings += duplicate_warnings(res.objects)
    r = _finish(args, res.objects, mode="manifests", target=target, warnings=list(res.warnings),
                coverage={"skipped_documents": res.skipped}, timing={"load": load_s}, started=started)
    return _emit(args, r)


def duplicate_warnings(objects: list) -> list[str]:
    """The same apiVersion/kind/namespace/name defined more than once (e.g. two overlays in one directory)."""
    seen: dict[tuple[str, str, str, str], list[str]] = {}
    for o in objects:
        seen.setdefault((o.api_version.split("/")[0] if "/" in o.api_version else "", o.kind, o.namespace, o.name),
                        []).append(f"{o.source}:{o.line}")
    dups = [(k, v) for k, v in seen.items() if len(v) > 1]
    out = [f"{k[1]}/{k[2] + '/' if k[2] else ''}{k[3]} is defined {len(v)} times ({', '.join(v[:3])}); "
           "each copy is checked, scan one overlay or rendering at a time" for k, v in dups[:5]]
    if len(dups) > 5:
        out.append(f"... {len(dups) - 5} more objects defined more than once")
    return out


def _confirm_probe(args: argparse.Namespace, info: dict[str, Any]) -> None:
    if args.yes:
        return
    if not sys.stdin.isatty():
        raise ScanInputError("--probe creates a namespace and pods in the cluster; pass --yes to confirm "
                             "(no terminal to ask)")
    print(f"--probe will create namespace kbt-probe-<random> with 2 pods and 1 NetworkPolicy in context "
          f"{info.get('context')} ({info.get('server')}) and delete it afterwards.", file=sys.stderr)
    answer = input("type the context name to continue: ").strip()
    if answer != info.get("context"):
        raise ScanInputError("probe not confirmed; nothing was written")


def _banner(info: dict[str, Any]) -> None:
    print(f"target: context {info.get('context')} | server {info.get('server')} | user {info.get('user')}",
          file=sys.stderr)


@_guard
def cmd_cluster(args: argparse.Namespace) -> int:
    started = _now()
    kc = cl.ReadOnlyKubectl(kubectl=cl.resolve_kubectl(args.kubectl), context=args.context,
                            kubeconfig=args.kubeconfig, request_timeout=args.request_timeout)
    info = cl.target_info(kc)
    # Pin the context that was shown (and confirmed for --probe): a later `kubectl config use-context`
    # in another terminal must not redirect the remaining calls (IMPL-REVIEW v0.3 m-3).
    kc.context = info.get("context") or kc.context
    _banner(info)
    print("mode: read-only (kubectl get/list only)" + ("; --probe will write to a kbt-probe-* namespace"
                                                         if args.probe else ""), file=sys.stderr)
    if args.probe:
        _confirm_probe(args, info)
    version = cl.server_version(kc)
    print(f"server version: {version.get('gitVersion')}", file=sys.stderr)
    snap = cl.fetch(kc, namespaces=args.namespace or None, chunk_size=args.chunk_size)
    warnings = []
    for k, v in sorted(snap.coverage["not_readable"].items()):
        warnings.append(f"cannot list {k} (forbidden); rules that need it are incomplete")
    for k, v in sorted(snap.coverage["errors"].items()):
        warnings.append(f"listing {k} failed: {v}")
    target = {**info, "server_version": version.get("gitVersion"), "namespaces": list(args.namespace or []),
              "objects": len(snap.objects)}
    timing = {"fetch": round(snap.seconds, 3)}
    probe_res, extra = None, []
    if args.probe:
        t0 = time.monotonic()
        probe_res, extra = pr.run(kc, context_label=info.get("context") or "cluster", image=args.probe_image)
        timing["probe"] = round(time.monotonic() - t0, 3)
        if not probe_res.get("cleaned_up"):
            warnings.append(f"probe namespace {probe_res.get('namespace')} could not be deleted; run "
                            f"`kbt scan probe-cleanup --context {info.get('context')}`")
    r = _finish(args, snap.objects, mode="cluster", target=target, warnings=warnings, coverage=snap.coverage,
                timing=timing, started=started, probe=probe_res, extra=extra)
    return _emit(args, r)


@_guard
def cmd_probe_cleanup(args: argparse.Namespace) -> int:
    kc = cl.ReadOnlyKubectl(kubectl=cl.resolve_kubectl(args.kubectl), context=args.context,
                            kubeconfig=args.kubeconfig)
    info = cl.target_info(kc)
    kc.context = info.get("context") or kc.context
    _banner(info)
    if not args.yes:
        raise ScanInputError("probe-cleanup deletes kbt-probe-* namespaces; pass --yes to confirm")
    done = pr.cleanup(kc)
    print("deleted: " + (", ".join(done) if done else "nothing (no kbt-probe-* namespaces)"))
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps([{"id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
                           "mode": r.mode, "pss_level": r.pss_level, "rationale": r.rationale,
                           "remediation": r.remediation, "references": list(r.references)} for r in RULES],
                         indent=2))
        return EXIT_OK
    if args.format == "md":
        print("| ID | severity | category | title | fix |\n|---|---|---|---|---|")
        for r in RULES:
            print(f"| `{r.id}` | {r.severity} | {r.category} | {r.title} | {r.remediation.replace('|', '/')} |")
        return EXIT_OK
    for r in RULES:
        print(f"{r.id:34s} {r.severity:8s} {r.category:16s} {r.title}")
    return EXIT_OK


def add_parser(sub: Any) -> None:
    s = sub.add_parser("scan", help="check your own manifests or a live cluster (read-only)",
                       description="Check Kubernetes manifests or a live cluster against Pod Security Standards, "
                                   "RBAC, NetworkPolicy, service account, image and resource rules. "
                                   "Exit codes: 0 no finding at or above --fail-on, 1 findings at or above "
                                   "--fail-on, 2 input or usage error, 3 cluster access error.")
    ssub = s.add_subparsers(dest="scan_cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--profile", choices=["baseline", "restricted"], default="restricted",
                       help="Pod Security Standards level to check workloads against (default: restricted)")
        p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"], default="high",
                       help="exit 1 if an unsuppressed finding is at or above this severity (default: high)")
        p.add_argument("--exceptions", metavar="FILE", help="YAML allow-list of accepted findings (see README)")
        p.add_argument("--disable", action="append", metavar="RULE",
                       help="turn off a rule ID or glob, e.g. KBT-IMG-NO-DIGEST (repeatable)")
        p.add_argument("--include-system", action="store_true",
                       help="also check kube-system, kube-public, kube-node-lease and bootstrap RBAC objects")
        p.add_argument("--format", choices=FORMATS, default="text", help="output format (default: text)")
        p.add_argument("-o", "--output", metavar="FILE", help="write the --format output to FILE")
        p.add_argument("--out-dir", metavar="DIR",
                       help="also write report.md, report.html, findings.json and findings.sarif to DIR")

    m = ssub.add_parser("manifests", help="scan YAML/JSON files, directories, or stdin (-)",
                        description="Scan plain YAML or JSON, `kubectl kustomize` / `kustomize build` output, or "
                                    "`helm template` output. Directories are walked for .yaml/.yml/.json. "
                                    "Use - to read stdin.")
    m.add_argument("paths", nargs="+", metavar="PATH", help="file, directory, or - for stdin")
    m.add_argument("--allow-empty", action="store_true",
                   help="exit 0 when the input has no Kubernetes objects (default: input error, exit 2)")
    common(m)
    m.set_defaults(func=cmd_manifests)

    c = ssub.add_parser("cluster", help="scan a live cluster through kubectl (get/list only)",
                        description="Read workloads, RBAC, NetworkPolicies, namespaces, service accounts and "
                                    "LimitRanges with `kubectl get` and check them. Only get/list calls are made; "
                                    "the target context and server are printed first. --probe additionally "
                                    "creates a temporary kbt-probe-* namespace to test Pod Security admission and "
                                    "NetworkPolicy enforcement, then deletes it.")
    c.add_argument("--context", help="kubeconfig context (default: current context, printed before scanning)")
    c.add_argument("--kubeconfig", help="kubeconfig file (default: kubectl's own default)")
    c.add_argument("--kubectl", help="kubectl binary (default: kubectl on PATH)")
    c.add_argument("-n", "--namespace", action="append", help="only these namespaces (repeatable; default: all)")
    c.add_argument("--chunk-size", type=int, default=500, help="list page size per API call (default: 500)")
    c.add_argument("--request-timeout", default="60s", help="kubectl --request-timeout (default: 60s)")
    c.add_argument("--probe", action="store_true",
                   help="WRITES: run the runtime probe in a temporary kbt-probe-* namespace (deleted afterwards)")
    c.add_argument("--probe-image", default=pr.DEFAULT_IMAGE, help="agnhost image for --probe (pinned by digest)")
    c.add_argument("--yes", action="store_true", help="do not ask before --probe writes")
    c.add_argument("--fail-on-incomplete", action="store_true",
                   help="exit 3 when some resource types could not be listed (no permission or API error), "
                        "instead of passing on the part that was read")
    common(c)
    c.set_defaults(func=cmd_cluster)

    r = ssub.add_parser("rules", help="list the rule catalog", description="List every rule with its severity.")
    r.add_argument("--format", choices=["text", "md", "json"], default="text")
    r.set_defaults(func=cmd_rules)

    pc = ssub.add_parser("probe-cleanup", help="delete leftover kbt-probe-* namespaces",
                         description="Delete namespaces named kbt-probe-<hex> that carry the label "
                                     "app.kubernetes.io/managed-by=kbt-probe. Nothing else is touched.")
    pc.add_argument("--context")
    pc.add_argument("--kubeconfig")
    pc.add_argument("--kubectl")
    pc.add_argument("--yes", action="store_true", help="required: confirm the deletion")
    pc.set_defaults(func=cmd_probe_cleanup)

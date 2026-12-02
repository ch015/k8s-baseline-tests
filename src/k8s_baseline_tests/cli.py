"""kbt command-line interface.

User scanner:      scan manifests | scan cluster (read-only; --probe writes to a temporary namespace) | scan rules
Offline commands:  lint-specs, generate, run, report, netpol run, pilot
Network command:   fetch            (downloads pinned tools/data/CNI manifests, verifies SHA-256)
Opt-in cluster:    cluster, gate, runtime, run --runtime, netpol run --runtime   (local kind + Docker only)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .util import KbtError, dump_json, find_root, load_yaml, write_text


def _root(args: argparse.Namespace) -> Path:
    return Path(args.root).resolve() if args.root else find_root()


def cmd_lint_specs(args: argparse.Namespace) -> int:
    from . import cases

    root = _root(args)
    cs = cases.generate(root)
    summary = cases.check_cases(root, cs)
    print(dump_json(summary), end="")
    share = summary["negative_share"] or 0
    if share < 0.25:
        print(f"error: negative-control share {share:.3f} < 0.25 (DESIGN §5.2)", file=sys.stderr)
        return 1
    print(f"ok: {summary['cases']} cases, labels agree with the reference evaluator", file=sys.stderr)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    from . import pipeline

    root = _root(args)
    exp = pipeline.load_experiment(Path(args.experiment))
    out = Path(args.out)
    _cs, summary = pipeline.generate_into(root, exp, out)
    print(dump_json(summary), end="")
    print(f"wrote {summary['cases']} cases to {out}", file=sys.stderr)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from . import pipeline

    root = _root(args)
    obs = Path(args.observations) if args.observations else None
    gate = Path(args.gate) if args.gate else None
    res = pipeline.run_experiment(root, Path(args.experiment), Path(args.out), runtime=args.runtime,
                                  observations_file=obs, gate_file=gate, resume=args.resume)
    for tid, m in res["static"].items():
        if m.get("status") == "ok":
            print(f"{tid:18s} target R={_f(m['target']['recall'])} F1={_f(m['target']['f1'])} | "
                  f"all pairs P={_f(m['precision'])} R={_f(m['recall'])} F1={_f(m['f1'])} | "
                  f"coverage={_f(m['control_coverage'])} (effective {_f(m['effective_coverage'])})")
            for w in m.get("warnings") or []:
                print(f"{'':18s} WARNING {w}")
        else:
            print(f"{tid:18s} {m['status']}: {m.get('why')}")
    print(f"runtime: {res.get('runtime_status')}")
    print(f"report: {Path(args.out) / 'report.md'}")
    return 0


def _f(v: float | None) -> str:
    return "N/A" if v is None else f"{v:.3f}"


def cmd_report(args: argparse.Namespace) -> int:
    from .report import render

    out = Path(args.out)
    res = json.loads((out / "score.json").read_text(encoding="utf-8"))
    text = render(res)
    write_text(out / "report.md", text)
    print(text)
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    from . import fetch

    root = _root(args)
    lines: list[str] = []
    if args.what in ("tools", "all"):
        lines += fetch.fetch_tools(root, fetch.STATIC_TOOLS)
    if args.what in ("data", "all"):
        lines += fetch.fetch_data(root)
    if args.what in ("runtime-tools",):
        lines += fetch.fetch_tools(root, fetch.RUNTIME_TOOLS)
    if args.what in ("cni",):
        lines += fetch.fetch_cni(root)
    if args.what == "realworld":
        lines += fetch.fetch_realworld(root)
    if args.what == "compare-tools":
        lines += fetch.fetch_compare_tools(root)
    for ln in lines:
        print(ln)
    return 0


def cmd_cluster(args: argparse.Namespace) -> int:
    from .runtime import runner

    root = _root(args)
    if args.action == "up":
        print(runner.cluster_up(root, args.cluster, cni=args.cni))
    elif args.action == "down":
        print(runner.cluster_down(root, args.cluster))
    else:
        ok, why = runner.docker_available()
        print(f"docker: {'available ' + why if ok else 'NOT available: ' + why}")
        if ok:
            runner.ensure_safe(runner.Kube(root, args.cluster))
            print(f"safety interlock: ok for kind-{args.cluster}")
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    from . import cases
    from .runtime import runner

    root = _root(args)
    out = Path(args.out)
    cs = cases.read_cases(out)
    res = runner.run_gate(root, cs, cluster=args.cluster, workers=args.workers)
    write_text(out / "gate.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in res))
    status = {r["case"]: r["dry_run_server"] for r in res}
    for c in cs:
        c.record["validity"]["dry_run_server"] = status.get(c.id, "unverified")
    cases.write_cases(out, cs)
    fails = [r for r in res if r["dry_run_server"] != "pass"]
    print(f"gate: {len(res) - len(fails)} pass, {len(fails)} not pass -> {out / 'gate.jsonl'}")
    return 1 if fails else 0


def cmd_runtime(args: argparse.Namespace) -> int:
    from . import cases
    from .runtime import runner

    root = _root(args)
    out = Path(args.out)
    exp = load_yaml(Path(args.experiment))
    rcfg = exp.get("runtime") or {}
    cs = cases.read_cases(out)
    passed = [c for c in cs if c.record["validity"]["dry_run_server"] == "pass"]
    if not passed:
        print("error: no gate-passed cases in --out; run `kbt gate --out ...` first (DESIGN §5.2)", file=sys.stderr)
        return 1
    _obs, meta = runner.run_runtime(
        root, passed, list(rcfg.get("envs") or []), cluster=args.cluster, repeats=int(rcfg.get("repeats", 1)),
        extra_repeats=int(rcfg.get("extra_repeats", 0)), extra_sample=float(rcfg.get("extra_sample", 0.0)),
        seed=int(exp.get("seed", 0)), workers=int(rcfg.get("workers", 4)),
        max_minutes=float(rcfg.get("max_minutes", 30)), out_file=out / "runtime" / "observations.jsonl",
        resume=args.resume)
    print(dump_json(meta), end="")
    return 0


def cmd_netpol(args: argparse.Namespace) -> int:
    from .netpol import pipeline as np_pipeline

    root = _root(args)
    if args.runtime and not args.cni:
        print("error: --runtime needs --cni (kindnet or calico)", file=sys.stderr)
        return 2
    res = np_pipeline.run(root, Path(args.out), runtime_cni=args.cni if args.runtime else None,
                          cluster=args.cluster, repeats=args.repeats, max_minutes=args.max_minutes)
    for tid, v in res["static_label_agreement"].items():
        print(f"static {tid:12s} TP={v['tp']} FN={v['fn']} FP={v['fp']} (vs evaluator labels)")
    for cni, m in sorted(res["runtime"].items()):
        print(f"runtime {cni:8s} MA={_f(m['matrix_accuracy'])} FO={_f(m['false_open_rate'])} "
              f"FC={_f(m['false_closed_rate'])} error runs={len(m['errors'])} flakiness={_f(m['flakiness'])}")
    print(f"report: {Path(args.out) / 'np-report.md'}")
    return 0


def cmd_pilot(args: argparse.Namespace) -> int:
    from . import pilot

    root = _root(args)
    res = pilot.estimate(root, Path(args.out), tools=args.tools)
    print(dump_json(res), end="")
    write_text(Path(args.out) / "pilot.json", dump_json(res))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kbt",
        description="k8s-baseline-tests: scan your own Kubernetes manifests or cluster (`kbt scan`), and the "
                    "research benchmark comparing static checks with runtime enforcement (PSS vs PSA, "
                    "NetworkPolicy vs CNI). Run `kbt <command> --help` for details.")
    p.add_argument("--version", action="version", version=f"kbt {__version__}")
    p.add_argument("--root", help="repository root (default: search upwards from the current directory)")
    sub = p.add_subparsers(dest="cmd", required=True)

    from .scan.command import add_parser as add_scan
    add_scan(sub)

    s = sub.add_parser("lint-specs", help="generate all cases and check schema + labels (offline)")
    s.set_defaults(func=cmd_lint_specs)

    s = sub.add_parser("generate", help="write the cases of an experiment (offline)")
    s.add_argument("experiment")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("run", help="generate, run static tools, score, report (offline unless --runtime)")
    s.add_argument("experiment")
    s.add_argument("--out", required=True)
    s.add_argument("--runtime", action="store_true", help="also run the opt-in kind stage (needs Docker)")
    s.add_argument("--observations", help="score with recorded runtime observations (JSONL) instead of running")
    s.add_argument("--gate", help="with --observations: recorded validity-gate results (gate.jsonl)")
    s.add_argument("--resume", action="store_true",
                   help="with --runtime: keep gate.jsonl and observations.jsonl in --out and skip finished jobs")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("report", help="re-render report.md from score.json")
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("fetch", help="NETWORK: download pinned tools/data and verify SHA-256")
    s.add_argument("what", choices=["tools", "data", "all", "runtime-tools", "cni", "realworld", "compare-tools"],
                   help="tools/data: benchmark static tools; runtime-tools: kind+kubectl; cni: Calico; "
                        "realworld: helm + public charts; compare-tools: Polaris, Kubescape (+ offline rules)")
    s.set_defaults(func=cmd_fetch)

    for name, helptext in (("cluster", "OPT-IN: manage the local kind cluster"),
                           ("gate", "OPT-IN: validity gate (kubectl apply --dry-run=server)"),
                           ("runtime", "OPT-IN: run cases against PSA environments on local kind")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--cluster", default="kbt-v01")
        if name == "cluster":
            s.add_argument("action", choices=["up", "down", "check"])
            s.add_argument("--cni", default="kindnet", choices=["kindnet", "calico"],
                           help="CNI for `up` (calico: kind default CNI disabled, run `kbt fetch cni` first)")
            s.set_defaults(func=cmd_cluster)
        elif name == "gate":
            s.add_argument("--out", required=True)
            s.add_argument("--workers", type=int, default=4)
            s.set_defaults(func=cmd_gate)
        else:
            s.add_argument("experiment")
            s.add_argument("--out", required=True)
            s.add_argument("--resume", action="store_true", help="skip jobs already in runtime/observations.jsonl")
            s.set_defaults(func=cmd_runtime)
    s = sub.add_parser("netpol", help="NetworkPolicy cases: static offline; --runtime runs them on local kind")
    s.add_argument("action", choices=["run"])
    s.add_argument("--out", required=True)
    s.add_argument("--runtime", action="store_true", help="OPT-IN: measure the matrix on a local kind cluster")
    s.add_argument("--cni", choices=["kindnet", "calico"])
    s.add_argument("--cluster", help="kind cluster name (default: from specs/envs/cni.yaml)")
    s.add_argument("--repeats", type=int, default=3)
    s.add_argument("--max-minutes", type=float, default=30.0)
    s.set_defaults(func=cmd_netpol)

    s = sub.add_parser("pilot", help="estimate p_d, rho and seconds per job from a finished run (offline)")
    s.add_argument("--out", required=True, help="output directory of a `kbt run` (score.json, static/, runtime/)")
    s.add_argument("--tools", nargs=2, default=["kyverno-pss-vpol", "kube-score"],
                   help="tool pair for p_d (default: kyverno-pss-vpol kube-score)")
    s.set_defaults(func=cmd_pilot)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KbtError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

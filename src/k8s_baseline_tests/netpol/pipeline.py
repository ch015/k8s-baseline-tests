"""NetworkPolicy experiment: generate -> static -> (runtime per CNI, opt-in) -> score -> report.

Outputs under --out:
  np-cases.jsonl              cases with policies, M*(case), intent matrix, labels
  static.json                 per static check: {case: flag}
  runtime/<cni>.jsonl         observations (opt-in, one file per CNI; kept across runs)
  runtime/<cni>.meta.json     run metadata (time limit, wall time, CNI pinning)
  np-score.json, np-report.md, mismatches.jsonl
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from ..static import tools
from ..util import dump_json, dump_yaml, write_text
from . import cases as npc
from . import evaluator as ev
from . import score as nps

KUBE_SCORE_CHECK = "pod-networkpolicy"


def static_kube_score(root: Path, cases: list[dict[str, Any]], tspec: dict[str, Any]) -> dict[str, int] | None:
    """kube-score `pod-networkpolicy` on each case's namespaces + policies + pods; None if not installed."""
    spec = tools.load_tool(root, "kube-score")
    if tools.find_binary(root, spec.binary or "") is None:
        return None
    with tempfile.TemporaryDirectory(prefix="kbt-np-") as td:
        for c in cases:
            objs = (npc.namespaces(tspec, c["namespace_prefix"])
                    + npc.concrete_policies(c["policies"], c["namespace_prefix"])
                    + npc.pod_manifests(tspec, c["namespace_prefix"]))
            write_text(Path(td) / f"{c['namespace_prefix']}.yaml", "---\n".join(dump_yaml(o) for o in objs))
        hits = tools.parse_kube_score(tools.run_binary(root, spec, Path(td)))
    protected = {npc.ns_name(c["namespace_prefix"], k): c["id"] for c in cases for k in tspec["protected_namespaces"]}
    flags = {c["id"]: 0 for c in cases}
    for ns, kind, check in hits:
        if kind == "Pod" and check == KUBE_SCORE_CHECK and ns in protected:
            flags[protected[ns]] = 1
    return flags


def score_all(root: Path, out: Path) -> dict[str, Any]:
    tspec, _base, _ops = npc.load_specs(root)
    cs = [json.loads(ln) for ln in (out / "np-cases.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    static = json.loads((out / "static.json").read_text(encoding="utf-8"))
    res: dict[str, Any] = {
        "cases": len(cs),
        "by_kind": {k: sum(1 for c in cs if c["kind"] == k) for k in ("violate", "breakage", "negative", "implementation-defined")},
        "cells_per_case": len(ev.topology_from(tspec).cells()),
        "static": {tid: {"flagged": sum(v.values()), "of": len(v)} for tid, v in static.items()},
        "static_label_agreement": {tid: {"tp": sum(1 for c in cs if v.get(c["id"]) == 1 and c["labels"]["violates"]),
                                         "fn": sum(1 for c in cs if v.get(c["id"]) == 0 and c["labels"]["violates"]),
                                         "fp": sum(1 for c in cs if v.get(c["id"]) == 1 and not c["labels"]["violates"])}
                                   for tid, v in static.items()},
        "runtime": {},
    }
    rows: list[dict[str, Any]] = []
    for f in sorted((out / "runtime").glob("*.jsonl")) if (out / "runtime").is_dir() else []:
        cni = f.stem
        obs = [json.loads(ln) for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip()]
        cells, meta = nps.majority_cells(obs)
        m = nps.score_cni(cs, cells, cni)
        m.update(meta)
        m["errors"] = [{"case": o["case"], "repeat": o["repeat"], "message": o["message"]}
                       for o in obs if o["status"] != "ok"]
        secs = sorted(o["seconds"] for o in obs if o["status"] == "ok")
        m["seconds_per_run"] = {"n": len(secs), "median": secs[len(secs) // 2] if secs else None,
                                "max": secs[-1] if secs else None}
        sv = nps.static_vs_runtime(cs, cells, cni, static)
        m["static_vs_runtime"] = sv["by_tool"]
        m["runtime_secure"] = {c["id"]: nps.runtime_secure(c, cells.get((c["id"], cni), {})) for c in cs}
        meta_file = f.with_suffix(".meta.json")
        if meta_file.is_file():
            m["run"] = json.loads(meta_file.read_text(encoding="utf-8"))
        res["runtime"][cni] = m
        rows += sv["mismatches"]
    write_text(out / "mismatches.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    write_text(out / "np-score.json", dump_json(res))
    write_text(out / "np-report.md", render(res, cs, rows))
    return res


def _f(v: float | None) -> str:
    return "N/A" if v is None else f"{v:.3f}"


def render(res: dict[str, Any], cs: list[dict[str, Any]], rows: list[dict[str, Any]]) -> str:
    L = ["# k8s-baseline-tests: NetworkPolicy report", ""]
    L.append(f"Cases: {res['cases']} ({res['by_kind']}); {res['cells_per_case']} cells per case "
             "(4 pods x 3 other pods x 2 ports). Intent: only b>a:80 and c>a:80 open.")
    L.append("")
    L.append("## Cases (labels from the reference evaluator)")
    L.append("")
    L.append("| case | kind | opens (vs intent) | closes (vs intent) | " + " | ".join(f"`{t}` flag" for t in sorted(res["static"]))
             + " | " + " | ".join(f"{cni} secure" for cni in sorted(res["runtime"])) + " |")
    L.append("|---|---|---|---|" + "---|" * (len(res["static"]) + len(res["runtime"])))
    for c in cs:
        flags = [str(c.get("static_flags", {}).get(t, "N/A")) for t in sorted(res["static"])]
        sec = [str(res["runtime"][cni]["runtime_secure"].get(c["id"])) for cni in sorted(res["runtime"])]
        L.append(f"| `{c['id']}` | {c['kind']} | {', '.join(c['labels']['opened_cells']) or '-'} | "
                 f"{', '.join(c['labels']['closed_cells']) or '-'} | " + " | ".join(flags) + " | " + " | ".join(sec) + " |")
    L.append("")
    L.append("Static flag 1 = the check reports a finding. `np-exists` (built in) flags a case if a pod in x or y "
             "is not selected by both an Ingress and an Egress policy; `kube-score` is its `pod-networkpolicy` check.")
    L.append("")
    L.append("## Runtime (DESIGN §6.2)")
    L.append("")
    if not res["runtime"]:
        L.append("Not measured: the NetworkPolicy runtime stage is opt-in (`kbt netpol run --runtime --cni ...`).")
    else:
        L.append("| CNI | cells | matrix accuracy | false-open rate | false-closed rate | FO / FC cells | flakiness | "
                 "error runs | excluded cells (error / undefined) | median s per run |")
        L.append("|---|---|---|---|---|---|---|---|---|---|")
        for cni, m in sorted(res["runtime"].items()):
            L.append(f"| {cni} | {m['cells']} | {_f(m['matrix_accuracy'])} | {_f(m['false_open_rate'])} | "
                     f"{_f(m['false_closed_rate'])} | {m['false_open']} / {m['false_closed']} | {_f(m['flakiness'])} | "
                     f"{len(m['errors'])} | {m['excluded_error_cells']} / {m['excluded_undefined_cells']} | "
                     f"{m['seconds_per_run']['median']} |")
        L.append("")
        L.append("## Static check vs runtime (H2, DESIGN §2.1)")
        L.append("")
        L.append("Precision of \"no finding\" as a predictor of \"runtime secure\" (no intent-closed cell observed open).")
        L.append("")
        L.append("| CNI | check | cases without finding | of them secure | precision |")
        L.append("|---|---|---|---|---|")
        for cni, m in sorted(res["runtime"].items()):
            for t, v in sorted(m["static_vs_runtime"].items()):
                L.append(f"| {cni} | `{t}` | {v['no_finding_cases']} | {v['no_finding_and_secure']} | "
                         f"{_f(v['precision_no_finding_secure'])} |")
        L.append("")
        L.append(f"Mismatch rows for adjudication: {len(rows)} (mismatches.jsonl).")
    L.append("")
    return "\n".join(L)


def run(root: Path, out: Path, *, runtime_cni: str | None = None, cluster: str | None = None, repeats: int = 3,
        max_minutes: float = 30.0, kube: Any = None) -> dict[str, Any]:
    tspec, _base, _ops = npc.load_specs(root)
    cs = npc.generate(root)
    static: dict[str, dict[str, int]] = {"np-exists": {c["id"]: c["static"]["np-exists"]["flag"] for c in cs}}
    ks = static_kube_score(root, cs, tspec)
    if ks is not None:
        static["kube-score"] = ks
    for c in cs:
        c["static_flags"] = {t: v[c["id"]] for t, v in static.items()}
    out.mkdir(parents=True, exist_ok=True)
    write_text(out / "np-cases.jsonl", "".join(json.dumps(c, sort_keys=True) + "\n" for c in cs))
    write_text(out / "static.json", dump_json(static))
    if runtime_cni:
        from ..runtime import runner
        from . import runner as nprun
        spec = runner.cni_spec(root, runtime_cni)
        k = kube if kube is not None else runner.Kube(root, cluster or spec["cluster"])
        runner.ensure_safe(k)
        meta = nprun.run_np(k, cs, tspec, runtime_cni, repeats=repeats, out_file=out / "runtime" / f"{runtime_cni}.jsonl",
                            max_minutes=max_minutes)
        meta["cluster"] = getattr(k, "cluster", None)
        meta["cni_spec"] = spec
        meta["repeats"] = repeats
        write_text(out / "runtime" / f"{runtime_cni}.meta.json", dump_json(meta))
    return score_all(root, out)

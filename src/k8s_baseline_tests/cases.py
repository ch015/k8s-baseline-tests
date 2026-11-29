"""Generate PSS test cases: base x operator x path x kind (DESIGN §5.2, §5.3)."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema

from . import pss
from .specs import Base, Controls, Operator, load_bases, load_controls, load_operators
from .util import KbtError, dump_json, dump_yaml, load_yaml, sha256_bytes, write_text
from .workloads import KINDS, pod_parts, wrap

PSS_DOC = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
PSA_SRC = "https://github.com/kubernetes/kubernetes/tree/v1.37.3/staging/src/k8s.io/pod-security-admission/policy"


@dataclass
class Case:
    record: dict[str, Any]
    manifest: dict[str, Any]

    @property
    def id(self) -> str:
        return self.record["id"]


# ------------------------------------------------------------------ edits

def _walk(obj: dict[str, Any], dotted: str, create: bool) -> tuple[dict[str, Any] | None, str]:
    parts = dotted.split(".")
    cur: Any = obj
    for p in parts[:-1]:
        nxt = cur.get(p)
        if nxt is None:
            if not create:
                return None, parts[-1]
            nxt = cur[p] = {}
        cur = nxt
    return cur, parts[-1]


def apply_edit(obj: dict[str, Any], op: str, dotted: str, value: Any) -> None:
    parent, key = _walk(obj, dotted, create=op != "unset")
    if op == "set":
        parent[key] = copy.deepcopy(value)
    elif op == "append":
        parent.setdefault(key, []).append(copy.deepcopy(value))
    elif op == "unset":
        if parent is not None:
            parent.pop(key, None)
            _prune_empty(obj, dotted.split(".")[:-1])
    else:  # pragma: no cover - validated in specs.py
        raise KbtError(f"bad op {op}")


def _prune_empty(obj: dict[str, Any], parts: list[str]) -> None:
    """Drop dicts left empty by an unset (securityContext: {} -> removed)."""
    while parts:
        parent, key = _walk(obj, ".".join(parts), create=False)
        if parent is None or parent.get(key) not in ({}, None):
            return
        parent.pop(key, None)
        parts = parts[:-1]


def mutate(base: Base, op: Operator, path: str) -> dict[str, Any]:
    """Return a mutated deep copy of the base pod template."""
    tpl = copy.deepcopy(base.pod_template)
    spec = tpl["spec"]
    if path == "initContainers":
        container = spec["initContainers"][0]
    else:
        container = spec["containers"][0]
    for e in op.edits:
        if e.at == "pod":
            target = spec
        elif e.at == "container":
            target = container
        else:  # "target"
            target = spec if path == "pod" else container
        apply_edit(target, e.op, e.path, e.value)
    return tpl


# --------------------------------------------------------- validity precheck

def offline_precheck(spec: dict[str, Any]) -> list[str]:
    """Known API-validation constraints (pkg/apis/core/validation, v1.37.3).

    This is NOT the validity gate; the gate is `kubectl apply --dry-run=server`
    (opt-in, needs a cluster). The precheck keeps the generator from emitting
    cases that are known to be rejected before admission.
    """
    errs = []
    host_ns = any(spec.get(k) for k in ("hostNetwork", "hostPID", "hostIPC"))
    for c in pss.containers(spec):
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True and sc.get("allowPrivilegeEscalation") is False:
            errs.append(f"{c.get('name')}: privileged=true with allowPrivilegeEscalation=false")
        caps = (sc.get("capabilities") or {}).get("add") or []
        if "CAP_SYS_ADMIN" in caps and sc.get("allowPrivilegeEscalation") is False:
            errs.append(f"{c.get('name')}: CAP_SYS_ADMIN with allowPrivilegeEscalation=false")
        if sc.get("procMount") not in (None, "Default") and spec.get("hostUsers") is not False:
            errs.append(f"{c.get('name')}: procMount={sc.get('procMount')} requires hostUsers=false")
    if spec.get("hostUsers") is False and host_ns:
        errs.append("hostUsers=false forbids hostNetwork/hostPID/hostIPC")
    for c in spec.get("initContainers") or []:
        if c.get("restartPolicy") == "Always":
            continue  # native sidecars may have probes
        for k in ("livenessProbe", "readinessProbe", "startupProbe", "lifecycle"):
            if k in c:
                errs.append(f"init container {c.get('name')}: {k} not allowed")
    return errs


# ------------------------------------------------------------------- labels

def compute_labels(controls: Controls, base: Base, op: Operator | None) -> dict[str, str]:
    violated = set(base.violates)
    if op is not None:
        violated |= op.violates
        violated -= op.complies
    return {c: ("violate" if c in violated else "comply") for c in controls.all}


def profile_labels(controls: Controls, labels: dict[str, str]) -> dict[str, str]:
    return {
        p: ("violate" if any(labels[c] == "violate" for c in controls.of_profile(p)) else "comply")
        for p in ("baseline", "restricted")
    }


def expected_runtime(envs: dict[str, Any], prof: dict[str, str], kind: str) -> dict[str, str]:
    """y_rt(t, e) from documented PSA behaviour (DESIGN §5.3, §7.4).

    PSA enforce applies to Pods only. A Pod is rejected at creation (deny); for
    workload kinds the object is created and its controller fails to create
    Pods (deferred-deny). warn/audit never block.
    """
    out = {}
    for name, env in envs.items():
        p = env.get("enforce_profile")
        if p and prof[p] == "violate":
            out[name] = "deny" if kind == "Pod" else "deferred-deny"
        else:
            out[name] = "allow"
    return out


def namespace_for(case_id: str) -> str:
    return "kbt-" + hashlib.sha256(case_id.encode()).hexdigest()[:12]


# ----------------------------------------------------------------- generate

def generate(root: Path, *, kinds: tuple[str, ...] = KINDS, bases: list[str] | None = None,
             operators: list[str] | None = None, include_base_cases: bool = True) -> list[Case]:
    controls = load_controls(root)
    all_bases = load_bases(root, controls)
    all_ops = load_operators(root, controls)
    envs = load_yaml(root / "specs" / "envs" / "psa.yaml")["envs"]
    bad_kinds = set(kinds) - set(KINDS)
    if bad_kinds:
        raise KbtError(f"unknown kinds {sorted(bad_kinds)}")
    sel_bases = [b for b in all_bases if bases is None or b.name in bases]
    sel_ops = [o for o in all_ops if operators is None or o.id in operators]
    if bases is not None and len(sel_bases) != len(set(bases)):
        raise KbtError(f"unknown base in {bases}")
    if operators is not None and len(sel_ops) != len(set(operators)):
        raise KbtError(f"unknown operator in {operators}")

    cases: list[Case] = []
    for base in sel_bases:
        plan: list[tuple[Operator | None, str]] = []
        if include_base_cases:
            plan.append((None, "none"))
        for op in sel_ops:
            if op.bases == "restricted" and base.profile != "restricted":
                continue
            for path in op.paths:
                if path == "initContainers" and not base.has_init:
                    continue
                plan.append((op, path))
        for op, path in plan:
            tpl = base.pod_template if op is None else mutate(base, op, path)
            errs = offline_precheck(tpl["spec"])
            if errs:
                raise KbtError(f"{base.name} x {op.id if op else 'base'} x {path}: "
                               f"offline precheck failed: {errs}")
            labels = compute_labels(controls, base, op)
            prof = profile_labels(controls, labels)
            for kind in kinds:
                op_id = op.id if op else "base"
                cid = f"{base.name}--{op_id}--{path}--{kind}"
                ns = namespace_for(cid)
                manifest = wrap(kind, ns, tpl)
                body = dump_yaml(manifest).encode()
                record = {
                    "schema_version": 1,
                    "id": cid,
                    "group": f"{base.name}--{op_id}",
                    "base": base.name,
                    "base_profile": base.profile,
                    "shape": base.shape,
                    "operator": op_id,
                    "operator_kind": op.kind if op else "base",
                    "target_control": op.target if op else None,
                    "path": path,
                    "kind": kind,
                    "namespace": ns,
                    "aux_changes": list(op.aux) if op else [],
                    "effective_only": sorted(c for c in (op.effective_only if op else ())
                                             if c not in base.violates),
                    "labels": labels,
                    "profile_labels": prof,
                    "validity": {"offline_precheck": "pass", "dry_run_server": "unverified"},
                    "expected_runtime": expected_runtime(envs, prof, kind),
                    "evidence": list(op.evidence) if op else [PSS_DOC],
                    "manifest_sha256": sha256_bytes(body),
                }
                cases.append(Case(record, manifest))
    return cases


def check_cases(root: Path, cases: list[Case]) -> dict[str, Any]:
    """Schema-validate cases and cross-check labels with the reference evaluator.

    Returns summary statistics; raises KbtError on any disagreement.
    """
    schema = json.loads((root / "specs" / "schemas" / "case.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    controls = load_controls(root)
    problems = []
    ids = set()
    for c in cases:
        for err in validator.iter_errors(c.record):
            problems.append(f"{c.id}: schema: {err.message}")
        if c.id in ids:
            problems.append(f"{c.id}: duplicate id")
        ids.add(c.id)
        if set(c.record["labels"]) != set(controls.all):
            problems.append(f"{c.id}: labels must cover every control")
        meta, spec = pod_parts(c.manifest)
        found = pss.evaluate(meta, spec)
        for ctl, label in c.record["labels"].items():
            if (label == "violate") != bool(found[ctl]):
                problems.append(f"{c.id}: label {ctl}={label} but reference evaluator says {found[ctl] or 'comply'}")
    if problems:
        raise KbtError("case check failed:\n  " + "\n  ".join(problems[:50]))
    n = len(cases)
    neg = sum(1 for c in cases if c.record["operator_kind"] == "negative")
    return {
        "cases": n,
        "groups": len({c.record["group"] for c in cases}),
        "by_operator_kind": _count(c.record["operator_kind"] for c in cases),
        "negative_share": round(neg / n, 4) if n else None,
        "profile_violations": {
            p: sum(1 for c in cases if c.record["profile_labels"][p] == "violate") for p in ("baseline", "restricted")
        },
    }


def _count(items: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for i in items:
        out[i] = out.get(i, 0) + 1
    return dict(sorted(out.items()))


def write_cases(out: Path, cases: list[Case]) -> None:
    for c in cases:
        write_text(out / "cases" / f"{c.id}.yaml", dump_yaml(c.record))
        write_text(out / "manifests" / f"{c.id}.yaml", dump_yaml(c.manifest))
    index = "".join(json.dumps(c.record, sort_keys=True) + "\n" for c in cases)
    write_text(out / "cases.jsonl", index)


def read_cases(out: Path) -> list[Case]:
    path = out / "cases.jsonl"
    if not path.is_file():
        raise KbtError(f"{path} not found; run `kbt generate` first")
    cases = []
    for line in path.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        manifest = load_yaml(out / "manifests" / f"{rec['id']}.yaml")
        cases.append(Case(rec, manifest))
    return cases


def summary_json(summary: dict[str, Any]) -> str:
    return dump_json(summary)

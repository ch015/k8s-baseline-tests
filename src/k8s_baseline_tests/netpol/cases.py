"""NetworkPolicy cases: base policy set + operator edits, labelled by the reference evaluator."""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

from ..util import KbtError, load_yaml
from . import evaluator as ev

NP_DIR = Path("specs") / "netpol"


def load_specs(root: Path) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    topo = load_yaml(root / NP_DIR / "topology.yaml")
    base = load_yaml(root / NP_DIR / "base.yaml")["policies"]
    ops = load_yaml(root / NP_DIR / "operators.yaml")["operators"]
    ids = [o["id"] for o in ops]
    if len(ids) != len(set(ids)):
        raise KbtError("duplicate NetworkPolicy operator ids")
    return topo, base, ops


def _key(pol: dict[str, Any]) -> str:
    return f"{pol['metadata']['namespace']}/{pol['metadata']['name']}"


def _edit(obj: Any, op: str, path: str, value: Any) -> None:
    parts = [int(p) if p.isdigit() else p for p in path.split(".")]
    cur = obj
    for p in parts[:-1]:
        cur = cur[p]
    last = parts[-1]
    if op == "set":
        cur[last] = copy.deepcopy(value)
    elif op == "append":
        cur[last].append(copy.deepcopy(value))
    elif op == "unset":
        del cur[last]
    else:
        raise KbtError(f"bad NetworkPolicy edit op {op}")


def apply_operator(base: list[dict[str, Any]], op: dict[str, Any] | None) -> list[dict[str, Any]]:
    pols = copy.deepcopy(base)
    for e in (op or {}).get("edits") or []:
        idx = [i for i, p in enumerate(pols) if _key(p) == e["policy"]]
        if not idx:
            raise KbtError(f"{op['id']}: no policy {e['policy']}")
        if e["op"] == "remove":
            del pols[idx[0]]
        else:
            _edit(pols[idx[0]], e["op"], e["path"], e.get("value"))
    return pols


def label(intent: dict[str, str], mstar: dict[str, str]) -> dict[str, Any]:
    """Compare M*(case) with the intent M*(base) cell by cell."""
    opened = sorted(k for k, v in mstar.items() if v == "allow" and intent[k] == "deny")
    closed = sorted(k for k, v in mstar.items() if v == "deny" and intent[k] == "allow")
    undefined = sorted(k for k, v in mstar.items() if v == "undefined")
    return {"violates": bool(opened), "breaks": bool(closed), "opened_cells": opened, "closed_cells": closed,
            "undefined_cells": undefined}


def static_np_exists(policies: list[dict[str, Any]], topo: ev.Topology, protected: list[str]) -> dict[str, Any]:
    """Built-in static baseline: is every protected pod selected by an Ingress and an Egress policy?

    Mirrors what existence checks (e.g. kube-score `pod-networkpolicy`) can see;
    flag = 1 means "a pod is not covered" (the check reports a finding).
    """
    uncovered = sorted(p.name for p in topo.pods.values() if p.ns in protected
                       and not (ev.selected(policies, p, "Ingress") and ev.selected(policies, p, "Egress")))
    return {"flag": int(bool(uncovered)), "uncovered": uncovered}


def generate(root: Path) -> list[dict[str, Any]]:
    tspec, base, ops = load_specs(root)
    topo = ev.topology_from(tspec)
    intent = ev.matrix(base, topo)
    out = []
    for op in [None, *ops]:
        oid = op["id"] if op else "base"
        pols = apply_operator(base, op)
        mstar = ev.matrix(pols, topo)
        lab = label(intent, mstar)
        kind = op["kind"] if op else "negative"
        expect_kind = ("violate" if lab["violates"] else "breakage" if lab["breaks"]
                       else "implementation-defined" if lab["undefined_cells"] else "negative")
        if kind != expect_kind:
            raise KbtError(f"{oid}: declared kind {kind} but the evaluator says {expect_kind} ({lab})")
        cid = f"np/{oid}"
        out.append({
            "id": cid,
            "operator": oid,
            "kind": kind,
            "namespace_prefix": "kbt-np-" + hashlib.sha256(cid.encode()).hexdigest()[:8],
            "policies": pols,
            "expected_matrix": mstar,
            "intent_matrix": intent,
            "labels": lab,
            "static": {"np-exists": static_np_exists(pols, topo, tspec["protected_namespaces"])},
        })
    return out


# ------------------------------------------------------------ manifests

def ns_name(prefix: str, key: str) -> str:
    return f"{prefix}-{key}"


def namespaces(tspec: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    return [{"apiVersion": "v1", "kind": "Namespace",
             "metadata": {"name": ns_name(prefix, k),
                          "labels": {"app.kubernetes.io/part-of": "kbt", **(v.get("labels") or {})}}}
            for k, v in sorted(tspec["namespaces"].items())]


def concrete_policies(policies: list[dict[str, Any]], prefix: str) -> list[dict[str, Any]]:
    out = []
    for p in policies:
        q = copy.deepcopy(p)
        q["metadata"]["namespace"] = ns_name(prefix, p["metadata"]["namespace"])
        out.append(q)
    return out


def pod_manifests(tspec: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    """agnhost `porter` serves every topology port; `connect` is the client (DESIGN §5.5)."""
    out = []
    for name, p in sorted(tspec["pods"].items()):
        ports = p.get("ports") or {}
        out.append({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": ns_name(prefix, p["ns"]), "labels": dict(p.get("labels") or {})},
            "spec": {
                "terminationGracePeriodSeconds": 0,
                "containers": [{
                    "name": "probe", "image": tspec["image"], "args": ["porter"],
                    "env": [{"name": f"SERVE_PORT_{port}", "value": f"{name}-{port}"} for port in tspec["ports"]],
                    "ports": [{"name": n, "containerPort": int(v), "protocol": tspec.get("protocol", "TCP")}
                              for n, v in sorted(ports.items(), key=lambda kv: kv[1])],
                    "readinessProbe": {"tcpSocket": {"port": int(tspec["ports"][0])}, "periodSeconds": 1},
                }],
            },
        })
    return out

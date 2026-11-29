"""NetworkPolicy reference evaluator: expected connectivity matrix M* (DESIGN §5.5).

Semantics (networking.k8s.io/v1, Kubernetes docs "Network Policies"):
- A pod is isolated for ingress (egress) iff some policy in its namespace selects
  it and has Ingress (Egress) in policyTypes. policyTypes defaults to [Ingress],
  plus Egress when the policy has an `egress` field.
- Policies are additive: a connection is allowed in a direction iff the pod is
  not isolated in that direction, or some rule of some selecting policy matches
  the peer and the port.
- A connection src -> dst:port is allowed iff egress at src AND ingress at dst
  allow it.
- A peer with namespaceSelector and podSelector in one element means "pods
  matching podSelector in namespaces matching namespaceSelector"; podSelector
  alone means pods in the policy's namespace; an empty `from`/`to` list or a
  missing one means all peers; an empty `ports` list or a missing one means all ports.

Three-valued result: True (allow), False (deny), None (undefined). An ipBlock
peer is evaluated against pod IPs only when its CIDR is /0 without `except`
(it then covers every IPv4 pod IP); any other ipBlock depends on the IPs a
cluster assigns and is reported undefined. Whether ipBlock applies to pod IPs
at all is checked empirically (DESIGN §5.5 [rev5]).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

Tri = bool | None


@dataclass(frozen=True)
class Pod:
    name: str
    ns: str
    labels: dict[str, str]
    ports: dict[str, int] = field(default_factory=dict)  # named container ports


@dataclass(frozen=True)
class Topology:
    namespaces: dict[str, dict[str, str]]  # ns key -> labels
    pods: dict[str, Pod]
    ports: tuple[int, ...]
    protocol: str = "TCP"

    def cells(self) -> list[tuple[str, str, int]]:
        """All (src, dst, port) cells; self-traffic (src == dst) is not a cell."""
        return [(s, d, p) for s in sorted(self.pods) for d in sorted(self.pods) if s != d for p in self.ports]


def cell_key(src: str, dst: str, port: int) -> str:
    return f"{src}>{dst}:{port}"


def topology_from(spec: dict[str, Any]) -> Topology:
    pods = {name: Pod(name, p["ns"], dict(p.get("labels") or {}), dict(p.get("ports") or {}))
            for name, p in spec["pods"].items()}
    return Topology({k: dict(v.get("labels") or {}) for k, v in spec["namespaces"].items()}, pods,
                    tuple(int(x) for x in spec["ports"]), spec.get("protocol", "TCP"))


def selector_matches(sel: dict[str, Any] | None, labels: dict[str, str]) -> bool:
    """LabelSelector semantics; an empty selector {} matches everything."""
    sel = sel or {}
    for k, v in (sel.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in sel.get("matchExpressions") or []:
        key, op, vals = e["key"], e["operator"], e.get("values") or []
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and key in labels and labels[key] in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            raise ValueError(f"unknown selector operator {op}")
    return True


def policy_types(pol: dict[str, Any]) -> list[str]:
    spec = pol.get("spec") or {}
    if spec.get("policyTypes"):
        return list(spec["policyTypes"])
    return ["Ingress"] + (["Egress"] if "egress" in spec else [])


def _peer(peer: dict[str, Any], policy_ns: str, other: Pod, topo: Topology) -> Tri:
    if "ipBlock" in peer:
        blk = peer["ipBlock"]
        net = ipaddress.ip_network(blk["cidr"], strict=False)
        if net.prefixlen == 0 and net.version == 4 and not blk.get("except"):
            return True
        return None
    if "namespaceSelector" in peer:
        if not selector_matches(peer["namespaceSelector"], topo.namespaces.get(other.ns, {})):
            return False
    elif other.ns != policy_ns:
        return False
    if "podSelector" in peer:
        return selector_matches(peer["podSelector"], other.labels)
    return True


def _ports(ports: list[dict[str, Any]] | None, dst: Pod, port: int, proto: str) -> bool:
    if not ports:
        return True
    for p in ports:
        if p.get("protocol", "TCP") != proto:
            continue
        want = p.get("port")
        if want is None:
            return True
        if isinstance(want, str):
            if dst.ports.get(want) == port:
                return True
            continue
        hi = p.get("endPort", want)
        if int(want) <= port <= int(hi):
            return True
    return False


def _or(vals: list[Tri]) -> Tri:
    if any(v is True for v in vals):
        return True
    if any(v is None for v in vals):
        return None
    return False


def _direction(policies: list[dict[str, Any]], pod: Pod, other: Pod, dst: Pod, port: int,
               topo: Topology, kind: str) -> Tri:
    """Is traffic between `pod` (the selected pod) and `other` allowed in direction kind?"""
    selecting = [p for p in policies
                 if p["metadata"]["namespace"] == pod.ns and kind in policy_types(p)
                 and selector_matches((p.get("spec") or {}).get("podSelector"), pod.labels)]
    if not selecting:
        return True
    results: list[Tri] = []
    field_rules, field_peers = ("ingress", "from") if kind == "Ingress" else ("egress", "to")
    for pol in selecting:
        for rule in (pol.get("spec") or {}).get(field_rules) or []:
            if not _ports(rule.get("ports"), dst, port, topo.protocol):
                results.append(False)
                continue
            peers = rule.get(field_peers)
            if not peers:
                results.append(True)
                continue
            results.append(_or([_peer(pe, pol["metadata"]["namespace"], other, topo) for pe in peers]))
    return _or(results) if results else False


def connection(policies: list[dict[str, Any]], topo: Topology, src: str, dst: str, port: int) -> Tri:
    s, d = topo.pods[src], topo.pods[dst]
    eg = _direction(policies, s, d, d, port, topo, "Egress")
    ing = _direction(policies, d, s, d, port, topo, "Ingress")
    if eg is False or ing is False:
        return False
    if eg is True and ing is True:
        return True
    return None


def matrix(policies: list[dict[str, Any]], topo: Topology) -> dict[str, str]:
    """M*: cell -> "allow" | "deny" | "undefined"."""
    out = {}
    for s, d, p in topo.cells():
        v = connection(policies, topo, s, d, p)
        out[cell_key(s, d, p)] = "undefined" if v is None else ("allow" if v else "deny")
    return out


def selected(policies: list[dict[str, Any]], pod: Pod, kind: str) -> bool:
    return any(p["metadata"]["namespace"] == pod.ns and kind in policy_types(p)
               and selector_matches((p.get("spec") or {}).get("podSelector"), pod.labels) for p in policies)

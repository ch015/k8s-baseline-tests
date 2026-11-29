"""Load and check the language-neutral specs under specs/ and fixtures/."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .util import KbtError, load_yaml

PATHS = ("pod", "containers", "initContainers")


@dataclass(frozen=True)
class Controls:
    policy_version: str
    baseline: tuple[str, ...]
    restricted_only: tuple[str, ...]
    meta: dict[str, dict[str, Any]]

    @property
    def all(self) -> tuple[str, ...]:
        return self.baseline + self.restricted_only

    def of_profile(self, profile: str) -> tuple[str, ...]:
        if profile == "baseline":
            return self.baseline
        if profile == "restricted":
            return self.all
        raise KbtError(f"unknown profile {profile}")


@dataclass(frozen=True)
class Base:
    name: str
    profile: str
    shape: str
    violates: frozenset[str]
    pod_template: dict[str, Any]
    has_init: bool


@dataclass(frozen=True)
class Edit:
    op: str
    at: str
    path: str
    value: Any = None


@dataclass(frozen=True)
class Operator:
    id: str
    kind: str
    target: str
    bases: str
    paths: tuple[str, ...]
    edits: tuple[Edit, ...]
    aux: tuple[str, ...]
    violates: frozenset[str]
    complies: frozenset[str]
    evidence: tuple[str, ...] = field(default=())
    effective_only: frozenset[str] = field(default=frozenset())


def load_controls(root: Path) -> Controls:
    data = load_yaml(root / "specs" / "controls.yaml")
    prof = data["profiles"]
    meta = data["controls"]
    allc = list(prof["baseline"]) + list(prof["restricted_only"])
    if sorted(allc) != sorted(meta) or len(set(allc)) != len(allc):
        raise KbtError("specs/controls.yaml: profiles and controls lists disagree")
    return Controls(data["policy_version"], tuple(prof["baseline"]), tuple(prof["restricted_only"]), meta)


def load_bases(root: Path, controls: Controls) -> list[Base]:
    out = []
    for p in sorted((root / "fixtures" / "pss").glob("*.yaml")):
        d = load_yaml(p)
        if d["name"] != p.stem:
            raise KbtError(f"{p}: name must equal file name")
        if d["profile"] not in ("baseline", "restricted"):
            raise KbtError(f"{p}: bad profile")
        unknown = set(d.get("violates") or []) - set(controls.all)
        if unknown:
            raise KbtError(f"{p}: unknown controls {sorted(unknown)}")
        spec = d["pod_template"]["spec"]
        out.append(Base(d["name"], d["profile"], d["shape"], frozenset(d.get("violates") or []),
                        d["pod_template"], bool(spec.get("initContainers"))))
    if not out:
        raise KbtError("no base fixtures in fixtures/pss")
    return out


def load_operators(root: Path, controls: Controls) -> list[Operator]:
    data = load_yaml(root / "specs" / "operators" / "pss.yaml")
    out, seen = [], set()
    for o in data["operators"]:
        oid = o["id"]
        if oid in seen:
            raise KbtError(f"duplicate operator {oid}")
        seen.add(oid)
        if o["kind"] not in ("violation", "casing", "negative"):
            raise KbtError(f"{oid}: bad kind {o['kind']}")
        if o["bases"] not in ("any", "restricted"):
            raise KbtError(f"{oid}: bad bases {o['bases']}")
        if o["target"] not in controls.all:
            raise KbtError(f"{oid}: unknown target {o['target']}")
        bad_paths = set(o["paths"]) - set(PATHS)
        if bad_paths:
            raise KbtError(f"{oid}: bad paths {sorted(bad_paths)}")
        eff = o.get("effects") or {}
        violates = frozenset(eff.get("violates") or [])
        complies = frozenset(eff.get("complies") or [])
        effective_only = frozenset(eff.get("effective_only") or [])
        if not effective_only <= violates:
            raise KbtError(f"{oid}: effective_only must be a subset of violates")
        unknown = (violates | complies) - set(controls.all)
        if unknown:
            raise KbtError(f"{oid}: unknown controls in effects {sorted(unknown)}")
        if o["kind"] == "negative" and violates:
            raise KbtError(f"{oid}: negative operators must not add violations")
        if o["kind"] != "negative" and not violates:
            raise KbtError(f"{oid}: violation operators must add a violation")
        edits = []
        for e in o["edits"]:
            if e["op"] not in ("set", "unset", "append") or e["at"] not in ("pod", "container", "target"):
                raise KbtError(f"{oid}: bad edit {e}")
            edits.append(Edit(e["op"], e["at"], e["path"], e.get("value")))
        evidence = tuple(o.get("evidence") or ()) or (
            "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
        )
        out.append(Operator(oid, o["kind"], o["target"], o["bases"], tuple(o["paths"]), tuple(edits),
                            tuple(o.get("aux") or ()), violates, complies, evidence, effective_only))
    return out

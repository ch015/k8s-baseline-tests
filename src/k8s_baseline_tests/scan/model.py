"""Data model shared by the scanner: input objects, findings, severities, errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..util import KbtError

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 ... critical=4

# Exit codes of `kbt scan` (README "종료 코드").
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT = 2
EXIT_CLUSTER = 3


class ScanInputError(KbtError):
    """Bad input: unreadable path, invalid YAML, bad exceptions file (exit 2)."""


class ClusterAccessError(KbtError):
    """kubectl missing, context unknown, API unreachable, nothing readable (exit 3)."""


class WriteRefused(KbtError):
    """A kubectl call that could change the cluster was blocked by the read-only guard."""


@dataclass
class Obj:
    """One Kubernetes object with where it came from."""

    data: dict[str, Any]
    source: str | None = None      # file path (manifests mode) or "cluster"
    line: int | None = None        # 1-based line of the document start
    doc_index: int | None = None   # 0-based document index in the file

    @property
    def kind(self) -> str:
        return str(self.data.get("kind") or "")

    @property
    def api_version(self) -> str:
        return str(self.data.get("apiVersion") or "")

    @property
    def meta(self) -> dict[str, Any]:
        return self.data.get("metadata") or {}

    @property
    def name(self) -> str:
        return str(self.meta.get("name") or self.meta.get("generateName") or "")

    @property
    def namespace(self) -> str:
        return str(self.meta.get("namespace") or "")

    def ref(self) -> dict[str, Any]:
        return {"apiVersion": self.api_version, "kind": self.kind, "namespace": self.namespace or None,
                "name": self.name}

    def label(self) -> str:
        ns = f"{self.namespace}/" if self.namespace else ""
        return f"{self.kind}/{ns}{self.name}"


@dataclass
class Finding:
    rule: str
    severity: str
    obj: Obj
    message: str
    details: list[str] = field(default_factory=list)
    suppressed_by: dict[str, Any] | None = None

    def key(self) -> tuple[str, str, str, str]:
        return (self.rule, self.obj.kind, self.obj.namespace, self.obj.name)

    def to_json(self) -> dict[str, Any]:
        loc: dict[str, Any] = {"source": self.obj.source}
        if self.obj.line is not None:
            loc["line"] = self.obj.line
        if self.obj.doc_index is not None:
            loc["document"] = self.obj.doc_index
        out = {"rule": self.rule, "severity": self.severity, "object": self.obj.ref(), "location": loc,
               "message": self.message, "details": list(self.details), "suppressed": self.suppressed_by is not None}
        if self.suppressed_by is not None:
            out["suppression"] = self.suppressed_by
        return out


def at_or_above(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]

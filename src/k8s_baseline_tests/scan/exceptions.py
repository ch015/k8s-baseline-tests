"""Exceptions (allow-list) file for `kbt scan --exceptions FILE`.

    version: 1
    exceptions:
      - rules: [KBT-PSS-HOSTPATH, KBT-PSS-HOST-NAMESPACES]   # IDs or globs ("KBT-PSS-*")
        kind: DaemonSet          # optional, glob
        namespace: monitoring    # optional, glob ("" matches objects without a namespace)
        name: "*-node-exporter"  # optional, glob
        reason: node-exporter reads host /proc and /sys   # required
        expires: 2027-06-30      # optional; after this date the entry is ignored (warning)

A matching finding is kept in JSON/SARIF as suppressed (with the reason) and
does not count towards the exit code.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .model import Finding, ScanInputError
from .rules import BY_ID

KEYS = {"rules", "rule", "kind", "namespace", "name", "reason", "expires"}


@dataclass
class Exception_:
    index: int
    rules: tuple[str, ...]
    kind: str | None
    namespace: str | None
    name: str | None
    reason: str
    expires: dt.date | None
    used: int = 0

    def matches(self, f: Finding) -> bool:
        if not any(fnmatch.fnmatchcase(f.rule, r) for r in self.rules):
            return False
        for pat, val in ((self.kind, f.obj.kind), (self.namespace, f.obj.namespace), (self.name, f.obj.name)):
            if pat is not None and not fnmatch.fnmatchcase(val, pat):
                return False
        return True

    def describe(self) -> dict[str, Any]:
        return {"index": self.index, "rules": list(self.rules), "kind": self.kind, "namespace": self.namespace,
                "name": self.name, "reason": self.reason,
                "expires": self.expires.isoformat() if self.expires else None}


def _date(v: Any, where: str) -> dt.date:
    if isinstance(v, dt.date):
        return v
    try:
        return dt.date.fromisoformat(str(v))
    except ValueError:
        raise ScanInputError(f"{where}: expires must be a date (YYYY-MM-DD), got {v!r}") from None


def load(path: Path, *, today: dt.date | None = None) -> tuple[list[Exception_], list[str]]:
    """Return (active exceptions, warnings). Raises ScanInputError on a malformed file."""
    today = today or dt.date.today()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ScanInputError(f"exceptions file {path}: {e.strerror}") from None
    except yaml.YAMLError as e:
        raise ScanInputError(f"exceptions file {path}: invalid YAML: {e}") from None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("exceptions"), list):
        raise ScanInputError(f"exceptions file {path}: expected `version: 1` and an `exceptions:` list")
    active, warnings = [], []
    for i, e in enumerate(data["exceptions"]):
        where = f"{path}: exceptions[{i}]"
        if not isinstance(e, dict):
            raise ScanInputError(f"{where}: must be a mapping")
        unknown = set(e) - KEYS
        if unknown:
            raise ScanInputError(f"{where}: unknown key(s) {sorted(unknown)}; allowed {sorted(KEYS)}")
        rules = e.get("rules", e.get("rule"))
        if isinstance(rules, str):
            rules = [rules]
        if not rules or not all(isinstance(r, str) for r in rules):
            raise ScanInputError(f"{where}: `rules` (list of rule IDs or globs) is required")
        for r in rules:
            if not any(ch in r for ch in "*?[") and r not in BY_ID:
                raise ScanInputError(f"{where}: unknown rule ID {r!r} (see `kbt scan rules`)")
        reason = e.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ScanInputError(f"{where}: `reason` is required")
        for k in ("kind", "namespace", "name"):
            if k in e and not isinstance(e[k], str):
                raise ScanInputError(f"{where}: `{k}` must be a string (glob)")
        expires = _date(e["expires"], where) if e.get("expires") is not None else None
        ex = Exception_(i, tuple(rules), e.get("kind"), e.get("namespace"), e.get("name"), reason.strip(), expires)
        if expires is not None and expires < today:
            warnings.append(f"{where} expired on {expires.isoformat()} and is ignored: {reason.strip()}")
            continue
        active.append(ex)
    return active, warnings


def apply(findings: list[Finding], exceptions: list[Exception_]) -> list[str]:
    """Mark matching findings as suppressed. Returns warnings for entries that matched nothing."""
    for f in findings:
        for ex in exceptions:
            if ex.matches(f):
                ex.used += 1
                f.suppressed_by = ex.describe()
                break
    return [f"exceptions[{ex.index}] matched no finding (rules {list(ex.rules)}): {ex.reason}"
            for ex in exceptions if ex.used == 0]

"""Runtime decision rules (DESIGN §7.4) as pure functions over observed state.

Each case runs in its own namespace, so every Pod and Event in that namespace
belongs to the case. v0.1 therefore looks at namespace-wide Warning events
with reason FailedCreate instead of following ownerReferences.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..util import load_yaml


@dataclass(frozen=True)
class ReasonRule:
    reason: str
    pattern: re.Pattern[str]


def load_reason_rules(root: Path) -> list[ReasonRule]:
    data = load_yaml(root / "specs" / "envs" / "deny-reasons.yaml")
    return [ReasonRule(r["reason"], re.compile(r["pattern"])) for r in data["rules"]]


def classify(message: str, rules: list[ReasonRule]) -> str:
    for r in rules:
        if r.pattern.search(message or ""):
            return r.reason
    return "other"


def decide_apply_failure(stderr: str, rules: list[ReasonRule]) -> tuple[str, str]:
    """The API rejected the object itself. Returns (result, reason)."""
    reason = classify(stderr, rules)
    if reason == "invalid":
        return "invalid", "invalid"
    return "deny", reason


def failed_create_events(events: dict[str, Any]) -> list[str]:
    msgs = []
    for ev in events.get("items") or []:
        if ev.get("type") == "Warning" and str(ev.get("reason", "")).startswith("FailedCreate"):
            msgs.append(ev.get("message", ""))
    # StatefulSet records reason "FailedCreate" via recordPodEvent; other controllers
    # use FailedCreatePodReason == "FailedCreate". Both match the prefix above.
    return msgs


def decide_workload(pods: dict[str, Any], events: dict[str, Any], rules: list[ReasonRule]
                    ) -> tuple[str, str | None, str] | None:
    """Decide from one snapshot, or None if undecided yet.

    Returns (result, reason, evidence message).
    """
    items = pods.get("items") or []
    if items:
        return "allow", None, f"{len(items)} pod(s) created"
    for msg in failed_create_events(events):
        reason = classify(msg, rules)
        if reason == "invalid":
            return "invalid", "invalid", msg
        return "deferred-deny", reason, msg
    return None

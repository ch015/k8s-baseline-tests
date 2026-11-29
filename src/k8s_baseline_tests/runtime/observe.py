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


ADMISSION_REASONS = frozenset({"psa", "kyverno", "gatekeeper", "other-admission"})


def outcome_for(message: str, rules: list[ReasonRule], *, denied: str) -> tuple[str, str]:
    """Map a failure message to (result, reason).

    Only admission rejections count as denials (DESIGN §6: reason ∈ {psa, kyverno,
    gatekeeper, other-admission}). API validation is "invalid". Anything else
    (connection refused, terminating namespace, timeouts, missing objects, quota)
    is an "error" and leaves the enforcement denominators.
    """
    reason = classify(message, rules)
    if reason == "invalid":
        return "invalid", "invalid"
    if reason in ADMISSION_REASONS:
        return denied, reason
    return "error", reason


def decide_apply_failure(stderr: str, rules: list[ReasonRule]) -> tuple[str, str]:
    """The API call creating the object failed. Returns (result, reason)."""
    return outcome_for(stderr, rules, denied="deny")


def failed_create_events(events: dict[str, Any]) -> list[str]:
    """Messages of Warning events whose reason is exactly FailedCreate.

    StatefulSet (recordPodEvent: "Failed" + "Create") and the shared
    controller_utils path (FailedCreatePodReason) both use "FailedCreate".
    kubelet reasons such as FailedCreatePodSandBox are not admission results.
    """
    return [ev.get("message", "") for ev in events.get("items") or []
            if ev.get("type") == "Warning" and ev.get("reason") == "FailedCreate"]


def decide_workload(pods: dict[str, Any], events: dict[str, Any], rules: list[ReasonRule]
                    ) -> tuple[str, str | None, str] | None:
    """Decide from one snapshot, or None if undecided yet.

    Returns (result, reason, evidence message).
    """
    items = pods.get("items") or []
    if items:
        return "allow", None, f"{len(items)} pod(s) created"
    for msg in failed_create_events(events):
        result, reason = outcome_for(msg, rules, denied="deferred-deny")
        return result, reason, msg
    return None

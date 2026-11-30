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

# Failures that say nothing about the case: the API server was overloaded or not
# reachable, or the namespace's default ServiceAccount did not exist yet (the
# ServiceAccount admission plugin then refuses every Pod). Seen on real runs
# (IMPL-REVIEW v0.2 M-1, m-10). They are retried; if they persist the job is "error".
TRANSIENT_RE = re.compile(
    r"failed to download openapi|TLS handshake timeout|connection refused|i/o timeout|"
    r"Client\.Timeout exceeded|context deadline exceeded|Unable to connect to the server|"
    r"the server is currently unable to handle the request|etcdserver: request timed out|"
    r"http2: client connection lost|unable to return a response in the time allotted|"
    r"net/http: request canceled|unexpected EOF|"
    r'error looking up service account [^:]+: serviceaccount "default" not found')


def is_transient(message: str) -> bool:
    return bool(TRANSIENT_RE.search(message or ""))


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
        if is_transient(msg):  # the controller retries; a later event decides
            continue
        result, reason = outcome_for(msg, rules, denied="deferred-deny")
        return result, reason, msg
    return None

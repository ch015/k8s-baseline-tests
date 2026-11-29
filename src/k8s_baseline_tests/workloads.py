"""Wrap a pod template into each workload kind, and extract it back."""

from __future__ import annotations

import copy
from typing import Any

KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")
WORKLOAD_NAME = "w"
API_VERSIONS = {
    "Pod": "v1",
    "Deployment": "apps/v1",
    "StatefulSet": "apps/v1",
    "DaemonSet": "apps/v1",
    "Job": "batch/v1",
    "CronJob": "batch/v1",
}


def wrap(kind: str, namespace: str, pod_template: dict[str, Any]) -> dict[str, Any]:
    """Return a manifest of `kind` whose pod template is `pod_template`."""
    if kind not in KINDS:
        raise ValueError(f"unsupported kind {kind}")
    tpl = copy.deepcopy(pod_template)
    meta = tpl.setdefault("metadata", {})
    spec = tpl.setdefault("spec", {})
    labels = dict(meta.get("labels") or {})
    spec["restartPolicy"] = "Never" if kind in ("Job", "CronJob") else "Always"
    head = {
        "apiVersion": API_VERSIONS[kind],
        "kind": kind,
        "metadata": {"name": WORKLOAD_NAME, "namespace": namespace, "labels": labels},
    }
    if kind == "Pod":
        head["metadata"] = {"name": WORKLOAD_NAME, "namespace": namespace, "labels": labels,
                            **({"annotations": meta["annotations"]} if meta.get("annotations") else {})}
        head["spec"] = spec
        return head
    selector = {"matchLabels": labels}
    if kind == "Deployment":
        head["spec"] = {"replicas": 1, "selector": selector, "template": tpl}
    elif kind == "StatefulSet":
        head["spec"] = {"replicas": 1, "serviceName": WORKLOAD_NAME, "selector": selector, "template": tpl}
    elif kind == "DaemonSet":
        head["spec"] = {"selector": selector, "template": tpl}
    elif kind == "Job":
        head["spec"] = {"backoffLimit": 0, "template": tpl}
    elif kind == "CronJob":
        head["spec"] = {
            "schedule": "0 0 1 1 *",
            "suspend": True,  # never fires on its own; the runtime stage creates a Job from it
            "jobTemplate": {"spec": {"backoffLimit": 0, "template": tpl}},
        }
    return head


def pod_parts(manifest: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (pod metadata, pod spec) for any supported kind."""
    kind = manifest.get("kind")
    if kind == "Pod":
        return manifest.get("metadata") or {}, manifest.get("spec") or {}
    spec = manifest.get("spec") or {}
    if kind == "CronJob":
        tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tpl = spec.get("template") or {}
    return tpl.get("metadata") or {}, tpl.get("spec") or {}

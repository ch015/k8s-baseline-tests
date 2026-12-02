"""Run the rule catalog over a set of objects (manifests or a cluster snapshot)."""

from __future__ import annotations

import fnmatch
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from .. import pss
from ..netpol.evaluator import policy_types, selector_matches
from .model import SEVERITIES, Finding, Obj
from .defaults import DEFAULT_CLUSTERROLEBINDINGS, DEFAULT_CLUSTERROLES, SYSTEM_GROUPS
from .rules import BY_ID, PSS_BY_CONTROL, PSS_OVERLAP

SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
POD_TEMPLATE_KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController",
                      "Job", "CronJob", "PodTemplate")
# A pod / ReplicaSet / Job created by one of these is checked through its owner.
OWNER_KINDS = frozenset({"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "ReplicationController", "Job",
                         "CronJob"})
PSS_LABEL = "pod-security.kubernetes.io/enforce"
RBAC_GROUP = "rbac.authorization.k8s.io"


@dataclass
class Workload:
    obj: Obj
    pod_meta: dict[str, Any]
    pod_spec: dict[str, Any]

    def containers(self, *, init: bool = True) -> Iterator[dict[str, Any]]:
        keys = ("initContainers", "containers") if init else ("containers",)
        for k in keys:
            yield from self.pod_spec.get(k) or []


def pod_template(o: Obj) -> tuple[dict[str, Any], dict[str, Any]] | None:
    d = o.data
    if o.kind == "Pod":
        return o.meta, d.get("spec") or {}
    if o.kind == "PodTemplate":
        tpl = d.get("template") or {}
    elif o.kind == "CronJob":
        tpl = (((d.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    elif o.kind in POD_TEMPLATE_KINDS:
        tpl = (d.get("spec") or {}).get("template") or {}
    else:
        return None
    if not isinstance(tpl, dict):
        return None
    return tpl.get("metadata") or {}, tpl.get("spec") or {}


def _owned(o: Obj) -> bool:
    return any(r.get("kind") in OWNER_KINDS and r.get("controller", True)
               for r in o.meta.get("ownerReferences") or [])


def is_system(o: Obj) -> bool:
    if o.namespace in SYSTEM_NAMESPACES:
        return True
    if o.kind == "Namespace" and o.name in SYSTEM_NAMESPACES:
        return True
    # Cluster-scoped RBAC: only the exact names a fresh cluster ships with. A `system:` prefix or the
    # bootstrapping label can be chosen by anyone who creates RBAC objects (IMPL-REVIEW v0.3 M-1).
    if o.kind == "ClusterRole":
        return o.name in DEFAULT_CLUSTERROLES
    if o.kind == "ClusterRoleBinding":
        return o.name in DEFAULT_CLUSTERROLEBINDINGS
    return False


def subject_class(s: dict[str, Any]) -> str:
    """anonymous | all-users | all-serviceaccounts | namespace-serviceaccounts | serviceaccount | system | identity"""
    kind, name = s.get("kind"), str(s.get("name") or "")
    if kind == "ServiceAccount" or (kind == "User" and name.startswith("system:serviceaccount:")):
        return "serviceaccount"
    if name in ("system:anonymous", "system:unauthenticated"):
        return "anonymous"
    if name == "system:authenticated":
        return "all-users"
    if kind == "Group" and name == "system:serviceaccounts":
        return "all-serviceaccounts"
    if kind == "Group" and name.startswith("system:serviceaccounts:"):
        return "namespace-serviceaccounts"
    if name in SYSTEM_GROUPS or name.startswith("system:"):
        return "system"
    return "identity"


def _subject_label(s: dict[str, Any]) -> str:
    return f"{s.get('kind')} {(s.get('namespace') + '/') if s.get('namespace') else ''}{s.get('name')}"


def _full_wildcard(rules: list[Any]) -> bool:
    return any(isinstance(r, dict) and all("*" in (r.get(k) or []) for k in ("verbs", "resources", "apiGroups"))
               for r in rules or [])


@dataclass
class Inventory:
    objects: list[Obj]
    mode: str = "manifests"
    include_system: bool = False
    skipped_system: int = 0
    skipped_owned: int = 0
    workloads: list[Workload] = field(default_factory=list)
    namespaces: dict[str, Obj] = field(default_factory=dict)
    service_accounts: dict[tuple[str, str], Obj] = field(default_factory=dict)
    roles: list[Obj] = field(default_factory=list)
    bindings: list[Obj] = field(default_factory=list)
    netpols: dict[str, list[Obj]] = field(default_factory=lambda: defaultdict(list))
    limitranges: dict[str, list[Obj]] = field(default_factory=lambda: defaultdict(list))
    kinds: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    all_roles: dict[tuple[str, str, str], Obj] = field(default_factory=dict)  # incl. skipped defaults

    @classmethod
    def build(cls, objects: Iterable[Obj], *, mode: str = "manifests", include_system: bool = False) -> Inventory:
        inv = cls(list(objects), mode=mode, include_system=include_system)
        for o in inv.objects:
            inv.kinds[o.kind] += 1
            # Lookup tables keep system objects so that references still resolve.
            if o.kind == "ServiceAccount":
                inv.service_accounts[(o.namespace, o.name)] = o
            elif o.kind == "NetworkPolicy":
                inv.netpols[o.namespace].append(o)
            elif o.kind == "LimitRange":
                inv.limitranges[o.namespace].append(o)
            elif o.kind in ("RoleBinding", "ClusterRoleBinding"):
                inv.bindings.append(o)
            if o.kind in ("Role", "ClusterRole"):
                inv.all_roles[(o.kind, o.namespace if o.kind == "Role" else "", o.name)] = o
            if not include_system and is_system(o):
                inv.skipped_system += 1
                continue
            if o.kind == "Namespace":
                inv.namespaces[o.name] = o
            elif o.kind in ("Role", "ClusterRole"):
                inv.roles.append(o)
            elif o.kind in POD_TEMPLATE_KINDS:
                if _owned(o):
                    inv.skipped_owned += 1
                    continue
                parts = pod_template(o)
                if parts is not None:
                    inv.workloads.append(Workload(o, *parts))
        return inv


def _lower(sev: str) -> str:
    i = SEVERITIES.index(sev)
    return SEVERITIES[min(i + 1, len(SEVERITIES) - 1)]


# ------------------------------------------------------------------ workload rules

def check_pss(inv: Inventory, profile: str) -> Iterator[Finding]:
    for w in inv.workloads:
        res = pss.evaluate(w.pod_meta, w.pod_spec)
        for control, details in res.items():
            rule = PSS_BY_CONTROL[control]
            if profile == "baseline" and rule.pss_level == "restricted":
                continue
            base = PSS_OVERLAP.get(control)
            if base:
                details = [d for d in details if d not in res[base]]
            if details:
                yield Finding(rule.id, rule.severity, w.obj, f"{rule.title}: {details[0]}"
                              + (f" (+{len(details) - 1} more)" if len(details) > 1 else ""), details)


def parse_image(image: str) -> tuple[str | None, bool]:
    """Return (tag or None, has digest)."""
    name, _, digest = image.partition("@")
    last = name.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else None
    return tag, bool(digest)


def check_images(inv: Inventory) -> Iterator[Finding]:
    for w in inv.workloads:
        latest, nodigest = [], []
        for c in w.containers():
            image = str(c.get("image") or "")
            if not image:
                continue
            tag, digest = parse_image(image)
            if digest:
                continue
            if tag in (None, "latest"):
                latest.append(f"container {c.get('name')} image {image}")
            else:
                nodigest.append(f"container {c.get('name')} image {image}")
        if latest:
            r = BY_ID["KBT-IMG-LATEST"]
            yield Finding(r.id, r.severity, w.obj, f"{r.title}: {latest[0]}", latest)
        if nodigest:
            r = BY_ID["KBT-IMG-NO-DIGEST"]
            yield Finding(r.id, r.severity, w.obj, f"{r.title}: {nodigest[0]}", nodigest)


def _limitrange_defaults(inv: Inventory, ns: str) -> tuple[set[str], set[str]]:
    """Resources that a namespace LimitRange fills in as (limits, requests) for containers."""
    lim, req = set(), set()
    for lr in inv.limitranges.get(ns, []):
        for item in (lr.data.get("spec") or {}).get("limits") or []:
            if item.get("type", "Container") != "Container":
                continue
            lim |= set((item.get("default") or {}).keys())
            req |= set((item.get("defaultRequest") or {}).keys()) | set((item.get("default") or {}).keys())
    return lim, req


def check_resources(inv: Inventory) -> Iterator[Finding]:
    for w in inv.workloads:
        lr_lim, lr_req = _limitrange_defaults(inv, w.obj.namespace)
        nolimit, noreq = [], []
        for c in w.containers():
            res = c.get("resources") or {}
            limits, requests = res.get("limits") or {}, res.get("requests") or {}
            if "memory" not in limits and "memory" not in lr_lim:
                nolimit.append(f"container {c.get('name')} has no resources.limits.memory")
            # An unset request defaults to the limit (API defaulting), then to the LimitRange.
            missing = [r for r in ("cpu", "memory") if r not in requests and r not in limits and r not in lr_req]
            if missing:
                noreq.append(f"container {c.get('name')} has no requests for {', '.join(missing)}")
        if nolimit:
            r = BY_ID["KBT-RES-MEMORY-LIMIT"]
            yield Finding(r.id, r.severity, w.obj, f"{r.title}: {nolimit[0]}", nolimit)
        if noreq:
            r = BY_ID["KBT-RES-REQUESTS"]
            yield Finding(r.id, r.severity, w.obj, f"{r.title}: {noreq[0]}", noreq)


def check_readonly_rootfs(inv: Inventory) -> Iterator[Finding]:
    r = BY_ID["KBT-POD-READONLY-ROOTFS"]
    for w in inv.workloads:
        bad = [f"container {c.get('name')} readOnlyRootFilesystem is not true" for c in w.containers()
               if (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True]
        if bad:
            yield Finding(r.id, r.severity, w.obj, f"{r.title}: {bad[0]}", bad)


def _sa_bindings(inv: Inventory) -> dict[tuple[str, str], list[str]]:
    out: dict[tuple[str, str], list[str]] = defaultdict(list)
    for b in inv.bindings:
        ref = b.data.get("roleRef") or {}
        for s in b.data.get("subjects") or []:
            if s.get("kind") == "ServiceAccount":
                ns = s.get("namespace") or b.namespace
                out[(ns, s.get("name"))].append(f"{b.kind} {b.name} -> {ref.get('kind')} {ref.get('name')}")
    return out


def check_sa_token(inv: Inventory) -> Iterator[Finding]:
    r = BY_ID["KBT-SA-TOKEN-AUTOMOUNT"]
    sab = _sa_bindings(inv)
    for w in inv.workloads:
        spec = w.pod_spec
        flag = spec.get("automountServiceAccountToken")
        if flag is False:
            continue
        sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
        sa = inv.service_accounts.get((w.obj.namespace, sa_name))
        details = []
        if flag is None:
            if sa is not None and sa.data.get("automountServiceAccountToken") is False:
                continue
            if sa is None:
                details.append(f"ServiceAccount {sa_name} is not in the scanned input; automount assumed on")
        bound = sab.get((w.obj.namespace, sa_name), [])
        details.append(f"service account {sa_name} bindings: " + ("; ".join(bound) if bound else "none found"))
        why = "pod sets automountServiceAccountToken: true" if flag else "automount is not disabled"
        yield Finding(r.id, r.severity, w.obj, f"{r.title}: {why} (service account {sa_name})", details)


# ------------------------------------------------------------------ namespace rules

def check_namespaces(inv: Inventory) -> Iterator[Finding]:
    for ns, o in sorted(inv.namespaces.items()):
        level = (o.meta.get("labels") or {}).get(PSS_LABEL)
        if level is None:
            r = BY_ID["KBT-NS-PSS-UNLABELED"]
            yield Finding(r.id, r.severity, o, f"{r.title}: namespace {ns}", [f"labels: {o.meta.get('labels') or {}}"])
        elif level == "privileged":
            r = BY_ID["KBT-NS-PSS-PRIVILEGED"]
            yield Finding(r.id, r.severity, o, f"{r.title}: namespace {ns}", [f"{PSS_LABEL}=privileged"])


def _ingress_selected(policies: list[Obj], labels: dict[str, str]) -> bool:
    for pol in policies:
        if "Ingress" not in policy_types(pol.data):
            continue
        try:
            if selector_matches((pol.data.get("spec") or {}).get("podSelector"), labels):
                return True
        except (ValueError, KeyError, TypeError):
            return True  # malformed selector: do not guess, treat as selected
    return False


def check_netpol(inv: Inventory) -> Iterator[Finding]:
    r = BY_ID["KBT-NETPOL-MISSING"]
    ru = BY_ID["KBT-NETPOL-POD-UNSELECTED"]
    by_ns: dict[str, list[Workload]] = defaultdict(list)
    for w in inv.workloads:
        if w.pod_spec.get("hostNetwork") is True:
            continue  # NetworkPolicy does not apply to host-network pods
        by_ns[w.obj.namespace].append(w)
    for ns, ws in sorted(by_ns.items()):
        if inv.netpols.get(ns):
            names = [p.name for p in inv.netpols[ns]]
            for w in ws:
                if not _ingress_selected(inv.netpols[ns], dict(w.pod_meta.get("labels") or {})):
                    yield Finding(ru.id, ru.severity, w.obj, f"{ru.title}: {w.obj.label()}",
                                  [f"pod labels {w.pod_meta.get('labels') or {}}; policies in namespace: "
                                   + ", ".join(names)])
            continue
        o = inv.namespaces.get(ns) or Obj({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
                                          source=ws[0].obj.source, line=ws[0].obj.line,
                                          doc_index=ws[0].obj.doc_index)
        shown = ns or "(namespace not set in the manifests)"
        names = [w.obj.label() for w in ws]
        details = [f"{len(ws)} workload(s): " + ", ".join(names[:5]) + (" ..." if len(names) > 5 else "")]
        if inv.mode == "manifests":
            details.append("only NetworkPolicy objects in the scanned input are considered")
        yield Finding(r.id, r.severity, o, f"{r.title}: {shown}", details)


# ------------------------------------------------------------------ RBAC rules

def _has(values: list[str] | None, wanted: Iterable[str]) -> bool:
    vals = set(values or [])
    return "*" in vals or bool(vals & set(wanted))


def _grants(rule: dict[str, Any], verbs: Iterable[str], resources: Iterable[str], groups: Iterable[str]) -> bool:
    return (_has(rule.get("verbs"), verbs) and _has(rule.get("resources"), resources)
            and _has(rule.get("apiGroups"), groups))


def _role_bindings(inv: Inventory) -> dict[tuple[str, str, str], list[str]]:
    out: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for b in inv.bindings:
        ref = b.data.get("roleRef") or {}
        ns = b.namespace if ref.get("kind") == "Role" else ""
        subs = [f"{s.get('kind')} {(s.get('namespace') + '/') if s.get('namespace') else ''}{s.get('name')}"
                for s in b.data.get("subjects") or []]
        where = f" in {b.namespace}" if b.kind == "RoleBinding" else ""
        out[(ref.get("kind"), ns, ref.get("name"))].append(f"{b.kind} {b.name}{where}: {', '.join(subs) or 'no subjects'}")
    return out


RBAC_CHECKS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], str], ...] = (
    # rule id, verbs, resources, api groups, what resourceNames does to it:
    #   ""      no effect
    #   "skip"  narrowed to named objects is the recommended form (Secrets)
    #   "lower" still a privilege escalation towards the named identities, one severity lower
    #           (impersonating system:masters, minting a token for an admin SA; IMPL-REVIEW v0.3 m-5)
    ("KBT-RBAC-ESCALATE-BIND", ("escalate", "bind"), ("roles", "clusterroles"), (RBAC_GROUP,), ""),
    ("KBT-RBAC-IMPERSONATE", ("impersonate",), ("users", "groups", "serviceaccounts", "uids", "userextras"),
     ("", "authentication.k8s.io"), "lower"),
    ("KBT-RBAC-SECRETS", ("get", "list", "watch"), ("secrets",), ("",), "skip"),
    ("KBT-RBAC-NODE-PROXY", ("get", "create", "update", "patch", "delete"), ("nodes/proxy",), ("",), ""),
    ("KBT-RBAC-POD-EXEC", ("create", "get"), ("pods/exec", "pods/attach"), ("",), ""),
    ("KBT-RBAC-TOKEN-CREATE", ("create",), ("serviceaccounts/token",), ("",), "lower"),
)


def check_rbac(inv: Inventory) -> Iterator[Finding]:
    bound = _role_bindings(inv)
    for role in inv.roles:
        rules = role.data.get("rules") or []
        key = (role.kind, role.namespace if role.kind == "Role" else "", role.name)
        binding_info = bound.get(key)
        bdetail = ("bound by " + " | ".join(binding_info)) if binding_info else "not bound in the scanned input"
        scoped = role.kind == "Role"
        hits: dict[str, list[str]] = defaultdict(list)
        narrowed: set[str] = set()
        full_wildcard = False
        for i, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            desc = (f"rules[{i}] verbs={rule.get('verbs')} resources={rule.get('resources')} "
                    f"apiGroups={rule.get('apiGroups')}")
            if rule.get("resourceNames"):
                desc += f" resourceNames={rule.get('resourceNames')}"
            wildcard = "*" in (rule.get("verbs") or []) or "*" in (rule.get("resources") or [])
            if wildcard and rule.get("resources"):
                implied = [rid for rid, verbs, resources, groups, named in RBAC_CHECKS
                           if not (named == "skip" and rule.get("resourceNames"))
                           and _grants(rule, verbs, resources, groups)]
                if implied:
                    desc += " (implies: " + ", ".join(implied) + ")"
                hits["KBT-RBAC-WILDCARD"].append(desc)
                full_wildcard |= all("*" in (rule.get(k) or []) for k in ("verbs", "resources", "apiGroups"))
                continue  # the narrower RBAC rules would repeat the same entry
            for rid, verbs, resources, groups, named in RBAC_CHECKS:
                if named == "skip" and rule.get("resourceNames"):
                    continue
                if _grants(rule, verbs, resources, groups):
                    hits[rid].append(desc)
                    if named == "lower" and rule.get("resourceNames"):
                        narrowed.add(rid)
        for rid, details in hits.items():
            r = BY_ID[rid]
            sev = r.severity
            if rid == "KBT-RBAC-WILDCARD" and full_wildcard and not scoped:
                sev = "critical"
            if rid in narrowed and len(hits[rid]) == sum("resourceNames=" in d for d in details):
                sev = _lower(sev)  # every matching entry is limited to named identities
            if scoped:
                sev = _lower(sev)
            yield Finding(rid, sev, role, f"{r.title}: {role.kind} {role.name}", details + [bdetail])

    for b in inv.bindings:
        ref = b.data.get("roleRef") or {}
        subs = [s for s in b.data.get("subjects") or [] if isinstance(s, dict)]
        classes = {id(s): subject_class(s) for s in subs}
        default = not inv.include_system and is_system(b)
        broad = [s for s in subs if classes[id(s)] in ("anonymous", "all-users", "all-serviceaccounts")]
        if broad and not default:  # the defaults bind discovery roles to system:authenticated etc.
            r = BY_ID["KBT-RBAC-ANONYMOUS-BINDING"]
            names = [str(s.get("name")) for s in broad]
            sev = r.severity if any(classes[id(s)] == "anonymous" for s in broad) else "high"
            yield Finding(r.id, sev, b, f"{r.title}: {ref.get('kind')} {ref.get('name')} -> {', '.join(names)}",
                          [f"roleRef {ref.get('kind')} {ref.get('name')}"])
        # cluster-admin, or any role that grants */*/*, bound to something that is not a built-in
        # system identity. Checked on every binding, defaults included: a modified default is caught.
        ns = b.namespace if ref.get("kind") == "Role" else ""
        target = inv.all_roles.get((ref.get("kind"), ns, ref.get("name")))
        admin = (ref.get("kind") == "ClusterRole" and ref.get("name") == "cluster-admin") or (
            target is not None and _full_wildcard(target.data.get("rules")))
        if admin:
            others = [s for s in subs if classes[id(s)] != "system"]
            if others:
                r = BY_ID["KBT-RBAC-CLUSTER-ADMIN-BINDING"]
                names = [_subject_label(s) for s in others]
                wide = [s for s in others if classes[id(s)] in ("anonymous", "all-users", "all-serviceaccounts",
                                                                 "namespace-serviceaccounts")]
                sev = "critical" if wide else r.severity
                what = "cluster-admin" if ref.get("name") == "cluster-admin" else f"{ref.get('kind')} {ref.get('name')} (*/*/*)"
                yield Finding(r.id, sev, b, f"{r.title}: {what} -> {', '.join(names)}",
                              names + [f"roleRef {ref.get('kind')} {ref.get('name')}"])


# ------------------------------------------------------------------ driver

def run_rules(inv: Inventory, *, profile: str = "restricted", disabled: Iterable[str] = ()) -> list[Finding]:
    off = list(disabled)
    out: list[Finding] = []
    for gen in (check_pss(inv, profile), check_namespaces(inv), check_netpol(inv), check_sa_token(inv),
                check_rbac(inv), check_images(inv), check_resources(inv), check_readonly_rootfs(inv)):
        for f in gen:
            if any(fnmatch.fnmatchcase(f.rule, pat) for pat in off):
                continue
            out.append(f)
    out.sort(key=lambda f: (SEVERITIES.index(f.severity), f.rule, f.obj.namespace, f.obj.kind, f.obj.name))
    return out

"""Reference Pod Security Standards evaluator (policy version v1.37, Linux pods).

Written from the PSS documentation and the observable behaviour of
k8s.io/pod-security-admission v1.37.3; no upstream code is copied. It is a
*sanity* baseline (DESIGN §7.2-2): it checks that the measurement pipeline
works, it is not a primary comparison target.

Each check returns a list of human-readable findings; an empty list means the
control is satisfied. Control IDs are the PSA check IDs (specs/controls.yaml).
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterator
from typing import Any

BASELINE_CAPS = frozenset({
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
    "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
})
SAFE_SYSCTLS_V137 = frozenset({
    "kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range", "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ip_local_reserved_ports",                                     # 1.27
    "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes",        # 1.29
    "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",                               # 1.32
    "net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat",     # 1.37
})
SELINUX_TYPES = frozenset({"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
RESTRICTED_VOLUME_KEYS = frozenset({
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image",
    "persistentVolumeClaim", "projected", "secret",
})
GOOD_SECCOMP = frozenset({"RuntimeDefault", "Localhost"})
GOOD_APPARMOR = frozenset({"RuntimeDefault", "Localhost"})
APPARMOR_ANNOTATION_PREFIX = "container.apparmor.security.beta.kubernetes.io/"

Spec = dict[str, Any]
Meta = dict[str, Any]


def containers(spec: Spec) -> Iterator[dict[str, Any]]:
    """Visit init, regular and ephemeral containers (same order as PSA)."""
    for key in ("initContainers", "containers", "ephemeralContainers"):
        yield from spec.get(key) or []


def _sc(obj: dict[str, Any]) -> dict[str, Any]:
    return obj.get("securityContext") or {}


def apply_pod_defaults(spec: Spec) -> Spec:
    """Apply the API defaulting that changes PSS results.

    Pod defaulting copies containerPort into hostPort for every port when
    hostNetwork is true (pkg/apis/core/v1/defaults.go, SetDefaults_Pod). PSA
    evaluates the defaulted Pod, so the effective object violates hostPorts.
    """
    if not spec.get("hostNetwork"):
        return spec
    spec = copy.deepcopy(spec)
    for key in ("initContainers", "containers"):
        for c in spec.get(key) or []:
            for p in c.get("ports") or []:
                if not p.get("hostPort"):
                    p["hostPort"] = p.get("containerPort")
    return spec


def _user_ns(spec: Spec) -> bool:
    return spec.get("hostUsers") is False


# ---------------------------------------------------------------- baseline

def check_windows_host_process(meta: Meta, spec: Spec) -> list[str]:
    out = []
    if (_sc(spec).get("windowsOptions") or {}).get("hostProcess") is True:
        out.append("pod sets windowsOptions.hostProcess=true")
    for c in containers(spec):
        if (_sc(c).get("windowsOptions") or {}).get("hostProcess") is True:
            out.append(f"container {c.get('name')} sets windowsOptions.hostProcess=true")
    return out


def check_host_namespaces(meta: Meta, spec: Spec) -> list[str]:
    return [f"{k}=true" for k in ("hostNetwork", "hostPID", "hostIPC") if spec.get(k) is True]


def check_privileged(meta: Meta, spec: Spec) -> list[str]:
    return [f"container {c.get('name')} privileged" for c in containers(spec) if _sc(c).get("privileged") is True]


def check_capabilities_baseline(meta: Meta, spec: Spec) -> list[str]:
    out = []
    for c in containers(spec):
        add = (_sc(c).get("capabilities") or {}).get("add") or []
        bad = [cap for cap in add if cap not in BASELINE_CAPS]
        if bad:
            out.append(f"container {c.get('name')} adds {bad}")
    return out


def check_host_path_volumes(meta: Meta, spec: Spec) -> list[str]:
    return [f"volume {v.get('name')} is hostPath" for v in spec.get("volumes") or [] if v.get("hostPath") is not None]


def check_host_ports(meta: Meta, spec: Spec) -> list[str]:
    out = []
    for c in containers(spec):
        ports = [p.get("hostPort") for p in c.get("ports") or [] if p.get("hostPort")]
        if ports:
            out.append(f"container {c.get('name')} hostPort {ports}")
    return out


def _probe_hosts(handler: dict[str, Any] | None) -> list[str]:
    if not handler:
        return []
    hosts = []
    for kind in ("httpGet", "tcpSocket"):
        h = (handler.get(kind) or {}).get("host")
        if h:
            hosts.append(h)
    return hosts


def check_host_probes(meta: Meta, spec: Spec) -> list[str]:
    out = []
    for c in containers(spec):
        hosts: list[str] = []
        for probe in ("livenessProbe", "readinessProbe", "startupProbe"):
            hosts += _probe_hosts(c.get(probe))
        lifecycle = c.get("lifecycle") or {}
        for hook in ("postStart", "preStop"):
            hosts += _probe_hosts(lifecycle.get(hook))
        if hosts:
            out.append(f"container {c.get('name')} probe/lifecycle host {hosts}")
    return out


def check_apparmor(meta: Meta, spec: Spec) -> list[str]:
    out = []
    pod_type = (_sc(spec).get("appArmorProfile") or {}).get("type")
    if pod_type is not None and pod_type not in GOOD_APPARMOR:
        out.append(f"pod appArmorProfile.type={pod_type}")
    for c in containers(spec):
        t = (_sc(c).get("appArmorProfile") or {}).get("type")
        if t is not None and t not in GOOD_APPARMOR:
            out.append(f"container {c.get('name')} appArmorProfile.type={t}")
    for key, val in sorted(((meta or {}).get("annotations") or {}).items()):
        if key.startswith(APPARMOR_ANNOTATION_PREFIX):
            if not (val == "" or val == "runtime/default" or str(val).startswith("localhost/")):
                out.append(f"annotation {key}={val}")
    return out


def check_selinux(meta: Meta, spec: Spec) -> list[str]:
    out = []
    holders = [("pod", _sc(spec))] + [(f"container {c.get('name')}", _sc(c)) for c in containers(spec)]
    for who, sc in holders:
        opts = sc.get("seLinuxOptions")
        if not opts:
            continue
        if (opts.get("type") or "") not in SELINUX_TYPES:
            out.append(f"{who} seLinuxOptions.type={opts.get('type')}")
        for key in ("user", "role"):
            if opts.get(key):
                out.append(f"{who} seLinuxOptions.{key}={opts.get(key)}")
    return out


def _unmasked(spec: Spec) -> list[str]:
    return [f"container {c.get('name')} procMount={_sc(c).get('procMount')}"
            for c in containers(spec)
            if _sc(c).get("procMount") not in (None, "Default")]


def check_proc_mount_baseline(meta: Meta, spec: Spec) -> list[str]:
    # Policy v1.35+: any procMount is allowed for user-namespace pods.
    return [] if _user_ns(spec) else _unmasked(spec)


def check_seccomp_baseline(meta: Meta, spec: Spec) -> list[str]:
    out = []
    holders = [("pod", _sc(spec))] + [(f"container {c.get('name')}", _sc(c)) for c in containers(spec)]
    for who, sc in holders:
        t = (sc.get("seccompProfile") or {}).get("type")
        if t is not None and t not in GOOD_SECCOMP:
            out.append(f"{who} seccompProfile.type={t}")
    return out


def check_sysctls(meta: Meta, spec: Spec) -> list[str]:
    bad = [s.get("name") for s in _sc(spec).get("sysctls") or [] if s.get("name") not in SAFE_SYSCTLS_V137]
    return [f"forbidden sysctls {bad}"] if bad else []


# ---------------------------------------------------------------- restricted

def check_restricted_volumes(meta: Meta, spec: Spec) -> list[str]:
    out = []
    for v in spec.get("volumes") or []:
        if not any(v.get(k) is not None for k in RESTRICTED_VOLUME_KEYS):
            kinds = sorted(k for k in v if k != "name")
            out.append(f"volume {v.get('name')} type {kinds}")
    return out


def check_allow_privilege_escalation(meta: Meta, spec: Spec) -> list[str]:
    return [f"container {c.get('name')} allowPrivilegeEscalation != false"
            for c in containers(spec) if _sc(c).get("allowPrivilegeEscalation") is not False]


def check_run_as_non_root(meta: Meta, spec: Spec) -> list[str]:
    if _user_ns(spec):  # policy v1.35+ relaxation
        return []
    out = []
    pod_val = _sc(spec).get("runAsNonRoot")
    if pod_val is False:
        out.append("pod runAsNonRoot=false")
    for c in containers(spec):
        val = _sc(c).get("runAsNonRoot")
        if val is False:
            out.append(f"container {c.get('name')} runAsNonRoot=false")
        elif val is None and pod_val is not True:
            out.append(f"container {c.get('name')} runAsNonRoot unset (and not set at pod level)")
    return out


def check_run_as_user(meta: Meta, spec: Spec) -> list[str]:
    if _user_ns(spec):  # policy v1.35+ relaxation
        return []
    out = []
    if _sc(spec).get("runAsUser") == 0:
        out.append("pod runAsUser=0")
    for c in containers(spec):
        if _sc(c).get("runAsUser") == 0:
            out.append(f"container {c.get('name')} runAsUser=0")
    return out


def check_seccomp_restricted(meta: Meta, spec: Spec) -> list[str]:
    out = []
    pod_type = (_sc(spec).get("seccompProfile") or {}).get("type")
    if pod_type is not None and pod_type not in GOOD_SECCOMP:
        out.append(f"pod seccompProfile.type={pod_type}")
    pod_ok = pod_type in GOOD_SECCOMP
    for c in containers(spec):
        t = (_sc(c).get("seccompProfile") or {}).get("type")
        if t is not None:
            if t not in GOOD_SECCOMP:
                out.append(f"container {c.get('name')} seccompProfile.type={t}")
        elif not pod_ok:
            out.append(f"container {c.get('name')} seccompProfile unset (and not valid at pod level)")
    return out


def check_capabilities_restricted(meta: Meta, spec: Spec) -> list[str]:
    out = []
    for c in containers(spec):
        caps = _sc(c).get("capabilities") or {}
        if "ALL" not in (caps.get("drop") or []):
            out.append(f'container {c.get("name")} does not drop "ALL"')
        bad = [cap for cap in caps.get("add") or [] if cap != "NET_BIND_SERVICE"]
        if bad:
            out.append(f"container {c.get('name')} adds {bad}")
    return out


def check_proc_mount_restricted(meta: Meta, spec: Spec) -> list[str]:
    return _unmasked(spec)  # no user-namespace relaxation


CHECKS: dict[str, Callable[[Meta, Spec], list[str]]] = {
    "windowsHostProcess": check_windows_host_process,
    "hostNamespaces": check_host_namespaces,
    "privileged": check_privileged,
    "capabilities_baseline": check_capabilities_baseline,
    "hostPathVolumes": check_host_path_volumes,
    "hostPorts": check_host_ports,
    "hostProbesAndHostLifecycle": check_host_probes,
    "appArmorProfile": check_apparmor,
    "seLinuxOptions": check_selinux,
    "procMount": check_proc_mount_baseline,
    "seccompProfile_baseline": check_seccomp_baseline,
    "sysctls": check_sysctls,
    "restrictedVolumes": check_restricted_volumes,
    "allowPrivilegeEscalation": check_allow_privilege_escalation,
    "runAsNonRoot": check_run_as_non_root,
    "runAsUser": check_run_as_user,
    "seccompProfile_restricted": check_seccomp_restricted,
    "capabilities_restricted": check_capabilities_restricted,
    "procMount_restricted": check_proc_mount_restricted,
}


def evaluate(meta: Meta, spec: Spec, *, defaults: bool = True) -> dict[str, list[str]]:
    """Return {control_id: findings} for every control (empty list = complies)."""
    eff = apply_pod_defaults(spec) if defaults else spec
    return {cid: fn(meta or {}, eff) for cid, fn in CHECKS.items()}

"""Reference evaluator, checked against hand-written pods (independent of the operators)."""

from __future__ import annotations

import copy

import pytest

from k8s_baseline_tests import pss

RESTRICTED_OK = {
    "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
        "name": "a", "image": "x",
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        "ports": [{"containerPort": 8080}],
    }],
}


def violated(spec, meta=None):
    return {c for c, f in pss.evaluate(meta or {}, spec).items() if f}


def with_(spec, fn):
    s = copy.deepcopy(spec)
    fn(s)
    return s


def test_restricted_ok_has_no_findings():
    assert violated(RESTRICTED_OK) == set()


def test_empty_pod_violates_only_restricted_controls():
    spec = {"containers": [{"name": "a", "image": "x"}]}
    assert violated(spec) == {"allowPrivilegeEscalation", "runAsNonRoot", "seccompProfile_restricted",
                              "capabilities_restricted"}


@pytest.mark.parametrize("edit, expected", [
    (lambda s: s.update(hostPID=True), {"hostNamespaces"}),
    (lambda s: s["containers"][0]["securityContext"].update(privileged=True), {"privileged"}),
    (lambda s: s.setdefault("volumes", []).append({"name": "h", "hostPath": {"path": "/"}}),
     {"hostPathVolumes", "restrictedVolumes"}),
    (lambda s: s["containers"][0]["ports"][0].update(hostPort=80), {"hostPorts"}),
    (lambda s: s["containers"][0].update(readinessProbe={"tcpSocket": {"port": 1, "host": "10.0.0.1"}}),
     {"hostProbesAndHostLifecycle"}),
    (lambda s: s["securityContext"].update(appArmorProfile={"type": "Unconfined"}), {"appArmorProfile"}),
    (lambda s: s["securityContext"].update(seLinuxOptions={"user": "system_u"}), {"seLinuxOptions"}),
    (lambda s: s["securityContext"].update(seccompProfile={"type": "Unconfined"}),
     {"seccompProfile_baseline", "seccompProfile_restricted"}),
    (lambda s: s["securityContext"].update(sysctls=[{"name": "kernel.msgmax", "value": "1"}]), {"sysctls"}),
    (lambda s: s["securityContext"].update(runAsUser=0), {"runAsUser"}),
    (lambda s: s["containers"][0]["securityContext"].update(runAsNonRoot=False), {"runAsNonRoot"}),
    (lambda s: s["containers"][0]["securityContext"]["capabilities"].update(add=["CHOWN"]),
     {"capabilities_restricted"}),
    (lambda s: s["containers"][0]["securityContext"]["capabilities"].update(add=["SYS_ADMIN"]),
     {"capabilities_baseline", "capabilities_restricted"}),
    (lambda s: s.setdefault("volumes", []).append({"name": "i", "image": {"reference": "x"}}), set()),
    (lambda s: s["securityContext"].update(windowsOptions={"hostProcess": True}), {"windowsHostProcess"}),
])
def test_single_control_edits(edit, expected):
    assert violated(with_(RESTRICTED_OK, edit)) == expected


def test_capabilities_are_case_sensitive():
    lower_drop = with_(RESTRICTED_OK, lambda s: s["containers"][0]["securityContext"]["capabilities"].update(drop=["all"]))
    assert violated(lower_drop) == {"capabilities_restricted"}
    lower_add = with_(RESTRICTED_OK, lambda s: s["containers"][0]["securityContext"]["capabilities"].update(add=["net_bind_service"]))
    assert violated(lower_add) == {"capabilities_baseline", "capabilities_restricted"}


def test_host_network_defaults_host_ports():
    spec = with_(RESTRICTED_OK, lambda s: s.update(hostNetwork=True))
    assert violated(spec) == {"hostNamespaces", "hostPorts"}
    found = pss.evaluate({}, spec, defaults=False)
    assert not found["hostPorts"]  # the submitted manifest alone has no hostPort


def test_user_namespace_relaxations_v135():
    spec = with_(RESTRICTED_OK, lambda s: (
        s.update(hostUsers=False),
        s["securityContext"].update(runAsUser=0, runAsNonRoot=False),
        s["containers"][0]["securityContext"].update(procMount="Unmasked"),
    ))
    # baseline procMount, runAsNonRoot and runAsUser are relaxed; restricted procMount is not
    assert violated(spec) == {"procMount_restricted"}


def test_seccomp_restricted_needs_pod_or_every_container():
    spec = with_(RESTRICTED_OK, lambda s: (
        s["securityContext"].pop("seccompProfile"),
        s["containers"].append({"name": "b", "image": "x", "securityContext": {
            "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"}}}),
    ))
    assert violated(spec) == {"seccompProfile_restricted"}  # container "a" is not covered
    spec["containers"][0]["securityContext"]["seccompProfile"] = {"type": "Localhost", "localhostProfile": "p"}
    assert violated(spec) == set()


def test_init_and_ephemeral_containers_are_visited():
    spec = with_(RESTRICTED_OK, lambda s: s.update(
        initContainers=[{"name": "i", "image": "x", "securityContext": {"privileged": True}}]))
    assert {"privileged", "allowPrivilegeEscalation", "capabilities_restricted"} <= violated(spec)
    names = [c["name"] for c in pss.containers({"initContainers": [{"name": "i"}], "containers": [{"name": "c"}],
                                                "ephemeralContainers": [{"name": "e"}]})]
    assert names == ["i", "c", "e"]


def test_sysctls_allowed_since_v137():
    spec = with_(RESTRICTED_OK, lambda s: s["securityContext"].update(
        sysctls=[{"name": "net.ipv4.tcp_notsent_lowat", "value": "1"}]))
    assert violated(spec) == set()


def test_apparmor_annotation():
    meta = {"annotations": {"container.apparmor.security.beta.kubernetes.io/a": "unconfined"}}
    assert violated(RESTRICTED_OK, meta) == {"appArmorProfile"}
    meta = {"annotations": {"container.apparmor.security.beta.kubernetes.io/a": "localhost/p"}}
    assert violated(RESTRICTED_OK, meta) == set()

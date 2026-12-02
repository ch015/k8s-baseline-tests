"""`kbt scan`: loader, rules, exceptions, outputs, exit codes, read-only guard, probe (offline)."""

from __future__ import annotations

import datetime as dt
import io
import json
import subprocess
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from k8s_baseline_tests import __version__
from k8s_baseline_tests.cli import main
from k8s_baseline_tests.scan import cluster as cl
from k8s_baseline_tests.scan import engine, exceptions, loader, output
from k8s_baseline_tests.scan import probe as pr
from k8s_baseline_tests.scan.model import ClusterAccessError, Obj, ScanInputError, WriteRefused
from k8s_baseline_tests.scan.rules import BY_ID, RULES

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples"


def dep(name: str = "app", ns: str = "team", *, spec: dict[str, Any] | None = None, labels=None,
        kind: str = "Deployment") -> dict[str, Any]:
    pod_spec = spec if spec is not None else {
        "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "c", "image": "registry.example/app:1.0@sha256:" + "a" * 64,
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}},
                        "resources": {"requests": {"cpu": "10m", "memory": "10Mi"}, "limits": {"memory": "20Mi"}}}]}
    lab = labels or {"app": name}
    tpl = {"metadata": {"labels": lab}, "spec": pod_spec}
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": lab},
                "spec": pod_spec}
    if kind == "CronJob":
        return {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": name, "namespace": ns},
                "spec": {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": tpl}}}}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": ns},
            "spec": {"selector": {"matchLabels": lab}, "template": tpl}}


def netpol(ns: str = "team", selector: dict | None = None, types=("Ingress",)) -> dict[str, Any]:
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "np", "namespace": ns},
            "spec": {"podSelector": selector if selector is not None else {}, "policyTypes": list(types)}}


def ns_obj(name: str = "team", labels: dict | None = None) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": name, "labels": labels if labels is not None else
                         {"pod-security.kubernetes.io/enforce": "restricted"}}}


def scan(*docs: dict[str, Any], mode: str = "manifests", include_system: bool = False, profile: str = "restricted"):
    inv = engine.Inventory.build([Obj(d, source="t.yaml", line=1) for d in docs], mode=mode,
                                 include_system=include_system)
    return engine.run_rules(inv, profile=profile)


def rules_of(findings) -> set[str]:
    return {f.rule for f in findings}


# ------------------------------------------------------------------ loader

def test_loader_multi_document_lines_lists_json_and_helm_comments(tmp_path):
    text = ("# Source: chart/templates/a.yaml\n---\n# Source: chart/templates/sa.yaml\napiVersion: v1\nkind: ServiceAccount\n"
            "metadata:\n  name: a\n  namespace: x\n---\n---\napiVersion: v1\nkind: List\nitems:\n"
            "- apiVersion: v1\n  kind: ConfigMap\n  metadata: {name: b}\n- apiVersion: v1\n  kind: ConfigMap\n"
            "  metadata: {name: c}\n...\n")
    (tmp_path / "a.yaml").write_text(text)
    (tmp_path / "b.json").write_text(json.dumps({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "n"}}))
    (tmp_path / "notes.txt").write_text("ignored")
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "x.yaml").write_text("{")
    res = loader.load([str(tmp_path)])
    names = [(o.kind, o.name, o.line) for o in res.objects]
    assert names == [("ServiceAccount", "a", 4), ("ConfigMap", "b", 11), ("ConfigMap", "c", 11), ("Namespace", "n", 1)]
    assert res.files == 2


def test_loader_reads_yaml11_equals_sign_as_string():
    # Real failure on kube-prometheus-stack 94.4.0 CRDs: `- =` is the YAML 1.1 value tag in PyYAML.
    res = loader.LoadResult()
    loader.parse_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata:\n  ops: x\nenum:\n- '!='\n- =\n- =~\n",
                      "s", res, [])
    assert res.objects[0].data["enum"] == ["!=", "=", "=~"]


def test_loader_errors_name_file_and_line_and_hint_for_templates(tmp_path):
    (tmp_path / "bad.yaml").write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: ok}\n---\n"
                                       "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n")
    with pytest.raises(ScanInputError) as e:
        loader.load([str(tmp_path / "bad.yaml")])
    msg = str(e.value)
    assert "bad.yaml:" in msg and "helm template" in msg


def test_loader_refuses_chart_directory_and_empty_input(tmp_path):
    (tmp_path / "Chart.yaml").write_text("name: x\n")
    with pytest.raises(ScanInputError, match="Helm chart"):
        loader.load([str(tmp_path)])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ScanInputError, match="no .yaml"):
        loader.load([str(empty)])
    with pytest.raises(ScanInputError, match="no such file"):
        loader.load([str(tmp_path / "missing")])


def test_loader_skips_non_objects_and_kustomization_with_warnings(tmp_path):
    (tmp_path / "kustomization.yaml").write_text("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
                                                 "resources: [d.yaml]\n")
    (tmp_path / "values.yaml").write_text("replicaCount: 1\n")
    (tmp_path / "d.yaml").write_text(yaml.safe_dump(dep()))
    res = loader.load([str(tmp_path)])
    assert [o.kind for o in res.objects] == ["Deployment"]
    assert res.skipped == 2
    assert any("kubectl kustomize" in w for w in res.warnings)


def test_loader_stdin_and_terminal_refusal():
    res = loader.load(["-"], stdin=io.StringIO(yaml.safe_dump(dep())))
    assert res.objects[0].source == "<stdin>"

    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    with pytest.raises(ScanInputError, match="terminal"):
        loader.load(["-"], stdin=Tty(""))


# ------------------------------------------------------------------ rules

def test_clean_deployment_has_no_findings():
    assert scan(ns_obj(), dep(), netpol()) == []


def test_examples_insecure_and_hardened():
    found = rules_of(engine.run_rules(engine.Inventory.build(loader.load([str(EXAMPLES / "insecure-app.yaml")]).objects)))
    assert {"KBT-PSS-PRIVILEGED", "KBT-PSS-HOSTPATH", "KBT-PSS-HOST-NAMESPACES", "KBT-RBAC-WILDCARD",
            "KBT-RBAC-SECRETS", "KBT-IMG-LATEST", "KBT-NS-PSS-UNLABELED", "KBT-RES-MEMORY-LIMIT"} <= found
    clean = engine.run_rules(engine.Inventory.build(loader.load([str(EXAMPLES / "hardened-app.yaml")]).objects))
    assert clean == []


def test_pss_rules_cover_every_control_and_restricted_overlap_is_not_repeated():
    assert {r.pss_control for r in RULES if r.pss_control} == set(engine.pss.CHECKS)
    spec = {"securityContext": {"seccompProfile": {"type": "Unconfined"}},
            "containers": [{"name": "c", "image": "a:1", "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}}]}
    fs = scan(dep(spec=spec))
    got = {f.rule: f.details for f in fs}
    assert got["KBT-PSS-SECCOMP-BASELINE"] == ["pod seccompProfile.type=Unconfined"]
    # the restricted variant keeps only what baseline did not already say
    assert got["KBT-PSS-SECCOMP-RESTRICTED"] == ["container c seccompProfile unset (and not valid at pod level)"]
    assert got["KBT-PSS-CAPABILITIES-RESTRICTED"] == ['container c does not drop "ALL"']
    base = rules_of(scan(dep(spec=spec), profile="baseline"))
    assert not any(BY_ID[r].pss_level == "restricted" for r in base if BY_ID[r].pss_level)


def test_pss_applies_hostnetwork_defaulting_and_every_workload_kind():
    spec = {"hostNetwork": True, "containers": [{"name": "c", "image": "a:1", "ports": [{"containerPort": 80}]}]}
    assert "KBT-PSS-HOST-PORTS" in rules_of(scan(dep(spec=spec)))
    for kind in ("Pod", "DaemonSet", "StatefulSet", "Job", "CronJob", "ReplicaSet"):
        assert "KBT-PSS-HOST-NAMESPACES" in rules_of(scan(dep(kind=kind, spec=spec))), kind


def test_image_rules():
    assert engine.parse_image("nginx") == (None, False)
    assert engine.parse_image("registry:5000/team/app") == (None, False)
    assert engine.parse_image("registry:5000/team/app:1.2") == ("1.2", False)
    assert engine.parse_image("app@sha256:" + "b" * 64) == (None, True)
    s = lambda img: rules_of(scan(dep(spec={"automountServiceAccountToken": False, "containers": [{"name": "c", "image": img}]})))
    assert "KBT-IMG-LATEST" in s("nginx") and "KBT-IMG-LATEST" in s("nginx:latest")
    assert "KBT-IMG-NO-DIGEST" in s("nginx:1.29") and "KBT-IMG-LATEST" not in s("nginx:1.29")
    assert not {"KBT-IMG-LATEST", "KBT-IMG-NO-DIGEST"} & s("nginx@sha256:" + "c" * 64)


def test_resource_rules_respect_limit_defaulting_and_limitrange():
    c = {"name": "c", "image": "a:1", "resources": {"limits": {"memory": "1Gi", "cpu": "1"}}}
    got = rules_of(scan(dep(spec={"containers": [c]})))
    assert "KBT-RES-MEMORY-LIMIT" not in got and "KBT-RES-REQUESTS" not in got  # request defaults to limit
    bare = dep(spec={"containers": [{"name": "c", "image": "a:1"}]})
    assert {"KBT-RES-MEMORY-LIMIT", "KBT-RES-REQUESTS"} <= rules_of(scan(bare))
    lr = {"apiVersion": "v1", "kind": "LimitRange", "metadata": {"name": "d", "namespace": "team"},
          "spec": {"limits": [{"type": "Container", "default": {"memory": "512Mi"}, "defaultRequest": {"cpu": "100m"}}]}}
    assert not {"KBT-RES-MEMORY-LIMIT", "KBT-RES-REQUESTS"} & rules_of(scan(bare, lr))


def test_service_account_token_rule_uses_the_service_account_and_lists_bindings():
    spec = {"serviceAccountName": "web", "containers": [{"name": "c", "image": "a:1"}]}
    sa_off = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "web", "namespace": "team"},
              "automountServiceAccountToken": False}
    assert "KBT-SA-TOKEN-AUTOMOUNT" not in rules_of(scan(dep(spec=spec), sa_off))
    rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "rb", "namespace": "team"},
          "roleRef": {"kind": "Role", "name": "r"}, "subjects": [{"kind": "ServiceAccount", "name": "web"}]}
    f = [x for x in scan(dep(spec=spec), rb) if x.rule == "KBT-SA-TOKEN-AUTOMOUNT"][0]
    assert any("not in the scanned input" in d for d in f.details)
    assert any("RoleBinding rb -> Role r" in d for d in f.details)
    spec_on = {**spec, "automountServiceAccountToken": True}
    assert "KBT-SA-TOKEN-AUTOMOUNT" in rules_of(scan(dep(spec=spec_on), sa_off))


def test_networkpolicy_rules():
    assert "KBT-NETPOL-MISSING" in rules_of(scan(dep()))
    assert "KBT-NETPOL-MISSING" not in rules_of(scan(dep(), netpol()))
    host = dep(spec={"hostNetwork": True, "containers": [{"name": "c", "image": "a:1"}]})
    assert "KBT-NETPOL-MISSING" not in rules_of(scan(host))
    # namespace has policies, but none selects this workload for Ingress (real case: argo-cd 10.20.4)
    other = netpol(selector={"matchLabels": {"app": "redis"}})
    egress_only = netpol(types=("Egress",))
    got = scan(dep(labels={"app": "web"}), other, egress_only)
    assert rules_of(got) & {"KBT-NETPOL-MISSING", "KBT-NETPOL-POD-UNSELECTED"} == {"KBT-NETPOL-POD-UNSELECTED"}
    expr = netpol(selector={"matchExpressions": [{"key": "app", "operator": "In", "values": ["web"]}]})
    assert "KBT-NETPOL-POD-UNSELECTED" not in rules_of(scan(dep(labels={"app": "web"}), expr))


def test_namespace_label_rules():
    assert "KBT-NS-PSS-UNLABELED" in rules_of(scan(ns_obj(labels={})))
    assert "KBT-NS-PSS-PRIVILEGED" in rules_of(scan(ns_obj(labels={"pod-security.kubernetes.io/enforce": "privileged"})))
    assert not rules_of(scan(ns_obj()))


def role(rules: list[dict], kind: str = "ClusterRole", name: str = "r", ns: str = "team", labels=None) -> dict:
    meta: dict[str, Any] = {"name": name}
    if kind == "Role":
        meta["namespace"] = ns
    if labels:
        meta["labels"] = labels
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta, "rules": rules}


@pytest.mark.parametrize("rule,expected", [
    ({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]}, "KBT-RBAC-ESCALATE-BIND"),
    ({"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}, "KBT-RBAC-IMPERSONATE"),
    ({"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}, "KBT-RBAC-SECRETS"),
    ({"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}, "KBT-RBAC-NODE-PROXY"),
    ({"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}, "KBT-RBAC-POD-EXEC"),
    ({"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}, "KBT-RBAC-TOKEN-CREATE"),
])
def test_rbac_rules_fire(rule, expected):
    fs = scan(role([rule]))
    assert [f.rule for f in fs] == [expected]
    assert fs[0].severity == BY_ID[expected].severity
    scoped = scan(role([rule], kind="Role"))
    assert scoped[0].severity == engine._lower(BY_ID[expected].severity)


def test_rbac_resource_names_wildcards_and_bindings():
    named = {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["one"], "verbs": ["get"]}
    assert scan(role([named])) == []
    full = scan(role([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], name="god"),
                {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"},
                 "roleRef": {"kind": "ClusterRole", "name": "god"},
                 "subjects": [{"kind": "ServiceAccount", "name": "sa", "namespace": "x"}]})
    assert sorted((f.rule, f.severity) for f in full) == [("KBT-RBAC-CLUSTER-ADMIN-BINDING", "high"),
                                                          ("KBT-RBAC-WILDCARD", "critical")]
    full = [f for f in full if f.rule == "KBT-RBAC-WILDCARD"]
    assert "implies: KBT-RBAC-ESCALATE-BIND" in full[0].details[0]
    assert "ServiceAccount x/sa" in full[0].details[-1]
    partial = scan(role([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get"]}]))
    assert partial[0].severity == "high" and "KBT-RBAC-SECRETS" in partial[0].details[0]

    def binding(subjects, ref="view"):
        return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "b"},
                "roleRef": {"kind": "ClusterRole", "name": ref}, "subjects": subjects}

    anon = scan(binding([{"kind": "Group", "name": "system:unauthenticated"}]))
    assert [(f.rule, f.severity) for f in anon] == [("KBT-RBAC-ANONYMOUS-BINDING", "critical")]
    authn = scan(binding([{"kind": "Group", "name": "system:authenticated"}]))
    assert authn[0].severity == "high"
    admin = scan(binding([{"kind": "User", "name": "alice"}, {"kind": "Group", "name": "system:masters"}], "cluster-admin"))
    assert [f.rule for f in admin] == ["KBT-RBAC-CLUSTER-ADMIN-BINDING"] and admin[0].details[0] == "User alice"


def test_system_objects_and_owned_objects_are_skipped_unless_asked():
    boot = role([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], name="cluster-admin",
                labels={"kubernetes.io/bootstrapping": "rbac-defaults"})
    sys_dep = dep(ns="kube-system", spec={"containers": [{"name": "c", "image": "a", "securityContext": {"privileged": True}}]})
    kubeadm = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
               "metadata": {"name": "kubeadm:cluster-admins"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
               "subjects": [{"kind": "Group", "name": "kubeadm:cluster-admins"}]}
    assert scan(boot, sys_dep, kubeadm) == []  # kind/kubeadm default binding seen on the real kind cluster
    assert {"KBT-RBAC-WILDCARD", "KBT-PSS-PRIVILEGED"} <= rules_of(scan(boot, sys_dep, include_system=True))
    owned = dep(kind="Pod")
    owned["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "name": "x", "controller": True}]
    inv = engine.Inventory.build([Obj(owned)])
    assert inv.workloads == [] and inv.skipped_owned == 1


# ------------------------------------------------------------------ exceptions

def write_ex(tmp_path, entries) -> Path:
    p = tmp_path / "ex.yaml"
    p.write_text(yaml.safe_dump({"version": 1, "exceptions": entries}))
    return p


def test_exceptions_match_globs_and_report_expired_and_unused(tmp_path):
    fs = scan(dep(spec={"containers": [{"name": "c", "image": "nginx"}]}))
    p = write_ex(tmp_path, [
        {"rules": ["KBT-IMG-*"], "namespace": "te*", "reason": "registry policy"},
        {"rule": "KBT-RES-MEMORY-LIMIT", "kind": "Deployment", "name": "app", "reason": "old", "expires": "2020-01-01"},
        {"rules": ["KBT-PSS-PRIVILEGED"], "reason": "unused"},
    ])
    active, warn = exceptions.load(p, today=dt.date(2026, 12, 2))
    assert len(active) == 2 and "expired on 2020-01-01" in warn[0]
    unused = exceptions.apply(fs, active)
    assert unused == ["exceptions[2] matched no finding (rules ['KBT-PSS-PRIVILEGED']): unused"]
    sup = {f.rule for f in fs if f.suppressed_by}
    assert sup == {"KBT-IMG-LATEST"}
    assert any(f.rule == "KBT-RES-MEMORY-LIMIT" and f.suppressed_by is None for f in fs)


@pytest.mark.parametrize("entry,msg", [
    ({"rules": ["KBT-NOPE"], "reason": "x"}, "unknown rule ID"),
    ({"rules": ["KBT-PSS-*"]}, "reason"),
    ({"rules": ["KBT-PSS-*"], "reason": "x", "namespaces": "a"}, "unknown key"),
    ({"rules": ["KBT-PSS-*"], "reason": "x", "expires": "next week"}, "YYYY-MM-DD"),
])
def test_exceptions_file_errors(tmp_path, entry, msg):
    with pytest.raises(ScanInputError, match=msg):
        exceptions.load(write_ex(tmp_path, [entry]))


# ------------------------------------------------------------------ outputs and CLI

def run_cli(args, capsys, stdin=None, monkeypatch=None) -> tuple[int, str, str]:
    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = main(args)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_exit_codes_and_formats(tmp_path, capsys, monkeypatch):
    insecure = str(EXAMPLES / "insecure-app.yaml")
    assert run_cli(["scan", "manifests", insecure], capsys)[0] == 1
    assert run_cli(["scan", "manifests", insecure, "--fail-on", "critical", "--disable", "KBT-PSS-PRIVILEGED",
                    "--disable", "KBT-RBAC-*"], capsys)[0] == 0
    assert run_cli(["scan", "manifests", insecure, "--fail-on", "none"], capsys)[0] == 0
    assert run_cli(["scan", "manifests", str(EXAMPLES / "hardened-app.yaml"), "--fail-on", "low"], capsys)[0] == 0
    assert run_cli(["scan", "manifests", str(tmp_path / "missing.yaml")], capsys)[0] == 2
    # an empty pipe (e.g. helm template failed) must not pass silently
    code, _, err = run_cli(["scan", "manifests", "-"], capsys, stdin="", monkeypatch=monkeypatch)
    assert code == 2 and "no Kubernetes objects" in err
    (tmp_path / "values.yaml").write_text("replicaCount: 1\n")
    assert run_cli(["scan", "manifests", str(tmp_path / "values.yaml")], capsys)[0] == 2
    assert run_cli(["scan", "manifests", str(tmp_path / "values.yaml"), "--allow-empty"], capsys)[0] == 0
    (tmp_path / "bad.yaml").write_text("a: [\n")
    code, _, err = run_cli(["scan", "manifests", str(tmp_path / "bad.yaml")], capsys)
    assert code == 2 and "bad.yaml:" in err
    code, out, _ = run_cli(["scan", "manifests", "-", "--format", "json"], capsys, stdin=open(insecure).read(),
                           monkeypatch=monkeypatch)
    data = json.loads(out)
    jsonschema.validate(data, output.schema())
    assert data["result"] == "fail" and data["tool"]["version"] == __version__
    code, out, err = run_cli(["scan", "manifests", insecure, "--out-dir", str(tmp_path / "r"), "--format", "sarif",
                              "-o", str(tmp_path / "x.sarif")], capsys)
    assert code == 1 and sorted(p.name for p in (tmp_path / "r").iterdir()) == [
        "findings.json", "findings.sarif", "report.html", "report.md"]
    assert json.loads((tmp_path / "x.sarif").read_text())["version"] == "2.1.0"
    assert "result: FAIL" in out


def test_every_command_has_help(capsys):
    for args in (["--help"], ["scan", "--help"], ["scan", "manifests", "--help"], ["scan", "cluster", "--help"],
                 ["scan", "rules", "--help"], ["scan", "probe-cleanup", "--help"], ["fetch", "--help"]):
        with pytest.raises(SystemExit) as e:
            main(args)
        assert e.value.code == 0
        assert "usage: kbt" in capsys.readouterr().out


def test_sarif_structure_and_suppressions(tmp_path):
    p = tmp_path / "m.yaml"
    p.write_text((EXAMPLES / "insecure-app.yaml").read_text())
    res = loader.load([str(p)])
    fs = engine.run_rules(engine.Inventory.build(res.objects))
    exceptions.apply(fs, exceptions.load(write_ex(tmp_path, [{"rules": ["KBT-IMG-*"], "reason": "why"}]))[0])
    r = output.ScanResult("manifests", {"inputs": [str(p)]}, "restricted", "high", fs)
    s = output.to_sarif(r, base=tmp_path)
    run = s["runs"][0]
    assert [x["id"] for x in run["tool"]["driver"]["rules"]] == [x.id for x in RULES]
    priv = next(x for x in run["results"] if x["ruleId"] == "KBT-PSS-PRIVILEGED")
    assert priv["level"] == "error"
    assert priv["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "m.yaml"}, "region": {"startLine": 14}}
    assert run["tool"]["driver"]["rules"][priv["ruleIndex"]]["id"] == "KBT-PSS-PRIVILEGED"
    sup = next(x for x in run["results"] if x["ruleId"] == "KBT-IMG-LATEST")
    assert sup["suppressions"][0]["justification"] == "why"
    assert float(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"]) >= 9.0


def test_html_and_markdown_escape_object_names():
    evil = dep(name="x<script>alert(1)</script>|y", spec={"containers": [{"name": "c", "image": "nginx"}]})
    fs = scan(evil)
    r = output.ScanResult("manifests", {"inputs": ["t"]}, "restricted", "high", fs)
    html = output.to_html(r)
    assert "<script>" not in html and "&lt;script&gt;" in html
    md = output.to_markdown(r)
    assert "&#124;y" in md


def test_rules_command_lists_catalog(capsys):
    assert main(["scan", "rules", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {d["id"] for d in data} == set(BY_ID)
    assert all(d["rationale"] and d["remediation"] and d["references"] for d in data)


# ------------------------------------------------------------------ cluster (read-only guard, fake kubectl)

@pytest.mark.parametrize("args", [
    ("get", "pods", "-A", "-o", "json"), ("version", "-o", "json"), ("config", "view", "--minify", "-o", "json"),
    ("auth", "can-i", "list", "pods"), ("api-resources",), ("-n", "x", "get", "pods"),
])
def test_read_only_guard_allows_reads(args):
    cl.check_read_only(args)


@pytest.mark.parametrize("args", [
    ("apply", "-f", "-"), ("delete", "ns", "x"), ("create", "token", "sa"), ("patch", "x"), ("label", "ns", "x", "a=b"),
    ("exec", "pod", "--", "sh"), ("config", "set-context", "x"), ("auth", "reconcile", "-f", "x"), ("debug", "node/x"),
    ("my-plugin",), ("-n", "get", "apply"), ("get", "pods", "--watch"), ("get", "--raw", "/api"), ("get", "pods", "--as=admin"),
    (),
])
def test_read_only_guard_refuses_everything_else(args):
    with pytest.raises(WriteRefused):
        cl.check_read_only(args)


ORIG_RO = cl.ReadOnlyKubectl


class FakeKubectl:
    """Answers kubectl calls from a dict of resource -> list items; records argv."""

    def __init__(self, resources: dict[str, list[dict]], *, forbidden=(), version_ok=True):
        self.resources, self.forbidden, self.version_ok = resources, set(forbidden), version_ok
        self.argv: list[list[str]] = []

    def __call__(self, argv, **kw) -> subprocess.CompletedProcess:
        self.argv.append(argv)
        args = argv[argv.index("--context") + 2:] if "--context" in argv else argv[1:]
        if args[:2] == ["config", "view"]:
            cfg = {"current-context": "kind-x", "contexts": [{"name": "kind-x", "context": {"cluster": "kind-x", "user": "u"}}],
                   "clusters": [{"name": "kind-x", "cluster": {"server": "https://127.0.0.1:6443"}}]}
            return subprocess.CompletedProcess(argv, 0, json.dumps(cfg), "")
        if args[0] == "version":
            if not self.version_ok:
                return subprocess.CompletedProcess(argv, 1, "{}", "dial tcp 127.0.0.1:6443: connection refused")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"serverVersion": {"gitVersion": "v1.37.0"}}), "")
        if args[0] == "get":
            res = args[1]
            if res in self.forbidden:
                return subprocess.CompletedProcess(argv, 1, "", f'Error from server (Forbidden): {res} is forbidden')
            return subprocess.CompletedProcess(argv, 0, json.dumps({"kind": "List", "items": self.resources.get(res, [])}), "")
        raise AssertionError(f"unexpected kubectl call {argv}")


def test_cluster_scan_with_fake_kubectl(monkeypatch, capsys, tmp_path):
    rs = dep(kind="ReplicaSet", name="app-123")
    rs["metadata"]["ownerReferences"] = [{"kind": "Deployment", "name": "app", "controller": True}]
    fake = FakeKubectl({"namespaces": [ns_obj(), ns_obj("kube-system", labels={})],
                        "deployments.apps": [dep(spec={"containers": [{"name": "c", "image": "a", "securityContext": {"privileged": True}}]})],
                        "replicasets.apps": [rs]},
                       forbidden={"clusterroles.rbac.authorization.k8s.io"})
    monkeypatch.setattr(cl, "ReadOnlyKubectl", lambda **kw: ORIG_RO(runner=fake, **kw))
    code = main(["scan", "cluster", "--context", "kind-x", "--kubectl", "kubectl", "--format", "json",
                 "-o", str(tmp_path / "c.json")])
    out = capsys.readouterr()
    assert code == 1
    assert "target: context kind-x | server https://127.0.0.1:6443" in out.err
    data = json.loads((tmp_path / "c.json").read_text())
    jsonschema.validate(data, output.schema())
    assert data["inventory"]["skipped_owned"] == 1 and data["inventory"]["skipped_system"] == 1
    assert "clusterroles.rbac.authorization.k8s.io" in data["coverage"]["not_readable"]
    assert any("forbidden" in w for w in data["warnings"])
    verbs = {cl.verb_of(tuple(a[a.index("--context") + 2:]))[0] for a in fake.argv}
    assert verbs <= {"config", "version", "get"}


def test_cluster_scan_unreachable_or_no_kubectl_exits_3(monkeypatch, capsys):
    fake = FakeKubectl({}, version_ok=False)
    monkeypatch.setattr(cl, "ReadOnlyKubectl", lambda **kw: ORIG_RO(runner=fake, **kw))
    assert main(["scan", "cluster", "--kubectl", "kubectl"]) == 3
    assert "cannot reach the API server" in capsys.readouterr().err
    monkeypatch.undo()
    assert main(["scan", "cluster", "--kubectl", "/nonexistent/kubectl"]) == 3
    assert "kubectl not found" in capsys.readouterr().err


def test_probe_needs_confirmation_without_terminal(monkeypatch, capsys):
    fake = FakeKubectl({})
    monkeypatch.setattr(cl, "ReadOnlyKubectl", lambda **kw: ORIG_RO(runner=fake, **kw))
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["scan", "cluster", "--kubectl", "kubectl", "--probe"]) == 2
    assert "--yes" in capsys.readouterr().err
    assert not any("create" in a for a in fake.argv)


# ------------------------------------------------------------------ probe

def test_probe_kubectl_refuses_writes_outside_its_namespace():
    ro = cl.ReadOnlyKubectl(runner=lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))
    with pytest.raises(WriteRefused):
        pr.ProbeKubectl(ro, "default")
    with pytest.raises(WriteRefused):
        pr.ProbeKubectl(ro, "kbt-probe-xyz")
    pk = pr.ProbeKubectl(ro, "kbt-probe-0123abcd")
    for bad in ({"kind": "Namespace", "metadata": {"name": "prod"}},
                {"kind": "Pod", "metadata": {"name": "p", "namespace": "prod"}},
                {"kind": "ClusterRoleBinding", "metadata": {"name": "x", "namespace": "kbt-probe-0123abcd"}}):
        with pytest.raises(WriteRefused):
            pk.create(bad)
    assert pk.calls == []


class ProbeFake:
    def __init__(self, *, psa_default="admitted", psa_enforced="rejected", cni_enforces=True, fail_at=None,
                 label_forbidden=False, timeout_on=None):
        self.psa_default, self.psa_enforced, self.cni = psa_default, psa_enforced, cni_enforces
        self.fail_at, self.policy, self.argv = fail_at, False, []
        self.label_forbidden, self.labelled, self.timeout_on = label_forbidden, False, timeout_on

    def __call__(self, argv, **kw):
        self.argv.append(argv)
        a = argv[1:]
        ok = lambda out="": subprocess.CompletedProcess(argv, 0, out, "")
        if self.fail_at and self.fail_at in a:
            raise RuntimeError("boom")
        if self.timeout_on and self.timeout_on in a:
            raise subprocess.TimeoutExpired(argv, 1)
        if a[0] == "label":
            if self.label_forbidden:
                return subprocess.CompletedProcess(argv, 1, "", 'namespaces "x" is forbidden: User cannot patch')
            self.labelled = True
        if a[0] == "create":
            body = yaml.safe_load(kw.get("input") or "{}")
            if body.get("kind") == "NetworkPolicy":
                self.policy = True
            if "--dry-run=server" in a:
                labelled = self.labelled
                verdict = self.psa_enforced if labelled else self.psa_default
                if verdict == "rejected":
                    return subprocess.CompletedProcess(argv, 1, "", 'pods "x" is forbidden: violates PodSecurity "restricted:latest"')
            return ok("created")
        if a[0] == "delete" and a[1] == "namespace":
            self.deleted = True
        if a[0] == "get":
            if a[1] == "namespace" and "json" in a:
                labels = {"pod-security.kubernetes.io/enforce": "restricted"} if self.labelled else {}
                return ok(json.dumps({"metadata": {"name": a[2], "labels": labels}}))
            if a[1] == "namespace":
                return ok("" if getattr(self, "deleted", False) else "namespace/" + a[2])
            if a[1] == "pod":
                return ok(json.dumps({"status": {"podIP": "10.0.0.5"}}))
            return ok(json.dumps({"metadata": {"name": "default"}}))
        if a[0] == "exec":
            if self.policy and self.cni:
                return subprocess.CompletedProcess(argv, 1, "", "TIMEOUT")
            return ok("")
        return ok("")


def test_probe_reports_findings_and_always_deletes_its_namespace():
    fake = ProbeFake(psa_default="admitted", psa_enforced="admitted", cni_enforces=False)
    ro = cl.ReadOnlyKubectl(runner=fake)
    res, fs = pr.run(ro, context_label="kind-x", namespace="kbt-probe-0123abcd", settle_seconds=0.2, sleep=lambda s: None)
    assert {f.rule for f in fs} == {"KBT-PROBE-PSA-DEFAULT-PRIVILEGED", "KBT-PROBE-PSA-NOT-ENFORCED",
                                    "KBT-PROBE-NETPOL-NOT-ENFORCED"}
    assert ["delete", "namespace", "kbt-probe-0123abcd"] in [a[1:4] for a in fake.argv] and res["cleaned_up"]
    assert fake.argv[-1][1:3] == ["get", "namespace"]  # waits until the namespace is really gone
    # every write names the probe namespace
    for a in fake.argv:
        if a[1] in ("create", "label", "delete", "exec", "wait"):
            text = " ".join(a)
            assert "kbt-probe-0123abcd" in text or a[1] == "create"

    good = ProbeFake(psa_default="rejected", psa_enforced="rejected", cni_enforces=True)
    res, fs = pr.run(cl.ReadOnlyKubectl(runner=good), context_label="kind-x", namespace="kbt-probe-0123abcd",
                     settle_seconds=0.2, sleep=lambda s: None)
    assert fs == [] and res["checks"]["netpol"]["result"] == "enforced"
    assert res["checks"]["psa-enforce"]["result"] == "rejected-by-pod-security"

    crash = ProbeFake(fail_at="wait")
    with pytest.raises(RuntimeError):
        pr.run(cl.ReadOnlyKubectl(runner=crash), context_label="kind-x", namespace="kbt-probe-0123abcd",
               settle_seconds=0.2, sleep=lambda s: None)
    assert ["delete", "namespace", "kbt-probe-0123abcd"] in [a[1:4] for a in crash.argv]


def test_version_is_consistent():
    pyproject = (REPO / "pyproject.toml").read_text()
    assert f'version = "{__version__}"' in pyproject
    changelog = (REPO / "CHANGELOG.md").read_text()
    assert f"## [{__version__}]" in changelog


def test_reader_rbac_example_grants_exactly_what_cluster_mode_lists():
    docs = list(yaml.safe_load_all((EXAMPLES / "kbt-scan-reader-rbac.yaml").read_text()))
    role_doc = next(d for d in docs if d["kind"] == "ClusterRole")
    granted = set()
    for r in role_doc["rules"]:
        assert sorted(r["verbs"]) == ["get", "list"]
        for g in r["apiGroups"]:
            for res in r["resources"]:
                granted.add(f"{res}.{g}" if g else res)
    assert granted == {res for res, _ in cl.RESOURCES}
    assert not any("secrets" in g or "configmaps" in g for g in granted)


def test_duplicate_objects_across_files_are_warned(capsys):
    code = main(["scan", "manifests", str(EXAMPLES), "--fail-on", "none", "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert any("Deployment/shop/web is defined 2 times" in w for w in data["warnings"])


def test_reports_do_not_claim_pass_with_fail_on_none():
    fs = scan(dep(spec={"containers": [{"name": "c", "image": "nginx"}]}))
    r = output.ScanResult("manifests", {"inputs": ["t"]}, "restricted", "none", fs)
    assert "PASS" not in output.to_markdown(r) and "PASS" not in output.to_html(r)
    assert "not tied to severity" in output.to_markdown(r)


# ------------------------------------------------------------------ IMPL-REVIEW v0.3 regressions

def crb(name, role, subjects, labels=None):
    meta = {"name": name, **({"labels": labels} if labels else {})}
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": meta,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
            "subjects": subjects}


def test_m1_system_looking_names_and_service_account_subjects_are_reported():
    boot = {"kubernetes.io/bootstrapping": "rbac-defaults"}
    docs = [
        role([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], name="system:metrics-helper"),
        crb("system:metrics-helper", "cluster-admin", [{"kind": "ServiceAccount", "name": "evil", "namespace": "default"}]),
        crb("ops-admin", "cluster-admin", [{"kind": "User", "name": "system:serviceaccount:default:evil"},
                                           {"kind": "Group", "name": "system:serviceaccounts"}]),
        role([{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}], name="secret-lister", labels=boot),
    ]
    got = {(f.rule, f.obj.name): f.severity for f in scan(*docs)}
    assert got[("KBT-RBAC-WILDCARD", "system:metrics-helper")] == "critical"
    assert got[("KBT-RBAC-CLUSTER-ADMIN-BINDING", "system:metrics-helper")] == "high"
    assert got[("KBT-RBAC-CLUSTER-ADMIN-BINDING", "ops-admin")] == "critical"  # every pod is cluster admin
    assert got[("KBT-RBAC-ANONYMOUS-BINDING", "ops-admin")] == "high"
    assert got[("KBT-RBAC-SECRETS", "secret-lister")] == "high"  # a label alone does not make it a default


def test_m1_real_defaults_stay_quiet_and_modified_defaults_are_caught():
    defaults = [
        role([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], name="cluster-admin"),
        crb("cluster-admin", "cluster-admin", [{"kind": "Group", "name": "system:masters"}]),
        crb("kubeadm:cluster-admins", "cluster-admin", [{"kind": "Group", "name": "kubeadm:cluster-admins"}]),
        crb("system:discovery", "system:discovery", [{"kind": "Group", "name": "system:authenticated"}]),
        crb("system:service-account-issuer-discovery", "system:service-account-issuer-discovery",
            [{"kind": "Group", "name": "system:serviceaccounts"}]),
    ]
    assert scan(*defaults) == []
    tampered = crb("cluster-admin", "cluster-admin", [{"kind": "Group", "name": "system:masters"},
                                                      {"kind": "User", "name": "mallory"}])
    assert [f.rule for f in scan(tampered)] == ["KBT-RBAC-CLUSTER-ADMIN-BINDING"]


def test_m1_text_output_reports_skipped_objects():
    inv = engine.Inventory.build([Obj(dep(ns="kube-system"))])
    r = output.ScanResult("manifests", {"inputs": ["t"]}, "restricted", "high", [],
                          inventory={"skipped_system": inv.skipped_system, "skipped_owned": 0})
    assert "skipped 1 object(s) in system namespaces or default RBAC" in output.to_text(r)


def test_m5_named_impersonation_and_token_minting_are_reported_one_level_lower():
    imp = {"apiGroups": [""], "resources": ["groups"], "verbs": ["impersonate"], "resourceNames": ["system:masters"]}
    tok = {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resourceNames": ["admin"]}
    sec = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["one"]}
    got = {f.rule: f.severity for f in scan(role([imp, tok, sec]))}
    assert got == {"KBT-RBAC-IMPERSONATE": "medium", "KBT-RBAC-TOKEN-CREATE": "low"}


def test_m2_probe_without_label_rights_is_inconclusive_not_critical():
    # PSA works (it would reject), but the label call is forbidden: the namespace stays unlabelled.
    fake = ProbeFake(psa_default="admitted", psa_enforced="rejected", label_forbidden=True)
    res, fs = pr.run(cl.ReadOnlyKubectl(runner=fake), context_label="kind-x", namespace="kbt-probe-0123abcd",
                     settle_seconds=0.2, sleep=lambda s: None)
    assert res["checks"]["psa-enforce"]["result"] == "inconclusive"
    assert "forbidden" in res["checks"]["psa-enforce"]["evidence"]
    assert "KBT-PROBE-PSA-NOT-ENFORCED" not in {f.rule for f in fs}
    assert not any("kbt-priv-enforced" in " ".join(a) for a in fake.argv)  # not judged at all


def test_m4_probe_timeouts_are_inconclusive_and_still_clean_up():
    fake = ProbeFake(timeout_on="wait")
    res, fs = pr.run(cl.ReadOnlyKubectl(runner=fake), context_label="kind-x", namespace="kbt-probe-0123abcd",
                     settle_seconds=0.2, sleep=lambda s: None)
    assert res["checks"]["netpol"]["result"] == "inconclusive" and "timed out" in res["checks"]["netpol"]["evidence"]
    assert res["cleaned_up"]


def test_m4_unwritable_output_is_exit_2_not_a_traceback(tmp_path, capsys):
    ins = str(EXAMPLES / "insecure-app.yaml")
    (tmp_path / "file").write_text("x")
    assert main(["scan", "manifests", ins, "--out-dir", str(tmp_path / "file" / "sub")]) == 2
    assert main(["scan", "manifests", ins, "-o", str(tmp_path / "file" / "r.json")]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_m3_context_is_pinned_after_it_is_shown(monkeypatch, capsys):
    fake = FakeKubectl({"namespaces": [ns_obj()]})
    monkeypatch.setattr(cl, "ReadOnlyKubectl", lambda **kw: ORIG_RO(runner=fake, **kw))
    assert main(["scan", "cluster", "--kubectl", "kubectl", "--fail-on", "none"]) == 0  # no --context given
    later = fake.argv[1:]  # everything after `config view`
    assert later and all(a[a.index("--context") + 1] == "kind-x" for a in later)


def test_m1b_markdown_report_carries_no_raw_html_from_manifests():
    evil = dep(name="p<img src=x onerror=alert(1)>", spec={"containers": [
        {"name": "c</td><script>alert(3)</script>", "image": 'nginx:latest"><script>alert(4)</script>`[x](y)'}]})
    r = output.ScanResult("manifests", {"inputs": ["t"]}, "restricted", "high", scan(evil))
    md = output.to_markdown(r)
    for bad in ("<script>", "</td>", "<img", "`[x]"):
        assert bad not in md, bad
    assert "&lt;script&gt;" in md


def test_m2b_json_result_is_not_pass_under_fail_on_none(capsys):
    assert main(["scan", "manifests", str(EXAMPLES / "insecure-app.yaml"), "--fail-on", "none", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    jsonschema.validate(data, output.schema())
    assert data["result"] == "not-evaluated"


def test_m6_unreadable_resources_mark_the_result_incomplete(monkeypatch, capsys, tmp_path):
    fake = FakeKubectl({"namespaces": [ns_obj()]}, forbidden={"pods", "roles.rbac.authorization.k8s.io"})
    monkeypatch.setattr(cl, "ReadOnlyKubectl", lambda **kw: ORIG_RO(runner=fake, **kw))
    assert main(["scan", "cluster", "--kubectl", "kubectl"]) == 0
    out = capsys.readouterr().out
    assert "result: PASS" in out and "INCOMPLETE: 2 resource type(s)" in out
    assert main(["scan", "cluster", "--kubectl", "kubectl", "--fail-on-incomplete"]) == 3
    main(["scan", "cluster", "--kubectl", "kubectl", "--format", "json", "-o", str(tmp_path / "c.json")])
    data = json.loads((tmp_path / "c.json").read_text())
    assert data["incomplete"] == ["pods", "roles.rbac.authorization.k8s.io"]


"""Static tool runners and output parsers (DESIGN §7.3 "static").

Every adapter turns tool output into *hits*: (namespace, kind, rule_id) for
rules that fired. Each case lives in its own namespace, so a hit maps to
exactly one case. normalize() then maps rule IDs to controls via the tool's
mapping table (specs/tools/<id>.yaml).
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import pss
from ..cases import Case
from ..util import KbtError, load_yaml
from ..workloads import pod_parts

Hit = tuple[str, str, str]  # (namespace, kind, rule_id)
ERROR_SUFFIX = "#error"


@dataclass(frozen=True)
class ToolSpec:
    id: str
    kind: str            # builtin | binary
    role: str            # sanity | zero-baseline | static
    version: str
    binary: str | None
    version_args: tuple[str, ...]
    args: tuple[str, ...]
    mapping: dict[str, list[str]] | str
    declared_mismatch: tuple[tuple[str, str, str], ...]  # (rule, control, why)

    def controls_for(self, rule: str, all_controls: tuple[str, ...]) -> list[str]:
        if self.mapping == "identity":
            return [rule] if rule in all_controls else []
        return list(self.mapping.get(rule, []))  # type: ignore[union-attr]

    def scope(self, all_controls: tuple[str, ...]) -> set[str]:
        if self.mapping == "identity":
            return set(all_controls)
        return {c for cs in self.mapping.values() for c in cs}  # type: ignore[union-attr]


def load_tool(root: Path, tool_id: str) -> ToolSpec:
    path = root / "specs" / "tools" / f"{tool_id}.yaml"
    if not path.is_file():
        raise KbtError(f"unknown tool {tool_id} ({path} missing)")
    d = load_yaml(path)
    mm = tuple((m["rule"], m["control"], m.get("why", "declared in specs/tools"))
               for m in d.get("declared_criteria_mismatch") or [])
    return ToolSpec(d["id"], d["kind"], d["role"], str(d["version"]), d.get("binary"),
                    tuple(d.get("version_args") or ()), tuple(d.get("args") or ()),
                    d["mapping"] if d["mapping"] == "identity" else dict(d.get("mapping") or {}), mm)


def cache_dir(root: Path) -> Path:
    return Path(os.environ.get("KBT_CACHE", root / ".cache" / "kbt"))


def find_binary(root: Path, name: str) -> Path | None:
    cand = cache_dir(root) / "bin" / name
    if cand.is_file() and os.access(cand, os.X_OK):
        return cand
    found = shutil.which(name)
    return Path(found) if found else None


def platform_key() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


# ------------------------------------------------------------------ parsers

def parse_kubeconform(out: str) -> list[Hit]:
    data = json.loads(out)
    hits = []
    for r in data.get("resources") or []:
        if r.get("status") in ("statusInvalid", "statusError"):
            hits.append((_ns_from_filename(r.get("filename", "")), r.get("kind", ""), "schema-" + r["status"][6:].lower()))
    return hits


def _ns_from_filename(name: str) -> str:
    # manifests are written as <dir>/<namespace>.yaml for tool runs
    return Path(name).stem


def parse_kube_score(out: str) -> list[Hit]:
    data = json.loads(out)
    hits = []
    for obj in data:
        ns = (obj.get("object_meta") or {}).get("namespace", "")
        kind = (obj.get("type_meta") or {}).get("kind", "")
        for chk in obj.get("checks") or []:
            if chk.get("skipped"):
                continue
            if int(chk.get("grade", 10)) < 10:
                hits.append((ns, kind, chk["check"]["id"]))
    return hits


def parse_kyverno(out: str) -> list[Hit]:
    data = json.loads(out)
    hits = []
    for r in data.get("results") or []:
        if r.get("result") not in ("fail", "error"):
            continue
        # An evaluation error is not a violation verdict; it is tagged and later
        # marked "error" (not scored) for the policy's controls.
        rule = r["policy"] + (ERROR_SUFFIX if r.get("result") == "error" else "")
        for res in r.get("resources") or []:
            hits.append((res.get("namespace", ""), res.get("kind", ""), rule))
    return hits


PARSERS: dict[str, Callable[[str], list[Hit]]] = {
    "kubeconform": parse_kubeconform,
    "kube-score": parse_kube_score,
    "kyverno-pss-vpol": parse_kyverno,
}


def strip_output(tool_id: str, out: str) -> str:
    """Drop message texts and timestamps before an output is recorded as a fixture."""
    data = json.loads(out)
    if tool_id == "kube-score":
        keep = []
        for obj in data:
            keep.append({
                "object_meta": {"namespace": obj["object_meta"].get("namespace"), "name": obj["object_meta"].get("name")},
                "type_meta": {"kind": obj["type_meta"].get("kind")},
                "checks": [{"check": {"id": c["check"]["id"]}, "grade": c["grade"], "skipped": c["skipped"]}
                           for c in obj.get("checks") or []],
            })
        data = keep
    elif tool_id == "kyverno-pss-vpol":
        data = {"summary": data.get("summary"),
                "results": [{"policy": r["policy"], "result": r["result"],
                             "resources": [{"kind": x.get("kind"), "namespace": x.get("namespace"),
                                            "name": x.get("name")} for x in r.get("resources") or []]}
                            for r in data.get("results") or []]}
    elif tool_id == "kubeconform":
        data = {"summary": data.get("summary"),
                "resources": [{"filename": Path(r.get("filename", "")).name, "kind": r.get("kind"),
                               "status": r.get("status")} for r in data.get("resources") or []]}
    return _compact(data)


def _compact(data: Any) -> str:
    """Stable, diff-friendly JSON: one list element per line, sorted."""
    def line(x: Any) -> str:
        return json.dumps(x, sort_keys=True, separators=(",", ":"))

    if isinstance(data, list):
        items = sorted(line(x) for x in data)
        return "[\n" + ",\n".join(items) + "\n]\n"
    body = []
    for k in sorted(data):
        v = data[k]
        if isinstance(v, list):
            items = sorted(line(x) for x in v)
            body.append(json.dumps(k) + ":[\n" + ",\n".join(items) + "\n]")
        else:
            body.append(json.dumps(k) + ":" + line(v))
    return "{\n" + ",\n".join(body) + "\n}\n"


# ------------------------------------------------------------------ runners

def run_builtin_ref_pss(cases: list[Case]) -> list[Hit]:
    hits = []
    for c in cases:
        meta, spec = pod_parts(c.manifest)
        for ctl, findings in pss.evaluate(meta, spec).items():
            if findings:
                hits.append((c.record["namespace"], c.record["kind"], ctl))
    return hits


def tool_version(root: Path, spec: ToolSpec) -> str | None:
    if spec.kind == "builtin":
        return spec.version
    exe = find_binary(root, spec.binary or "")
    if exe is None:
        return None
    proc = subprocess.run([str(exe), *spec.version_args], capture_output=True, text=True, timeout=60)
    return (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr) else "unknown"


def run_binary(root: Path, spec: ToolSpec, manifest_dir: Path, *, timeout: int = 1800) -> str:
    """Run a pinned external tool on every manifest in manifest_dir (one file per case).

    Returns stdout (JSON). Raises KbtError if the binary is missing or fails.
    """
    exe = find_binary(root, spec.binary or "")
    if exe is None:
        raise KbtError(f"{spec.id}: binary '{spec.binary}' not found; run `kbt fetch tools` (network)")
    cache = cache_dir(root)
    files = sorted(str(p) for p in manifest_dir.glob("*.yaml"))
    if not files:
        raise KbtError(f"no manifests in {manifest_dir}")
    args = [a.replace("{schemas}", str(cache / "schemas")).replace("{policies}", str(cache / "policies"))
            for a in spec.args]
    for needed, sub in (("{schemas}", "schemas"), ("{policies}", "policies")):
        if any(needed in a for a in spec.args) and not (cache / sub).is_dir():
            raise KbtError(f"{spec.id}: {cache / sub} missing; run `kbt fetch data` (network)")
    if spec.id == "kyverno-pss-vpol":
        # A policy directory also holds kustomization and upstream test resources;
        # pass only the policy files (<dir>/<policy>/<policy>.yaml).
        expanded: list[str] = []
        for a in args:
            if Path(a).is_dir():
                pol = sorted(str(p) for p in Path(a).glob("*/*.yaml"))
                if not pol:
                    raise KbtError(f"{spec.id}: no policies under {a}")
                expanded += pol
            else:
                expanded.append(a)
        argv = [str(exe), *expanded]
        for f in files:
            argv += ["--resource", f]
    else:
        argv = [str(exe), *args, *files]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    # kube-score and kubeconform exit non-zero when they find problems; that is a result, not an error.
    if not proc.stdout.strip():
        raise KbtError(f"{spec.id}: no output (exit {proc.returncode}): {proc.stderr.strip()[:500]}")
    return proc.stdout


def normalize(spec: ToolSpec, hits: list[Hit], cases: list[Case], all_controls: tuple[str, ...]
              ) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, int]]]:
    """Return (s_k(t, c) per case, out-of-mapping fire counts per case).

    s_k(t, c) is "flag", "pass", "unsupported" (c outside scope(k)) or "error"
    (the tool failed to evaluate; not scored, counted separately).
    """
    by_ns = {c.record["namespace"]: c for c in cases}
    scope = spec.scope(all_controls)
    s: dict[str, dict[str, str]] = {
        c.id: {ctl: ("pass" if ctl in scope else "unsupported") for ctl in all_controls} for c in cases
    }
    extra: dict[str, dict[str, int]] = {c.id: {} for c in cases}
    for ns, _kind, rule in hits:
        case = by_ns.get(ns)
        if case is None:
            continue  # objects created by the tool itself, never expected here
        if rule.endswith(ERROR_SUFFIX):
            for ctl in spec.controls_for(rule[: -len(ERROR_SUFFIX)], all_controls):
                if s[case.id][ctl] != "flag":
                    s[case.id][ctl] = "error"
            continue
        mapped = spec.controls_for(rule, all_controls)
        if not mapped:
            extra[case.id][rule] = extra[case.id].get(rule, 0) + 1
        for ctl in mapped:
            s[case.id][ctl] = "flag"
    return s, extra

"""Read Kubernetes objects from files, directories or stdin (`kbt scan manifests`).

Accepted input: plain multi-document YAML, JSON (one object or a List), the
output of `kustomize build` / `kubectl kustomize`, and `helm template`. Each
YAML document is parsed on its own so that one bad document gives an error
with its file and line instead of hiding the rest, and so that every object
keeps the line it starts on (used by SARIF and the reports).
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .model import Obj, ScanInputError

try:  # libyaml is several times faster on large inputs (README: throughput)
    _Base: type = yaml.CSafeLoader
except AttributeError:  # pragma: no cover - pure-Python PyYAML build
    _Base = yaml.SafeLoader


class _Loader(_Base):  # type: ignore[misc, valid-type]
    """SafeLoader without the YAML 1.1 `=` (value) tag.

    PyYAML resolves a bare `=` to tag:yaml.org,2002:value, which SafeLoader
    cannot construct. Kubernetes (YAML 1.2 via sigs.k8s.io/yaml) reads it as
    the string "=", and real CRDs use it (e.g. enum: ["=", "!="] in the
    prometheus-operator CRDs of kube-prometheus-stack).
    """


_Loader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:value"]
    for k, v in _Base.yaml_implicit_resolvers.items()
}

SUFFIXES = (".yaml", ".yml", ".json")
_SEP = re.compile(r"^---(?:[ \t].*)?$")
_END = re.compile(r"^\.\.\.[ \t]*$")
MAX_ERRORS = 20
# Documents with these API groups are build inputs, not cluster objects.
NON_CLUSTER_GROUPS = ("kustomize.config.k8s.io/", "config.kubernetes.io/", "kpt.dev/")


@dataclass
class LoadResult:
    objects: list[Obj] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files: int = 0
    documents: int = 0
    bytes: int = 0
    skipped: int = 0


def _chunks(text: str) -> list[tuple[int, str]]:
    """Split a YAML stream into (first line number, text) per document."""
    out: list[tuple[int, str]] = []
    start, buf = 1, []
    for i, line in enumerate(text.splitlines(), start=1):
        if _SEP.match(line) or _END.match(line):
            out.append((start, "\n".join(buf)))
            rest = line[3:].strip()
            buf = [rest] if (rest and _SEP.match(line)) else []
            start = i if buf else i + 1
            continue
        buf.append(line)
    out.append((start, "\n".join(buf)))
    return [(n, t) for n, t in out if t.strip() and not _only_comments(t)]


def _only_comments(text: str) -> bool:
    return all(not ln.strip() or ln.lstrip().startswith("#") for ln in text.splitlines())


def _first_content_line(start: int, text: str) -> int:
    for off, ln in enumerate(text.splitlines()):
        if ln.strip() and not ln.lstrip().startswith("#"):
            return start + off
    return start


def _expand(doc: Any, source: str, line: int, index: int, res: LoadResult) -> None:
    if not isinstance(doc, dict):
        res.skipped += 1
        res.warnings.append(f"{source}:{line}: document is a {type(doc).__name__}, not a Kubernetes object; skipped")
        return
    kind, api = doc.get("kind"), doc.get("apiVersion")
    if isinstance(doc.get("items"), list) and isinstance(kind, str) and kind.endswith("List"):
        for item in doc["items"]:
            _expand(item, source, line, index, res)
        return
    if not isinstance(kind, str) or not kind or not isinstance(api, str) or not api:
        res.skipped += 1
        res.warnings.append(f"{source}:{line}: no apiVersion/kind (values file or other YAML?); skipped")
        return
    if api.startswith(NON_CLUSTER_GROUPS):
        res.skipped += 1
        res.warnings.append(f"{source}:{line}: {api} {kind} is a build input, not a cluster object; skipped")
        return
    if not isinstance(doc.get("metadata") or {}, dict):
        raise ScanInputError(f"{source}:{line}: metadata of {kind} is not a mapping")
    res.objects.append(Obj(doc, source=source, line=line, doc_index=index))


def parse_text(text: str, source: str, res: LoadResult, errors: list[str]) -> None:
    res.bytes += len(text.encode("utf-8", "replace"))
    if text.startswith("﻿"):
        text = text[1:]
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as e:
            if source.endswith(".json"):
                errors.append(f"{source}:{e.lineno}: invalid JSON: {e.msg}")
                return
        else:
            res.documents += 1
            docs = doc if isinstance(doc, list) else [doc]
            for d in docs:
                _expand(d, source, 1, 0, res)
            return
    for index, (start, chunk) in enumerate(_chunks(text)):
        res.documents += 1
        line = _first_content_line(start, chunk)
        try:
            doc = yaml.load(chunk, Loader=_Loader)  # noqa: S506 - SafeLoader / CSafeLoader only
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            at = start + mark.line if mark is not None else line
            hint = (" (looks like an unrendered Helm template: run `helm template` first)"
                    if "{{" in chunk else "")
            problem = getattr(e, "problem", None) or str(e).splitlines()[0]
            errors.append(f"{source}:{at}: invalid YAML: {problem}{hint}")
            if len(errors) >= MAX_ERRORS:
                return
            continue
        if doc is None:
            continue
        _expand(doc, source, line, index, res)


def _files(path: Path, res: LoadResult) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        raise ScanInputError(f"{path}: no such file or directory")
    if (path / "Chart.yaml").is_file():
        raise ScanInputError(f"{path} is a Helm chart, not rendered manifests; render it first, e.g. "
                             f"`helm template my-release {path} | kbt scan manifests -`")
    if any((path / k).is_file() for k in ("kustomization.yaml", "kustomization.yml", "Kustomization")):
        res.warnings.append(f"{path} is a Kustomize directory; scanning the raw files without patches. For the "
                            f"objects Kustomize would apply, use `kubectl kustomize {path} | kbt scan manifests -`")
    out = []
    for p in sorted(path.rglob("*")):
        rel = p.relative_to(path)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if p.is_file() and p.suffix.lower() in SUFFIXES:
            out.append(p)
    return out


def load(inputs: list[str], *, stdin: Any = None) -> LoadResult:
    """Load every input ("-" = stdin). Raises ScanInputError listing all parse errors."""
    res = LoadResult()
    errors: list[str] = []
    if not inputs:
        raise ScanInputError("no input given; pass files, directories or - for stdin")
    for raw in inputs:
        if raw == "-":
            stream = stdin if stdin is not None else sys.stdin
            if getattr(stream, "isatty", lambda: False)():
                raise ScanInputError("reading manifests from stdin, but stdin is a terminal; pipe YAML in, "
                                     "e.g. `helm template x ./chart | kbt scan manifests -`")
            res.files += 1
            parse_text(stream.read(), "<stdin>", res, errors)
            continue
        for f in _files(Path(raw), res):
            try:
                text = f.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                errors.append(f"{f}: not UTF-8 text")
                continue
            except OSError as e:
                errors.append(f"{f}: cannot read: {e.strerror}")
                continue
            res.files += 1
            parse_text(text, str(f), res, errors)
        if len(errors) >= MAX_ERRORS:
            break
    if errors:
        more = " (stopped after the first 20)" if len(errors) >= MAX_ERRORS else ""
        raise ScanInputError(f"{len(errors)} input error(s){more}:\n  " + "\n  ".join(errors))
    if res.files == 0:
        raise ScanInputError(f"no .yaml, .yml or .json files found in {', '.join(inputs)}")
    return res

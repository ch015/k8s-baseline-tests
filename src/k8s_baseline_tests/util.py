"""Small shared helpers: repository paths, deterministic YAML/JSON, hashing."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import yaml


class KbtError(Exception):
    """User-facing error (bad spec, missing tool, failed check)."""


def find_root(start: Path | None = None) -> Path:
    """Return the repository root (the directory that holds specs/controls.yaml)."""
    env = os.environ.get("KBT_ROOT")
    if env:
        root = Path(env).resolve()
        if (root / "specs" / "controls.yaml").is_file():
            return root
        raise KbtError(f"KBT_ROOT={env} does not contain specs/controls.yaml")
    here = (start or Path.cwd()).resolve()
    for cand in (here, *here.parents):
        if (cand / "specs" / "controls.yaml").is_file():
            return cand
    raise KbtError("run kbt inside the k8s-baseline-tests checkout (specs/controls.yaml not found)")


def load_yaml(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_yaml_all(path: Path) -> list[Any]:
    with open(path, encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d is not None]


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:  # never emit &anchors
        return True


# Strings that YAML 1.1 readers (go-yaml v2, used by kubectl's sigs.k8s.io/yaml and
# by kube-score) resolve to booleans. PyYAML's resolver leaves y/n as strings, so
# it would write them unquoted and a Go reader would get a bool.
_YAML11_BOOL = frozenset({"y", "n", "yes", "no", "on", "off", "true", "false"})


def _str_presenter(dumper: yaml.SafeDumper, data: str) -> yaml.Node:
    style = "'" if data.lower() in _YAML11_BOOL else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_presenter)


def dump_yaml(data: Any) -> str:
    """Deterministic YAML (key order preserved as built, no aliases)."""
    return yaml.dump(data, Dumper=_Dumper, sort_keys=False, default_flow_style=False,
                     allow_unicode=True, width=1000)


def dump_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)

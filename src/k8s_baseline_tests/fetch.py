"""Network step: download pinned tools and data, verify SHA-256 (DESIGN §9.1, §9.4).

This is the only module that touches the network. Tests never call it.
"""

from __future__ import annotations

import io
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

from .static.tools import cache_dir, platform_key
from .util import KbtError, load_yaml, sha256_bytes

USER_AGENT = "k8s-baseline-tests-fetch/0.3"
STATIC_TOOLS = ("kubeconform", "kube-score", "kyverno")
RUNTIME_TOOLS = ("kind", "kubectl")


def _download(url: str, expected_sha256: str, *, timeout: int = 300) -> bytes:
    if not url.startswith("https://"):
        raise KbtError(f"refusing non-https URL {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https only, pinned URLs
        data = resp.read()
    got = sha256_bytes(data)
    if got != expected_sha256:
        raise KbtError(f"checksum mismatch for {url}: expected {expected_sha256}, got {got}")
    return data


def _safe_members(tar: tarfile.TarFile) -> None:
    for m in tar.getmembers():
        p = Path(m.name)
        if p.is_absolute() or ".." in p.parts or m.issym() or m.islnk():
            raise KbtError(f"unsafe archive member {m.name}")


def fetch_tools(root: Path, names: tuple[str, ...], *, plat: str | None = None,
                section: str = "tools") -> list[str]:
    spec = load_yaml(root / "specs" / "downloads.yaml")
    for key in section.split("."):
        spec = spec[key]
    plat = plat or platform_key()
    bindir = cache_dir(root) / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    done = []
    for name in names:
        item = spec[name]
        asset = item["assets"].get(plat)
        if asset is None:
            raise KbtError(f"{name}: no pinned asset for platform {plat}")
        data = _download(asset["url"], asset["sha256"])
        target = bindir / name
        if item.get("member"):
            want = item["member"].format(plat=plat)
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                _safe_members(tar)
                member = tar.extractfile(want)
                if member is None:
                    raise KbtError(f"{name}: {want} not in archive")
                body = member.read()
        else:
            body = data
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(body)
        os.chmod(tmp, 0o755)
        tmp.replace(target)
        done.append(f"{name} {item['version']} ({plat}) sha256 ok -> {target}")
    return done


def fetch_data(root: Path) -> list[str]:
    spec = load_yaml(root / "specs" / "downloads.yaml")["data"]
    cache = cache_dir(root)
    done = []

    pol = spec["kyverno-policies"]
    data = _download(pol["url"], pol["sha256"])
    dest = cache / pol["dest"]
    with tempfile.TemporaryDirectory() as td:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            _safe_members(tar)
            prefix = pol["extract"]["strip_prefix"]
            keep = tuple(prefix + k for k in pol["extract"]["keep"])
            members = [m for m in tar.getmembers() if m.name.startswith(keep) and (m.isfile() or m.isdir())]
            tar.extractall(td, members=members, filter="data")
        if dest.exists():
            shutil.rmtree(dest)
        shutil.move(str(Path(td) / prefix.rstrip("/")), str(dest))
    done.append(f"kyverno/policies@{pol['version'][:8]} sha256 ok -> {dest}")

    sch = spec["kubernetes-json-schema"]
    sdest = cache / sch["dest"]
    sdest.mkdir(parents=True, exist_ok=True)
    for fname, f in sch["files"].items():
        (sdest / fname).write_bytes(_download(f["url"], f["sha256"]))
    done.append(f"kubernetes-json-schema@{sch['version'][:8]} ({len(sch['files'])} files) sha256 ok -> {sdest}")
    return done


def fetch_cni(root: Path) -> list[str]:
    """CNI manifests for the NetworkPolicy stage (specs/downloads.yaml `cni`)."""
    spec = load_yaml(root / "specs" / "downloads.yaml").get("cni") or {}
    done = []
    for name, item in sorted(spec.items()):
        data = _download(item["url"], item["sha256"])
        dest = cache_dir(root) / item["dest"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        done.append(f"{name} {item['version']} sha256 ok -> {dest}")
    return done


def fetch_realworld(root: Path) -> list[str]:
    """Helm and the pinned public charts for docs/realworld-validation.md."""
    done = fetch_tools(root, ("helm",), section="realworld")
    spec = load_yaml(root / "specs" / "downloads.yaml")["realworld"]["charts"]
    dest = cache_dir(root) / "charts"
    dest.mkdir(parents=True, exist_ok=True)
    for name, item in sorted(spec.items()):
        target = dest / f"{name}-{item['version']}.tgz"
        target.write_bytes(_download(item["url"], item["sha256"]))
        done.append(f"chart {name} {item['version']} sha256 ok -> {target}")
    return done


def fetch_compare_tools(root: Path) -> list[str]:
    """Polaris, Kubescape and Kubescape's pinned regolibrary artifacts (offline use)."""
    import json

    done = fetch_tools(root, ("polaris", "kubescape"), section="compare_tools")
    art = load_yaml(root / "specs" / "downloads.yaml")["compare_tools"]["kubescape-artifacts"]
    dest = cache_dir(root) / art["dest"]
    dest.mkdir(parents=True, exist_ok=True)
    for fname, f in sorted(art["files"].items()):
        data = _download(f["url"], f["sha256"])
        if fname == "default_config_inputs.json":
            inputs = json.loads(data)["settings"]["postureControlInputs"]
            (dest / "controls-inputs.json").write_text(json.dumps(inputs, indent=1), encoding="utf-8")
        else:
            (dest / fname).write_bytes(data)
    done.append(f"kubescape regolibrary {art['version']} ({len(art['files'])} files) sha256 ok -> {dest}")
    return done

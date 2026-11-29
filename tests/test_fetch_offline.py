"""The network step, exercised without network access (urlopen is replaced)."""

from __future__ import annotations

import hashlib
import io
import tarfile

import pytest

from k8s_baseline_tests import fetch
from k8s_baseline_tests.util import KbtError, load_yaml


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_downloads_pin_every_platform(root):
    spec = load_yaml(root / "specs" / "downloads.yaml")
    for name, item in spec["tools"].items():
        assert set(item["assets"]) == {"darwin-arm64", "darwin-amd64", "linux-amd64", "linux-arm64"}, name
        for a in item["assets"].values():
            assert a["url"].startswith("https://") and len(a["sha256"]) == 64
    for f in spec["data"]["kubernetes-json-schema"]["files"].values():
        assert len(f["sha256"]) == 64


def test_checksum_mismatch_is_refused(monkeypatch):
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout: FakeResp(b"tampered"))
    with pytest.raises(KbtError, match="checksum mismatch"):
        fetch._download("https://example.invalid/x", "0" * 64)


def test_non_https_is_refused():
    with pytest.raises(KbtError, match="non-https"):
        fetch._download("http://example.invalid/x", "0" * 64)


def test_fetch_tool_extracts_member(monkeypatch, root, tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        body = b"#!/bin/sh\necho fake\n"
        info = tarfile.TarInfo("kube-score")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
    data = buf.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    spec = load_yaml(root / "specs" / "downloads.yaml")
    spec["tools"]["kube-score"]["assets"]["linux-amd64"]["sha256"] = digest
    monkeypatch.setattr(fetch, "load_yaml", lambda p: spec)
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout: FakeResp(data))
    monkeypatch.setenv("KBT_CACHE", str(tmp_path))
    lines = fetch.fetch_tools(root, ("kube-score",), plat="linux-amd64")
    assert "sha256 ok" in lines[0]
    assert (tmp_path / "bin" / "kube-score").read_bytes() == body


def test_unsafe_archive_member_rejected():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("../evil")
        info.size = 0
        tar.addfile(info, io.BytesIO(b""))
    buf.seek(0)
    with tarfile.open(fileobj=buf, mode="r:gz") as tar, pytest.raises(KbtError, match="unsafe"):
        fetch._safe_members(tar)

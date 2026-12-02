# Container image for `kbt scan` (optional; `uv tool install` is the main install path).
#
#   docker build -t kbt:0.3.0 .
#   docker run --rm -i kbt:0.3.0 scan manifests - < rendered.yaml
#   docker run --rm -v "$PWD:/work:ro" kbt:0.3.0 scan manifests /work/k8s --format sarif
#   docker run --rm --network host -v "$HOME/.kube/config:/home/kbt/.kube/config:ro" kbt:0.3.0 scan cluster --context <ctx>
#
# Base images are pinned by multi-arch index digest (looked up 2026-12-02); kubectl v1.37.3 is
# downloaded from dl.k8s.io and checked against the SHA-256 in specs/downloads.yaml.
# Python dependencies come from uv.lock (`uv sync --locked`), so the image matches the tested set.
FROM ghcr.io/astral-sh/uv:0.12.19@sha256:04d046b13e60d6bcec73cbc5e1cad25d680dea90c8573340950a0ac2d1aef424 AS uv

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY src ./src
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/kbt
RUN uv sync --locked --no-dev --no-editable
ARG TARGETARCH
RUN python - <<'PY'
import hashlib, os, urllib.request
sums = {"amd64": "9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c",
        "arm64": "da160b41491cc5c5e575d78bb665810fb900f70fad666d834094b24ec56d304f"}
arch = os.environ.get("TARGETARCH") or {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
data = urllib.request.urlopen(f"https://dl.k8s.io/release/v1.37.3/bin/linux/{arch}/kubectl", timeout=300).read()
assert hashlib.sha256(data).hexdigest() == sums[arch], "kubectl checksum mismatch"
open("/opt/kubectl", "wb").write(data)
os.chmod("/opt/kubectl", 0o755)
PY

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY --from=build /opt/kbt /opt/kbt
COPY --from=build /opt/kubectl /usr/local/bin/kubectl
RUN useradd --uid 65532 --create-home --shell /usr/sbin/nologin kbt
USER 65532
WORKDIR /home/kbt
ENV PATH=/opt/kbt/bin:$PATH
ENTRYPOINT ["kbt"]
CMD ["--help"]

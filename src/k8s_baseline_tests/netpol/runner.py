"""Opt-in NetworkPolicy runtime stage on a local kind cluster (DESIGN §5.5, §7.3 step 4).

Order per (case, repeat), fixed:
  1. namespaces (labelled kbt-np=<key>), then every NetworkPolicy of the case
  2. wait for each namespace's default ServiceAccount (without it the
     ServiceAccount admission plugin refuses the Pods; IMPL-REVIEW v0.2 m-10)
  3. probe pods (agnhost porter) created only after the policies; wait Ready
  4. port check: every topology port accepts a connection from inside its own
     pod (loopback, not subject to NetworkPolicy), else "error" (m-5)
  5. readiness check: one expected-deny cell blocked and one expected-allow cell
     open (allow rules may be programmed later than isolation), else "error"
  6. every cell measured once with `agnhost connect` from the source pod
  7. namespaces deleted

Probe values: allow (connected), deny (TIMEOUT: packets dropped), refused
(REFUSED: TCP RST), error (anything else, e.g. exec failed).
"""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ..util import dump_yaml
from . import cases as npc
from . import evaluator as ev

CONNECT_TIMEOUT = "2s"


def _yaml_list(objs: list[dict[str, Any]]) -> str:
    return "---\n".join(dump_yaml(o) for o in objs)


def probe(kube: Any, src_ns: str, src: str, ip: str, port: int) -> tuple[str, str]:
    """One connection attempt. Returns (allow|deny|error, raw evidence)."""
    p = kube.kubectl("exec", "-n", src_ns, src, "--", "/agnhost", "connect", f"{ip}:{port}",
                     f"--timeout={CONNECT_TIMEOUT}", timeout=30)
    out = ((p.stdout or "") + (p.stderr or "")).strip()
    if p.returncode == 0:
        return "allow", out
    if re.search(r"\bTIMEOUT\b", out):
        return "deny", out
    if re.search(r"\bREFUSED\b", out):
        return "refused", out
    return "error", out


def wait_serviceaccount(kube: Any, ns: str, *, timeout: float = 60.0, poll: float = 1.0) -> bool:
    t0 = time.monotonic()
    while True:
        p = kube.kubectl("get", "serviceaccount", "default", "-n", ns, "-o", "name")
        if p.returncode == 0 and (p.stdout or "").strip():
            return True
        if time.monotonic() - t0 > timeout:
            return False
        time.sleep(poll)


def _pod_ips(kube: Any, prefix: str, tspec: dict[str, Any]) -> dict[str, str]:
    ips = {}
    for key in sorted(tspec["namespaces"]):
        data = kube.get_json("pods", "-n", npc.ns_name(prefix, key))
        for item in data.get("items") or []:
            ips[item["metadata"]["name"]] = (item.get("status") or {}).get("podIP", "")
    return ips


def _pick(mstar: dict[str, str], want: str) -> str | None:
    cells = sorted(k for k, v in mstar.items() if v == want)
    return cells[0] if cells else None


def _split(cell: str) -> tuple[str, str, int]:
    src, rest = cell.split(">")
    dst, port = rest.split(":")
    return src, dst, int(port)


def run_np_case(kube: Any, case: dict[str, Any], tspec: dict[str, Any], cni: str, repeat: int, *,
                ready_timeout: float = 90.0, settle_timeout: float = 60.0, poll: float = 1.0,
                workers: int = 8) -> dict[str, Any]:
    """Run one NetworkPolicy case; never raises (errors are recorded)."""
    prefix = f"{case['namespace_prefix']}-{repeat}"
    nss = [npc.ns_name(prefix, k) for k in sorted(tspec["namespaces"])]
    obs: dict[str, Any] = {"case": case["id"], "cni": cni, "repeat": repeat, "cells": {}, "evidence": {}}
    t0 = time.monotonic()

    def done(status: str, message: str = "") -> dict[str, Any]:
        return {**obs, "status": status, "message": message[:500], "seconds": round(time.monotonic() - t0, 2)}

    try:
        from ..runtime.runner import kubectl_retry, wait_namespace_absent
        for ns in nss:
            if not wait_namespace_absent(kube, ns):
                return done("error", f"namespace {ns} still terminating")
        steps = [("namespaces", npc.namespaces(tspec, prefix)),
                 ("policies", npc.concrete_policies(case["policies"], prefix)),
                 ("pods", npc.pod_manifests(tspec, prefix))]
        obs["retries"] = 0
        for what, objs in steps:
            if not objs:
                continue
            if what == "pods":
                for ns in nss:
                    if not wait_serviceaccount(kube, ns, poll=poll):
                        return done("error", f"no default ServiceAccount in {ns}")
            p, n = kubectl_retry(kube, "apply", "-f", "-", stdin=_yaml_list(objs))
            obs["retries"] += n
            if p.returncode != 0:
                return done("error", f"apply {what}: {p.stderr.strip()}")
        for ns in nss:
            p = kube.kubectl("wait", "--for=condition=Ready", "pod", "--all", "-n", ns,
                             f"--timeout={int(ready_timeout)}s", timeout=int(ready_timeout) + 30)
            if p.returncode != 0:
                return done("error", f"pods not Ready in {ns}: {p.stderr.strip()}")
        ips = _pod_ips(kube, prefix, tspec)
        obs["pod_ips"] = ips
        for pod, pspec in sorted(tspec["pods"].items()):
            for port in tspec["ports"]:
                r, raw = probe(kube, npc.ns_name(prefix, pspec["ns"]), pod, "127.0.0.1", int(port))
                if r != "allow":
                    return done("error", f"port {port} of pod {pod} not listening: {raw[:200]}")
        obs["ports_checked"] = True

        def measure(cell: str) -> tuple[str, str, str]:
            s, d, port = _split(cell)
            r, raw = probe(kube, npc.ns_name(prefix, tspec["pods"][s]["ns"]), s, ips[d], port)
            return cell, r, raw

        mstar = case["expected_matrix"]
        checks = [c for c in (_pick(mstar, "deny"), _pick(mstar, "allow")) if c]
        t_settle = time.monotonic()
        while True:
            got = {c: measure(c)[1] for c in checks}
            if all({"refused": "deny"}.get(got[c], got[c]) == mstar[c] for c in checks):
                break
            if time.monotonic() - t_settle > settle_timeout:
                return done("error", f"readiness check not reached in {settle_timeout}s: {got}")
            time.sleep(poll)
        obs["settle_seconds"] = round(time.monotonic() - t_settle, 2)
        topo = ev.topology_from(tspec)
        cells = [ev.cell_key(s, d, p) for s, d, p in topo.cells()]
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for cell, r, raw in pool.map(measure, cells):
                obs["cells"][cell] = r
                if r != "allow":
                    obs["evidence"][cell] = raw[:200]
        return done("ok")
    except Exception as exc:  # noqa: BLE001 - one case must not abort the run
        return done("error", f"{type(exc).__name__}: {exc}")
    finally:
        for ns in nss:
            try:
                kube.kubectl("delete", "namespace", ns, "--wait=false", "--ignore-not-found")
            except Exception:  # noqa: BLE001
                pass


def run_np(kube: Any, cases: list[dict[str, Any]], tspec: dict[str, Any], cni: str, *, repeats: int,
           out_file: Path, max_minutes: float = 30.0, case_workers: int = 3) -> dict[str, Any]:
    """Run all cases x repeats, append each observation to out_file (JSONL)."""
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text("", encoding="utf-8")
    jobs = [(c, r) for r in range(repeats) for c in cases]
    deadline = time.monotonic() + max_minutes * 60
    t0 = time.monotonic()
    skipped = 0
    import threading
    lock = threading.Lock()

    def work(job: tuple[dict[str, Any], int]) -> bool:
        if time.monotonic() > deadline:
            return False
        o = run_np_case(kube, job[0], tspec, cni, job[1])
        with lock, open(out_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(o, sort_keys=True) + "\n")
        return True

    with ThreadPoolExecutor(max_workers=case_workers) as pool:
        for ok in pool.map(work, jobs):
            skipped += 0 if ok else 1
    return {"cni": cni, "jobs": len(jobs), "skipped_after_time_limit": skipped,
            "time_limit_minutes": max_minutes, "wall_seconds": round(time.monotonic() - t0, 1)}

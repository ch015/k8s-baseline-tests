"""PSA as a differential oracle for the control labels (DESIGN §5.4 [rev5]).

The labels y(t, c) and the reference evaluator were written by the same person,
so their agreement is not independent evidence. kube-apiserver's PSA states
which checks a Pod fails, per level, in its denial and warning text. This
module parses that text into a set of checks and compares it with the checks
the labels predict, case by case.

Sources per level (from runtime observations, texts of all source envs joined):
  restricted: restricted-enforce (denial of the created Pod) and
              restricted-warn-audit (warn=restricted on every kind)
  baseline:   baseline-enforce (denial message or workload warning;
              an allowed Pod or workload without warning means "no check failed")

Observed on the first real run: for workload kinds PSA warns on the pod
*template* before API defaulting, so a check that holds only for the
defaulted Pod (hostPort under hostNetwork, `effective_only`) is missing from
the warning but present in the created Pod's denial. Joining the enforce
denial fixes the comparison; `warning_only` keeps the warning-alone result so
the effect stays visible.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..scoring.runtime import representative
from ..util import load_yaml

PSA_RE = re.compile(r'violates? PodSecurity "(baseline|restricted):[^"]+": (.*)')
SOURCES = {"restricted": ("restricted-enforce", "restricted-warn-audit"), "baseline": ("baseline-enforce",)}
WARN_ENV = "restricted-warn-audit"


def load_checks(root: Path) -> dict[str, Any]:
    return load_yaml(root / "specs" / "envs" / "psa-checks.yaml")


def split_top(s: str) -> list[str]:
    """Split on commas outside parentheses: 'a (x, y), b (z)' -> ['a (x, y)', 'b (z)']."""
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def parse(texts: list[str], level: str, checks: dict[str, Any]) -> tuple[set[str] | None, list[str]]:
    """Checks PSA reported at `level` in any of texts. (None, []) if no PSA text for that level.

    Returns (controls, unknown summaries).
    """
    found: set[str] | None = None
    unknown: list[str] = []
    for t in texts:
        for line in (t or "").splitlines():
            m = PSA_RE.search(line)
            if not m or m.group(1) != level:
                continue
            found = found or set()
            for part in split_top(m.group(2)):
                summary = part.split(" (")[0].strip()
                ctl = checks["summaries"].get(summary)
                if ctl is None:
                    unknown.append(summary)
                else:
                    found.add(checks["restricted_overrides"].get(ctl, ctl) if level == "restricted" else ctl)
    return found, unknown


def expected(record: dict[str, Any], level: str, profiles: dict[str, list[str]], checks: dict[str, Any]) -> set[str]:
    ctls = profiles["baseline"] + (profiles["restricted_only"] if level == "restricted" else [])
    out = set()
    for c in ctls:
        if record["labels"].get(c) == "violate":
            out.add(checks["restricted_overrides"].get(c, c) if level == "restricted" else c)
    return out


def _texts(o: dict[str, Any] | None) -> list[str]:
    return [] if o is None else [o.get("message", ""), *(o.get("warnings") or [])]


def compare(records: list[dict[str, Any]], observations: list[dict[str, Any]], profiles: dict[str, list[str]],
            checks: dict[str, Any]) -> dict[str, Any]:
    # the observation behind the majority result, not repeat 0: a repeat-0 error
    # must not drop a case that later repeats measured (IMPL-REVIEW v0.2 m-1)
    by = representative(observations)
    res: dict[str, Any] = {}
    for level, envs in SOURCES.items():
        agree = n = 0
        rows, unknown = [], set()
        warn_n = warn_agree = 0
        warn_rows = []
        for r in records:
            obs = [by.get((r["id"], e)) for e in envs]
            if any(o is None or o["result"] in ("error", "invalid") for o in obs):
                continue
            got, unk = parse([t for o in obs for t in _texts(o)], level, checks)
            unknown.update(unk)
            got = got or set()
            want = expected(r, level, profiles, checks)
            n += 1
            if got == want:
                agree += 1
            else:
                rows.append({"case": r["id"], "level": level, "env": "+".join(envs), "missing_in_psa": sorted(want - got),
                             "extra_in_psa": sorted(got - want), "effective_only": r.get("effective_only") or []})
            if WARN_ENV in envs:
                wgot, _ = parse(_texts(by.get((r["id"], WARN_ENV))), level, checks)
                warn_n += 1
                if (wgot or set()) == want:
                    warn_agree += 1
                else:
                    warn_rows.append({"case": r["id"], "kind": r.get("kind"), "missing_in_warning": sorted(want - (wgot or set())),
                                      "extra_in_warning": sorted((wgot or set()) - want)})
        res[level] = {"env": "+".join(envs), "cases": n, "agree": agree, "agreement": (agree / n) if n else None,
                      "disagreements": rows, "unknown_summaries": sorted(unknown)}
        if WARN_ENV in envs:
            res[level]["warning_only"] = {"cases": warn_n, "agree": warn_agree,
                                          "agreement": (warn_agree / warn_n) if warn_n else None,
                                          "disagreements": warn_rows}
    return res

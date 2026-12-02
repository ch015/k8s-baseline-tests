"""Renderers for `kbt scan`: terminal text, Markdown, single-file HTML, JSON, SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import html
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from .model import SEVERITIES, Finding, at_or_above
from .rules import BY_ID, RULES

JSON_SCHEMA_VERSION = 1
INFO_URI = "https://github.com/ch015/k8s-baseline-tests"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# GitHub code scanning maps security-severity >= 9.0 critical, 7.0 high, 4.0 medium, else low.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


@dataclass
class ScanResult:
    mode: str                               # manifests | cluster
    target: dict[str, Any]
    profile: str
    fail_on: str
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    inventory: dict[str, Any] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)
    timing: dict[str, float] = field(default_factory=dict)
    probe: dict[str, Any] | None = None
    started_at: str = ""

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed_by is None]

    @property
    def suppressed(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed_by is not None]

    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.active)
        return {s: c.get(s, 0) for s in SEVERITIES}

    @property
    def incomplete(self) -> list[str]:
        """Resource types that could not be listed (IMPL-REVIEW v0.3 m-6)."""
        cov = self.coverage or {}
        return sorted(set(cov.get("not_readable") or {}) | set(cov.get("errors") or {}))

    def failing(self) -> list[Finding]:
        if self.fail_on == "none":
            return []
        return [f for f in self.active if at_or_above(f.severity, self.fail_on)]


def _target_line(r: ScanResult) -> str:
    t = r.target
    if r.mode == "cluster":
        ns = ", ".join(t.get("namespaces") or []) or "all"
        return f"cluster context {t.get('context')} at {t.get('server')} (namespaces: {ns})"
    return (f"manifests {', '.join(t.get('inputs') or [])} ({t.get('files')} file(s), {t.get('documents')} "
            f"document(s), {t.get('objects')} object(s))")


def _verdict(r: ScanResult, *, md: bool = False) -> str:
    gap = (f"; INCOMPLETE: {len(r.incomplete)} resource type(s) could not be listed, so this result does not "
           f"cover them" if r.incomplete else "")
    if r.fail_on == "none":
        return f"{len(r.active)} active finding(s); exit code not tied to severity (`--fail-on none`){gap}"
    word = "FAIL" if r.failing() else "PASS"
    return ((f"**{word}**" if md else word) + f" ({len(r.failing())} active finding(s) at or above "
            f"`{r.fail_on}`){gap}")


def _where(f: Finding) -> str:
    if f.obj.source and f.obj.line:
        return f"{f.obj.source}:{f.obj.line}"
    return f.obj.source or ""


# ------------------------------------------------------------------ text

def to_text(r: ScanResult, *, max_rows: int = 50) -> str:
    c = r.counts()
    L = [f"kbt {__version__} scan: {_target_line(r)}",
         f"profile {r.profile}; fail on {r.fail_on}; " +
         ", ".join(f"{s} {c[s]}" for s in SEVERITIES) + f"; suppressed {len(r.suppressed)}"]
    skipped = (r.inventory or {}).get("skipped_system", 0)
    if skipped:  # IMPL-REVIEW v0.3 M-1: never let skipped objects look like "nothing found"
        L.append(f"skipped {skipped} object(s) in system namespaces or default RBAC (--include-system to check them)")
    for w in r.warnings:
        L.append(f"warning: {w}")
    rows = r.active[:max_rows]
    for f in rows:
        L.append(f"{f.severity.upper():8s} {f.rule:32s} {f.obj.label()}  {f.message}")
    if len(r.active) > max_rows:
        L.append(f"... {len(r.active) - max_rows} more (see the Markdown/HTML/JSON report)")
    if r.probe:
        L.append("probe: " + "; ".join(f"{k} {v.get('result')}" for k, v in (r.probe.get("checks") or {}).items()))
    L.append("result: " + _verdict(r).replace("`", ""))
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ JSON

def to_json(r: ScanResult) -> dict[str, Any]:
    used = sorted({f.rule for f in r.findings})
    return {
        "schemaVersion": JSON_SCHEMA_VERSION,
        "tool": {"name": "kbt", "version": __version__, "informationUri": INFO_URI},
        "startedAt": r.started_at,
        "mode": r.mode,
        "target": r.target,
        "profile": r.profile,
        "failOn": r.fail_on,
        # IMPL-REVIEW v0.3 m-2: with --fail-on none nothing was evaluated against a threshold
        "result": "not-evaluated" if r.fail_on == "none" else ("fail" if r.failing() else "pass"),
        "incomplete": r.incomplete,
        "summary": {"bySeverity": r.counts(), "active": len(r.active), "suppressed": len(r.suppressed),
                    "byRule": dict(sorted(Counter(f.rule for f in r.active).items()))},
        "inventory": r.inventory,
        "coverage": r.coverage,
        "timing": r.timing,
        "warnings": list(r.warnings),
        "probe": r.probe,
        "rules": {rid: _rule_json(rid) for rid in used},
        "findings": [f.to_json() for f in r.findings],
    }


def _rule_json(rid: str) -> dict[str, Any]:
    rule = BY_ID[rid]
    return {"title": rule.title, "severity": rule.severity, "category": rule.category,
            "rationale": rule.rationale, "remediation": rule.remediation, "references": list(rule.references)}


def schema() -> dict[str, Any]:
    return json.loads((Path(__file__).parent / "scan-result.schema.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------ SARIF

def _fingerprint(f: Finding) -> str:
    return hashlib.sha256("|".join(f.key()).encode()).hexdigest()[:32]


def to_sarif(r: ScanResult, *, base: Path | None = None) -> dict[str, Any]:
    index = {rule.id: i for i, rule in enumerate(RULES)}
    rules = []
    for rule in RULES:
        rules.append({
            "id": rule.id,
            "name": "".join(w.capitalize() for w in rule.id.lower().split("-")[1:]),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.rationale},
            "help": {"text": f"{rule.rationale}\nFix: {rule.remediation}",
                     "markdown": f"{rule.rationale}\n\n**Fix:** {rule.remediation}\n\n" +
                                 "\n".join(f"- <{u}>" for u in rule.references)},
            "helpUri": rule.references[0],
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            "properties": {"security-severity": SECURITY_SEVERITY[rule.severity],
                           "tags": ["security", "kubernetes", rule.category]},
        })
    results = []
    for f in r.findings:
        res: dict[str, Any] = {
            "ruleId": f.rule, "ruleIndex": index[f.rule], "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.obj.label()}: {f.message}"},
            "partialFingerprints": {"kbtObjectRule/v1": _fingerprint(f)},
            "properties": {"severity": f.severity, "security-severity": SECURITY_SEVERITY[f.severity],
                           "details": f.details, "object": f.obj.ref()},
        }
        logical = {"name": f.obj.name, "fullyQualifiedName": f.obj.label(), "kind": "object"}
        loc: dict[str, Any] = {"logicalLocations": [logical]}
        src = f.obj.source
        if src and src not in ("<stdin>", "cluster"):
            p = Path(src)
            try:
                uri = p.resolve().relative_to((base or Path.cwd()).resolve()).as_posix()
            except ValueError:
                uri = p.resolve().as_uri()
            loc["physicalLocation"] = {"artifactLocation": {"uri": uri},
                                       "region": {"startLine": f.obj.line or 1}}
        res["locations"] = [loc]
        if f.suppressed_by is not None:
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": f.suppressed_by.get("reason", "")}]
        results.append(res)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "kbt", "version": __version__, "semanticVersion": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "automationDetails": {"id": f"kbt/{r.mode}/"},
            "results": results,
            "properties": {"target": r.target, "profile": r.profile},
        }],
    }


# ------------------------------------------------------------------ Markdown

_MD_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "&#124;", "`": "&#96;", "[": "&#91;", "]": "&#93;",
              "\n": " ", "\r": " "}


def _md(s: Any) -> str:
    """Text from manifests is untrusted: no raw HTML, links or code spans survive (IMPL-REVIEW v0.3 m-1)."""
    return "".join(_MD_ESCAPE.get(ch, ch) for ch in str(s))


def to_markdown(r: ScanResult) -> str:
    c = r.counts()
    L = [f"# kbt scan report", "",
         f"- Target: {_md(_target_line(r))}",
         f"- kbt {__version__}, Pod Security profile `{r.profile}`, fail on `{r.fail_on}`, started {r.started_at}",
         f"- Result: {_verdict(r, md=True)}", ""]
    L += ["| severity | " + " | ".join(SEVERITIES) + " | suppressed |",
          "|---|" + "---|" * (len(SEVERITIES) + 1),
          "| findings | " + " | ".join(str(c[s]) for s in SEVERITIES) + f" | {len(r.suppressed)} |", ""]
    if r.warnings:
        L += ["## Warnings", ""] + [f"- {_md(w)}" for w in r.warnings] + [""]
    cov = r.coverage
    if cov.get("not_readable") or cov.get("not_available"):
        L += ["## Coverage", ""]
        for k, v in sorted((cov.get("not_readable") or {}).items()):
            L.append(f"- Not readable (no permission): `{k}`: {_md(v)}")
        for k in cov.get("not_available") or []:
            L.append(f"- Not served by this API server: `{k}`")
        L.append("")
    if r.probe:
        L += ["## Runtime probe", "", f"Namespace `{r.probe.get('namespace')}` (deleted afterwards: "
              f"{r.probe.get('cleaned_up')}).", "", "| check | result | evidence |", "|---|---|---|"]
        for k, v in (r.probe.get("checks") or {}).items():
            L.append(f"| {k} | {v.get('result')} | {_md(v.get('evidence', ''))[:300]} |")
        L.append("")
    L += ["## Findings", ""]
    if not r.active:
        L += ["No active findings.", ""]
    by_rule: dict[str, list[Finding]] = {}
    for f in r.active:
        by_rule.setdefault(f.rule, []).append(f)
    for rid, fs in by_rule.items():
        rule = BY_ID[rid]
        L += [f"### {rid}: {rule.title} ({len(fs)})", "",
              f"*Why:* {rule.rationale}", "", f"*Fix:* {rule.remediation}", "",
              "Refs: " + ", ".join(f"<{u}>" for u in rule.references), "",
              "| severity | object | location | detail |", "|---|---|---|---|"]
        for f in fs:
            L.append(f"| {f.severity} | {_md(f.obj.label())} | {_md(_where(f))} | {_md('; '.join(f.details) or f.message)} |")
        L.append("")
    if r.suppressed:
        L += ["## Suppressed by the exceptions file", "", "| rule | object | reason | expires |", "|---|---|---|---|"]
        for f in r.suppressed:
            s = f.suppressed_by or {}
            L.append(f"| {f.rule} | {_md(f.obj.label())} | {_md(s.get('reason'))} | {s.get('expires') or '-'} |")
        L.append("")
    inv = r.inventory
    L += ["## Scanned objects", "",
          f"{inv.get('objects', 0)} objects, {inv.get('workloads', 0)} workloads checked; skipped "
          f"{inv.get('skipped_system', 0)} in system namespaces / bootstrap RBAC (`--include-system` to check them) "
          f"and {inv.get('skipped_owned', 0)} owned by a controller (checked through the owner).", "",
          "Kinds: " + ", ".join(f"{k} {v}" for k, v in sorted((inv.get("kinds") or {}).items())), ""]
    if r.timing:
        L.append("Timing (s): " + ", ".join(f"{k} {v:.2f}" for k, v in r.timing.items()))
        L.append("")
    return "\n".join(L)


# ------------------------------------------------------------------ HTML

_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1f24;--mut:#57606a;--line:#d0d7de;--card:#f6f8fa}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#8d96a0;--line:#30363d;--card:#161b22}}
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);margin:0 auto;max-width:1200px;padding:24px}
h1{font-size:22px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid var(--line)}h3{font-size:15px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}
th{background:var(--card)}code{font:12px ui-monospace,Menlo,monospace}.mut{color:var(--mut)}
.sev{font-weight:600;padding:1px 6px;border-radius:4px;white-space:nowrap}
.critical{background:#a40e26;color:#fff}.high{background:#d1242f;color:#fff}.medium{background:#bf8700;color:#fff}
.low{background:#0969da;color:#fff}.info{background:#6e7781;color:#fff}.pass{color:#1a7f37}.fail{color:#d1242f}
details{margin:6px 0}summary{cursor:pointer}
"""


def _e(s: Any) -> str:
    return html.escape(str(s), quote=True)


def to_html(r: ScanResult) -> str:
    c = r.counts()
    failing = r.failing()
    P = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width,initial-scale=1">',
         f"<title>kbt scan report</title><style>{_CSS}</style></head><body>",
         "<h1>kbt scan report</h1>",
         f"<p>{_e(_target_line(r))}<br><span class=mut>kbt {_e(__version__)}, profile {_e(r.profile)}, "
         f"fail on {_e(r.fail_on)}, started {_e(r.started_at)}</span></p>",
         f"<p>Result: <strong class={'fail' if failing else 'pass'}>{_e(_verdict(r).replace('`', ''))}</strong></p>",
         "<table><tr>" + "".join(f"<th>{s}</th>" for s in SEVERITIES) + "<th>suppressed</th></tr><tr>" +
         "".join(f"<td>{c[s]}</td>" for s in SEVERITIES) + f"<td>{len(r.suppressed)}</td></tr></table>"]
    if r.warnings:
        P.append("<h2>Warnings</h2><ul>" + "".join(f"<li>{_e(w)}</li>" for w in r.warnings) + "</ul>")
    cov = r.coverage
    if cov.get("not_readable") or cov.get("not_available"):
        P.append("<h2>Coverage</h2><ul>" +
                 "".join(f"<li>Not readable: <code>{_e(k)}</code> {_e(v)}</li>"
                         for k, v in sorted((cov.get("not_readable") or {}).items())) +
                 "".join(f"<li>Not served: <code>{_e(k)}</code></li>" for k in cov.get("not_available") or []) +
                 "</ul>")
    if r.probe:
        P.append(f"<h2>Runtime probe</h2><p>Namespace <code>{_e(r.probe.get('namespace'))}</code>, deleted "
                 f"afterwards: {_e(r.probe.get('cleaned_up'))}</p><table><tr><th>check</th><th>result</th>"
                 "<th>evidence</th></tr>" +
                 "".join(f"<tr><td>{_e(k)}</td><td>{_e(v.get('result'))}</td><td><code>{_e(v.get('evidence', ''))}"
                         "</code></td></tr>" for k, v in (r.probe.get("checks") or {}).items()) + "</table>")
    P.append("<h2>Findings</h2>")
    if not r.active:
        P.append("<p>No active findings.</p>")
    by_rule: dict[str, list[Finding]] = {}
    for f in r.active:
        by_rule.setdefault(f.rule, []).append(f)
    for rid, fs in by_rule.items():
        rule = BY_ID[rid]
        P.append(f'<h3 id="{_e(rid)}"><span class="sev {_e(rule.severity)}">{_e(rule.severity)}</span> '
                 f"{_e(rid)}: {_e(rule.title)} ({len(fs)})</h3>"
                 f"<p><b>Why:</b> {_e(rule.rationale)}<br><b>Fix:</b> {_e(rule.remediation)}<br>"
                 + " ".join(f'<a href="{_e(u)}">{_e(u)}</a>' for u in rule.references) + "</p>"
                 "<table><tr><th>severity</th><th>object</th><th>location</th><th>detail</th></tr>")
        for f in fs:
            P.append(f'<tr><td><span class="sev {_e(f.severity)}">{_e(f.severity)}</span></td>'
                     f"<td><code>{_e(f.obj.label())}</code></td><td><code>{_e(_where(f))}</code></td>"
                     f"<td>{'<br>'.join(_e(d) for d in (f.details or [f.message]))}</td></tr>")
        P.append("</table>")
    if r.suppressed:
        P.append("<h2>Suppressed by the exceptions file</h2><table><tr><th>rule</th><th>object</th><th>reason</th>"
                 "<th>expires</th></tr>" +
                 "".join(f"<tr><td>{_e(f.rule)}</td><td><code>{_e(f.obj.label())}</code></td>"
                         f"<td>{_e((f.suppressed_by or {}).get('reason'))}</td>"
                         f"<td>{_e((f.suppressed_by or {}).get('expires') or '-')}</td></tr>" for f in r.suppressed) +
                 "</table>")
    inv = r.inventory
    P.append(f"<h2>Scanned objects</h2><p>{inv.get('objects', 0)} objects, {inv.get('workloads', 0)} workloads "
             f"checked; skipped {inv.get('skipped_system', 0)} system and {inv.get('skipped_owned', 0)} "
             f"controller-owned.</p><p class=mut>" +
             _e(", ".join(f"{k} {v}" for k, v in sorted((inv.get("kinds") or {}).items()))) + "</p>")
    if r.timing:
        P.append("<p class=mut>Timing (s): " + _e(", ".join(f"{k} {v:.2f}" for k, v in r.timing.items())) + "</p>")
    P.append("</body></html>")
    return "\n".join(P) + "\n"


RENDERERS = {"text": to_text, "md": to_markdown, "html": to_html}


def render(r: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(to_json(r), indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    if fmt == "sarif":
        return json.dumps(to_sarif(r), indent=2, ensure_ascii=False) + "\n"
    return RENDERERS[fmt](r)

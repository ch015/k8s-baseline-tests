# Adjudication procedure (DESIGN §5.4)

Status: **form and procedure only. No adjudication has been done.** The verdict
column of every generated form is empty, and kbt never fills it.

## When a form is produced

`kbt run <experiment> --out <dir> --runtime` (or a replay with
`--observations`) writes `<dir>/adjudication.csv` with one row per item that
needs a person:

| source | what disagrees |
|---|---|
| `runtime-expectation` | observed runtime result ≠ `expected_runtime` written before the run (cases whose result is `error` are not listed: they are measurement failures to re-run, see `score.json` `runtime.<env>.measurement_errors`) |
| `psa-differential` | checks PSA reported ≠ checks the control labels predict (§5.4 [rev5]) |
| `static-vs-runtime` | profile-matched static judgement ŝ ≠ runtime result r̂ (§6.3); the `mechanical_cause` column is kbt's first reading (see `mismatches.jsonl` for the per-control detail) |

`kbt netpol run ... --runtime` writes `mismatches.jsonl` with the same role for
NetworkPolicy (static "no finding" but an intent-closed cell observed open,
or the reverse).

## Verdict codes

| code | meaning | what follows |
|---|---|---|
| `a` | the label or expected result was wrong | fix `specs/` (operator, base fixture or `expected_runtime` rule), regenerate, note the commit |
| `b` | the platform behaves differently from its documentation | keep the label, report as a finding (DESIGN §15) with the observed text |
| `c` | the tool is wrong (missed or false finding) | keep the label; counts as a tool error in §6.1/§6.3 |
| `d` | measurement error (timeout, flaky, harness bug) | fix the harness, re-run the case |

## Steps

0. If the report starts with **Partial runtime run**, finish or re-run first
   (`--resume`); a partial run scores each environment on a different subset.
1. Open `adjudication.csv` and the matching rows in `score.json`
   (`psa_differential`, `runtime.*.expectation_mismatches`) and `mismatches.jsonl`.
2. For each row read the evidence: the case manifest in `manifests/`, the
   runtime `message`/`warnings` in `runtime/observations.jsonl`, the tool's raw
   output in `static/<tool>.raw.json`.
3. Write a verdict code, your name or handle in `reviewer`, and one sentence of
   reasoning in `note`. Leave a row empty if you are not sure; do not guess.
4. A second person reviews the same file independently (DESIGN §5.4 asks for an
   external reviewer). Agreement between the two is reported as κ and PABAK
   (`kbt` does not compute it yet; the two CSV files are the input).
5. Commit the filled files under `adjudication/<experiment>/<date>-<reviewer>.csv`
   (not under `results/`, which is not committed).

## Gold review and human-participant studies

Not started. Building the gold set (independent re-labelling of cases by two
authors, DESIGN §5.4 / v0.4) and any study with human participants needs
people; this repository only provides the inputs (`cases.jsonl`, manifests)
and this form.

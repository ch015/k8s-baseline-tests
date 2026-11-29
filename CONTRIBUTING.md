# Contributing

- Clean-room rule: use only public standards, public tools, public charts and
  general knowledge. Do not contribute material derived from any organization's
  internal policies, private charts or private code. By opening a pull request
  you confirm that your contribution follows this rule.
- Never add real secrets, credentials, personal data or real organization
  configuration. Fixtures use synthetic values only.
- Ground truth first: changes to case labels or expected runtime results
  (operators, base fixtures, `specs/`) go in their own commit, before any change
  to reference checkers or tool mapping tables that could be tuned to them
  (DESIGN.md §5.4, §11.2).
- Run `uv run pytest` (offline) before sending a change. Tests must not need
  network access, Docker or a cluster unless they are marked `tools` or `kind`.

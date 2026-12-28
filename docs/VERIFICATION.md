# Verification

Verification steps for this project. All fixtures are synthetic; no real traces or personal data are used.

| Check | Result |
|---|---|
| Unit tests | `python3 -m unittest discover -s tests -v` |
| Ruff | `ruff check tracefence tests scripts` |
| Strict mypy | `mypy` |
| Build | `python -m build` produces a source distribution and wheel |
| Installed-wheel end-to-end | `scripts/check_installed.py`, run outside the checkout with PYTHONPATH removed: benign/risky events, native adapter, Markdown, policy, mode 0600, no overwrite, malformed input/no report and argument omission |
| CI | `.github/workflows/checks.yml` runs the steps above on Linux/macOS and Python 3.11/3.14 |

All included trace data is synthetic.
The Python runtime package has no third-party dependencies. Build/dev tools are
separate from runtime. Packaging/installation does not modify agent configuration.

Failures found during development are retained as regressions:

- Structured password/API-key values were missed because strings were scanned
  separately from their field names. Key/value matching now detects the pair.
- Recursive-removal matching incorrectly treated `--preserve-root` and a literal
  filename after `--` as recursive flags. Matching now respects the option boundary.
- Correlation missed sensitive read/network patterns within a single completed
  shell pipeline. Related-line reporting now covers both same-event and prior-event cases.
- An OpenCode event type supplied as a list/object raised TypeError during set
  membership. A type guard now rejects it as a controlled input error; CLI regression
  checks require exit 2 with no traceback or local path disclosure.

Tests exercise argument omission, terminal-control input, unknown tools, independent
sessions, correlation boundaries, strict JSON, duplicate keys, non-finite numbers,
depth/size/session/finding limits, partial traces, special files, symlink paths,
private report mode and no-overwrite behavior. The installed-check script runs in
a separate temporary working directory with no checkout PYTHONPATH.

These checks do not establish exhaustive shell/secret coverage, authenticity or
completeness of logs, prompt-injection resistance, or safety of an actual agent.
No real traces or credentials were used. See PRIVACY.md.

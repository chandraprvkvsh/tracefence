# Design and acceptance

Goal: make suspicious agent tool activity reviewable without executing a trace or
copying its arguments into a report. Keep the first version useful, portable and
small enough to inspect.

| Approach | Trade-off | Decision |
|---|---|---|
| Offline standard-library CLI | Explicit adapters and lexical rules have gaps; small execution and dependency boundary | Selected |
| Live agent proxy | Could enforce policy, but adds credentials, availability and interception risk | Deferred |
| Model-based trace judge | Semantic coverage may improve, but needs inference, private-data handling and evaluation | Deferred |

Acceptance: synthetic benign/risky fixtures give reproducible exit codes; scoped
correlation avoids cross-session contamination; strict bounded parsing rejects
partial/unknown input; reports omit source text; CLI never runs trace commands or
follows trace-supplied URLs/paths; new report files are private and cannot overwrite;
the installed wheel behaves like the checkout; tests/lint/types and native CI pass.

Flow: local bytes → bounded strict JSON objects → explicit adapter → canonical
events → stateful rules → fixed-text findings with line references → local report.
Session IDs exist in memory for grouping, then are omitted. No trace content is
loaded from a second location named inside the input. No subprocess, network,
pickle, dynamic import, eval or generated code execution is used in the auditor.

The three main failure modes are leaking raw values into findings, treating an
unrecognized/partial trace as a clean run, and overstating heuristic coverage.
Tests use distinctive synthetic sentinels across arguments, paths, sessions,
unknown tools and diagnostics; reject bad records even after valid ones; and test
false-positive boundaries and a same-event shell pipeline. Documentation states
unavoidable false negatives, forged logs, status trust and unsupported formats.

The CLI is advisory. An adversary may forge timestamps/statuses/session IDs, omit
actions or split related actions across sessions. The input is not authenticated.
Line numbers are useful only with the exact local file audited. Correlation is
bounded by per-session record order, not wall-clock time or causal proof.

OpenCode's [official CLI docs](https://opencode.ai/docs/cli/) describe `opencode run`
as suitable for script workflows. The adapter's exact event
shape is independently fixture-tested here; that page does not establish an
all-version JSON schema guarantee.

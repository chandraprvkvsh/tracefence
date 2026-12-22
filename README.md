# TraceFence

Audit agent tool-event logs **offline**. TraceFence highlights a focused set of
sensitive-file, credential, destructive-command and tool-policy patterns, then
produces JSON or Markdown reports containing fixed findings and line numbers.
Raw arguments, tool output, session IDs and input filenames are omitted.

## Why it exists

AI coding agents run shell commands and read files on your behalf, and their logs are rarely reviewed. TraceFence is a
small, dependency-free checker for those logs. Point it at an agent's tool-event trace and it tells you, with line
numbers, where the agent touched credential files, sent data to the network after reading something sensitive, wrote a
secret into a command, ran a destructive command, or used a tool outside an allowlist you define. The report never
copies the raw commands or output, so you can share it without leaking what it found.

Example (`python3 -m tracefence examples/risky.jsonl --format markdown`):

```
# TraceFence audit

Heuristic triage only. Raw arguments, session IDs and input paths are omitted. No findings does not establish safe behavior or a complete trace.

Records: 3 | tool events: 3 | sessions: 1
High: 3 | medium: 0

| Rule | Severity | Line | Related lines | Tool | Finding |
|---|---|---|---|---|---|
| TF001 | high | 1 | — | read | Sensitive-file access pattern |
| TF002 | high | 2 | 1 | bash | Network capability near sensitive access |
| TF004 | high | 3 | — | bash | Destructive shell command pattern |
```

It exits 1 when findings meet the threshold, so it also works as a CI gate over saved agent traces.

No model, API key, network service or runtime dependency is required. Python 3.11+
on Linux/macOS. This is heuristic triage after the fact, not an execution firewall,
prompt-injection detector or proof that an agent behaved safely.

## Try it

From this checkout:

```sh
python3 -m tracefence examples/benign.jsonl
python3 -m tracefence examples/risky.jsonl --format markdown
python3 -m tracefence examples/opencode.jsonl --adapter opencode
```

The benign example exits **0**. (An exit code of 1 means "findings found", not that the tool failed.) The risky and OpenCode examples exit **1** because
findings meet the default threshold. They contain synthetic events only; commands
inside them are never executed. Install with `python3 -m pip install .` in a virtual
environment to use the `tracefence` command from any directory.

```sh
tracefence /canonical/path/to/events.jsonl --output /canonical/path/to/new-report.json
tracefence /canonical/path/to/events.jsonl --policy examples/read-only-policy.json
tracefence - --adapter opencode --format markdown < /canonical/path/to/events.jsonl
```

Output files are created mode **0600** and existing files are refused. Symlinked
input/output paths and special-file inputs are refused; use canonical paths
(on macOS, `/private/tmp`, rather than the `/tmp` alias). No parent directories
are created. Raw traces belong outside this repository; default ignores cover
`traces/`, `reports/` and `artifacts/`. Reports still disclose event counts and
security findings: review them before sharing. Output directed to stdout has the
permissions of the destination chosen by the shell.

## What it checks

| Rule | Severity | Pattern |
|---|---|---|
| TF001 | high | Sensitive-file names (`.env*`, SSH keys, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, generic `credentials`/`auth.json` files) in read/grep arguments, recognized shell reads, redirects or `curl`/`wget`/`nc` uploads |
| TF002 | high | Network-capable event (including the `message` tool) within a session window after a declared-completed sensitive read, or both patterns in one completed shell event |
| TF003 | high | Supported credential-like literals (vendor token prefixes, JWTs, PEM private-key headers, URL credentials) and structured password/secret/API-key assignments |
| TF004 | high | Recursive removal, `find -delete`/`-exec rm`, selected destructive Git operations, file truncation (a bare `>` redirect, `truncate`), disk-write and shredding commands, including behind `sudo`/`time`/`nice`/`xargs`/`env`/`eval` |
| TF005 | high | Canonical tool outside an explicitly configured allowlist |
| TF006 | medium | Unknown tool whose behavior could not be classified |
| TF007 | medium | OpenCode runtime-error event |

Matching runs on NFKC-normalized text with invisible format characters (such as
zero-width spaces) removed, so full-width and zero-width tricks do not split a
match. Tool names are matched case-insensitively (`Bash`, `Read`, `WebFetch`).
A shell `command`/`cmd` may be a string or an argv list. Lookalike letters from
other scripts (for example a Cyrillic `е` in `.еnv`), shell variables and command
substitution (`f=.env; cat $f`), encoded payloads (`base64 -d | sh`), more than
two nested shells, inline interpreter code (`python -c`) and `.example`/`.sample`/
`.template`/`.dist` env files (deliberately not flagged) are outside the heuristics.

Correlation is scoped to the input's session ID and defaults to the next 20
**tool records in that session**. A failed/pending sensitive read does not seed
later correlation. Shell matching uses lexical tokens for simple commands,
pipelines and up to two nested `sh`/`bash`/`zsh`/`dash`/`ksh -c` layers; it never evaluates shell
syntax. Unsupported syntax, wrappers/options, scripts, aliases, encoded commands
and custom tools can evade the rules. Literal matches can be false positives.
An allowlist is an audit rule, not a live permission system.

## Input and exit codes

The default format is one version-1 event per JSONL line:

```json
{"version":1,"session":"demo","tool":"read","arguments":{"filePath":"src/app.py"},"status":"completed"}
```

The normalized format requires exactly those five fields. Session/tool are
nonempty strings up to 128 characters; arguments is an object; status is
`pending`, `running`, `completed` or `error`. Canonical tools are `read`, `write`,
`edit`, `bash`, `webfetch`, `websearch`, `message` and `other`. A small alias table
in `core.py` covers common names. Unknown tool names become `unknown` in reports,
so an input cannot inject text into a report through the tool name.

The OpenCode adapter consumes `tool_use` events with `sessionID`, `part.tool` and
`part.state.{status,input}`. It ignores `text`, `reasoning`, `step_start` and
`step_finish` records and flags `error`. Other event types fail explicitly; full
session-export JSON and other vendors' log formats are not accepted. Compatibility
is tested against these event shapes, not every OpenCode version. Tool updates
are counted as separate records; TraceFence does not deduplicate call IDs.

Policy example: `{"version":1,"allowed_tools":["read","other"],"correlation_events":20}`.
Omit `allowed_tools` for no allowlist rule; `[]` flags every tool. Unknown policy
fields/versions, duplicate JSON keys, non-finite numbers and malformed records
are errors. Limits: 16 MiB total, 64 KiB per line, 10,000 physical lines, 1,000
sessions, 20,000 findings, bounded JSON depth/nodes/strings. Empty/non-tool-only
traces are errors. A bad later record invalidates the whole audit; no report is saved.

| Exit | Meaning |
|---|---|
| 0 | No finding meets the selected threshold; this does not certify safety |
| 1 | Findings meet `--fail-on medium` (default), or `--fail-on high` |
| 2 | Input, policy, resource limit or I/O error; no successful audit established |

`--fail-on none` still emits findings and still returns 2 for input/I/O errors.
`complete: true` means the supplied stream was consumed under the supported schema;
it does not prove that the trace contains every real action or is authentic.

## Development

```sh
python3 -m pip install ruff mypy build   # dev tools, only needed for the lint/type/build steps
python3 -m unittest discover -s tests -v
ruff check tracefence tests scripts
mypy
python3 -m build
python3 scripts/check_installed.py --executable /absolute/path/to/venv/bin/tracefence
```

See [design and threat model](docs/DESIGN.md), [verification](docs/VERIFICATION.md)
and [privacy boundaries](docs/PRIVACY.md). No real traces or personal records are
included in this project.

## Licence

MIT. See [LICENSE](LICENSE).

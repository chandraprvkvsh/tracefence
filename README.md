# TraceFence

![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

**Audit AI-agent tool-event logs offline, without copying their contents into the report.**

TraceFence highlights a focused set of sensitive-file, credential, destructive-command and tool-policy patterns, then
produces JSON or Markdown reports containing fixed findings and line numbers. Raw arguments, tool output, session IDs
and input filenames are omitted.

## Table of contents

- [Why](#why)
- [Features](#features)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Folder map](#folder-map)
- [Limits](#limits)
- [Privacy](#privacy)
- [Tests](#tests)
- [Contributing](#contributing)
- [Security](#security)
- [Licence](#licence)

## Why

AI coding agents run shell commands and read files on your behalf, and their logs are rarely reviewed. TraceFence is a
small, dependency-free checker for those logs. Point it at an agent's tool-event trace and it tells you, with line
numbers, where the agent touched credential files, used a network-capable tool or command around a sensitive read, wrote a
secret into a command, ran a destructive command, or used a tool outside an allowlist you define. The report never
copies the raw commands or output, but it still reveals counts and findings, so review it before sharing.

## Features

- Offline and dependency-free: standard library only, no model or network.
- Seven rules (below), with correlation of sensitive reads and later network use.
- Two input formats: a normalised JSONL event format and OpenCode `tool_use` events.
- JSON or Markdown reports without raw arguments; exit codes for CI; optional tool allowlist.
- No API key or model endpoint to configure: options are command-line flags (`tracefence --help`) and an
  optional policy file.

## Quick start

Requires Python 3.11+ on Linux or macOS. There is nothing to install to try it. From this checkout:

```sh
python3 -m tracefence examples/benign.jsonl
python3 -m tracefence examples/risky.jsonl --format markdown
python3 -m tracefence examples/opencode.jsonl --adapter opencode
```

The benign example exits **0**. (An exit code of 1 means "findings found", not that the tool failed.) The risky and OpenCode examples exit **1** because
findings meet the default threshold. They contain synthetic events only; commands
inside them are never executed.

To get the `tracefence` command in any directory, install into a virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install .
tracefence --version
```

No `pip` in the environment? With it activated, `uv pip install .` does the same.

## Usage

### Example report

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

### Files, policy and standard input

Replace the `/canonical/path/to/...` placeholders with your own paths.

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

### From another program

TraceFence is a command-line tool. To use it from a script
or assistant: run `tracefence FILE`, read the JSON report from standard output, and check the exit code (0, 1 or 2,
see above).

### What it checks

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
A shell `command`/`cmd` may be a string or an argv list. `.example`/`.sample`/
`.template`/`.dist` env files are deliberately not flagged.

Correlation is scoped to the input's session ID and defaults to the next 20
**tool records in that session**. A failed/pending sensitive read does not seed
later correlation. Shell matching uses lexical tokens for simple commands,
pipelines and up to two nested `sh`/`bash`/`zsh`/`dash`/`ksh -c` layers; it never evaluates shell
syntax. Literal matches can be false positives.
An allowlist is an audit rule, not a live permission system.

### Input and exit codes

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

[Jarvis for Linux](https://github.com/chandraprvkvsh/jarvis-personal-assistant-linux) connects to it: install TraceFence so that `tracefence` is on your `PATH` (or set
`PA_TRACEFENCE_BIN`), restart Jarvis, then ask it to "scan" the absolute path of a trace file.

## Folder map

| Path | What is in it |
| --- | --- |
| `tracefence/cli.py` | command line, safe file handling, reports |
| `tracefence/core.py` | parsing and the seven rules |
| `examples/` | synthetic traces and a sample policy |
| `tests/` | unit tests |
| `scripts/` | check of the installed package |
| `docs/` | design, privacy, verification |
| `.github/workflows/` | checks on Linux and macOS, Python 3.11 and 3.14 |

## Limits

Version 0.1.0, early software. It is a pattern-based heuristic: it can
report false positives (see [What it checks](#what-it-checks)). It has been tested on synthetic traces only; see
[docs/VERIFICATION.md](docs/VERIFICATION.md).

It is after-the-fact triage, not an execution firewall, prompt-injection detector or proof that an agent behaved safely.

## Privacy

TraceFence reads the file you give it, makes no network request and sends no telemetry. Reports omit raw
arguments, outputs, session IDs and input paths, but still reveal counts and findings. Details:
[docs/PRIVACY.md](docs/PRIVACY.md).

## Tests

Run from a virtual environment:

```sh
python3 -m pip install ruff mypy build   # dev tools, only needed for the lint/type/build steps
python3 -m unittest discover -s tests -v
ruff check tracefence tests scripts
mypy
python3 -m build
python3 scripts/check_installed.py --executable /absolute/path/to/venv/bin/tracefence
```

Without `pip`, use `uv pip install ruff mypy build`.

See [design and threat model](docs/DESIGN.md), [verification](docs/VERIFICATION.md)
and [privacy boundaries](docs/PRIVACY.md). No real traces or personal records are
included in this project.

## Contributing

Bug reports, tests, documentation and fixes are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately, not in a public issue. See [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).

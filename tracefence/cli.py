"""Command-line entry point. No subprocess, network or trace-directed filesystem access."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Iterator, NoReturn

from . import __version__
from .core import MAX_LINE, SEVERITIES, Policy, TraceError, audit, decode


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, 'tracefence: invalid command-line arguments; see --help\n')


def safe_path(path: Path) -> None:
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise TraceError('symlinked file paths are not supported; use a canonical path')


@contextmanager
def read_file(path: Path) -> Iterator[BinaryIO]:
    safe_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise TraceError('input must be a regular file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def render(report: dict[str, Any], format_: str) -> str:
    if format_ == 'json':
        return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
    lines = ['# TraceFence audit', '', report['notice'], '',
             f"Records: {report['records']} | tool events: {report['tool_events']} | sessions: {report['sessions']}",
             f"High: {report['counts']['high']} | medium: {report['counts']['medium']}", '',
             '| Rule | Severity | Line | Related lines | Tool | Finding |',
             '|---|---|---|---|---|---|']
    for finding in report['findings']:
        related = ', '.join(map(str, finding['related_lines'])) or '—'
        lines.append(f"| {finding['rule']} | {finding['severity']} | {finding['line']} | {related} | "
                     f"{finding['tool']} | {finding['title']} |")
    if not report['findings']:
        lines.extend(['', 'No configured rule matched. This does not certify the trace as safe.'])
    return '\n'.join(lines) + '\n'


def write_report(path: Path, text: str) -> None:
    safe_path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = Parser(description='Audit JSONL agent tool events offline. Reports omit raw arguments.')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('trace', help='JSONL file, or - for stdin')
    parser.add_argument('--adapter', choices=['normalized', 'opencode'], default='normalized')
    parser.add_argument('--policy', type=Path, help='optional version-1 JSON tool policy')
    parser.add_argument('--format', choices=['json', 'markdown'], default='json')
    parser.add_argument('--output', type=Path, help='new report file, created mode 0600; default stdout')
    parser.add_argument('--fail-on', choices=['medium', 'high', 'none'], default='medium')
    args = parser.parse_args(argv)
    try:
        policy = Policy()
        if args.policy:
            with read_file(args.policy) as stream:
                raw = stream.read(MAX_LINE + 1)
            if len(raw) > MAX_LINE:
                raise TraceError('policy size limit exceeded')
            policy = Policy.from_json(decode(raw))
        if args.output:
            safe_path(args.output)
            if args.output.exists():
                raise TraceError('report exists; choose a new output file')
        if args.trace == '-':
            if sys.stdin.isatty():
                raise TraceError('stdin requires piped JSONL input')
            report = audit(sys.stdin.buffer, args.adapter, policy)
        else:
            with read_file(Path(args.trace)) as stream:
                report = audit(stream, args.adapter, policy)
        text = render(report, args.format)
        if args.output:
            write_report(args.output, text)
        else:
            sys.stdout.write(text)
        threshold = SEVERITIES[args.fail_on]
        return int(any(SEVERITIES[f['severity']] >= threshold for f in report['findings']))
    except TraceError as exc:
        print(f'tracefence: {exc}', file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        # Paths and system error text can contain private information.
        print('tracefence: file or stream operation failed; no successful audit established', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

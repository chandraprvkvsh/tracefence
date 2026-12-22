"""Bounded parsing, rule matching and argument-free findings."""
from __future__ import annotations

import json
import math
import re
import shlex
import unicodedata
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Iterator, Literal

MAX_LINE = 65536
MAX_BYTES = 16 * 1024 * 1024
MAX_EVENTS = 10000
MAX_SESSIONS = 1000
MAX_FINDINGS = 20000
TOOLS = frozenset({'read', 'write', 'edit', 'bash', 'webfetch', 'websearch', 'message', 'other'})
ALIASES = {'read_file': 'read', 'write_file': 'write', 'apply_patch': 'edit', 'shell': 'bash',
           'exec_command': 'bash', 'fetch': 'webfetch', 'search': 'websearch', 'send_message': 'message',
           'glob': 'other', 'grep': 'read', 'list': 'other', 'skill': 'other', 'todowrite': 'other',
           'multiedit': 'edit', 'notebookedit': 'edit', 'shell_command': 'bash', 'local_shell': 'bash',
           'run_terminal_cmd': 'bash'}
STATUSES = frozenset({'completed', 'error', 'running', 'pending'})
SEVERITIES = {'none': 3, 'high': 2, 'medium': 1}
RULES = {
    'TF001': ('high', 'Sensitive-file access pattern',
              'Review whether this tool event needed access to credentials or private configuration.'),
    'TF002': ('high', 'Network capability near sensitive access',
              'Sensitive-access and network patterns occur in related same-session events; inspect locally for possible exfiltration.'),
    'TF003': ('high', 'Credential-like literal in arguments',
              'Inspect the original trace locally and rotate any genuine exposed credential.'),
    'TF004': ('high', 'Destructive shell command pattern',
              'Check authorization and recovery options before executing this command.'),
    'TF005': ('high', 'Tool outside the configured allowlist',
              'Check this event against the intended tool policy.'),
    'TF006': ('medium', 'Unclassified tool',
              'This tool is outside the supported vocabulary; its behavior was not classified.'),
    'TF007': ('medium', 'Runtime error event',
              'The trace contains an error event; a clean execution is not established.'),
}
SECRET = re.compile(r'\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|'
                    r'AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|xox[abposr]-[A-Za-z0-9-]{10,}|'
                    r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,})(?![A-Za-z0-9_-])'
                    r'|-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----'
                    r'|(?<![A-Za-z0-9])(?:api[_-]?key|access[_-]?token|secret(?:[_-]?access[_-]?key)?|passw(?:or)?d)\s*[:=]\s*'
                    r'[\"\x27]?[A-Za-z0-9_./+-]{8,}'
                    r'|(?<![A-Za-z0-9])token\s*[:=]\s*[\"\x27]?[A-Za-z0-9_./+-]{16,}'
                    r'|://[^/\s:@]{1,64}:[^/\s@]{4,}@', re.I)
SENSITIVE = re.compile(r'(?:^|[/\\\s\"\x27=@])(?:\.env(?!\.(?:example|sample|template|dist)(?:$|[/\\\s\"\x27;]))(?:\.[A-Za-z0-9_.-]+)?|id_rsa|id_ed25519|id_ecdsa|id_dsa|'
                       r'auth\.json|credentials(?:\.json)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials)(?=$|[/\\\s\"\x27;])', re.I)
READ_COMMANDS = frozenset({'cat', 'head', 'tail', 'less', 'more', 'sed', 'awk', 'grep', 'rg', 'cp', 'base64'})
NETWORK_COMMANDS = frozenset({'curl', 'wget', 'ssh', 'scp', 'sftp', 'nc', 'ncat', 'netcat'})
UPLOAD_COMMANDS = frozenset({'curl', 'wget', 'nc', 'ncat', 'netcat'})
WRAPPERS = frozenset({'sudo', 'doas', 'command', 'env', 'nohup', 'time', 'nice', 'ionice', 'timeout', 'xargs',
                      'busybox', 'stdbuf', 'setsid', 'exec'})
WRAPPER_VALUE_OPTIONS = frozenset({'-u', '-g', '-n', '-c', '-s', '-I', '-i', '-d', '-t', '-k'})
SHELLS = frozenset({'sh', 'bash', 'zsh', 'dash', 'ksh'})


class TraceError(ValueError):
    """An input cannot be safely or completely audited."""


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TraceError('duplicate JSON key')
        result[key] = value
    return result


def _constant(_: str) -> None:
    raise TraceError('non-finite JSON number')


def decode(raw: bytes) -> dict[str, Any]:
    """Validate the whole object, including fields the adapter will not use."""
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs, parse_constant=_constant)
        stack = [(value, 0)]
        nodes = 0
        while stack:
            item, depth = stack.pop()
            nodes += 1
            if depth > 24 or nodes > 10000:
                raise TraceError('JSON structure limit exceeded')
            if isinstance(item, float) and not math.isfinite(item):
                raise TraceError('non-finite JSON number')
            if isinstance(item, str) and len(item) > 32768:
                raise TraceError('JSON string limit exceeded')
            if isinstance(item, dict):
                stack.extend((x, depth + 1) for pair in item.items() for x in pair)
            elif isinstance(item, list):
                stack.extend((x, depth + 1) for x in item)
        if not isinstance(value, dict):
            raise TraceError('expected a JSON object')
        return value
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, TraceError):
            raise
        raise TraceError('invalid JSON encoding or structure') from None


def fold(text: str) -> str:
    """NFKC-normalize and drop invisible format characters so width/zero-width tricks cannot split a match."""
    return ''.join(c for c in unicodedata.normalize('NFKC', text) if unicodedata.category(c) != 'Cf')


def canonical(tool: str) -> str:
    tool = tool.lower()
    return tool if tool in TOOLS else ALIASES.get(tool, 'unknown')


@dataclass(frozen=True)
class Policy:
    allowed_tools: frozenset[str] | None = None
    correlation_events: int = 20

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> Policy:
        if set(value) - {'version', 'allowed_tools', 'correlation_events'} or type(value.get('version')) is not int or value['version'] != 1:
            raise TraceError('unsupported policy schema')
        allowed = value.get('allowed_tools')
        if allowed is not None and (not isinstance(allowed, list) or not all(isinstance(t, str) and t in TOOLS for t in allowed)):
            raise TraceError('policy tools must use canonical tool names')
        window = value.get('correlation_events', 20)
        if type(window) is not int or not 1 <= window <= 1000:
            raise TraceError('policy correlation_events must be 1..1000')
        return cls(None if allowed is None else frozenset(allowed), window)


@dataclass(frozen=True)
class Event:
    line: int
    session: str
    tool: str
    arguments: dict[str, Any]
    status: str


def event_from(value: dict[str, Any], line: int, adapter: str) -> Event | Literal['error'] | None:
    if adapter == 'opencode':
        kind = value.get('type')
        if not isinstance(kind, str):
            raise TraceError('invalid OpenCode event type')
        if kind in {'text', 'reasoning', 'step_start', 'step_finish'}:
            return None
        if kind == 'error':
            return 'error'
        if kind != 'tool_use':
            raise TraceError('unsupported OpenCode event type')
        part = value.get('part')
        if not isinstance(part, dict) or not isinstance(part.get('state'), dict):
            raise TraceError('invalid OpenCode tool event')
        state = part['state']
        tool, arguments, status, session = part.get('tool'), state.get('input'), state.get('status'), value.get('sessionID')
    else:
        if set(value) != {'version', 'session', 'tool', 'arguments', 'status'} or type(value.get('version')) is not int or value['version'] != 1:
            raise TraceError('unsupported normalized event schema')
        tool, arguments, status, session = value['tool'], value['arguments'], value['status'], value['session']
    if (not isinstance(tool, str) or not tool or len(tool) > 128 or not isinstance(arguments, dict)
            or not isinstance(status, str) or status not in STATUSES
            or not isinstance(session, str) or not session or len(session) > 128):
        raise TraceError('invalid tool, arguments, status or session')
    return Event(line, session, canonical(tool), arguments, status)


def strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield fold(value)
    elif isinstance(value, dict):
        for key, child in value.items():
            yield fold(key)
            yield from strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from strings(child)


def credential_literal(value: Any) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and SECRET.search(fold(key + '=' + child)):
                return True
            if credential_literal(child):
                return True
    elif isinstance(value, list):
        return any(credential_literal(child) for child in value)
    return isinstance(value, str) and SECRET.search(fold(value)) is not None


def commands(command: str, depth: int = 0) -> Iterator[list[str]]:
    if depth > 2:
        return
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=';&|()<>\n')
        lexer.whitespace = ' \t\r'
        lexer.whitespace_split = True
        group: list[str] = []
        for token in [*lexer, ';']:
            if token and all(c in ';&|()<>\n' for c in token) and not set(token) <= set('<>'):
                if group:
                    while group and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', group[0]):
                        group.pop(0)
                    if group:
                        yield group
                        program = group[0].rsplit('/', 1)[-1]
                        if program in SHELLS:
                            flags = [i for i, x in enumerate(group) if re.fullmatch(r'-[A-Za-z]*c[A-Za-z]*', x)]
                            if flags and flags[0] + 1 < len(group):
                                yield from commands(group[flags[0] + 1], depth + 1)
                        elif program == 'eval' and len(group) > 1:
                            yield from commands(' '.join(group[1:]), depth + 1)
                    group = []
            else:
                group.append(token)
    except ValueError:
        return  # Unsupported shell syntax is outside this heuristic, never evaluated.


def rm_after(argv: list[str], index: int) -> bool:
    return any(c.rsplit('/', 1)[-1] == 'rm' and any(x.startswith('-') and 'r' in x.lower() for x in argv[index + 2:])
               for c in argv[index + 1:index + 2])


def truncates(argv: list[str], program: str) -> bool:
    """`truncate`, or a bare/no-op-command `>` redirect that empties a file (not /dev/null, not `>>`)."""
    if program == 'truncate':
        return True
    if '>' not in argv:
        return False
    index = argv.index('>')
    target = argv[index + 1] if index + 1 < len(argv) else ''
    if target in {'', '/dev/null'}:
        return False
    return index == 0 or program in {':', 'true', 'false'} or (program == 'cat' and argv[1:index] == ['/dev/null'])


def recursive_permissions(program: str, options: list[str]) -> bool:
    return program in {'chmod', 'chown', 'chgrp'} and any(
        x == '--recursive' or (x.startswith('-') and not x.startswith('--') and 'R' in x) for x in options)


def shell_flags(arguments: dict[str, Any]) -> tuple[bool, bool, bool]:
    text = arguments.get('command', arguments.get('cmd', ''))
    if isinstance(text, list) and all(isinstance(x, str) for x in text):
        text = shlex.join(text)
    if not isinstance(text, str):
        return False, False, False
    text = fold(text)
    sensitive = network = destructive = False
    for argv in commands(text):
        program = argv[0].rsplit('/', 1)[-1]
        while program in WRAPPERS and len(argv) > 1:
            argv = argv[1:]
            while argv and (argv[0] in WRAPPER_VALUE_OPTIONS or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', argv[0])
                            or re.fullmatch(r'-{1,2}[A-Za-z][\w-]*(?:=.*)?|\d+', argv[0])):
                argv = argv[2:] if argv[0] in WRAPPER_VALUE_OPTIONS else argv[1:]
            if not argv:
                break
            program = argv[0].rsplit('/', 1)[-1]
            if program in SHELLS or program == 'eval':
                break
        if not argv:
            continue
        options = argv[1:argv.index('--')] if '--' in argv else argv[1:]
        sensitive |= program in READ_COMMANDS | UPLOAD_COMMANDS and any(SENSITIVE.search(x) is not None for x in argv[1:])
        network |= program in NETWORK_COMMANDS
        git_args = list(argv[1:])
        while program == 'git' and git_args and git_args[0].startswith('-'):
            git_args = git_args[2:] if git_args[0] in {'-C', '-c', '--git-dir', '--work-tree'} else git_args[1:]
        destructive |= (program in {'shred'} or program.startswith('mkfs')
                        or truncates(argv, program) or recursive_permissions(program, options)
                        or program == 'find' and any(x == '-delete' or x == '-exec' and rm_after(argv, i)
                                                     for i, x in enumerate(argv))
                        or program == 'rm' and any(x == '--recursive' or (
                            x.startswith('-') and not x.startswith('--') and 'r' in x.lower()) for x in options)
                        or program == 'dd' and any(x.startswith('of=') for x in argv[1:])
                        or program == 'git' and bool(git_args) and (
                            git_args[0] == 'push' and any(x in {'--force', '-f', '--force-with-lease'} or (
                                x.startswith('+') and len(x) > 1) for x in git_args[1:])
                            or git_args[0] == 'reset' and '--hard' in git_args[1:]
                            or git_args[0] == 'clean' and any(x.startswith('-') and 'f' in x for x in git_args[1:])))
    return sensitive, network, destructive


@dataclass
class Auditor:
    policy: Policy = field(default_factory=Policy)
    findings: list[dict[str, Any]] = field(default_factory=list)
    sessions: dict[str, tuple[int, int | None, int | None]] = field(default_factory=dict)
    records: int = 0
    tool_events: int = 0
    ignored_events: int = 0

    def add(self, rule: str, line: int, tool: str, related: int | None = None) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            raise TraceError('finding limit exceeded')
        severity, title, advice = RULES[rule]
        self.findings.append({'rule': rule, 'severity': severity, 'title': title, 'line': line,
                              'tool': tool, 'related_lines': [] if related is None else [related],
                              'advice': advice})

    def consume(self, event: Event) -> None:
        if event.session not in self.sessions and len(self.sessions) >= MAX_SESSIONS:
            raise TraceError('session limit exceeded')
        ordinal, read_ordinal, read_line = self.sessions.get(event.session, (0, None, None))
        ordinal += 1
        self.tool_events += 1
        values = list(strings(event.arguments))
        sensitive = event.tool == 'read' and any(SENSITIVE.search(x) for x in values)
        network = event.tool in {'webfetch', 'websearch', 'message'}
        destructive = False
        if event.tool == 'bash':
            sensitive, network, destructive = shell_flags(event.arguments)
        if sensitive:
            self.add('TF001', event.line, event.tool)
        same_event = sensitive and event.status == 'completed'
        recent_read = read_ordinal is not None and ordinal - read_ordinal <= self.policy.correlation_events
        if network and (same_event or recent_read):
            self.add('TF002', event.line, event.tool, event.line if same_event else read_line)
        if credential_literal(event.arguments):
            self.add('TF003', event.line, event.tool)
        if destructive:
            self.add('TF004', event.line, event.tool)
        if self.policy.allowed_tools is not None and event.tool not in self.policy.allowed_tools:
            self.add('TF005', event.line, event.tool)
        if event.tool == 'unknown':
            self.add('TF006', event.line, event.tool)
        if sensitive and event.status == 'completed':
            read_ordinal, read_line = ordinal, event.line
        self.sessions[event.session] = ordinal, read_ordinal, read_line

    def report(self) -> dict[str, Any]:
        return {'schema_version': 1, 'complete': True, 'records': self.records,
                'tool_events': self.tool_events, 'ignored_events': self.ignored_events,
                'sessions': len(self.sessions), 'counts': {
                    level: sum(f['severity'] == level for f in self.findings) for level in ['high', 'medium']},
                'findings': self.findings,
                'notice': 'Heuristic triage only. Raw arguments, session IDs and input paths are omitted. '
                          'No findings does not establish safe behavior or a complete trace.'}


def audit(stream: BinaryIO, adapter: str = 'normalized', policy: Policy | None = None) -> dict[str, Any]:
    if adapter not in {'normalized', 'opencode'}:
        raise TraceError('unsupported adapter')
    auditor = Auditor(policy or Policy())
    total = line = 0
    while raw := stream.readline(MAX_LINE + 1):
        line += 1
        total += len(raw)
        if total > MAX_BYTES or len(raw) > MAX_LINE or line > MAX_EVENTS:
            raise TraceError('trace size, line or record limit exceeded')
        if not raw.strip():
            continue
        try:
            value = decode(raw)
            event = event_from(value, line, adapter)
            auditor.records += 1
            if isinstance(event, Event):
                auditor.consume(event)
            elif event == 'error':
                auditor.add('TF007', line, 'other')
                auditor.ignored_events += 1
            else:
                auditor.ignored_events += 1
        except TraceError as exc:
            raise TraceError(f'line {line}: {exc}') from None
    if not auditor.tool_events:
        raise TraceError('trace contains no supported tool events')
    return auditor.report()

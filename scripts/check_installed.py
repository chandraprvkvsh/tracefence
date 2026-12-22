#!/usr/bin/env python3
"""Exercise the installed console script outside the checkout using synthetic data."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', type=Path, required=True)
    args = parser.parse_args()
    executable = args.executable.resolve(strict=True)
    env = dict(os.environ)
    env.pop('PYTHONPATH', None)
    with tempfile.TemporaryDirectory(prefix='tracefence-e2e-') as tmp:
        work = Path(tmp).resolve()
        for name in ['benign.jsonl', 'risky.jsonl', 'opencode.jsonl', 'read-only-policy.json']:
            (work / name).write_bytes((ROOT / 'examples' / name).read_bytes())

        def run(*options):
            return subprocess.run([str(executable), *map(str, options)], cwd=work, env=env,
                                  capture_output=True, text=True, check=False, timeout=10)

        safe = run('benign.jsonl')
        assert safe.returncode == 0, safe.stderr
        assert json.loads(safe.stdout)['findings'] == []
        risky = run('risky.jsonl')
        assert risky.returncode == 1, risky.stderr
        findings = json.loads(risky.stdout)['findings']
        assert [f['rule'] for f in findings] == ['TF001', 'TF002', 'TF004']
        assert 'example.invalid' not in risky.stdout and '/sandbox' not in risky.stdout
        native = run('opencode.jsonl', '--adapter', 'opencode', '--format', 'markdown')
        assert native.returncode == 1 and '| TF002 | high | 3 | 2 | webfetch |' in native.stdout
        denied = run('benign.jsonl', '--policy', 'read-only-policy.json')
        assert denied.returncode == 1 and 'TF005' in denied.stdout
        report = work / 'report.json'
        assert run('risky.jsonl', '--output', report).returncode == 1
        assert report.stat().st_mode & 0o777 == 0o600
        original = report.read_bytes()
        assert run('benign.jsonl', '--output', report).returncode == 2
        assert report.read_bytes() == original
        (work / 'malformed.jsonl').write_text((work / 'benign.jsonl').read_text() + '{"type":[]}')
        assert run('malformed.jsonl', '--output', work / 'not-created.json').returncode == 2
        assert not (work / 'not-created.json').exists()
    print(json.dumps({'installed_cli': 'passed', 'outside_checkout': True,
                      'checks': ['benign', 'risky', 'native_adapter', 'markdown', 'tool_policy',
                                 'private_file', 'no_overwrite', 'malformed_no_report', 'argument_omission']}))


if __name__ == '__main__':
    main()

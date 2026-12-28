# Security policy

TraceFence reads untrusted agent logs. It is heuristic triage, not a firewall or sandbox.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting ("Report a vulnerability" on the repository's Security tab), or
contact the maintainer directly. Do not open a public issue, and do not include real secrets or personal data.

This is a small project maintained on a best-effort basis: no promised response time and no bug bounty.

## In scope

- Raw arguments, secrets or paths leaking into a report or error message.
- Input that crashes the parser or bypasses the documented size limits.
- Unsafe output-file handling (symlinks, overwrite, permissions).

A rule missing a pattern is a normal issue, not a vulnerability.

# Security Policy

## Reporting a vulnerability

Please do not open a public GitHub issue for a security problem.

Instead, report it privately using one of these channels:

- Email: `hello@beehaus.dev`
- GitHub private vulnerability reporting: https://github.com/iterbase-eu/beehaus/security/advisories/new

Include enough detail to reproduce the issue (for example, the command or MCP request, synthetic input text, and observed vs expected behaviour).

## Scope and known limits

Beehaus is a local-only tool with no network code. Security reports are especially welcome for:

- Read-guard bypasses (reading ungranted, forgotten, denylisted, symlinked, modified, or out-of-root files)
- Prompt-injection wrapper bypasses (`<untrusted-content>` tag breakouts)
- Secret-removal gaps or catastrophic backtracking on untrusted input
- Unsafe path handling, file permission regressions, or unsafe agent config edits

Before reporting a secret-removal gap, please check [docs/SAFETY.md](docs/SAFETY.md#known-limits) for documented limits.

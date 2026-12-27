# Changelog

All notable changes to [Beehaus](https://github.com/iterbase-eu/beehaus) are documented in this file.

## Unreleased

- `beehaus --version`.

## 1.0.0

First public release of Beehaus.

- Local SQLite FTS5 full-text search over AI agent chats (Claude Code, Codex, Antigravity, Gemini CLI) and chosen project folders, using only the Python 3.10+ standard library on Linux and macOS.
- Command-line interface (`setup`, `add`, `remove`, `serve`, `refresh`, `search`, `read`, `status`, `forget`, `unforget`, `recall`, `uninstall`) and stdio MCP server exposing `search`, `read`, `timeline`, and `status`.
- Best-effort secret and key removal before indexing, before chat title truncation, and on every `read` answer, with per-line work limits and preserved line numbers.
- Session-scoped `read` guards, `O_NOFOLLOW` single-descriptor indexing, `<untrusted-content>` wrapping with per-answer random ids, immediate secure purge on `forget` and `remove`, and zero network code.
- Optional background refresh on stale searches (no daemon) and optional Claude Code `UserPromptSubmit` recall hook.

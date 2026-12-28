# Changelog

All notable changes to [Beehaus](https://github.com/iterbase-eu/beehaus) are documented in this file.

## 1.1.0

- One line installs Beehaus on macOS and Linux, without uv or pipx: `curl -fsSL https://beehaus.dev/install.sh | sh`. Run it again to update.
- `beehaus uninstall` also removes the program if that script installed it.
- With few chats in the index, a question also finds something if only one of its words is there.
- Works with Python 3.9, the version that comes with Apple's developer tools.
- `beehaus --version`.
- A question in a whole sentence now also finds something when there are only a few chats in the index.
- `beehaus setup` asks only about agents that have chats here, in plain words, and ends with what to do next. It never connects an agent without a typed yes.
- The README explains [the machine](README.md#the-machine): the database, the search steps, the ranking, and why there are no vectors.
- Connecting Claude Code or Codex in `beehaus setup` also adds a short Beehaus note to `CLAUDE.md` or `AGENTS.md` (shown first, skipped with `--no-note`, and removed cleanly by `beehaus uninstall`), and the MCP `search` tool description says when to use it.
- The search finds `container` when you ask for `containers`, and the other way round, even if the word you typed is nowhere in the index.
- README and docs corrected in a dozen places after checking every statement against the code.

## 1.0.0

First public release of Beehaus.

- Local SQLite FTS5 full-text search over AI agent chats (Claude Code, Codex, Antigravity, Gemini CLI) and chosen project folders, using only the Python 3.10+ standard library on Linux and macOS.
- Command-line interface (`setup`, `add`, `remove`, `serve`, `refresh`, `search`, `read`, `status`, `forget`, `unforget`, `recall`, `uninstall`) and stdio MCP server exposing `search`, `read`, `timeline`, and `status`.
- Best-effort secret and key removal before indexing, before chat title truncation, and on every `read` answer, with per-line work limits and preserved line numbers.
- Session-scoped `read` guards, `O_NOFOLLOW` single-descriptor indexing, `<untrusted-content>` wrapping with per-answer random ids, immediate secure purge on `forget` and `remove`, and zero network code.
- Optional background refresh on stale searches (no daemon) and optional Claude Code `UserPromptSubmit` recall hook.

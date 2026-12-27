<img src="docs/banner.png" alt="Beehaus. You already solved this.">

# Beehaus

It's in a chat from October. Your coding agent can't see that chat, so it asks you again, or breaks the same thing again. Beehaus lets it look.

It is a search index over your old chats with Claude Code, Codex, Antigravity and Gemini CLI, plus the notes in any folder you pick. Your agent uses it through MCP. You can use it in the terminal.

## Install

You need Linux or macOS and Python 3.10 or newer.

```sh
uv tool install git+https://github.com/iterbase-eu/beehaus
beehaus setup
```

`pipx install` with the same address works too.

`setup` shows you what it found and asks before it adds anything. It can connect Claude Code and Codex for you. For other agents it prints the lines to paste. After that, ask your agent about something from last month.

## Does it send my chats anywhere?

No. There is no network code in it, and a test fails if somebody adds any. When your agent reads a hit, that text goes to your AI provider, same as everything else you show it.

## So what does the AI do?

There isn't any. It calls no model and writes no summaries. Your words go in and the same words come out.

## What about the API key I pasted in March?

Anything that looks like a key or a password is cut out before the text is stored. That catches the usual forms, not every one, so don't treat the index as a safe. [docs/SAFETY.md](docs/SAFETY.md) says what is covered and [what is not](docs/SAFETY.md#known-limits). Every statement in there has a test.

Old chats can also contain web pages that try to give your agent orders. Beehaus marks everything it returns as quoted text, so that your agent can tell the difference.

## What can my agent do with it?

| Tool | What it does |
| --- | --- |
| `search` | Finds chats and notes by words. If nothing matches, it loosens the search step by step and says so. |
| `read` | Opens a hit at the right place. It only opens files that a search or timeline returned. |
| `timeline` | Shows what you worked on around a date or a file. |
| `status` | Shows what is in the index, and what was skipped and why. |

In the terminal it's `beehaus search "login problem"`. All commands are in [docs/REFERENCE.md](docs/REFERENCE.md).

## What does it read?

| Source | Where |
| --- | --- |
| Claude Code | `~/.claude/projects` |
| Codex | `~/.codex/sessions` and `~/.codex/archived_sessions` |
| Antigravity | `~/.gemini/antigravity/brain` |
| Gemini CLI | `~/.gemini/tmp/*/chats` |
| Folders you pick | `.md` `.txt` `.rst` `.yaml` `.yml` `.json` `.toml` `.sh` |

It only reads them. It never changes your files. Source code isn't indexed, your agent can already read that.

## Make it forget

```sh
beehaus forget ~/projects/shop/private-notes.md   # hide a file or a folder
beehaus remove ~/projects/shop                    # stop indexing a folder
beehaus uninstall                                 # take everything out again
```

## What's missing

- Windows.
- Meaning. It finds words, so "car" won't find "vehicle".
- Sync between computers. If you'd pay for that, [say so](https://beehaus.dev/#sync).

## Help out

A new key format costs one row in a table. [CONTRIBUTING.md](CONTRIBUTING.md) shows where. If you found a security problem, please use [SECURITY.md](SECURITY.md) and not an issue.

Apache 2.0. Made by [Iterbase](https://iterbase.eu) in the European Union. 🇪🇺

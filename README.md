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

## How it works

1. **It reads your old chats.** Claude Code, Codex, Antigravity and Gemini CLI save every chat as a file on your disk. Beehaus takes out what you and the agent said and leaves out the tool output. That's most of it: 674 MB of our own chats became an index of 32 MB. Your files stay as they are.
2. **It cuts out the keys.** Before anything is stored. `the staging password is hunter2` becomes `the staging password is [removed: SECRET]`.
3. **It writes down where every word is.** Like the last pages of a cookbook: a word, and the pages it's on. That list is one SQLite file on your disk.
4. **Your agent asks.** It sends a few words through MCP. Beehaus looks up where they meet and sends back the best passages, with the date and the place. On our 793 chats that takes about 10 milliseconds.
5. **Your agent reads on.** Every hit knows its line, so the agent opens the chat right there and not from the top.

Nothing runs in the background. Beehaus starts with your agent and stops with it. When a search comes more than a minute after the last look, it also picks up what's new, and it only reads files that changed.

## Why it's built like this

**Does it send my chats anywhere?** No. There is no network code in it, and a test fails if somebody adds any. When your agent reads a hit, that text goes to your AI provider, same as everything else you show it.

**So what does the AI do?** There isn't any. It calls no model and writes no summaries. Your words go in and the same words come out. A summary is written before anybody knows the question, so the part you need later is the part it leaves out.

**Why words and not embeddings?** Embeddings need a model, and that's a big download or a paid service that reads all your chats. Also, what you look for is mostly exact: an error message, a file name, a flag. A word search finds exactly that, and you can see why. The price is that "car" won't find "vehicle". Your agent can try again with another word.

**Why one SQLite file?** There's no server to set up and nothing to keep running. SQLite comes with Python, and full-text search comes with SQLite. You can copy the file, look into it, or delete it.

**Why no packages?** This program reads all your chats. Every package it pulled in could do that too. So it's Python's standard library and nothing else.

**What about the API key I pasted in March?** Anything that looks like a key or a password is cut out before the text is stored. Your chat file still has it, so when your agent opens a hit, the text goes through the same filter again. That catches the usual forms, not every one, so don't treat the index as a safe. [docs/SAFETY.md](docs/SAFETY.md) says what is covered and [what is not](docs/SAFETY.md#known-limits). Every statement in there has a test.

**Can a web page in an old chat trick my agent?** It could try. So `read` only opens files that a search in the same session returned, and only in the folders you picked. Everything comes back as a quote with a random number on it, and text inside a chat can't close that quote. No tool can promise that an agent never falls for something, but yours can tell a quote from your orders.

**Why MCP?** Because it's the one plug nearly every coding agent has. One index, and Codex can find what Claude Code did.

The long version, with the search steps, the ranking and the table layout, is in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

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

# The code, piece by piece

The README explains [how it works](../README.md#how-it-works) and [the machine](../README.md#the-machine). This page is the map for people who want to change it. Everything is in `src/beehaus`.

## On the way in

1. `sources.py` finds the chats and walks the folders. It never follows links inside a folder.
2. `policy.py` decides what may be indexed: folders, file types, names that look like secrets, and everything you told Beehaus to forget.
3. `extract.py` takes the words out of a file. Every agent has its own format, mostly one JSON object per line. What you wrote and what the agent answered stays. Tool calls, tool output, file dumps and system messages go. A file that takes too long is skipped, and `status` says so. Codex can compress old chats with Zstandard, and Python can read that only since version 3.14. So `zstd.py` does it for older ones.
4. `redact/` cuts out the keys: `formats.py` knows how the keys of about 40 services look, `words.py` and `names.py` know how people write a password next to its name. The number of lines stays the same, so that a hit still opens at the right line. If a line is so odd that checking it would take too long, the unchecked rest of it is dropped.
5. `writer.py` cuts the text into passages and writes the index. A passage is cut at a heading or an empty line if there is one, and inside a block of code only if the block is longer than 900 characters. One writer at a time (`writer.lock`), one transaction, and the list of forgotten files is read again just before the end.

## On the way out

1. `mcp_server.py` talks to the agent, one JSON message per line. `cli.py` is the same for people.
2. `search.py` has the staircase (`_relaxed_rungs`, and `_heavy_enough` for its last step), the ranking (`_rerank`), the timeline and the status.
3. `guards.py` does the checks before a file is opened, and puts the quote marks around everything that comes from a chat.

## The rest

- `config.py`: settings, folders and their rights.
- `exports.py`: reads the export files of ChatGPT and claude.ai and writes one text file for each chat. A real export of claude.ai also has the thinking in `text`, so that field counts only if a message has no `content`.
- `register.py`: connects Claude Code and Codex, writes and removes the note in their standing orders and the recall hook, and undoes it.
- `retention.py`: reads and updates how long Claude Code and Gemini CLI keep chats, preserving every other byte of their `settings.json`, and leaves the setting in place on uninstall.
- `installed.py`: takes the program away again if `install.sh` put it there.
- `notices.py`: the sentences in `status` about chats that are here but not searched, or that cannot be read. An agent that changes its files should not go unnoticed.
- `recall.py`: the optional hints for Claude Code, at most three, in at most two seconds.
- `bin/beehaus`: starts Python so that nothing from the current folder can slip into it. `tools/launcher.sh` does the same after an installation with `install.sh`, and `scripts/beehaus.sh` in a plugin.
- `.claude-plugin/`, `.agents/`, `plugin.json`, `mcp.json`, `gemini-extension.json`, `commands/` and `skills/`: this repository as a plugin for Claude Code and Codex and as an extension for Gemini CLI. `tests/real/plugin_run.py` tries them in the real programs, with a model that is not there.

## If you change something

[CONTRIBUTING.md](../CONTRIBUTING.md) has the recipes and the tests. If a sentence in [SAFETY.md](SAFETY.md) is no longer true, change the sentence and its test together.

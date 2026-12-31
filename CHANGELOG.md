# Changelog

All notable changes to [Beehaus](https://github.com/iterbase-eu/beehaus) are documented in this file.

## 1.5.1

- Your agent gets every date as a date: `modified_time` for a hit, and now `center_time` for the middle of the timeline. The same dates as a long number of seconds (`mtime`, `center_mtime`) are gone from its answers. `--json` in the terminal still has them.
- `beehaus import` says "from May 2024" if all chats are from one month.

## 1.5.0

- **Chats from ChatGPT and claude.ai.** Both give you all your chats as a ZIP file if you ask for it in their settings. `beehaus import FILE` says what it found, asks, cuts out keys and passwords and saves one text file for each chat in its own folder. Your agent then finds them like all others. Do it again with a newer file whenever you like.
- **Every passage of a chat has the day when it was said.** Until now all passages of a chat had the date of its file, so in a chat that goes on for weeks an old decision looked like one of today. Now the search shows the day when it was said, prefers what is newer by that day, and `--since 7d` finds only what was said in the last seven days. After the update your chats are read once more by themselves.
- **You see which folders are left out.** Beehaus doesn't read folders with names like `build`, `data` or `backup`. If one of them has notes, `add`, `setup` and `status` name it now, and `beehaus add FOLDER` reads it.
- If an older version of Beehaus writes to the same index, for example a plugin without the update, a long chat could be cut off again. The next refresh repairs that now.
- A chat that needs more memory than the computer has waits before it is read again, and `status` names it. Two rare forms of damaged chat files keep their text.

## 1.4.0

- **Long chats are searched to their end.** Until now Beehaus read only the first 32 MB of a chat file and left out files of more than 512 MB. An agent writes every tool output into that file, so after some weeks in one chat most of its words could not be found. After the update these chats are read again by themselves.
- Your agent opens a hit in such a chat at once, at the right place, also in a file of two gigabytes.
- A chat may grow while Beehaus reads it. If reading takes more than a second, the next look at it waits 20 times as long. `beehaus refresh` doesn't wait.
- A damaged line in the middle of a chat, as after a power cut, no longer costs the whole chat.

## 1.3.1

- On the last step of the search, a passage that has more of the question now stands higher than one that repeats a single word of it. The same rule chooses the passage that you see of each chat.

## 1.3.0

- **The search goes on until the list is full.** Until now it stopped at the first step that found anything, and your agent often got a single chat, sometimes the wrong one. On a public test with 470 questions, a right chat is now among the first five for 97% of the whole sentences (1.2.0: 75%) and for 99% of the short searches (1.2.0: 93%).
- **Every hit says what it doesn't have.** `missing` lists the search words that are neither in the passage nor in the title, the five rarest at most. In the terminal it stands behind the title: `(without: fix)`.
- The last six steps of the search became one: any of the words will do, but one everyday word of a longer question is not enough. `--ranking recent` takes the best hits of that step and then sorts them by time.
- **Add Beehaus from your agent.** Claude Code, Codex and Gemini CLI can install it as a plugin. Then say "Set up Beehaus". The README has the lines.
- `beehaus setup --show` prints which chats are here and what to ask, and changes nothing. `--chats claude,codex` picks agents without a question, and `--keep-months no` leaves the agents' settings alone.
- Answers to your agent are written without spaces and without `\u00e9` for é. A full list of ten hits is longer than the old short one, and this saves about a fifth of it.
- `python3 tests/longmemeval.py` repeats the test of the search on your computer.

## 1.2.0

- **Old chats stay.** Claude Code in the terminal and Gemini CLI delete a chat after 30 days, and then nobody finds it any more. `beehaus setup` now asks whether they should keep your chats longer, and for how many months. It changes one number in the agent's own settings and nothing else.
- If you have Beehaus already, run `beehaus setup` once more to be asked. `beehaus setup --keep-months 12` does it without a question.
- `beehaus status` says when an agent deletes chats, until you have been asked. The install script says it too, after an update.
- `beehaus uninstall` leaves the number as it is and says where to change it. With a smaller one the agent would delete your old chats at its next start.

## 1.1.1

Beehaus missed chats that were there, and did not say so. This version finds them. If you have Beehaus already, install the update and restart your agent. The first search after that starts to read the missing chats, and a moment later they are found. You don't need to run `setup` again.

- **Codex:** chats that Codex has compressed (`.jsonl.zst`). On some computers it does that with every chat that nobody used for a week, and Beehaus only looked for `.jsonl`. Now it unpacks them itself, with every Python from 3.9 on and without another program.
- **Gemini CLI:** all chats since April 2026. They are saved in another form since then (`.jsonl`). The chats of its subagents are found too.
- **Claude Code and Gemini CLI:** chats of projects with certain names. Everything from a project called `external-secrets`, and with Gemini CLI also from `build`, `data` or `history`, was left out.
- **Your notes:** files such as `android_build.md` or `grid_layout.md`. The rule for ssh keys (`id_rsa`) found its `id_` in the middle of ordinary words.
- **Moved folders:** chats in the folder that `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `GEMINI_CLI_HOME` names. Run `beehaus setup` once more for these.
- Codex could not use Beehaus if `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is set. If that is you, run `beehaus setup --register codex` once more.
- `beehaus status` and the end of `beehaus setup` say so if an agent has chats that Beehaus cannot read, and `status` also names agents whose chats it does not search.
- A forgotten chat stays forgotten when its agent gives the file another ending or moves it into its archive. Forgetting a chat now covers the chats of its subagents too.
- Files without a chat in them are not read again at every refresh.
- The README says that Claude Code and Gemini CLI delete chats after 30 days, and how to keep them longer.

## 1.1.0

- One line installs Beehaus on macOS and Linux, without uv or pipx: `curl -fsSL https://beehaus.dev/install.sh | sh`. Run it again to update.
- `beehaus uninstall` also removes the program if that script installed it.
- `beehaus setup` ends with a search that finds something in your own chats.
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

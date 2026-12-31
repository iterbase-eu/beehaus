<img src="docs/banner.png" alt="Beehaus. You already solved this.">

# Beehaus

It's in a chat from October. Your coding agent can't see that chat, so it asks you again, or breaks the same thing again. Beehaus lets it look.

It is a search index over your old chats with Claude Code, Codex, Antigravity and Gemini CLI, plus the notes in any folder you pick. Your agent uses it as a local MCP server. You can use it in the terminal.

[Install](#install) · [How it works](#how-it-works) · [The machine](#the-machine) · [Why it's built like this](#why-its-built-like-this) · [Tools](#what-can-my-agent-do-with-it) · [Forget](#make-it-forget)

## Install

```sh
curl -fsSL https://beehaus.dev/install.sh | sh
```

It needs Python 3.9 or newer, which most Linux systems and Macs with developer tools have. The script writes to `~/.local` and nowhere else, and never asks for your password. You can read it first: [install.sh](install.sh). Then it starts `beehaus setup`. Run the same line again to update.

- With uv: `uv tool install beehaus`, then `beehaus setup`.
- With pipx: `pipx install beehaus`, then `beehaus setup`.

`setup` shows you what it found and asks before it adds anything. It can connect Claude Code and Codex for you. For other agents, the lines to paste are in [docs/REFERENCE.md](docs/REFERENCE.md#connect-another-mcp-agent). After that, ask your agent about something from last month.

### Or from your agent

Claude Code, Codex and Gemini CLI can also add Beehaus as a plugin. One way is enough, so skip this if you used the line above.

- **Claude Code:** type `/plugin marketplace add iterbase-eu/beehaus`, then `/plugin install beehaus@beehaus`.
- **Codex**, in the terminal: `codex plugin marketplace add iterbase-eu/beehaus`, then `codex plugin add beehaus@beehaus`.
- **Gemini CLI**, in the terminal: `gemini extensions install https://github.com/iterbase-eu/beehaus`.

Then start a new chat and say: *Set up Beehaus.* Your agent shows you which chats are here, asks what it may read, and does the rest. Until then Beehaus reads nothing.

## How it works

<p align="center"><img src="docs/house.webp" alt="A house in the night, cut open. A bee flies through its rooms: old chats in the attic, scissors that cut a password out, a honeycomb where every word has a cell, a window where your agent asks and gets a slip of paper, and a bed."></p>

1. **It reads your old chats.** Claude Code, Codex, Antigravity and Gemini CLI save every chat as a file on your disk. Beehaus takes out what you and the agent said, to the end of the longest chat, and leaves out the tool output. That's most of it: 674 MB of our own chats became an index of 32 MB. Your chats stay as they are.
2. **It cuts out the keys.** Before anything is stored. `the staging password is hunter2` becomes `the staging password is [removed: SECRET]`.
3. **It writes down where every word is.** Like the last pages of a cookbook: a word, and the pages it's on.
4. **Your agent asks.** It sends a question through MCP. Beehaus looks up where the words meet and sends back the best passages, with the date and the place. On our 794 chats that takes about 17 milliseconds.
5. **Your agent reads on.** Every hit knows its line, so the agent opens the chat right there and not from the top.

Nothing keeps running in the background. Beehaus starts with your agent and stops with it.

### How does my agent know?

MCP gives your agent the search and tells it what it's for. That alone isn't enough, because agents tend to forget their tools in a long chat. So when you connect Claude Code or Codex, `setup` also puts a short note where the agent keeps its standing orders: `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`. The note says: look in the old chats before you say you don't know, before you ask, and before you solve something twice.

`setup` shows you the note first, and `beehaus uninstall` takes it out again. If you don't want it: `beehaus setup --no-note`.

Claude Code can get hints as well: with every longer question, up to three old chats that may fit. `setup` asks you about that. For any other agent, the note to paste is in [docs/REFERENCE.md](docs/REFERENCE.md#connect-another-mcp-agent).

### Keeping old chats

Claude Code in the terminal and Gemini CLI delete a chat after 30 days. Then nobody finds it any more, Beehaus neither. So `setup` asks whether your agents should keep them longer, and for how many months. Your answer is one number in the agent's own settings: `cleanupPeriodDays` in `~/.claude/settings.json`, `general.sessionRetention.maxAge` in `~/.gemini/settings.json`. Beehaus makes no copies.

The number stays when you uninstall Beehaus. With a smaller one, the agent would delete your old chats at its next start.

### Chats from the browser

Many decisions are made in the browser and not in an agent. ChatGPT and claude.ai give you all your chats as a ZIP file if you ask for it in their settings. claude.ai makes several files, and the one with the chats is called `conversations-000.zip`. Give it to Beehaus:

```sh
beehaus import ~/Downloads/conversations-000.zip
```

It says what it found, for example "ChatGPT, 1,204 chats from March 2023 to December 2026", and asks before it writes anything. Then it cuts out keys and passwords and saves what you and the assistant said and when, one text file for each chat, in its own folder. Pictures, uploaded files, the thinking and the output of tools stay out.

Do that again with a newer file whenever you like. New chats come in, longer ones replace the shorter ones, and an older file never takes anything away. `beehaus forget` asks and deletes such a chat too, and `uninstall` removes them all.

## The machine

That was the story. This is how it's built. The rows below come from the program, run on three invented chats. We left some columns out and made the dates readable.

### The database

Everything is in one SQLite file, `~/.local/share/beehaus/index.db`. Only you can read it (mode `0600`). Four tables matter:

<img src="docs/database.webp" alt="The file index.db drawn as a cabinet with four open drawers: documents, chunks, chunks_fts and docs_fts. The same rows follow below as tables.">

**`documents`**: one row per file.

| id | path | title | time |
| --- | --- | --- | --- |
| 1 | `-blog/font.jsonl` | The login page loads the wrong font. | 3 March |
| 2 | `-shop/login.jsonl` | People are logged out after paying. The staging password is [removed: SECRET] by the way. | 14 October |
| 3 | `-shop/cart.jsonl` | The cart on the shop is empty after a deploy. | 22 June |

**`chunks`**: the passages. A chat can be a book, and a hit should be a page. So every text is cut into passages of at most 3,500 characters. They overlap by up to 400, so that no sentence gets lost at a cut. The cut is made at an empty line if there is one, in Markdown notes also at a heading.

<img src="docs/passages.webp" alt="A long strip of paper, cut into three passages. Up to 400 characters at the end of one are also the start of the next.">

| id | document | lines | text |
| --- | --- | --- | --- |
| 2 | 2 | 1 to 2 | People are logged out after paying. The staging password is [removed: SECRET] by the way. The browser throws the login cookie away when you come back from the payment page. SameSite is on Strict. I'll set it to Lax for the shop. |

**`chunks_fts`**: for every word, where it is. This is the index itself, made by FTS5, SQLite's own full-text search. Upper case and accents don't matter.

| word | where |
| --- | --- |
| login | passage 1, word 2 · passage 2, word 20 |
| cookie | passage 2, word 21 |
| shop | passage 2, word 43 · passage 3, word 5 |
| hunter2 | not in here |

**`docs_fts`**: the same for every word in the paths, titles and headings.

You can open the file with `sqlite3` and look around.

### The search

A search first wants all words in one passage. People search like that. Agents don't, they ask in whole sentences:

> how did we fix the login cookie on the shop

No passage has all of those words. So the question goes down a staircase and drops something on every step. What it finds on the way goes on a list, and it stops when the list is full. That's ten hits, unless your agent wants more or fewer:

<img src="docs/stairs.webp" alt="The question goes down a staircase and loses its small words, then the word fix, until login, cookie and shop are left. They find one passage, and it goes first on the list. On the last step any of the words will do, and three more passages follow, each without one word. A pile on every step shows where 3,065 real questions had their first hit. The same follows below as a table.">

| Step | What is dropped | Here |
| --- | --- | --- |
| 0 | Nothing. All words, in one passage, or split between title and passage | 0 passages |
| 1 | Small words, and words that more than half of all passages have (from 20 passages on) | how, did, we, the, on |
| 2 | Words that are nowhere | fix |
| | | **login, cookie, shop: 1 passage, 14 October** |
| 3 | If you wrote `OR`: one word of each group is enough | |
| 4 | Endings: `containers` finds `container` | |
| 5 | All but the ten rarest words. Names such as `tool_helper` or `E0308` are kept longest, because they say most | |
| 6 | All but one: any of the words will do | 0 more passages |

Steps that make no sense for a question are skipped. A hit from an earlier step always stands before one from a later step, so what fits best comes first. And every hit says which of the words it doesn't have.

On step 6 one everyday word is not enough. A word weighs more the fewer passages have it, and a passage needs a quarter of what the whole question weighs. In a long question, as much as one average word will do. Anything lighter would be a guess and not an answer. That's why the other two chats of our example stay off the list: one only has the word login, the other only shop. In a real index the list fills up, as in the drawing. If nothing fits on any step, Beehaus says so and makes nothing up.

Does that matter? In one week our own agents asked the private search that Beehaus was made from 3,065 questions. For 179 of them all words fit.

### Does it find the right chat?

[LongMemEval](https://github.com/xiaowu0162/LongMemEval) is a public test for the memory of chat programs. 470 of its questions have an answer in one or more of about 48 old chats. We asked every question twice: as the whole sentence, and with the two or three words that an agent would search for. A right chat was

| | first | among the first five |
| --- | --- | --- |
| Whole sentences | 87% | 97% |
| An agent's words | 92% | 99% |
| Whole sentences, about 2,200 chats in one index | 46% | 73% |
| An agent's words, about 2,200 chats in one index | 47% | 80% |

That's how far words get you, without an AI model. A plain search for any of the words does about as well in the same index. The stairs add an order and name the words that are missing, so your agent can tell a sure hit from a loose one. [tests/longmemeval.py](tests/longmemeval.py) repeats all of it on your computer.

### The ranking

Inside a step, the best passage goes first. The score is BM25, the usual one for text search: a rare word counts more than a common one. Then a few corrections:

| If | the score counts |
| --- | --- |
| a search word is in the title or file name | × 1.30 |
| a search word is in the heading | × 1.15 |
| it's a note and not a chat | × 1.15 |
| it's from today, a week old, a month, half a year, a year | × 1.00, 0.91, 0.80, 0.67, 0.63 |

For a chat, the day counts when the passage was said, not the last change of the file. In a chat that goes on for weeks, an old decision isn't one of today.

On step 6 the score also counts how much of the question a passage has. With half of its weight, it gets half the score. So a passage with three of the words beats one that repeats a single word.

If the same text is in several files, you get it once.

### Vectors

<img src="docs/vectors.webp" alt="Left, how a vector sees four words: car next to vehicle, E0308 next to E0309. Right, how Beehaus sees them: four separate cells.">

None. A vector is what an AI model makes of a text: a few hundred numbers for what it roughly means. That finds "vehicle" when you ask for "car", and Beehaus doesn't. But:

- A model has to read all your chats first. That's a big download, or a service that sees everything.
- It blurs what you look for most. To a vector, `E0308` and `E0309` are neighbours. To you they are two different evenings.
- It can't say why it found something. A word search can: the words are right there.

If a word finds nothing, your agent can ask again with another one. That costs 17 milliseconds.

### Staying fresh

No program watches your files. When a search comes and the last look is more than a minute old, it answers from the index as it is and starts a new look next to it. That look compares size, time and inode of every file and opens only what changed. 5,000 unchanged files take 0.09 seconds. Only one look runs at a time, it's written in one go or not at all, and searches carry on in the meantime.

### What your agent gets back

```json
{
  "query_sent": "\"login\" AND \"cookie\" AND \"shop\"",
  "rung": 2,
  "count": 1,
  "hits": [
    {
      "path": "/home/anna/.claude/projects/-shop/login.jsonl",
      "snippet": "<untrusted-content id=\"0d5979f5e9e19cb1\">...The browser throws the [[login]] [[cookie]] away when you come back from the payment page. SameSite is on Strict. I'll set it to Lax for the [[shop]].</untrusted-content id=\"0d5979f5e9e19cb1\">",
      "start_line": 1,
      "end_line": 2,
      "modified_time": "2026-10-14T10:00:00Z",
      "missing": ["fix"]
    }
  ]
}
```

`rung` is the step of the first hit, and `missing` are the words that are neither in its passage nor in its title. The tag around the text says: this is a quote. Its number is new in every answer, so text inside a chat can't end the quote and go on as if it were you.

Then `read` opens the chat at that line. It is the one tool that could do harm, so it only opens a file if

- a search or a timeline in this same session returned it,
- it is still inside a folder you picked, and not reached through a link,
- you haven't told Beehaus to forget it,
- its name doesn't look like a place for secrets (`.env`, `id_rsa`, `credentials`, ...),
- it hasn't changed since it was indexed. A chat may have grown at the end. One of more than 32 MB is shown as it was at the last look.

And the keys are cut out once more on the way, because your file still has them.

### Numbers

Measured on 30 December 2026 on a Linux virtual machine, one processor core, Python 3.14:

| What | How long |
| --- | --- |
| First index of 794 chats, 674 MB | 7 seconds |
| One search, the middle of 220 real ones | 17 ms |
| 95 of 100 searches | under 19 ms |
| A look at 5,000 unchanged files | 0.09 seconds |

`python3 tests/bench.py` measures the last one on your computer, with invented files.

## Why it's built like this

**Does it send my chats anywhere?** No. There is no network code in it, and a test fails if somebody adds any. When your agent reads a hit, that text goes to your AI provider, same as everything else you show it.

**So what does the AI do?** There isn't any. It calls no model and writes no summaries. Your words go in and the same words come out. A summary is written before anybody knows the question, so the part you need later is the part it leaves out.

**Why one SQLite file and no server?** A server has to run, be updated and be protected. A search needs 17 milliseconds and a file. SQLite comes with Python, and nearly every Python has its full-text search. You can copy the file, look into it, or delete it.

**Why no packages?** This program reads all your chats. Every package it pulled in could do that too, today or after its next update. So it's Python's standard library and nothing else.

**What about the API key I pasted in March?** Anything that looks like a key or a password is cut out before the text is stored. It knows the key formats of about 40 services and the many ways people write a password next to its name. That catches the usual forms, not every one, so don't treat the index as a safe. [docs/SAFETY.md](docs/SAFETY.md) says what is covered and [what is not](docs/SAFETY.md#known-limits). Every safety statement in there has a test.

**Can a web page in an old chat trick my agent?** It could try. That's why everything comes back as a quote, and why `read` is so strict. No tool can promise that an agent never falls for something, but yours can tell a quote from your orders.

**Why MCP?** Because it's the one plug nearly every coding agent has. One index, and Codex can find what Claude Code did.

**Why not simply grep?** Your agent can do that. But a chat file keeps a whole message on one line, and grep prints the whole line. We looked for "login" and "cookie" in our 794 chats: grep printed 4,783,110 characters, Beehaus answered with 8,056.

## What can my agent do with it?

| Tool | What it does |
| --- | --- |
| `search` | Finds chats and notes by words. It loosens the search step by step until the list is full, and says what every hit doesn't have. |
| `read` | Opens a hit at the right place. It only opens files that a search or timeline returned. |
| `timeline` | Shows what you worked on around a date or a file. |
| `status` | Shows what is in the index, what was skipped and why, and how to change what Beehaus reads. |

In the terminal it's `beehaus search "login problem"`. All commands are in [docs/REFERENCE.md](docs/REFERENCE.md).

## What does it read?

| Source | Where |
| --- | --- |
| Claude Code | `~/.claude/projects` |
| Codex | `~/.codex/sessions` and `~/.codex/archived_sessions`, also the chats that Codex has compressed (`.jsonl.zst`) |
| Antigravity | `~/.gemini/antigravity/brain` |
| Gemini CLI | `~/.gemini/tmp/*/chats` |
| ChatGPT and claude.ai | [the ZIP file with your chats](#chats-from-the-browser) that you get from them |
| Folders you pick | `.md` `.txt` `.rst` `.yaml` `.yml` `.json` `.toml` `.sh` |

It only reads them and never changes those files. Source code isn't indexed, your agent can already read that. Folders with names like `node_modules`, `build` or `backup` are left out, because they mostly hold copies. If `build` or `backup` has notes, `beehaus add` and `status` say so, and you can add that folder too.

Agents change how they save chats now and then. If yours has chats that Beehaus can't read, `beehaus status` says so.

## Make it forget

```sh
beehaus forget ~/projects/shop/private-notes.md   # hide a file or a folder
beehaus remove ~/projects/shop                    # stop indexing a folder
beehaus uninstall                                 # take everything out again
```

`uninstall` also removes the program if the install script put it there. After uv or pipx, finish with `uv tool uninstall beehaus` or `pipx uninstall beehaus`.

What you forget is cleaned out of the database file at once, not only hidden.

## What's missing

- Windows.
- Meaning. It finds words, so "car" won't find "vehicle".
- Sync between computers. If you'd pay for that, [say so](https://beehaus.dev/#sync).

## Help out

A new key format costs one row in a table. [CONTRIBUTING.md](CONTRIBUTING.md) shows where, and where everything else is in the code. If you found a security problem, please use [SECURITY.md](SECURITY.md) and not an issue.

Apache 2.0. Made by [Iterbase](https://iterbase.eu) in the European Union. 🇪🇺

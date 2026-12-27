# How Beehaus works

The [README](../README.md) has the short version. This is the long one: what happens to a chat on its way in, what happens to a question on its way out, and why it was built like that and not some other way.

```mermaid
flowchart LR
    files["Chats and notes<br>on your disk"] --> words["Take out<br>the words"] --> keys["Cut out<br>the keys"] --> index[("index.db")]
    agent(["Your agent"]) -- "a few words" --> search --> index
    index -- "passages, dates, lines" --> quote["Mark as<br>a quote"] --> agent
    agent -- "open this hit" --> read --> again["Cut out the<br>keys again"] --> quote
```

## On the way in

### 1. Take out the words

Every agent saves its chats in its own format, mostly one JSON object per line. Beehaus keeps what you wrote and what the agent answered. It leaves out tool calls, tool output, file dumps and system messages.

That is nearly all of the file. Our own 793 Claude Code chats are 674 MB. The index made from them is 32 MB.

Notes from your folders go in as they are. Source code doesn't go in at all: it changes all the time, and your agent can already read it.

### 2. Cut out the keys

The text goes through a filter that knows the key formats of about 40 services, and the many ways people write a password next to its name. A hit is replaced by `[removed: SECRET]` or by the name of the service. The number of lines stays the same, so that a hit still opens at the right line.

If a line is so odd that checking it would take too long, the unchecked rest of that line is dropped. Unchecked text is never stored.

This catches the usual forms, not every one. [SAFETY.md](SAFETY.md) has the list, and the [known limits](SAFETY.md#known-limits).

### 3. Cut it into passages

A chat can be a book. A hit should be a page. So the text is cut into passages of at most 3,500 characters. They overlap by 400, so that a sentence on the edge is whole in one of them. The cut is made at a heading or an empty line if there is one, and inside a code block only if the block is too long for one passage. Every passage remembers its first and last line.

### 4. Write down where every word is

That is the index: for every word, the passages it is in. It is SQLite's own full-text search (FTS5). Upper and lower case and accents don't matter, so `café` and `Cafe` are the same word.

It is one file, `~/.local/share/beehaus/index.db`, and only you can read it. The tables that matter:

| Table | What is in it |
| --- | --- |
| `documents` | One row per file: path, title, size, time, fingerprint |
| `chunks` | The passages, with first line, last line and heading |
| `chunks_fts` | Every word in the passages |
| `docs_fts` | Every word in the paths, titles and headings |

You can open it with `sqlite3` and look around.

### Keeping it fresh

There is no program that watches your files. When a search comes more than 60 seconds after the last look, the answer comes from the index as it is, and a refresh starts next to it.

A refresh compares size, time and inode of every file with what it saw last time, and only opens what is new or different. With 5,000 unchanged files that takes less than a tenth of a second. Only one refresh runs at a time, and it's written in one go: all of it, or nothing. Searches carry on in the meantime.

## On the way out

### 5. Look up where the words meet

A search first wants all words in one passage. People search like that, agents don't. They ask "how did we fix the login cookie on the shop", and no passage has all of those words. So if nothing is found, the search is loosened, one step at a time, and the first step that finds something answers:

| Step | What is loosened |
| --- | --- |
| 0 | Nothing. All words, in one passage |
| 1 | Small words go ("how", "did", "the"), and words that more than half of all passages have |
| 2 | Words that appear nowhere go |
| 3 | If you wrote `OR`, one word of each group is enough |
| 4 | Endings may differ: "containers" finds "container" |
| 5 | Only the ten rarest words count |
| 6 to 10 | One word may be missing, then two, but never more than half |
| 11 | If you wrote `OR`, any of the words is enough |

Names such as `tool_helper` or `E0308` are kept longest, because they say most about what you want.

The answer says which step it took (`rung`) and what was really searched (`query_sent`). Your agent can see if it got an exact match or a loose one.

### 6. Put the best ones first

The score is BM25, the usual one for text search: rare words count more than common ones, and short passages more than long ones. On top of that:

- a search word in the title or the file name: 30 percent more
- a search word in the heading, or a note instead of a chat: 15 percent more
- age: a passage from last year counts about a third less than one from today

If the same text is in several files, you get it once.

### 7. Mark it as a quote

This is what an agent gets back:

```json
{
  "query_sent": "\"login\" AND \"cookie\" AND \"shop\"",
  "rung": 2,
  "relaxed": true,
  "count": 1,
  "hits": [
    {
      "path": "/home/anna/.claude/projects/-shop/chat.jsonl",
      "snippet": "<untrusted-content id=\"0b165493a55ae9e0\">the [[login]] on the [[shop]] is broken again, the staging password is [removed: SECRET] by the way\nThe browser throws the [[login]] [[cookie]] away when you come back from the payment page...</untrusted-content id=\"0b165493a55ae9e0\">",
      "start_line": 1,
      "end_line": 2,
      "kind": "claude"
    }
  ]
}
```

Everything that comes from a chat or a file is inside that tag, and the tag has a new random number in every answer. If a chat contains something that looks like the tag, it is broken up. So text in an old chat can't close the quote and go on as if it were you.

### 8. Read on, but only from there

`read` opens a file at a line. It is the one tool that could do harm, so it checks a lot first. It only opens a file if

- a search or a timeline in this same session returned it,
- it is still inside a folder you picked, and not reached through a link,
- you haven't told Beehaus to forget it,
- its name doesn't look like a place for secrets (`.env`, `id_rsa`, `credentials`, ...),
- it hasn't changed since it was indexed. A chat may have grown at the end.

Then the text goes through the key filter again, because your file still has the password in it.

## Why not another way?

**Embeddings.** They find "vehicle" when you ask for "car", and we don't. But they need a model that reads all your chats: a big download, or a service that sees everything. They also can't say why something was found. What developers look for is mostly exact anyway: an error message, a file name, a flag. If a hit is missing, the agent can ask again with other words, and it costs 10 milliseconds.

**Summaries.** Most of a chat is noise, so it's tempting to let a model write down the important part. But it has to decide what is important before anybody asks. In October it is "fixed the login cookie". In March you need the one sentence about staging, and it's gone. It also costs tokens for every chat, and most chats are never looked at again.

**A server.** One more thing that has to run, be updated and be protected. A search needs 10 milliseconds and a file. There is nothing for a server to do.

**A program that watches your files.** It would run all day to save you a tenth of a second.

**Python packages.** This program reads everything you ever told your agent. Every package it used could do the same, today or after its next update. The standard library has all it needs: SQLite, JSON and regular expressions.

**A cloud for all your computers.** That would be handy, and it is the one thing that can't be done without a network. If it comes, it will be separate, you will have to switch it on, and it will encrypt on your machine. [Tell us](https://beehaus.dev/#sync) if you want it.

## Numbers

Measured on 27 December 2026 with version 1.0.0 on a Linux virtual machine, one processor core, Python 3.14:

| What | How long |
| --- | --- |
| First index of 793 chats, 674 MB | 7 seconds |
| One search, the middle of 220 real ones | 9.7 ms |
| 95 of 100 searches | under 16 ms |
| Refresh of 5,000 files without changes | 0.09 seconds |

`python3 tests/bench.py` measures the last kind on your own computer, with invented files.

## Where to find it in the code

Everything is in `src/beehaus`.

| File | What it does |
| --- | --- |
| `sources.py`, `extract.py` | Find the chats and take out the words |
| `redact/` | Cut out keys and passwords |
| `writer.py` | Passages, index, refresh |
| `policy.py` | What may be indexed and read, and what is forgotten |
| `search.py` | The steps, the ranking, the timeline |
| `guards.py` | The checks before a file is read, and the quote marks |
| `mcp_server.py` | Talks to your agent, one JSON message per line |
| `register.py`, `recall.py` | Connect an agent; optional reminders for Claude Code |
| `cli.py`, `config.py` | The `beehaus` command and its settings |

# Safety

Every safety statement below is checked by a test in `tests/test_safety_claims.py`.

## Local storage and permissions

- Beehaus never opens a network socket or imports network libraries (`socket`, `ssl`, `http`, `urllib.request`, `ftplib`, `smtplib`, `xmlrpc`, `telnetlib`, or `asyncio`).
- Beehaus indexes selected chats and chosen project folders into a local SQLite FTS5 database at `$XDG_DATA_HOME/beehaus/index.db` (default `~/.local/share/beehaus/index.db`), with file mode `0600` and folder mode `0700` from the first moment.
- Beehaus stores settings in `$XDG_CONFIG_HOME/beehaus/config.json` (default `~/.config/beehaus/config.json`), with file mode `0600` and folder mode `0700`.
- Chats that you import from ChatGPT and claude.ai lie in `$XDG_DATA_HOME/beehaus/imports/chatgpt/` and `imports/claude-ai/`, with file mode `0600` and folder mode `0700`. Keys and passwords are removed before a file is written.
- Beehaus keeps per-session recall state under its data folder with file mode `0600`, creates `recall_state` with folder mode `0700`, and prunes state older than 7 days.
- Beehaus never adopts an existing non-empty folder without a valid `.beehaus-marker` file.

## What is indexed and what is refused

- Source code files (such as `.py`, `.js`, `.ts`, `.go`, `.rs`, `.c`, and `.java`) are not indexed.
- Beehaus never indexes `/`, the home folder itself or any folder containing the home folder, any folder containing or inside the Beehaus data or config folders, or private folders (`.ssh`, `.gnupg`, `.aws`, `.kube`, `.docker`, `.password-store`) and any folder below them. The only exception are the two folders that `beehaus import` writes itself, `imports/chatgpt` and `imports/claude-ai` in the data folder.
- Beehaus stores each chosen folder's real on-disk path when added and compares folders by filesystem identity (`os.path.samefile`, up the chain of parents).
- If a saved root or one of its parents later becomes a symbolic link, Beehaus treats that source as closed without walking or reading it, removes nothing from other sources, and reports it in `status`.
- Beehaus never follows symbolic links inside a configured folder on index or `read`, and indexes each file from one `O_NOFOLLOW` file descriptor with no second open by name.

## Key and secret removal

- Beehaus removes secrets matching known patterns before text enters the index, before chat titles are cut, and on every `read` answer. This is best-effort pattern matching, not a guarantee.
- Provider keys and tokens of any length are removed (including Anthropic, OpenAI, OpenRouter, GitHub including `ghs_` tokens, GitLab including `glptt-` tokens, Slack, Stripe, AWS, Google including `AQ.` keys, SendGrid, DigitalOcean, Groq, Linear, Notion, Supabase, Vercel, Cloudflare, Tailscale, Doppler, Shopify, Square, Mailgun, Sentry, Grafana, Databricks, Atlassian, Figma, Fly, Replicate, xAI, Perplexity, Age, npm, PyPI, Hugging Face, Telegram, Docker, Resend, NVIDIA, and JWTs; exact lengths stay only where the format has one, such as AWS and Google `AIza`).
- Private key blocks (including cut-off blocks inside `> ` quotes), credentials and token-only logins in URLs, `Authorization` headers (known schemes, plus unknown schemes with a 16+ character token containing a digit or mixed letters), Cookie headers, SQL `PASSWORD` and `IDENTIFIED BY` clauses, and CLI password flags (`mysql`, `sshpass`, `curl`, `docker login`, `podman login`, `redis-cli`, `mongosh`, `ldapsearch`, `az login`, and `--password`) are removed.
- Setter calls, quoted key-value call pairs, and named secrets or passwords are removed across assignments, arrows (`->`, `→`), next-line values after standalone `Name:` lines, Kubernetes env pairs, YAML (including anchors and tags), nested JSON at any escape depth, XML, Markdown tables (with every cell also scanned by all rules), CSV, Dockerfiles, `.netrc`, `.pgpass`, and password words in English, Portuguese, Spanish, French, German, and Italian.
- Each line has its own work limit: if a line reaches it, the unchecked rest of that line becomes `[removed: TOO_COMPLEX]` and the next line starts fresh, so unchecked text is never returned.
- Line numbers never change during key removal.
- Standalone git hashes, standalone UUIDs, compact JSON literals, prose sentences, code calls, indexes, chains, multi-name assignments, code variable names, type hints, type unions, CSS custom properties, self-repeating names, counting names, templates, relative plain-word command paths, and placeholders stay intact.

## Read guards and untrusted content

- Beehaus never serves a file through MCP `read` unless `search` or `timeline` returned that path in the same server process.
- Beehaus never allows `..` path traversal and never reads denylisted secret filenames (`.env`, `id_*`, `*.key`, `*.pem`, `.ssh`, `credentials*`, `authorized_keys`, `auth.json`, `*secrets*`), forgotten paths, modified files, or files outside currently configured folders.
- A chat file of more than 32 MiB (4 MiB if it is compressed) is not read again for `read`. The lines come from the index, only if the file is still the same one (device and inode) and not shorter than when it was indexed, and secrets are removed from them once more.
- File and chat text returned by MCP tools (and skipped filenames in `status`), plus both the title and path in `recall` leads, are wrapped in `<untrusted-content id="...">...</untrusted-content id="...">` tags with one fresh random id per answer.
- Search snippets are cleaned before `[[` and `]]` highlights are added, embedded wrapper tags and look-alikes (extra spaces, letter case, attributes, and full-width signs) are neutralised, and tool descriptions note that `path` comes from the file system and is not trusted.
- Beehaus never prints raw control or text-direction characters from paths, titles, headings, or snippets to the terminal: CLI output escapes them while keeping accented letters, and `beehaus read` on a terminal keeps line ends and tabs.

## Forgetting and removal

- Beehaus locks reads and writes of `forgotten.json`, stores each forgotten path in the spelling the index uses (matching by NFC-lowercased path and filesystem identity), and loads the forgotten list after taking the index write lock (re-checking it before committing so a refresh never brings forgotten text back).
- A forgotten chat stays forgotten when its agent gives the file another name or place: Codex turns `.jsonl` into `.jsonl.zst` and moves chats into its archive and back, and Gemini CLI continues an old `.json` as `.jsonl`. Forgetting a chat of Claude Code or Gemini CLI also covers the chats of its subagents.
- If `forgotten.json` is damaged, every content command and MCP tool stops with an error instead of treating the list as empty.
- Forgotten text is removed from `index.db` immediately with `PRAGMA secure_delete = ON`, retrying `PRAGMA wal_checkpoint(TRUNCATE)` for up to 5 seconds (warning that old text may remain on disk until the next refresh), deleting stale `index.next.*` files under the write lock, and rebuilding and vacuuming the index file immediately for `forget` and `remove` rather than for ordinary deleted or edited files.
- During `beehaus uninstall`, Beehaus takes the index write lock first, deletes only known Beehaus files by name after checking `.beehaus-marker`, and removes a Beehaus folder only when it is empty (leaving and reporting any other files).
- When installing or removing the recall hook, Beehaus keeps symlinks, other hooks, exact line endings, and all other bytes of `.claude/settings.json` intact.
- When adding or removing the Beehaus note in `CLAUDE.md` or `AGENTS.md`, Beehaus keeps symlinks, file permissions, exact line endings, byte order marks, and all other bytes intact, leaves the file untouched if the note was changed or shadowed by `AGENTS.override.md`, and removes only the note block it added.
- When you choose how long Claude Code or Gemini CLI keeps its chats, Beehaus changes only this one setting in the agent's `settings.json`, keeps symlinks, file permissions, exact line endings, byte order marks, comments, and all other bytes intact, creates a missing file with mode `0600`, and leaves the file untouched if it cannot be read safely, has a duplicate key, or changed in between.
- `beehaus forget` for an imported chat asks and then deletes its file too, because Beehaus wrote it. `beehaus uninstall` says how many imported chats there are and removes them.
- `beehaus uninstall` never changes how long an agent keeps its chats. If the number is still the one you chose in `setup`, it says where to change it.

## Process, parser, and agent safety

- Beehaus never trusts the current working directory or `PYTHONPATH`: the installed `beehaus` command starts Python in isolated mode (`-I`) so `PYTHONPATH` and a `sitecustomize.py` in a project do nothing, startup strips the empty entry and untrusted working directory from `sys.path`, and child refresh processes run with the private data folder as working directory and `PYTHONSAFEPATH=1`.
- Beehaus never registers itself with an AI agent without explicit consent (`--register` or a yes answer during setup).
- The command that `install.sh` writes also starts Python with `-I`, ignores relative `PATH` folders, and never starts `/usr/bin/python3` on a Mac without developer tools.
- Beehaus never writes a missing command into an agent's settings: the launcher passes its own absolute path as a hidden first argument (no environment variable) and uses a neighbour Python only when the Beehaus package is installed there, and `setup` verifies the command before registering it.
- Beehaus never registers a Beehaus program located inside a `uv` or `pipx` cache folder: `setup` (when registering an agent or enabling recall) and `register` refuse ephemeral cache paths and tell you to install Beehaus first with `uv tool install beehaus` or `pipx install beehaus`.
- Beehaus skips odd, oversized, or failing files without stopping a refresh or marking remembered skips incomplete: invalid UTF-8 filenames, names with `<`, `>`, control, line-separator, or text-direction characters, documents over 5 MiB skipped by size before opening, binary files with NUL bytes, unreadable files, named pipes, sockets, broken chat JSON, damaged compressed chats, and files that exceed the per-file time limit of 5 seconds plus 1 second per MB, capped at 120 seconds.
- Timed-out, damaged, and binary NUL files are remembered by size, time, and inode until they change, 24 hours pass, the Beehaus version changes, or a manual `beehaus refresh` runs. A chat that needed more than one second, and a file that ran into a time limit of more than one second, waits 20 times as long before a background refresh reads it again, also if it changed. `status` lists up to 20 skipped files (with name and reason, plus the remaining count) wrapped as untrusted text.
- If a background refresh fails, the next `status` and the next search answer report it in one sentence.
- `beehaus import` reads the ZIP file without unpacking it to the disk and never uses a name from it as a file name. It stops with one sentence at more than 1 GB in one entry, more than 4 GB in all, more than 200,000 chats, a ZIP bomb, or JSON that is nested too deeply. It counts and leaves out damaged chats, and an older export never replaces a newer chat.
- Compressed Codex chats (`.jsonl.zst`) are unpacked in memory, by Beehaus itself or by Python's own module from version 3.14 on. It never starts another program for that, stops after 256 MiB, and refuses damaged data without reading past its end.
- `beehaus serve` safely decodes broken UTF-8 bytes, rejects messages over 4 MB, returns a JSON-RPC parse error on deeply nested JSON without exiting, and escapes special characters (`#`, `?`, `%`, spaces) in SQLite database paths.
- Indexing and `read` share one UTF-32/UTF-16 BOM and UTF-8 decoder, enforce the same unswallowable per-file time limit (5 seconds plus 1 second per MB, capped at 120 seconds, so ordinary 30 MB chats are indexed and readable) and 5 MiB whole-document size limit on `read`, and stop with exit code 2 (or an MCP tool error) when `config.json` is broken.

## Installation script

- `install.sh` runs nothing before its last line, so a download that stops halfway changes nothing.
- `install.sh` compares the SHA-256 of the downloaded archive with the one written in the script before it writes anything, and changes nothing if they differ.
- `install.sh` never uses `sudo`, never deletes a folder with its contents, never edits shell settings, and writes only to `$XDG_DATA_HOME/beehaus-app` (default `~/.local/share/beehaus-app`) and `~/.local/bin/beehaus`.
- `install.sh` leaves a `beehaus` command that it did not write untouched, and switches its own command to a new version only after all files of that version are in place. On Ctrl+C or an error before that, it takes back what it wrote.
- After an installation with `install.sh`, `beehaus uninstall` removes the program files one by one from the list that the script kept, then the command and the folders that are empty, and leaves every other file.

## Known limits

- Key removal catches known patterns, not every secret, and is not a guarantee. It does not cover values split over lines, encoded values, secrets without a name or a known format, or plain words after `is` in a sentence (for example "the password is sunflower").
- Secrets inside file and folder names stay as they are, because `read` needs the exact path.
- Requires a Python build whose SQLite module includes FTS5. If FTS5 is absent, Beehaus prints one sentence to stderr and exits with code 2.
- Only documentation and config text files (`.md`, `.txt`, `.rst`, `.yaml`, `.yml`, `.json`, `.toml`, `.sh`) and the four supported agent chat formats are indexed.
- Documents larger than 5 MiB are skipped by size before opening and refused by `read`. Chats have no size limit: Beehaus reads them until it has 64 million characters of what was said, or until the time limit. Three limits stay for chats: a single line of more than 64 MiB is left out, a compressed chat is unpacked up to 256 MiB, and a chat that is one JSON value or UTF-16 is read up to 32 MiB.
- Indexing uses plain filesystem timestamps, sizes, and inodes for incremental updates. No file-watching daemon runs in the background; updates happen on `beehaus refresh`, `beehaus add`, `beehaus remove`, or when a search arrives more than 60 seconds after the last refresh.
- Single words from deleted or edited files can stay in the index file until the next `forget` or `remove`.
- Tested on Linux and macOS with the Python standard library `unittest` (run `tests/run_linked.sh` for a symlinked `TMPDIR`, `tests/bench.py` for the 5,000-file benchmark, and `tests/test_e2e.py` for a virtual environment end-to-end test). Windows is not supported because file locking uses `fcntl`.

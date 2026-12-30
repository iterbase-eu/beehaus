# Contributing to Beehaus

Beehaus uses Python 3.9+ and the Python standard library only. It has no runtime dependencies and no network code.

## Running the tests

Run the unit test suite from the repository root:

```sh
python3 -m unittest discover -s tests
```

Every test uses temporary `HOME`, `XDG_CONFIG_HOME`, and `XDG_DATA_HOME` directories and never touches your real chats, agent settings, or live index. Keep all test fixtures synthetic (no real people, real projects, or personal paths).

Additional checks:

```sh
tests/run_linked.sh            # full suite with a symlinked TMPDIR
python3 tests/bench.py         # 5,000-file speed benchmark
```

To repeat the public retrieval measurement against plain SQLite BM25, download LongMemEval-S as shown at the top of `tests/longmemeval.py` and run `python3 tests/longmemeval.py longmemeval_s_cleaned.json` (or with `--together` for 50 questions per index). The script checks the file SHA-256 first, uses isolated temporary home folders, and reads short queries from `tests/longmemeval_words.jsonl`.

## Adding a key format

Add one `KeySpec` row to `KEY_SPECS` in `src/beehaus/redact/formats.py`. Each row carries its kind label, prefix tuple, allowed character class, minimum length, and a synthetic example:

```python
KeySpec("RESEND", ("re_",), _URL64, 20, "re_" "Ab12Cd34Ef56Gh78Ij90Kl12"),
```

Use `fixed_len` only when the provider format has a strict fixed length (such as AWS or Google `AIza`). Use `pattern` for multi-segment tokens. The test suite checks every row's example automatically. Write the example in two pieces, as above: scanners take a whole one for a real key, and GitHub may refuse your push.

## Adding a command with a password flag

Add one `CommandFlag` row to `COMMAND_FLAGS` in `src/beehaus/redact/words.py`:

```python
CommandFlag("redis-cli", "-a", glued=False),
```

Set `glued=True` when the secret can attach directly to the flag (like `mysql -pSecret`), `user_colon_pass=True` for `user:pass` arguments (like `curl -u`), and `one_shot=True` when the flag applies only once before a wrapped command (like `sshpass -p`).

## Adding a secret name

Add the word or phrase to the matching bucket of `SECRET_NAMES` in `src/beehaus/redact/words.py`:

```python
"multi_pw": frozenset({
    "palavra passe",
    "mot de passe",
    "parola d'ordine",
    "parola d ordine",
    "parola chiave",
}),
```

Use `"password_words"` for single-word password labels (short 4+ char values redacted), `"single_words"` for general secret/token names (8+ chars), `"key_prefixes"` for `<prefix>_key` names, or `"multi_pw"` / `"phrase_pairs"` for multi-word labels.

## Adding a form to the combination test

Add one format string using `{n}` (name) and `{v}` (value) to `FORMS` in `tests/test_redact_cross.py`:

```python
"{n} -> {v}",
```

The combination test mixes every form in `FORMS` with surrounding text from `BEFORE` and `AFTER` and fails if any synthetic value leaks or changes line count.

## Making a release

Set the version in `src/beehaus/__init__.py` and `pyproject.toml`, then run:

```sh
python3 tools/make_release.py
```

It writes `dist/beehaus-<version>.tar.gz` and puts the version and the SHA-256 into `install.sh`. Commit `install.sh`, tag `v<version>`, and attach exactly that file to the GitHub release. Only then publish the new `install.sh`, because it downloads that file and refuses any other.

`find_python` is in `install.sh`, `tools/launcher.sh`, and `scripts/beehaus.sh`. Change all three together, a test compares them.

## Pull requests

Open pull requests at https://github.com/iterbase-eu/beehaus. Keep changes focused, preserve Python 3.9 compatibility, and never weaken or skip an existing test. If you change a safety guarantee, update `docs/SAFETY.md` and `tests/test_safety_claims.py` together.

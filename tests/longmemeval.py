#!/usr/bin/env python3
"""Measure Beehaus retrieval on LongMemEval-S against plain SQLite BM25.

LongMemEval (Di Wu et al., MIT license, https://github.com/xiaowu0162/LongMemEval)
holds 500 questions over long chat histories (470 with an answer, 30 without).
Data file: longmemeval_s_cleaned.json from xiaowu0162/longmemeval-cleaned at
revision 98d7416c24c778c2fee6e6f3006e7a073259d48f (277,383,467 bytes).
SHA-256: d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442.

Download once:
  curl -sSL -o longmemeval_s_cleaned.json \\
    https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/98d7416c24c778c2fee6e6f3006e7a073259d48f/longmemeval_s_cleaned.json

Run (about 4 minutes alone, about 2 minutes with --together):
  python3 tests/longmemeval.py longmemeval_s_cleaned.json
  python3 tests/longmemeval.py longmemeval_s_cleaned.json --together

The short words in tests/longmemeval_words.jsonl were written by a model that
saw only each question, matching how a coding agent queries Beehaus.
"""

from __future__ import annotations

import argparse, datetime, hashlib, json, os, re, shutil, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path
from typing import Any, Iterator

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
WORDS_FILE = Path(__file__).resolve().with_name("longmemeval_words.jsonl")
DATA_SHA256 = "d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442"
GROUP_SIZE, LIMIT = 50, 10
_WORD_RE = re.compile(r"\w+")
_PLAIN_SQL = (
    "SELECT d.path FROM chunks_fts JOIN chunks c ON c.id=chunks_fts.rowid "
    "JOIN documents d ON d.id=c.document_id WHERE chunks_fts MATCH ? ORDER BY rank"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_questions(path: Path) -> Iterator[dict[str, Any]]:
    """Stream objects from a JSON array so the 277 MB file uses little memory."""
    dec, buf, pos, started = json.JSONDecoder(), "", 0, False
    with path.open("r", encoding="utf-8") as fh:
        while True:
            if pos >= len(buf) - 1024:
                buf, pos = buf[pos:] + fh.read(1 << 20), 0
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(buf) or (started and buf[pos] == "]"):
                return
            if not started:
                if buf[pos] != "[":
                    raise ValueError(f"{path.name} is not a JSON array")
                started, pos = True, pos + 1
                continue
            try:
                obj, pos = dec.raw_decode(buf, pos)
                yield obj
            except json.JSONDecodeError:
                more = fh.read(1 << 20)
                if not more:
                    raise
                buf, pos = buf[pos:] + more, 0


def parse_date(text: str) -> float:
    return datetime.datetime.strptime(text.strip(), "%Y/%m/%d (%a) %H:%M").replace(tzinfo=datetime.timezone.utc).timestamp()


def write_group(group: list[dict[str, Any]], home: Path) -> tuple[dict[str, str], dict[str, str]]:
    proj = home / ".claude" / "projects" / "longmemeval"
    proj.mkdir(parents=True)
    for sub in (".config", ".local/share", ".cache", ".codex", ".gemini", "tmp"):
        (home / sub).mkdir(parents=True, exist_ok=True)
    shift = time.time() - max(parse_date(q["question_date"]) for q in group)
    sessions: dict[str, tuple[float, list[dict[str, Any]]]] = {}
    for q in group:
        for sid, dstr, turns in zip(q["haystack_session_ids"], q["haystack_dates"], q["haystack_sessions"]):
            ts = parse_date(dstr) + shift
            if sid not in sessions or ts > sessions[sid][0]:
                sessions[sid] = (ts, turns)
    fname_to_sid: dict[str, str] = {}
    for sid, (ts, turns) in sessions.items():
        stem = "c" + hashlib.sha256(sid.encode("utf-8")).hexdigest()[:16]
        fname_to_sid[stem + ".jsonl"] = sid
        iso = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out = proj / (stem + ".jsonl")
        with out.open("w", encoding="utf-8") as fh:
            for idx, turn in enumerate(turns):
                role = turn.get("role")
                if role in ("user", "assistant"):
                    text = str(turn.get("content", ""))
                    msg = {"role": role, "content": text if role == "user" else [{"type": "text", "text": text}]}
                    fh.write(json.dumps({"type": role, "message": msg, "timestamp": iso, "uuid": f"{stem}-{idx}"}, ensure_ascii=False) + "\n")
        os.utime(out, (ts, ts))
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_CACHE_HOME": str(home / ".cache"), "CLAUDE_CONFIG_DIR": str(home / ".claude"),
        "CODEX_HOME": str(home / ".codex"), "GEMINI_CLI_HOME": str(home), "TMPDIR": str(home / "tmp"),
        "PYTHONPATH": str(SRC_DIR),
    }
    return fname_to_sid, env


def plain_bm25(db: sqlite3.Connection, text: str, fname_to_sid: dict[str, str]) -> list[str]:
    words = _WORD_RE.findall(text)
    if not words:
        return []
    out, seen = [], set()
    for (path,) in db.execute(_PLAIN_SQL, (" OR ".join('"' + w + '"' for w in words),)):
        sid = fname_to_sid[Path(path).name]
        if sid not in seen:
            seen.add(sid); out.append(sid)
            if len(out) == LIMIT:
                break
    return out


def eval_group(group: list[dict[str, Any]], words: dict[str, str], stats: dict[str, list[int]]) -> int:
    home = Path(tempfile.mkdtemp(prefix="beehaus-lme-"))
    try:
        fname_to_sid, env = write_group(group, home)
        for cmd in (["setup", "--yes", "--no-note", "--no-index"], ["refresh"]):
            subprocess.run([sys.executable, "-m", "beehaus", *cmd], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        db = sqlite3.connect(f"file:{home / '.local/share/beehaus/index.db'}?mode=ro", uri=True)
        try:
            with subprocess.Popen([sys.executable, "-m", "beehaus", "serve"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1) as proc:
                assert proc.stdin is not None and proc.stdout is not None
                proc.stdin.write('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"lme","version":"1"}}}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                proc.stdin.flush(); proc.stdout.readline()
                req_id = 2
                for q in group:
                    right = set(q["answer_session_ids"])
                    for label, text in (("short words", words[q["question_id"]]), ("whole question", q["question"])):
                        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "search", "arguments": {"query": text, "limit": LIMIT}}}) + "\n")
                        proc.stdin.flush(); req_id += 1
                        payload = json.loads(json.loads(proc.stdout.readline())["result"]["content"][0]["text"])
                        bh = list(dict.fromkeys(fname_to_sid[Path(h["path"]).name] for h in payload["hits"]))[:LIMIT]
                        for name, got in ((f"Beehaus, {label}", bh), (f"Plain SQLite, {label}", plain_bm25(db, text, fname_to_sid))):
                            first = next((i for i, s in enumerate(got, 1) if s in right), 0)
                            row = stats[name]
                            row[0] += int(first == 1); row[1] += int(0 < first <= 5); row[2] += int(0 < first <= 10)
                            row[3] += int(right.issubset(got[:5])); row[4] += int(not got); row[5] += int(bool(got) and first == 0)
                proc.stdin.close()
        finally:
            db.close()
        return len(fname_to_sid)
    finally:
        shutil.rmtree(home, ignore_errors=True)


def run(data_path: Path, *, words_path: Path = WORDS_FILE, together: bool = False, first: int | None = None, expected_sha: str = DATA_SHA256) -> str:
    actual = sha256_file(data_path)
    if actual != expected_sha:
        raise ValueError(f"Wrong SHA-256 for {data_path.name}: got {actual}, expected {expected_sha}")
    words = {r["id"]: r["q1"] for r in map(json.loads, words_path.read_text(encoding="utf-8").splitlines()) if r}
    names = ("Beehaus, short words", "Plain SQLite, short words", "Beehaus, whole question", "Plain SQLite, whole question")
    stats = {name: [0, 0, 0, 0, 0, 0] for name in names}
    batch_size, batch, n_q, n_groups, total_chats = (GROUP_SIZE if together else 1), [], 0, 0, 0
    for q in iter_questions(data_path):
        if q["question_id"].endswith("_abs"):
            continue
        batch.append(q); n_q += 1
        if len(batch) == batch_size or (first is not None and n_q == first):
            total_chats += eval_group(batch, words, stats); n_groups += 1; batch = []
        if first is not None and n_q == first:
            break
    if batch:
        total_chats += eval_group(batch, words, stats); n_groups += 1
    sys.path.insert(0, str(SRC_DIR))
    from beehaus import __version__
    denom, avg = (n_q or 1), (round(total_chats / n_groups) if n_groups else 0)
    header = [f"Beehaus {__version__}, {n_q} questions, {total_chats} chats ({avg} per index, {n_groups} indexes)",
              f"{'Method':28} {'first':>6} {'in 5':>6} {'in 10':>6} {'all 5':>6} {'none':>6} {'wrong':>6}"]
    return "\n".join(header + [f"{name:28} " + " ".join(f"{100.0 * v / denom:5.1f}%" for v in stats[name]) for name in names])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Repeat the LongMemEval-S retrieval measurement for Beehaus.")
    ap.add_argument("data_file", type=Path); ap.add_argument("--together", action="store_true"); ap.add_argument("--first", type=int, default=None)
    args = ap.parse_args(argv)
    try:
        print(run(args.data_file, together=args.together, first=args.first))
    except (OSError, ValueError) as err:
        print(err, file=sys.stderr); return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Every passage of a chat knows when it was said, and search uses that date."""

from __future__ import annotations

import datetime
import io
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, extract, search, writer


def ns(iso: str) -> int:
    whole = re.sub(r"\.\d+", "", iso).replace("Z", "+00:00")
    return int(datetime.datetime.fromisoformat(whole).timestamp()) * 1_000_000_000


class ReadTimeTest(unittest.TestCase):
    def test_every_form_of_a_time_and_everything_else(self) -> None:
        for text in (
            "2026-12-01T10:00:00Z", "2026-12-01T10:00:00.5Z", "2026-12-01T10:00:00.12345Z", "2026-12-01 10:00:00",
            "2026-12-01T10:00:00.123456789Z", "2026-12-01T11:00:00+01:00", "2026-12-01T06:30:00.12-0330",
        ):
            with self.subTest(text=text):
                self.assertEqual(extract.read_time_ns(text), 1_796_119_200 * 1_000_000_000)
        for value in (
            "0001-01-01T00:00:00Z", "0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59", "2262-05-01T00:00:00Z",
            "1969-12-31T00:00:00Z", "2026-13-45T00:00:00Z", "2026-12-01T25:00:00Z", "2026-12-01T10:00:00+99:99",
            "2026-12-01", "", "2026-12-01T10:00:00Z\n", "\u0662\u0660\u0662\u0666-12-01T10:00:00Z", "x" * 100_000,
            None, True, 5, 1.5, [], {},
        ):
            with self.subTest(value=str(value)[:40]):
                self.assertIsNone(extract.read_time_ns(value))


class ExtractTimesTest(unittest.TestCase):
    def test_claude_codex_antigravity_and_gemini_fill_line_numbers_and_times(self) -> None:
        t1 = "2026-10-05T08:30:00Z"
        t2 = "2026-11-12T14:15:30.250Z"
        t3 = "2026-12-20T18:00:00+02:00"
        t4 = "2026-12-21T09:00:00.123456789Z"

        cases = (
            (
                "claude",
                Path("chat.jsonl"),
                "".join(
                    json.dumps(row) + "\n"
                    for row in (
                        {"type": "user", "timestamp": t1, "message": {"content": "line one\nline two"}},
                        {"type": "user", "timestamp": t2, "message": {"content": [{"type": "tool_result", "content": "ignored"}]}},
                        {"type": "assistant", "message": {"content": [{"type": "text", "text": "inherits tool line time"}]}},
                        {"type": "user", "timestamp": t3, "message": {"content": "third message"}},
                    )
                ).encode(),
                [(1, ns(t1)), (3, ns(t2)), (4, ns(t3))],
            ),
            (
                "codex",
                Path("rollout-a.jsonl"),
                "".join(
                    json.dumps(row) + "\n"
                    for row in (
                        {"type": "session_meta", "timestamp": t1, "payload": {"id": "s1", "cwd": "/work/shop"}},
                        {
                            "type": "response_item",
                            "payload": {
                                "type": "message",
                                "role": "user",
                                "content": [{"type": "input_text", "text": "first\nsecond"}],
                            },
                        },
                        {
                            "type": "response_item",
                            "timestamp": t2,
                            "payload": {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "answer"}],
                            },
                        },
                    )
                ).encode(),
                [(1, ns(t1)), (3, ns(t2))],
            ),
            (
                "antigravity",
                Path("transcript.jsonl"),
                "".join(
                    json.dumps(row) + "\n"
                    for row in (
                        {"source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": t4, "content": "ask\nmore"},
                        {"source": "MODEL", "type": "GENERIC", "created_at": t2, "content": "tool noise"},
                        {"source": "MODEL", "type": "PLANNER_RESPONSE", "content": "reply inherits previous line"},
                    )
                ).encode(),
                [(1, ns(t4)), (3, ns(t2))],
            ),
            (
                "gemini-cli",
                Path("session-a.jsonl"),
                "".join(
                    json.dumps(row) + "\n"
                    for row in (
                        {"sessionId": "s1", "startTime": t1},
                        {"id": "1", "timestamp": t1, "type": "user", "content": "first\nsecond"},
                        {"id": "2", "timestamp": t2, "type": "gemini", "content": "short"},
                        {"$patch": {"id": "2", "content": "longer\nreply"}},
                        {"id": "3", "type": "user", "content": "no timestamp inherits previous"},
                    )
                ).encode(),
                [(1, ns(t1)), (3, ns(t2)), (5, ns(t2))],
            ),
            (
                "gemini-cli",
                Path("session-old.json"),
                json.dumps(
                    {
                        "sessionId": "s1",
                        "messages": [
                            {"id": "1", "timestamp": t1, "type": "user", "content": "old one"},
                            {"id": "2", "type": "gemini", "content": "old two"},
                            {"id": "3", "timestamp": t3, "type": "user", "content": "old three"},
                        ],
                    }
                ).encode(),
                [(1, ns(t1)), (2, ns(t1)), (3, ns(t3))],
            ),
        )

        for kind, path, data, expected in cases:
            with self.subTest(kind=kind, name=path.name):
                plain = extract.extract_from_binary_stream(io.BytesIO(data), path, kind)
                times: list[tuple[int, int]] = []
                with_times = extract.extract_from_binary_stream(io.BytesIO(data), path, kind, times)
                self.assertEqual(with_times, plain)
                self.assertEqual(times, expected)

    def test_documents_and_missing_or_invalid_timestamps_stay_safe(self) -> None:
        doc_times: list[tuple[int, int]] = []
        extract.extract_from_binary_stream(io.BytesIO(b"hello\nworld\n"), Path("note.md"), "doc", doc_times)
        self.assertEqual(doc_times, [])

        raw = "".join(
            json.dumps(row) + "\n"
            for row in (
                {"type": "user", "timestamp": "not-a-date", "message": {"content": "first"}},
                {"type": "assistant", "timestamp": "2026-02-29T10:00:00Z", "message": {"content": "second"}},
                {"type": "user", "timestamp": "2026-10-14T10:00:00Z", "message": {"content": "third"}},
            )
        ).encode()
        chat_times: list[tuple[int, int]] = []
        _, text = extract.extract_from_binary_stream(io.BytesIO(raw), Path("chat.jsonl"), "claude", chat_times)
        self.assertEqual(text, "first\nsecond\nthird")
        self.assertEqual(chat_times, [(3, ns("2026-10-14T10:00:00Z"))])


class WriterSaidNsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.chats = self.base / "chats"
        self.docs = self.base / "docs"
        self.data = self.base / "data"
        self.chats.mkdir()
        self.docs.mkdir()
        self.reg = config.default_config([
            {"id": "tx", "root": str(self.chats), "kind": "claude", "transcript": True, "visibility": "private"},
            {"id": "docs", "root": str(self.docs), "kind": "doc", "visibility": "local"},
        ])

    def test_writer_fills_said_ns_for_chat_passages_and_null_for_documents(self) -> None:
        oct_iso = "2026-10-05T10:00:00Z"
        nov_iso = "2026-11-10T10:00:00Z"
        dec_iso = "2026-12-20T10:00:00Z"
        pad = ("filler words for passage sizing " * 25 + "\n") * 6
        chat = self.chats / "long.jsonl"
        chat.write_text(
            "".join(
                json.dumps({"type": "user", "timestamp": ts, "message": {"content": text}}) + "\n"
                for ts, text in (
                    (oct_iso, pad + "octobermarker\n" + pad),
                    (nov_iso, pad + "novembermarker\n" + pad),
                    (dec_iso, pad + "decembermarker\n" + pad),
                )
            ),
            encoding="utf-8",
        )
        doc = self.docs / "note.md"
        doc.write_text("plain document note\n", encoding="utf-8")

        writer.reindex(self.data, self.reg)
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        chat_rows = db.execute(
            "SELECT c.body, c.said_ns FROM chunks c JOIN documents d ON d.id=c.document_id "
            "WHERE d.path=? ORDER BY c.ordinal",
            (str(chat),),
        ).fetchall()
        doc_rows = db.execute(
            "SELECT c.said_ns FROM chunks c JOIN documents d ON d.id=c.document_id WHERE d.path=?",
            (str(doc),),
        ).fetchall()
        self.assertGreaterEqual(len(chat_rows), 3)
        by_marker = {
            marker: [said for body, said in chat_rows if marker in body]
            for marker in ("octobermarker", "novembermarker", "decembermarker")
        }
        self.assertEqual(by_marker["octobermarker"][0], ns(oct_iso))
        self.assertEqual(by_marker["novembermarker"][-1], ns(nov_iso))
        self.assertEqual(by_marker["decembermarker"][-1], ns(dec_iso))
        self.assertEqual(doc_rows, [(None,)])

    def test_older_index_reads_chats_once_more_for_dates(self) -> None:
        oct_iso = "2026-10-05T10:00:00Z"
        chat = self.chats / "old.jsonl"
        chat.write_text(
            json.dumps({"type": "user", "timestamp": oct_iso, "message": {"content": "october decision"}}) + "\n",
            encoding="utf-8",
        )
        doc = self.docs / "note.md"
        doc.write_text("untouched document\n", encoding="utf-8")

        writer.reindex(self.data, self.reg)
        # Simulate an index from 1.4 where chunks.said_ns is NULL.
        db = sqlite3.connect(self.data / "index.db")
        db.execute("UPDATE chunks SET said_ns=NULL")
        db.commit()
        db.close()

        # If reading the chat fails on the first refresh, it is tried again on the next one.
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=OSError("busy")):
            writer.reindex(self.data, self.reg)
        db = sqlite3.connect(self.data / "index.db")
        self.assertEqual(db.execute("SELECT said_ns FROM chunks WHERE body LIKE '%october%'").fetchone(), (None,))
        db.close()

        summary = writer.reindex(self.data, self.reg)
        self.assertEqual(summary["replacements"], 1)
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT said_ns FROM chunks WHERE body LIKE '%october%'").fetchone(), (ns(oct_iso),))
        self.assertEqual(db.execute("SELECT said_ns FROM chunks WHERE body LIKE '%untouched%'").fetchone(), (None,))
        # Subsequent refresh does not re-read unchanged chats.
        self.assertEqual(writer.reindex(self.data, self.reg)["unchanged"], 2)

    def test_old_writer_cutting_a_grown_chat_is_repaired_on_next_refresh(self) -> None:
        oct_iso = "2026-10-05T10:00:00Z"
        nov_iso = "2026-11-10T10:00:00Z"
        chat = self.chats / "shared.jsonl"
        chat.write_text(
            json.dumps({"type": "user", "timestamp": oct_iso, "message": {"content": "first sparrow"}}) + "\n",
            encoding="utf-8",
        )
        writer.reindex(self.data, self.reg)

        # Chat grows, then an older writer (1.3.1) indexes it cut off and without said_ns.
        tool = json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "x" * 5000}]}}) + "\n"
        tail = json.dumps({"type": "user", "timestamp": nov_iso, "message": {"content": "final goldcrest"}}) + "\n"
        with chat.open("a", encoding="utf-8") as handle:
            handle.write(tool + tail)
        with mock.patch.object(writer, "extract_from_binary_stream", return_value=("first sparrow", "first sparrow")):
            writer.reindex(self.data, self.reg)
        db = sqlite3.connect(self.data / "index.db")
        db.execute("UPDATE chunks SET said_ns=NULL")
        db.commit()
        db.close()
        self.assertEqual(search.internal_search(self.data / "index.db", {"query": "goldcrest"}, self.reg)["count"], 0)

        # Next refresh by the new writer sees NULL said_ns on ordinal 0 and reads the full chat again.
        summary = writer.reindex(self.data, self.reg)
        self.assertEqual(summary["replacements"], 1)
        hits = search.internal_search(self.data / "index.db", {"query": "goldcrest"}, self.reg)["results"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["modified_time"], nov_iso)

    def test_a_passage_has_the_newest_time_in_it_also_if_the_time_goes_back(self) -> None:
        rows = [("2026-10-05T10:00:00Z", "first sparrow"), ("2026-10-05T09:30:00Z", "second wren")]
        lines = [json.dumps({"type": "user", "timestamp": when, "message": {"content": text}}) for when, text in rows]
        (self.chats / "back.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        writer.reindex(self.data, self.reg)
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT said_ns FROM chunks").fetchall(), [(ns("2026-10-05T10:00:00Z"),)])

    def test_a_strange_time_never_costs_the_chat(self) -> None:
        # The first one is the empty date of programs written in Go. SQLite has no number for the first three.
        strange = ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2262-05-01T00:00:00Z", "1969-12-31T00:00:00Z", 5)
        for number, when in enumerate(strange):
            line = json.dumps({"type": "user", "timestamp": when, "message": {"content": f"swallow{number}"}})
            (self.chats / f"odd{number}.jsonl").write_text(line + "\n", encoding="utf-8")
        (self.docs / "note.md").write_text("plain note\n", encoding="utf-8")
        summary = writer.reindex(self.data, self.reg)
        self.assertEqual((summary["indexed"], summary["complete"]), (len(strange) + 1, True))
        for number, when in enumerate(strange):
            with self.subTest(when=when):
                hits = search.internal_search(self.data / "index.db", {"query": f"swallow{number}"}, self.reg)["results"]
                changed = (self.chats / f"odd{number}.jsonl").stat().st_mtime
                self.assertEqual(len(hits), 1)
                self.assertAlmostEqual(hits[0]["mtime"], changed, places=3)

    def test_unchanged_chats_without_times_are_not_read_again(self) -> None:
        oct_iso = "2026-10-05T10:00:00Z"
        dated = self.chats / "dated.jsonl"
        dated.write_text(
            json.dumps({"type": "user", "timestamp": oct_iso, "message": {"content": "dated message"}}) + "\n",
            encoding="utf-8",
        )
        timeless = self.chats / "timeless.jsonl"
        timeless.write_text(
            json.dumps({"type": "user", "message": {"content": "timeless skylark"}}) + "\n",
            encoding="utf-8",
        )
        doc = self.docs / "note.md"
        doc.write_text("plain note\n", encoding="utf-8")

        writer.reindex(self.data, self.reg)
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        self.assertEqual(
            db.execute("SELECT said_ns FROM chunks WHERE body LIKE '%skylark%'").fetchone(),
            (0,),
        )
        # Search treats 0 like NULL (falls back to file date).
        hits = search.internal_search(self.data / "index.db", {"query": "skylark", "since": "24h"}, self.reg)["results"]
        self.assertEqual([h["path"] for h in hits], [str(timeless)])
        self.assertAlmostEqual(hits[0]["mtime"], timeless.stat().st_mtime, places=3)

        # Nothing is read again when nothing changed, including the chat without timestamps.
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=AssertionError("read again")):
            summary = writer.reindex(self.data, self.reg)
        self.assertEqual(summary["unchanged"], 3)
        self.assertEqual(summary["replacements"], 0)


class SearchOwnDatesTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.chats = self.base / "chats"
        self.docs = self.base / "docs"
        self.data = self.base / "data"
        self.chats.mkdir()
        self.docs.mkdir()
        self.reg = config.default_config([
            {"id": "tx", "root": str(self.chats), "kind": "claude", "transcript": True, "visibility": "private"},
            {"id": "docs", "root": str(self.docs), "kind": "doc", "visibility": "local"},
        ])
        self.now = int(time.time())

    def iso_days_ago(self, days: int) -> tuple[str, int]:
        ts = self.now - days * 86400
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), ts

    def write_claude(self, name: str, messages: list[tuple[str | None, str]], file_mtime: int) -> Path:
        path = self.chats / name
        lines = []
        for ts, text in messages:
            row: dict[str, object] = {"type": "user", "message": {"content": text}}
            if ts is not None:
                row["timestamp"] = ts
            lines.append(json.dumps(row) + "\n")
        path.write_text("".join(lines), encoding="utf-8")
        os.utime(path, (file_mtime, file_mtime))
        return path

    def find(self, query: str, **extra: object) -> dict:
        return search.internal_search(self.data / "index.db", {"query": query, **extra}, self.reg)

    def test_three_month_chat_dates_since_recent_and_hybrid_age(self) -> None:
        m1_iso, m1_s = self.iso_days_ago(75)
        m2_iso, m2_s = self.iso_days_ago(40)
        m3_iso, m3_s = self.iso_days_ago(2)
        mid_iso, mid_s = self.iso_days_ago(15)
        pad = ("discussion notes about the service layout " * 25 + "\n") * 5

        long_chat = self.write_claude(
            "long.jsonl",
            [
                (m1_iso, pad + "autumnbeacon sharedtopic\n" + pad),
                (m2_iso, pad + "novemberbeacon sharedtopic\n" + pad),
                (m3_iso, pad + "winterbeacon sharedtopic\n" + pad),
            ],
            self.now,
        )
        # A second chat whose matching passage was said 15 days ago (file also 15 days ago).
        mid_chat = self.write_claude(
            "mid.jsonl",
            [(mid_iso, pad + "autumnbeacon midbeacon\n" + pad)],
            mid_s,
        )
        writer.reindex(self.data, self.reg)

        # 1. Every hit in the three-month chat shows the date of its own passage, not today.
        for word, expected_iso, expected_s in (
            ("autumnbeacon", m1_iso, m1_s),
            ("novemberbeacon", m2_iso, m2_s),
            ("winterbeacon", m3_iso, m3_s),
        ):
            with self.subTest(word=word):
                hits = [r for r in self.find(word, ranking="bm25")["results"] if r["path"] == str(long_chat)]
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["modified_time"], expected_iso)
                self.assertEqual(hits[0]["mtime"], float(expected_s))

        # 2. since 7d finds only the passage from the last week even though the file changed today.
        self.assertEqual(self.find("autumnbeacon", since="7d")["results"], [])
        self.assertEqual(self.find("novemberbeacon", since="7d")["results"], [])
        recent_only = self.find("winterbeacon", since="7d")["results"]
        self.assertEqual([r["path"] for r in recent_only], [str(long_chat)])
        self.assertEqual(recent_only[0]["modified_time"], m3_iso)

        # Metadata bridge (filename + passage word) also drops passages said before since.
        self.assertEqual(self.find("long autumnbeacon", since="7d")["results"], [])
        self.assertEqual([r["path"] for r in self.find("long winterbeacon", since="7d")["results"]], [str(long_chat)])

        # Chat without any timestamps falls back to its file date.
        bare_chat = self.write_claude("bare.jsonl", [(None, "barebeacon fallback")], self.now - 3600)
        writer.reindex(self.data, self.reg)
        bare_hits = self.find("barebeacon", since="24h")["results"]
        self.assertEqual([r["path"] for r in bare_hits], [str(bare_chat)])
        self.assertEqual(bare_hits[0]["mtime"], float(self.now - 3600))

        # Verify file date check stays in SQL as the quick first filter alongside c.said_ns.
        logged: list[str] = []

        class Recording(sqlite3.Connection):
            def execute(self, sql, parameters=()):
                logged.append(sql)
                return super().execute(sql, parameters)

        with mock.patch.object(
            search,
            "connect",
            side_effect=lambda p, write=False: sqlite3.connect(f"file:{p}?mode=ro", uri=True, factory=Recording),
        ):
            self.find("winterbeacon", since="7d")
        fts_sql = next(s for s in logged if "chunks_fts MATCH" in s)
        self.assertIn("d.mtime_ns>=?", fts_sql)
        self.assertIn("c.said_ns", fts_sql)

        # 3. ranking=recent sorts by when it was said:
        # For autumnbeacon, mid_chat (15 days ago) must rank ahead of long_chat's 75-day-old passage
        # even though long_chat was modified today.
        rec_autumn = self.find("autumnbeacon", ranking="recent")["results"]
        self.assertEqual([r["path"] for r in rec_autumn], [str(mid_chat), str(long_chat)])
        self.assertEqual([r["modified_time"] for r in rec_autumn], [mid_iso, m1_iso])

        # With max_per_doc=3 on the three-month chat, recent orders its passages newest-said first.
        rec_multi = self.find("sharedtopic", ranking="recent", max_per_doc=3)["results"]
        self.assertEqual([r["modified_time"] for r in rec_multi], [m3_iso, m2_iso, m1_iso])

        # With max_per_doc=1, recent picks the newest matching passage of the long chat.
        rec_one = self.find("sharedtopic", ranking="recent", max_per_doc=1)["results"]
        self.assertEqual(len(rec_one), 1)
        self.assertEqual(rec_one[0]["modified_time"], m3_iso)

        # 4. In hybrid ranking, the 75-day-old passage in today's chat does not get a new-file bonus,
        # so the identical-BM25 passage from 15 days ago beats it.
        hyb = self.find("autumnbeacon", ranking="hybrid")["results"]
        self.assertEqual([r["path"] for r in hyb], [str(mid_chat), str(long_chat)])

        # 5. timeline and status stay unchanged (timeline still uses file mtime).
        tl = search.internal_timeline(self.data / "index.db", {"since": "24h"}, self.reg)["results"]
        self.assertEqual([r["path"] for r in tl], [str(long_chat), str(bare_chat)])
        self.assertEqual(tl[0]["mtime"], float(self.now))
        st = search.internal_status(self.data / "index.db", self.reg)
        self.assertEqual(st["files"], 3)

    def test_since_finds_the_words_of_today_in_a_passage_that_began_earlier(self) -> None:
        began, _ = self.iso_days_ago(20)
        ended, _ = self.iso_days_ago(1)
        self.write_claude("mixed.jsonl", [(began, "first sparrow"), (ended, "final goldcrest")], self.now)
        writer.reindex(self.data, self.reg)
        hits = self.find("goldcrest", since="7d")["results"]
        self.assertEqual([hit["modified_time"] for hit in hits], [ended])

    def test_a_document_in_two_folders_shows_the_date_of_the_copy_it_names(self) -> None:
        deep, short = self.docs / "very" / "deep" / "folder" / "plan.md", self.docs / "plan.md"
        deep.parent.mkdir(parents=True)
        for path, days in ((deep, 400), (short, 2)):  # the longer path is found first, the shorter one is shown
            path.write_text("the swallow flies at dawn\n", encoding="utf-8")
            os.utime(path, (self.now - days * 86400,) * 2)
            writer.reindex(self.data, self.reg)
        for ranking in ("hybrid", "bm25", "recent"):
            for most in (1, 3):
                with self.subTest(ranking=ranking, max_per_doc=most):
                    hits = self.find("swallow", ranking=ranking, max_per_doc=most)["results"]
                    self.assertEqual([hit["path"] for hit in hits], [str(short)])
                    self.assertEqual(hits[0]["mtime"], float(self.now - 2 * 86400))

    def test_new_search_works_on_old_index_without_said_ns_column(self) -> None:
        m1_iso, _ = self.iso_days_ago(50)
        chat = self.write_claude("legacy.jsonl", [(m1_iso, "legacybeacon bridgeword")], self.now - 3600)
        writer.reindex(self.data, self.reg)

        # Rebuild chunks without the said_ns column to mirror a 1.3 or 1.4 database.
        db = sqlite3.connect(self.data / "index.db")
        db.executescript(
            """
            CREATE TABLE chunks_old(
                id INTEGER PRIMARY KEY,
                document_id INTEGER,
                ordinal INTEGER,
                body TEXT,
                start_line INTEGER,
                end_line INTEGER,
                section_heading TEXT
            );
            INSERT INTO chunks_old SELECT id, document_id, ordinal, body, start_line, end_line, section_heading FROM chunks;
            DROP TABLE chunks;
            ALTER TABLE chunks_old RENAME TO chunks;
            INSERT INTO chunks_fts(chunks_fts) VALUES('rebuild');
            """
        )
        db.commit()
        db.close()

        for extra in (
            {"ranking": "hybrid"},
            {"ranking": "bm25"},
            {"ranking": "recent"},
            {"ranking": "recent", "max_per_doc": 3},
            {"since": "24h"},
            {"syntax": "boolean"},
        ):
            with self.subTest(extra=extra):
                res = self.find("legacybeacon", **extra)
                self.assertEqual([r["path"] for r in res["results"]], [str(chat)])
                self.assertEqual(res["results"][0]["mtime"], float(self.now - 3600))

        # Metadata bridge (filename + body word) also works without said_ns.
        bridged = self.find("legacy bridgeword", since="24h")
        self.assertEqual([r["path"] for r in bridged["results"]], [str(chat)])

    def test_copy_dedup_preserves_passage_date(self) -> None:
        old_iso, old_s = self.iso_days_ago(60)
        mirror = self.base / "mirror-long-chats"
        mirror.mkdir()
        reg = config.default_config([
            {"id": "orig", "root": str(self.chats), "kind": "claude", "transcript": True, "visibility": "private"},
            {"id": "mirror", "root": str(mirror), "kind": "claude", "transcript": True, "visibility": "private"},
        ])
        body = json.dumps({"type": "user", "timestamp": old_iso, "message": {"content": "dedupbeacon unique"}}) + "\n"
        c_mirror = mirror / "same.jsonl"
        c_mirror.write_text(body, encoding="utf-8")
        os.utime(c_mirror, (self.now, self.now))
        writer.reindex(self.data, reg)
        c_orig = self.chats / "same.jsonl"
        c_orig.write_text(body, encoding="utf-8")
        os.utime(c_orig, (self.now, self.now))
        writer.reindex(self.data, reg)

        hits = search.internal_search(self.data / "index.db", {"query": "dedupbeacon", "limit": 1}, reg)["results"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["path"], str(c_orig))
        self.assertEqual(hits[0]["mtime"], float(old_s))


if __name__ == "__main__":
    unittest.main()

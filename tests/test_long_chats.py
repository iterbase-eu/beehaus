"""Every word of a long chat is found, and it opens at the hit without reading the whole file again."""

from __future__ import annotations

import io
import json
import os
import random
import sqlite3
import sys
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, extract, guards, policy, search, writer

NOW = 1_700_000_000.0


def said(text: str) -> bytes:
    return (json.dumps({"type": "user", "message": {"content": text}}) + "\n").encode()


def tool_output(size: int) -> bytes:
    content = [{"type": "tool_result", "content": "x" * size}]
    return (json.dumps({"type": "user", "message": {"content": content}}) + "\n").encode()


class LongChatsCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.data = self.base / "data"
        (self.base / "chats").mkdir()
        self.chat = self.base / "chats" / "a.jsonl"
        self.reg = config.default_config([
            {"id": "tx", "root": str(self.base / "chats"), "kind": "claude", "transcript": True, "visibility": "private"},
        ])

    def limit(self, module: object, name: str, value: float) -> None:
        patcher = mock.patch.object(module, name, value, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, *lines: bytes) -> None:
        with self.chat.open("ab") as file:
            file.write(b"".join(lines))

    def refresh(self, **options: object) -> dict:
        return writer.reindex(self.data, self.reg, **options)

    def finds(self, word: str) -> bool:
        return search.internal_search(self.data / "index.db", {"query": word}, self.reg)["count"] > 0

    def read(self, **options: object) -> dict:
        return guards.read_guarded(
            str(self.chat), session=None, registry=self.reg, db_dir=self.data, require_session=False, **options
        )

    def remembered(self) -> dict:
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        return json.loads(db.execute("SELECT value FROM meta WHERE key='timeout_files'").fetchone()[0])


class LimitsTest(LongChatsCase):
    def test_a_chat_is_read_to_its_end(self) -> None:
        self.add(said("the first swallow"), *[tool_output(1000)] * 50, said("the last zebrafinch"))
        self.limit(extract, "TRANSCRIPT_MAX_BYTES", 20_000)
        self.refresh()
        self.assertTrue(self.finds("swallow"))
        self.assertTrue(self.finds("zebrafinch"))

    def test_reading_stops_when_there_is_enough_text(self) -> None:
        self.limit(extract, "CHAT_TEXT_MAX", 25)
        for kind, line in (
            ("claude", said),
            ("gemini-cli", lambda text: (json.dumps({"id": text, "type": "user", "content": text}) + "\n").encode()),
        ):
            with self.subTest(kind=kind):
                stream = io.BytesIO(line("one swallow") + line("two swallows here") + line("three zebrafinches"))
                _, text = extract.extract_from_binary_stream(stream, Path("a.jsonl"), kind)
                self.assertEqual(text, "one swallow\ntwo swallows here")

    def test_the_hash_is_for_the_whole_file_when_reading_stops_early(self) -> None:
        self.limit(extract, "CHAT_TEXT_MAX", 5)
        self.add(said("one swallow"), *[tool_output(1000)] * 5000)
        self.refresh()
        self.assertEqual(self.read()["content"], "one swallow")

    def test_a_chat_that_is_one_json_value_or_utf_16_keeps_its_limit(self) -> None:
        self.limit(extract, "TRANSCRIPT_MAX_BYTES", 3000)
        for name, kind, data in (
            ("a.json", "gemini-cli", json.dumps({"messages": [{"type": "user", "content": "swallow " * 1000}]}).encode()),
            ("a.jsonl", "claude", (said("swallow").decode() + said("zebrafinch " * 200).decode()).encode("utf-16")),
        ):
            with self.subTest(name=name):
                _, text = extract.extract_from_binary_stream(io.BytesIO(data), Path(name), kind)
                self.assertIn(text, ("", "swallow"))

    def test_a_huge_line_is_left_out_without_holding_it(self) -> None:
        self.limit(extract, "CHAT_LINE_MAX", 1024 * 1024)
        self.add(said("one swallow"), tool_output(40 * 1024 * 1024), said("three zebrafinches"))
        with self.chat.open("rb") as stream:
            tracemalloc.start()
            _, text = extract.extract_from_binary_stream(stream, self.chat, "claude")
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        self.assertEqual(text, "one swallow\nthree zebrafinches")
        self.assertLess(peak, 10 * 1024 * 1024)

    def test_a_line_of_exactly_the_limit_stays(self) -> None:
        for ending in (b"\n", b""):
            line = said("one swallow").rstrip(b"\n")
            for spare, expected in ((0, "0\none swallow\ntwo"), (-1, "0\ntwo")):
                with self.subTest(ending=ending, spare=spare):
                    with mock.patch.object(extract, "CHAT_LINE_MAX", len(line) + spare):
                        stream = io.BytesIO(said("0") + line + b"\n" + said("two").rstrip(b"\n") + ending)
                        self.assertEqual(extract.extract_from_binary_stream(stream, self.chat, "claude")[1], expected)

    def test_line_endings_and_byte_order_mark(self) -> None:
        lines = said("one") + said("caf\u00e9 two")
        for data in (lines, lines.replace(b"\n", b"\r\n"), lines.replace(b"\n", b"\r"), b"\xef\xbb\xbf" + lines, b"{}\n" + lines):
            with self.subTest(data=data[:5]):
                self.assertEqual(
                    extract.extract_from_binary_stream(io.BytesIO(data), self.chat, "claude")[1], "one\ncaf\u00e9 two"
                )

    def test_nul_characters_after_the_first_line_are_one_damaged_line(self) -> None:
        zeros = b"\x00" * 5000
        for damaged in (zeros, zeros + b"\n", said("lost")[:20] + zeros + said("lost")):
            with self.subTest(damaged=damaged[:3], size=len(damaged)), mock.patch.object(extract, "CHAT_LINE_MAX", 3000):
                stream = io.BytesIO(said("one swallow") + damaged + b"\n" + said("two zebrafinches"))
                _, text = extract.extract_from_binary_stream(stream, self.chat, "claude")
                self.assertEqual(text, "one swallow\ntwo zebrafinches")
        self.chat.write_bytes(zeros + b"\n" + said("one swallow"))
        self.refresh()
        self.assertEqual(self.remembered()[str(self.chat)]["reason"], "binary-nul")

    def test_short_first_line_before_nul_damage_keeps_the_chat(self) -> None:
        for head in (b"{}\n", b"\n", b"\xef\xbb\xbf\n"):
            with self.subTest(head=head):
                stream = io.BytesIO(head + b"\x00" * 100 + b"\n" + said("one swallow"))
                _, text = extract.extract_from_binary_stream(stream, self.chat, "claude")
                self.assertEqual(text, "one swallow")

    def test_utf16_keeps_unicode_line_separators_inside_json(self) -> None:
        for sep in ("\u2028", "\u2029", "\u0085"):
            with self.subTest(sep=repr(sep)):
                raw = (
                    json.dumps({"type": "user", "message": {"content": f"before{sep}swallow"}}, ensure_ascii=False)
                    + "\r\n"
                    + json.dumps({"type": "user", "message": {"content": "second kestrel"}})
                    + "\n"
                )
                _, text = extract.extract_from_binary_stream(io.BytesIO(raw.encode("utf-16")), self.chat, "claude")
                self.assertEqual(text, f"before{sep}swallow\nsecond kestrel")

    def test_no_chat_is_left_out_because_of_its_size(self) -> None:
        self.limit(writer, "CHAT_MAX_BYTES", 10)
        self.add(said("one zebrafinch"))
        self.assertEqual(self.refresh()["skipped"], 0)
        self.assertTrue(self.finds("zebrafinch"))

    def test_ten_million_characters_without_a_secret_and_in_time(self) -> None:
        secret = "ghp_11223344556677889900AaBbCcDdEeFf"
        line = said("some plain words about a build that failed again and why\n" * 175)
        self.add(tool_output(33 * 1024 * 1024), *[line] * 1000, said(f"token = {secret} zebrafinch"))
        started = time.monotonic()
        self.refresh()
        self.assertLess(time.monotonic() - started, 60)
        self.assertTrue(self.finds("zebrafinch"))
        with sqlite3.connect(self.data / "index.db") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM chunks WHERE instr(body, ?)", (secret,)).fetchone(), (0,))
            self.assertGreater(db.execute("SELECT sum(length(body)) FROM chunks").fetchone()[0], 10_000_000)
        db.close()
        self.assertEqual(search.internal_status(self.data / "index.db", self.reg)["files"], 1)
        center = {"path": str(self.chat)}
        self.assertEqual(search.internal_timeline(self.data / "index.db", center, self.reg)["count"], 1)


class ChatInUseTest(LongChatsCase):
    def during_reading(self, change: object) -> object:
        """Return a patch that changes the chat once, while the first refresh is busy with it."""
        real, todo = writer.redact_text, [change]

        def redact(text: str) -> str:
            while todo:
                todo.pop()()
            return real(text)

        return mock.patch.object(writer, "redact_text", side_effect=redact)

    def test_a_chat_that_grows_while_it_is_read_is_indexed_as_it_was(self) -> None:
        self.add(said("one swallow"))
        size = self.chat.stat().st_size
        with self.during_reading(lambda: self.add(said("two zebrafinches"))):
            summary = self.refresh()
        self.assertTrue(summary["complete"])
        self.assertTrue(self.finds("swallow"))
        with sqlite3.connect(self.data / "index.db") as db:
            self.assertEqual(db.execute("SELECT size_bytes FROM documents").fetchone(), (size,))
        db.close()
        self.assertTrue(self.read()["appended"])
        self.assertEqual(self.refresh()["changed"], 1)
        self.assertTrue(self.finds("zebrafinches"))

    def test_only_the_bytes_of_the_first_moment_are_read_and_hashed(self) -> None:
        self.add(said("one swallow"))
        first = self.chat.read_bytes()
        real = extract.extract_from_binary_stream

        def grow_first(stream: object, path: Path, kind: str) -> tuple[str, str]:
            self.add(said("two zebrafinches"))
            return real(stream, path, kind)

        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=grow_first):
            self.refresh()
        self.assertFalse(self.finds("zebrafinches"))
        with sqlite3.connect(self.data / "index.db") as db:
            self.assertEqual(
                db.execute("SELECT sha256 FROM documents").fetchone(), (extract.hashlib.sha256(first).hexdigest(),)
            )
        db.close()

    def test_a_chat_that_shrinks_or_is_replaced_while_it_is_read_is_an_error(self) -> None:
        def shrink() -> None:
            self.chat.write_bytes(said("x"))

        def replace() -> None:
            other = self.base / "other"
            other.write_bytes(self.chat.read_bytes() * 2)
            os.replace(other, self.chat)

        self.add(said("one swallow"))
        self.refresh()
        for change in (shrink, replace):
            with self.subTest(change=change.__name__):
                self.add(said("two zebrafinches"))
                with self.during_reading(change):
                    summary = self.refresh()
                self.assertFalse(summary["complete"])
                self.assertTrue(self.finds("swallow"))
                self.assertFalse(self.finds("zebrafinches"))

    def test_a_slow_chat_waits_20_times_as_long_as_it_took(self) -> None:
        self.limit(writer, "SLOW_SECONDS", 0.0)
        self.add(said("one swallow"))
        self.refresh(now_ts=NOW)
        entry = self.remembered()[str(self.chat)]
        self.assertEqual((entry["reason"], entry["recorded_at"]), ("slow-chat", NOW))
        self.add(said("two zebrafinches"))
        for part in (0.3, 0.9):  # the entry has to live through the refreshes in between
            summary = self.refresh(now_ts=NOW + 20 * entry["timeout"] * part)
            self.assertEqual((summary["unchanged"], summary["changed"], summary["skipped"]), (1, 0, 0))
        self.assertTrue(self.finds("swallow"))
        self.assertFalse(self.finds("zebrafinches"))
        self.assertEqual(self.refresh(now_ts=NOW + 20 * entry["timeout"] + 0.001)["changed"], 1)
        self.assertTrue(self.finds("zebrafinches"))

    def test_a_person_does_not_wait_for_a_slow_chat(self) -> None:
        self.limit(writer, "SLOW_SECONDS", 0.0)
        self.limit(writer, "SLOW_WAIT", 1e9)
        self.add(said("one swallow"))
        self.refresh(now_ts=NOW)
        self.add(said("two zebrafinches"))
        self.assertEqual(self.refresh(now_ts=NOW)["changed"], 0)
        self.assertEqual(self.refresh(now_ts=NOW, retry_remembered=True)["changed"], 1)

    def test_a_chat_in_use_that_ran_into_the_time_limit_waits_too(self) -> None:
        self.limit(writer, "SLOW_SECONDS", 0.1)
        self.add(said("one swallow"))
        self.refresh(now_ts=NOW)
        self.add(said("two zebrafinches"))
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=lambda *_: time.sleep(5)):
            self.refresh(now_ts=NOW, file_timeout_seconds=0.2)
        self.add(said("three goldcrests"))
        self.refresh(now_ts=NOW + 3.9)
        self.assertTrue(self.finds("swallow"))
        self.assertFalse(self.finds("goldcrests"))
        self.refresh(now_ts=NOW + 4.1)
        self.assertTrue(self.finds("goldcrests"))

    def test_a_chat_that_ran_out_of_memory_keeps_old_passages_waits_and_shows_in_status(self) -> None:
        self.limit(writer, "SLOW_SECONDS", 0.1)
        self.add(said("one swallow"))
        self.refresh(now_ts=NOW)
        self.add(said("two zebrafinches"))
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=MemoryError):
            first = self.refresh(now_ts=NOW, file_timeout_seconds=0.2)
        self.assertTrue(first["complete"])
        self.assertEqual(first["skipped"], 1)
        self.assertTrue(self.finds("swallow"))
        self.assertFalse(self.finds("zebrafinches"))
        self.assertEqual(self.remembered()[str(self.chat)]["reason"], "file-memory")
        status = search.internal_status(self.data / "index.db", self.reg)
        self.assertEqual(status["skipped_items"], [{"name": self.chat.name, "reason": "file-memory"}])
        # Unchanged file stays skipped without retrying during background refresh
        self.assertEqual(self.refresh(now_ts=NOW + 1.0, file_timeout_seconds=0.2)["skipped"], 1)
        # Changed file still waits 20x the time limit before a background refresh retries it
        self.add(said("three goldcrests"))
        self.refresh(now_ts=NOW + 3.9, file_timeout_seconds=0.2)
        self.assertTrue(self.finds("swallow"))
        self.assertFalse(self.finds("goldcrests"))
        self.refresh(now_ts=NOW + 4.1, file_timeout_seconds=0.2)
        self.assertTrue(self.finds("goldcrests"))
        # Manual refresh does not wait
        self.add(said("four wrens"))
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=MemoryError):
            self.refresh(now_ts=NOW + 10.0, file_timeout_seconds=0.2)
        self.assertEqual(self.refresh(now_ts=NOW + 10.5, file_timeout_seconds=0.2, retry_remembered=True)["changed"], 1)
        self.assertTrue(self.finds("wrens"))

    def test_an_inplace_overwrite_while_reading_heals_on_the_next_refresh(self) -> None:
        old_block = said("old swallow " + "a" * 500) * 3000
        new_block = said("new zebrafinch " + "b" * 500) * 3005
        self.chat.write_bytes(old_block)
        orig_readinto = extract.FirstBytes.readinto
        swapped = [False]

        def overwrite_mid_read(stream_self: extract.FirstBytes, buf: object) -> int:
            count = orig_readinto(stream_self, buf)
            if not swapped[0]:
                swapped[0] = True
                self.chat.write_bytes(new_block)
            return count

        with mock.patch.object(extract.FirstBytes, "readinto", overwrite_mid_read):
            self.refresh()
        self.assertEqual(self.refresh()["changed"], 1)
        self.assertTrue(self.finds("zebrafinch"))
        self.assertFalse(self.finds("swallow"))
        _, expected_text = extract.extract(self.chat, "claude")
        with sqlite3.connect(self.data / "index.db") as db:
            doc_id = db.execute("SELECT id FROM documents").fetchone()[0]
            lines, total = writer.lines_from_passages(db, doc_id, 1, 5000)
        db.close()
        self.assertEqual(("\n".join(lines), total), (expected_text, expected_text.count("\n") + 1))

    def test_a_forgotten_slow_chat_leaves_no_trace(self) -> None:
        self.limit(writer, "SLOW_SECONDS", 0.0)
        self.add(said("one swallow"))
        self.refresh(now_ts=NOW)
        self.assertIn(str(self.chat), self.remembered())
        policy.forget_path(self.data, self.chat, roots=[str(self.chat.parent)])
        self.assertEqual(self.remembered(), {})

    def test_an_older_index_gets_the_rest_of_a_long_chat(self) -> None:
        self.add(said("one swallow"), tool_output(5000), said("two zebrafinches"))
        with mock.patch.object(writer, "extract_from_binary_stream", return_value=("a", "one swallow")):
            self.refresh()
        db = sqlite3.connect(self.data / "index.db")
        db.execute("DELETE FROM meta WHERE key='whole_chats'")
        db.commit()
        db.close()
        self.limit(writer, "TRANSCRIPT_MAX_BYTES", 1000)
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=OSError):
            self.refresh()  # it did not work the first time
        self.assertFalse(self.finds("zebrafinches"))
        self.refresh()
        self.assertTrue(self.finds("zebrafinches"))
        self.assertEqual(self.refresh()["unchanged"], 1)


class PassagesTest(LongChatsCase):
    PARTS = ("word ", "\u00e9t\u00e9 ", "\n", "\n\n", "```\n", "a" * 700, " " * 90, "\r\n", "\r", "\x0c", "\u2028", "# x\n", "\n" * 50)

    def text(self, rng: random.Random) -> str:
        parts = rng.sample(self.PARTS, rng.randint(1, 6))
        text = "".join(rng.choice(parts) * rng.randint(1, 40) for _ in range(rng.randint(1, 60)))
        return text[: rng.randint(1, 60_000)] + rng.choice(("", "", "\n", "\n\n", "end"))

    def test_the_lines_are_those_of_the_full_text(self) -> None:
        rng = random.Random(5)
        fixed = ["a" * 20_000, "\n" * 20_000, "a", "\n", "a" * 3500 + "\n", "a" * 3499 + "\n\n", ("b" * 79 + "\n") * 300]
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        writer.create_schema(db)
        for number, text in enumerate(fixed + [self.text(rng) for _ in range(400)]):
            rows = [(number, i, *chunk[:3]) for i, chunk in enumerate(writer.chunk_text(text, track_headings=False))]
            db.executemany("INSERT INTO chunks(document_id, ordinal, body, start_line, end_line) VALUES(?,?,?,?,?)", rows)
            lines = text.split("\n")
            windows = [(1, 1), (1, 2000), (len(lines), 1), (len(lines) + 1, 5)]
            windows += [(rng.randint(1, len(lines)), rng.choice((1, 2, 7, 200))) for _ in range(12)]
            for offset, limit in windows:
                expected = lines[offset - 1 : offset - 1 + limit], len(lines)
                if writer.lines_from_passages(db, number, offset, limit) != expected:
                    self.fail(f"text {number}, offset {offset}, limit {limit}")

    def test_only_the_passages_that_are_needed_are_loaded(self) -> None:
        self.add(said("\n".join(f"line {number}" for number in range(1, 20_001))))
        self.refresh()
        db = sqlite3.connect(self.data / "index.db")
        self.addCleanup(db.close)
        db.execute("UPDATE chunks SET body='broken' WHERE ordinal BETWEEN 1 AND 20")
        self.assertEqual(writer.lines_from_passages(db, 1, 15_000, 2), (["line 15000", "line 15001"], 20_000))
        self.assertIsNone(writer.lines_from_passages(db, 1, 1, 2000))
        self.assertIsNone(writer.lines_from_passages(db, 99, 1, 1))

    def test_a_long_chat_is_not_read_again(self) -> None:
        self.add(said("\n".join(f"line {number}" for number in range(1, 5001))))
        self.refresh()
        self.limit(guards, "TRANSCRIPT_MAX_BYTES", 1000)
        with mock.patch.object(guards, "extract_from_binary_stream", side_effect=AssertionError("read the file")):
            read = self.read(offset=4000, limit_lines=2)
            past = self.read(offset=9000)
        self.assertEqual((read["content"], read["total_lines"], read["has_more"]), ("line 4000\nline 4001", 5000, True))
        self.assertEqual((past["content"], past["returned_lines"], past["has_more"]), ("", 0, False))
        self.add(said("one more"))
        self.assertTrue(self.read()["appended"])

    def test_a_compressed_chat_counts_as_long_at_an_eighth_of_the_size(self) -> None:
        row = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "one swallow\n" * 200}]}
        data = (json.dumps({"type": "response_item", "payload": row}) + "\n").encode()
        packed = b"\x28\xb5\x2f\xfd\xa0" + len(data).to_bytes(4, "little") + (len(data) << 3 | 1).to_bytes(3, "little") + data
        self.reg["sources"][0].update(kind="codex", include_patterns=["*.jsonl.zst"])
        self.chat = self.chat.with_name("rollout-a.jsonl.zst")
        self.chat.write_bytes(packed)
        self.refresh()
        with mock.patch.object(guards, "extract_from_binary_stream", side_effect=ZeroDivisionError):
            with mock.patch.object(guards, "TRANSCRIPT_MAX_BYTES", 8 * len(packed) - 8):
                self.assertEqual(self.read(limit_lines=1)["content"], "one swallow")
            with mock.patch.object(guards, "TRANSCRIPT_MAX_BYTES", 8 * len(packed)), self.assertRaises(ZeroDivisionError):
                self.read()

    def test_a_long_chat_stays_readable_when_a_refresh_came_after_the_search(self) -> None:
        self.add(said("one swallow\n" * 200))
        self.refresh()
        self.limit(guards, "TRANSCRIPT_MAX_BYTES", 1000)
        session = guards.ReadSession()
        found = search.internal_search(self.data / "index.db", {"query": "swallow"}, self.reg)
        session.grant_from_results(found["results"], generation_id="g", policy_version=1)
        self.add(said("two zebrafinches"))
        self.refresh()
        read = guards.read_guarded(str(self.chat), session=session, registry=self.reg, db_dir=self.data, limit_lines=300)
        self.assertIn("two zebrafinches", read["content"])

    def test_the_guards_of_a_long_chat(self) -> None:
        self.add(said("one swallow\n" * 200))
        self.refresh()
        self.limit(guards, "TRANSCRIPT_MAX_BYTES", 1000)
        data = self.chat.read_bytes()

        def refused(code: str, **options: object) -> None:
            with self.assertRaises(guards.GuardError) as caught:
                guards.read_guarded(str(self.chat), **{
                    "session": None, "registry": self.reg, "db_dir": self.data, "require_session": False, **options})
            self.assertEqual(caught.exception.code, code)

        refused("NOT_GRANTED", session=guards.ReadSession(), require_session=True)
        self.chat.write_bytes(data[:-10])
        refused("CONTENT_CHANGED")
        other = self.base / "other"
        other.write_bytes(data)
        os.replace(other, self.chat)
        refused("CONTENT_CHANGED")
        other.write_bytes(data)
        self.chat.unlink()
        refused("NOT_FOUND")
        self.chat.symlink_to(other)
        refused("SYMLINK_REJECTED")
        self.chat.unlink()
        self.chat.write_bytes(data)
        policy.forget_path(self.data, self.chat, purge_index=False, roots=[str(self.chat.parent)])
        refused("FORGOTTEN")

    def test_secrets_are_removed_once_more(self) -> None:
        self.add(said("one swallow\n" * 200))
        self.refresh()
        self.limit(guards, "TRANSCRIPT_MAX_BYTES", 1000)
        secret = "ghp_11223344556677889900AaBbCcDdEeFf"
        with sqlite3.connect(self.data / "index.db") as db:
            db.execute("UPDATE chunks SET body=? WHERE ordinal=0", (f"token = {secret}\nplain",))
        db.close()
        self.assertEqual(self.read()["content"], "token = [removed: GITHUB]\nplain")


if __name__ == "__main__":
    unittest.main()

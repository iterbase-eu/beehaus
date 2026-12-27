"""Tests for unswallowable and size-scaled timeouts, skipped status,
home-parent refusal, forget lock/WAL checkpoint/revival race, and fast forgotten matching."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, extract, guards, mcp_server, policy, redact, search, writer


class TimeoutsAndForgetRacesTest(unittest.TestCase):
    def test_processing_timeout_cannot_be_swallowed_by_except_exception(self):
        self.assertTrue(issubclass(extract.ProcessingTimeout, BaseException))
        self.assertFalse(issubclass(extract.ProcessingTimeout, Exception))

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"
            slow = docs / "slow.md"
            slow.write_text("SWALLOW_PROBE alpha\n", encoding="utf-8")
            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])

            real_redact = redact.redact_text

            def swallowing_slow_redact(text: str) -> str:
                if "SWALLOW_PROBE" in text:
                    try:
                        re.search(r"(a+)+$", "a" * 45 + "!")
                    except Exception:
                        # Must NOT be able to catch ProcessingTimeout!
                        return "SWALLOWED"
                return real_redact(text)

            t0 = time.monotonic()
            with mock.patch.object(writer, "redact_text", side_effect=swallowing_slow_redact):
                summary = writer.reindex(db_dir, reg, file_timeout_seconds=0.25)
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(summary["indexed"], 0)
            self.assertGreaterEqual(summary["skipped"], 1)

            # Index normally, then confirm read_guarded also catches ProcessingTimeout despite inner except Exception
            writer.reindex(db_dir, reg)
            with mock.patch.object(guards, "redact_text", side_effect=swallowing_slow_redact):
                with self.assertRaises(guards.GuardError) as ctx:
                    guards.read_guarded(
                        str(slow),
                        session=None,
                        registry=reg,
                        db_dir=db_dir,
                        require_session=False,
                        read_timeout_seconds=0.25,
                    )
            self.assertEqual(ctx.exception.code, "READ_TIMEOUT")

    def test_size_scaled_timeout_and_30mb_chat_indexed_and_readable(self):
        self.assertEqual(writer.REFRESH_FILE_TIMEOUT_SECONDS, 5.0)
        self.assertEqual(guards.READ_FILE_TIMEOUT_SECONDS, 5.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(0), 5.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(10 * 1024 * 1024), 15.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(30 * 1024 * 1024), 35.0)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            chats = base / "claude_chats" / "proj-big"
            chats.mkdir(parents=True)
            db_dir = base / "db"
            big_chat = chats / "big30mb.jsonl"

            # Build an ordinary ~30.5 MB Claude JSONL transcript
            line_payload = json.dumps(
                {
                    "type": "assistant",
                    "message": {
                        "role": "assistant",
                        "content": "Routine build output line for large transcript scalability check. " * 24,
                    },
                }
            ) + "\n"
            first_line = json.dumps(
                {
                    "type": "user",
                    "message": {
                        "role": "user",
                        "content": "Investigate giant_chat_b2_marker in the 30MB session transcript.",
                    },
                }
            ) + "\n"
            target_bytes = 30 * 1024 * 1024 + 512 * 1024
            reps = (target_bytes - len(first_line)) // len(line_payload) + 1
            with big_chat.open("w", encoding="utf-8") as handle:
                handle.write(first_line)
                handle.write(line_payload * reps)
            self.assertGreaterEqual(big_chat.stat().st_size, 30 * 1024 * 1024)

            reg = config.default_config(
                [
                    {
                        "id": "claude-chats",
                        "root": str(base / "claude_chats"),
                        "kind": "claude",
                        "transcript": True,
                        "visibility": "private",
                    }
                ]
            )
            summary = writer.reindex(db_dir, reg)
            self.assertEqual(summary["indexed"], 1)
            self.assertEqual(summary["skipped"], 0)

            res = search.internal_search(db_dir / "index.db", {"query": "giant_chat_b2_marker"}, reg)
            self.assertEqual(res["count"], 1)

            rd = guards.read_guarded(
                str(big_chat),
                session=None,
                registry=reg,
                db_dir=db_dir,
                offset=1,
                limit_lines=5,
                require_session=False,
            )
            self.assertIn("giant_chat_b2_marker", rd["content"])

    def test_timed_out_file_cached_until_changed_and_status_lists_20_skipped_wrapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"
            cfg_dir = base / "cfg"
            slow = docs / "slow_b3.md"
            slow.write_text("B3_SLOW_TRIGGER initial\n", encoding="utf-8")
            good = docs / "good_b3.md"
            good.write_text("good_b3_content\n", encoding="utf-8")
            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])
            config.save_config(reg, cfg_dir)

            real_redact = redact.redact_text
            calls = 0

            def slow_redact(text: str) -> str:
                nonlocal calls
                if "B3_SLOW_TRIGGER" in text:
                    calls += 1
                    re.search(r"(a+)+$", "a" * 45 + "!")
                return real_redact(text)

            # 1. First refresh hits timeout and remembers (mtime, size, dev, ino)
            with mock.patch.object(writer, "redact_text", side_effect=slow_redact):
                s1 = writer.reindex(db_dir, reg, file_timeout_seconds=0.25)
            self.assertEqual(s1["indexed"], 1)
            self.assertEqual(calls, 1)

            # 2. Second refresh skips the unchanged slow file immediately without calling redact again
            t0 = time.monotonic()
            with mock.patch.object(writer, "redact_text", side_effect=slow_redact):
                s2 = writer.reindex(db_dir, reg, file_timeout_seconds=0.25)
            self.assertLess(time.monotonic() - t0, 0.2)
            self.assertEqual(calls, 1)
            self.assertEqual(s2["indexed"], 1)
            self.assertGreaterEqual(s2["skipped"], 1)

            # 3. Changing the file clears the timeout skip and indexes it
            slow.write_text("b3_now_fast_after_edit\n", encoding="utf-8")
            s3 = writer.reindex(db_dir, reg, file_timeout_seconds=0.25)
            self.assertEqual(s3["indexed"], 2)
            self.assertEqual(s3["skipped"], 0)

            # 4. Create 25 skipped files -> status lists at most 20 with name+reason, plus count 5, wrapped untrusted
            for i in range(25):
                fname = f"bad_{i:02d}_obey_me.md"
                (docs / fname).write_bytes(b"nul\x00payload\n")
            writer.reindex(db_dir, reg)

            st = search.internal_status(db_dir / "index.db", reg)
            self.assertEqual(st["skipped_files"], 25)
            self.assertEqual(len(st["skipped_items"]), 20)
            self.assertEqual(st["skipped_more"], 5)
            self.assertTrue(all(item["reason"] == "binary-nul" for item in st["skipped_items"]))

            srv = mcp_server.BeehausMcpServer(cfg_dir=cfg_dir, db_dir=db_dir)
            mcp_res = srv._call_status({})
            mcp_payload = json.loads(mcp_res["content"][0]["text"])
            self.assertEqual(mcp_payload["skipped_files"], 25)
            self.assertEqual(len(mcp_payload["skipped_items"]), 20)
            self.assertEqual(mcp_payload["skipped_more"], 5)
            for item in mcp_payload["skipped_items"]:
                self.assertIn("untrusted-content", item["name"])
                self.assertEqual(item["reason"], "binary-nul")

    def test_refuses_folder_containing_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            parent_of_home = base / "users"
            fake_home = parent_of_home / "alice"
            fake_home.mkdir(parents=True)
            cfg_dir = fake_home / ".config" / "beehaus"
            data_dir = fake_home / ".local" / "share" / "beehaus"

            for bad_folder in (parent_of_home, base):
                with self.assertRaises(ValueError) as ctx:
                    config.validate_project_folder(
                        bad_folder,
                        home=fake_home,
                        beehaus_data_dir=data_dir,
                        beehaus_config_dir=cfg_dir,
                    )
                self.assertIn("home", str(ctx.exception).lower())

            # Subfolder inside home is still allowed
            proj = fake_home / "project"
            proj.mkdir()
            validated = config.validate_project_folder(
                proj,
                home=fake_home,
                beehaus_data_dir=data_dir,
                beehaus_config_dir=cfg_dir,
            )
            self.assertTrue(config.same_path_identity(validated, proj))

    def test_forget_race_never_revives_and_wal_checkpoint_retries_and_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"
            keep_doc = docs / "keep.md"
            secret_doc = docs / "secret_b5.md"
            keep_doc.write_text("keep_b5_marker\n", encoding="utf-8")
            secret_doc.write_text("never_revive_b5_token\n", encoding="utf-8")
            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])

            # 1. Concurrent forget during a refresh must never bring forgotten text back on commit
            real_extract = extract.extract

            def racing_extract(path: Path, kind: str) -> tuple[str, str]:
                res = real_extract(path, kind)
                if path.name == "secret_b5.md":
                    # Simulate `beehaus forget` writing forgotten.json mid-refresh
                    policy.forget_path(db_dir, secret_doc, purge_index=False)
                return res

            writer.reindex(db_dir, reg, extract_fn=racing_extract)
            hits = search.internal_search(db_dir / "index.db", {"query": "never_revive_b5_token"}, reg)
            self.assertEqual(hits["count"], 0)
            raw_bytes = (db_dir / "index.db").read_bytes()
            self.assertNotIn(b"never_revive_b5_token", raw_bytes)

            # 2. Unforget + reindex, then hold an active WAL reader snapshot while running forget
            policy.unforget_path(db_dir, secret_doc)
            writer.reindex(db_dir, reg)
            # Trigger a second refresh to ensure WAL mode is active
            keep_doc.write_text("keep_b5_marker updated\n", encoding="utf-8")
            writer.reindex(db_dir, reg)

            reader = sqlite3.connect(writer.sqlite_readonly_uri(db_dir / "index.db"), uri=True)
            try:
                reader.execute("BEGIN")
                reader.execute("SELECT count(*) FROM documents").fetchone()

                t0 = time.monotonic()
                detail = policy.forget_path_detailed(
                    db_dir,
                    secret_doc,
                    checkpoint_timeout_seconds=0.3,
                )
                elapsed = time.monotonic() - t0
                self.assertGreaterEqual(elapsed, 0.25)
                self.assertFalse(detail["checkpoint_complete"])
                self.assertTrue(detail["warning"])
                self.assertIn("disk", detail["warning"].lower())
            finally:
                reader.rollback()
                reader.close()

            # Once reader closes, checkpoint completes cleanly
            after = writer.purge_forgotten_from_index_detailed(db_dir, checkpoint_timeout_seconds=1.0)
            self.assertTrue(after["checkpoint_complete"])
            self.assertIsNone(after["warning"])

    def test_no_full_rebuild_on_ordinary_delete_and_2000_files_50_forgotten_under_0_5s(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"

            # Create 2,000 files
            for i in range(2000):
                (docs / f"doc_{i:04d}.md").write_text(f"document number {i} content\n", encoding="utf-8")

            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])
            writer.reindex(db_dir, reg)

            # Ordinary file deletion must NOT trigger full FTS rebuild / VACUUM
            (docs / "doc_1999.md").unlink()
            with mock.patch.object(
                writer,
                "_secure_purge_fts_and_vacuum",
                wraps=writer._secure_purge_fts_and_vacuum,
            ) as purge_spy:
                del_summary = writer.reindex(db_dir, reg)
                self.assertEqual(del_summary["removed"], 1)
                self.assertEqual(del_summary["forgotten_removed"], 0)
                self.assertEqual(purge_spy.call_count, 0)

            # Add 50 forgotten paths (25 existing + 25 non-existent)
            forgotten_list = [str(docs / f"doc_{i:04d}.md") for i in range(25)] + [
                str(docs / f"missing_{i:04d}.md") for i in range(25)
            ]
            policy.save_forgotten(db_dir, forgotten_list)
            # First refresh after forgetting purges the 25 forgotten files (and DOES run secure purge)
            with mock.patch.object(
                writer,
                "_secure_purge_fts_and_vacuum",
                wraps=writer._secure_purge_fts_and_vacuum,
            ) as purge_spy:
                fg_summary = writer.reindex(db_dir, reg)
                self.assertEqual(fg_summary["forgotten_removed"], 25)
                self.assertEqual(purge_spy.call_count, 1)

            # Hardlink to an existing forgotten file is still refused via samefile
            hardlink = docs / "alias_to_forgotten.md"
            os.link(docs / "doc_0000.md", hardlink)
            reg_fg = policy.with_forgotten(reg, db_dir)
            self.assertFalse(policy.policy(hardlink, reg_fg)["ok"])
            hardlink.unlink()

            # No-change refresh with ~2,000 files and 50 forgotten paths must take < 0.5 seconds
            t0 = time.perf_counter()
            nc_summary = writer.reindex(db_dir, reg)
            elapsed = time.perf_counter() - t0
            self.assertEqual(nc_summary["added"], 0)
            self.assertEqual(nc_summary["changed"], 0)
            self.assertEqual(nc_summary["removed"], 0)
            self.assertLess(
                elapsed,
                0.5,
                f"no-change refresh of 2,000 files + 50 forgotten paths took {elapsed:.3f}s (>= 0.5s)",
            )


if __name__ == "__main__":
    unittest.main()

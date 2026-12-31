"""Tests for linear regexes, skip retries, size/time limits, terminal escaping, remove purge, and forget warnings."""

from __future__ import annotations

import fnmatch
import io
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

import beehaus
from beehaus import cli, config, extract, guards, policy, redact, search, writer


def _measure_best(fn, payload: str, repeats: int = 3) -> float:
    """Return the best (shortest) processor time in seconds of calling fn(payload)."""
    best = float("inf")
    for _ in range(repeats):
        t0 = time.process_time()
        fn(payload)
        elapsed = time.process_time() - t0
        if elapsed < best:
            best = elapsed
    return best


def _make_block_pair(prefix: str, unit: str, suffix: str = "") -> tuple[str, str]:
    """Build 512 KiB and 1 MiB strings made from a pattern's own building blocks."""
    half = 512 * 1024
    full = 1024 * 1024
    n1 = max(1, (half - len(prefix) - len(suffix)) // len(unit))
    n2 = max(1, (full - len(prefix) - len(suffix)) // len(unit))
    return prefix + (unit * n1) + suffix, prefix + (unit * n2) + suffix


def _regex_test_cases() -> list[tuple[str, object, str, str, str]]:
    """Return (label, callable, prefix, unit, suffix) for every regex across the five parser/guard modules."""
    g_glob = re.compile(fnmatch.translate("*/chats/session-*.json")).match
    cases: list[tuple[str, object, str, str, str]] = [
        ("extract.open", extract._UNTRUSTED_OPEN_RE.search, "<untrusted-content", " ", ""),
        ("extract.close", extract._UNTRUSTED_CLOSE_RE.search, "</untrusted-content", " ", ""),
        (
            "extract.close_zw",
            extract._UNTRUSTED_CLOSE_RE.search,
            "</untrusted-content",
            "\u200b",
            "",
        ),
        ("extract.cl_open", extract._CLAUDE_INLINE_OPEN_RE.search, "<ide_selection", " ", ""),
        ("extract.cl_close", extract._CLAUDE_INLINE_CLOSE_RE.search, "</ide_selection", " ", ""),
        ("extract.meta_o", extract._AGY_META_OPEN_RE.search, "<ADDITIONAL_METADATA", " ", ""),
        ("extract.meta_c", extract._AGY_META_CLOSE_RE.search, "</ADDITIONAL_METADATA", " ", ""),
        ("extract.set_o", extract._AGY_SETTINGS_OPEN_RE.search, "<USER_SETTINGS_CHANGE", " ", ""),
        ("extract.set_c", extract._AGY_SETTINGS_CLOSE_RE.search, "</USER_SETTINGS_CHANGE", " ", ""),
        ("extract.req_o", extract._AGY_USER_REQ_OPEN_RE.search, "<USER_REQUEST", " ", ""),
        ("extract.req_c", extract._AGY_USER_REQ_CLOSE_RE.search, "</USER_REQUEST", " ", ""),
        ("extract.mailbox", extract._AGY_MAILBOX_RE.match, "MAILBOX-CONTRACT(token x", " ", ""),
        (
            "extract.swarm",
            extract._AGY_SWARM_START_RE.match,
            "You have just started. Your assignment(",
            "a",
            "",
        ),
        ("extract.canary", extract._AGY_CANARY_LINE_RE.match, "RULES-LOADED-v1", " ", "x"),
        (
            "extract.slug",
            lambda s: re.match(r"^-(?:home|Users)-[^-]+-(.+)$", s),
            "-Users-",
            "a",
            "",
        ),
        ("extract.ws", lambda s: re.sub(r"\s+", " ", s), "", " ", ""),
        ("guards.open_br", guards._OPEN_BRACKET_RE.search, "", "a", ""),
        ("guards.secret", guards.is_denied_secret_path, "/", "secrets", "/x"),
        ("search.dur", search._DURATION_RE.fullmatch, "", "9", "s"),
        ("search.ext", search._EXT_RE.fullmatch, "", "a", "!"),
        ("search.iso", search._ISO_8601_RE.fullmatch, "2026-01-01T00:00:00.", "1", "Z"),
        ("search.bool", lambda s: re.match(r"\w+(?:[-./]\w+)*(\*?)", s), "", "a-", "!"),
        ("search.ident", lambda s: re.search(r"[a-z][A-Z]|[A-Z]{2}[a-z]", s), "", "A", ""),
        ("search.anchor", lambda s: re.fullmatch(r"\d+[A-Za-z]{1,4}", s), "", "1", "!"),
        ("search.words", lambda s: re.findall(r"\w+", s), "", "a ", ""),
        ("recall.words", lambda s: re.findall(r"[A-Za-z][A-Za-z0-9_./-]{3,}", s), "", "ab ", ""),
        ("recall.digits", lambda s: re.search(r"[._/-]|\d", s), "", "a", ""),
        ("recall.camel", lambda s: re.search(r"[a-z][A-Z]", s), "", "a", ""),
        ("recall.sess", lambda s: re.sub(r"[^A-Za-z0-9_.-]+", "_", s), "", "!", ""),
        ("recall.nl", lambda s: re.sub(r"[\r\n\u2028\u2029\x85]+", " ", s), "", "\n", ""),
        ("sources.slug", lambda s: re.sub(r"[^a-z0-9]+", "-", s), "", "!", ""),
        ("sources.glob", g_glob, "", "a/chats/session-", "x"),
    ]
    for idx, rx in enumerate(guards._DENY_PATH_PATTERNS + guards._DENY_BASENAME_PATTERNS):
        cases.append((f"guards.deny[{idx}]", rx.search, "/", "secrets.env.key", "/x"))
    return cases


class _TtyStringIO(io.StringIO):
    """StringIO stream that reports isatty() == True for terminal output tests."""

    def isatty(self) -> bool:
        """Report this buffer as an interactive terminal."""
        return True


class RegexLimitsAndTerminalEscapeTest(unittest.TestCase):
    def _env(self, base: Path) -> dict[str, str]:
        """Build an isolated environment dictionary under base."""
        (base / "h").mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(base / "h"),
            "XDG_CONFIG_HOME": str(base / "c"),
            "XDG_DATA_HOME": str(base / "d"),
        }

    def _assert_linear_regex(
        self, label: str, fn, prefix: str, unit: str, suffix: str = ""
    ) -> None:
        """Assert that 1 MiB stays linear (<= 3x 512 KiB when > 0.1s) over best of 3 runs."""
        s1, s2 = _make_block_pair(prefix, unit, suffix)
        t1 = _measure_best(fn, s1, repeats=3)
        t2 = _measure_best(fn, s2, repeats=3)
        self.assertLess(t2, 1.0, f"{label} too slow on 1 MB: {t2:.3f}s")
        if t2 > 0.1:
            ratio = t2 / max(t1, 1e-6)
            self.assertLessEqual(
                ratio,
                3.0,
                f"{label} super-linear: 512KB={t1 * 1000:.1f}ms 1MB={t2 * 1000:.1f}ms",
            )

    def test_untrusted_close_pattern_and_all_five_modules_linear_at_1mb(self) -> None:
        """Every regex in extract, guards, search, recall, and sources stays linear on 1 MB."""
        self.assertTrue(
            extract._UNTRUSTED_CLOSE_RE.pattern.endswith(r"content(?=[\s\u200b>])[^<>]*>")
        )
        tricky_line = "</untrusted-content" + (" " * 80_000) + " tail_marker_c3"
        t0 = time.process_time()
        self.assertEqual(extract._strip_untrusted(tricky_line), tricky_line)
        self.assertLess(time.process_time() - t0, 0.2)

        for label, fn, prefix, unit, suffix in _regex_test_cases():
            with self.subTest(pattern=label):
                self._assert_linear_regex(label, fn, prefix, unit, suffix)

    def _make_flaky_redact(self, flag: list[bool]):
        """Return a redact_text wrapper that hangs on C4_SLOW_TRIGGER while flag[0] is True."""
        real_redact = redact.redact_text

        def flaky(text: str) -> str:
            """Trigger slow regex work while flag[0] is enabled."""
            if flag[0] and "C4_SLOW_TRIGGER" in text:
                re.search(r"(a+)+$", "a" * 45 + "!")
            return real_redact(text)

        return flaky

    def test_remembered_slow_file_retries_on_manual_refresh_24h_and_version_change(self) -> None:
        """Remembered slow files retry on manual refresh, after 24h, and on version change."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            docs = base / "h" / "docs"
            docs.mkdir()
            slow = docs / "slow_c4.md"
            slow.write_text("C4_SLOW_TRIGGER retry_probe_needle\n", encoding="utf-8")
            hang = [True]
            flaky = self._make_flaky_redact(hang)

            with mock.patch.dict(os.environ, env):
                cfg = config.default_config(
                    [{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}]
                )
                config.save_config(cfg)
                ddir = config.data_dir()
                t0 = 1_700_000_000.0

                with mock.patch.object(writer, "redact_text", side_effect=flaky):
                    self.assertEqual(
                        writer.reindex(ddir, cfg, file_timeout_seconds=0.2, now_ts=t0)["indexed"],
                        0,
                    )
                hang[0] = False
                s_skip = writer.reindex(ddir, cfg, file_timeout_seconds=0.2, now_ts=t0 + 3600.0)
                self.assertEqual(s_skip["indexed"], 0)

                # 1. Manual beehaus refresh retries remembered file
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(cli.main(["refresh"]), 0)
                hits = search.internal_search(
                    ddir / "index.db", {"query": "retry_probe_needle"}, cfg
                )
                self.assertEqual(hits["count"], 1)

                # 2. After 24 hours, normal refresh retries remembered file
                slow.write_text("C4_SLOW_TRIGGER retry_probe_v2\n", encoding="utf-8")
                hang[0] = True
                with mock.patch.object(writer, "redact_text", side_effect=flaky):
                    writer.reindex(ddir, cfg, file_timeout_seconds=0.2, now_ts=t0)
                hang[0] = False
                s_24h = writer.reindex(
                    ddir, cfg, file_timeout_seconds=0.2, now_ts=t0 + 24 * 3600 + 1
                )
                self.assertEqual(s_24h["indexed"], 1)

                # 3. When Beehaus version changes, normal refresh retries remembered file
                slow.write_text("C4_SLOW_TRIGGER retry_probe_v3\n", encoding="utf-8")
                hang[0] = True
                with mock.patch.object(writer, "redact_text", side_effect=flaky):
                    writer.reindex(ddir, cfg, file_timeout_seconds=0.2, now_ts=t0)
                hang[0] = False
                with mock.patch.object(beehaus, "__version__", "9.9.9"):
                    s_ver = writer.reindex(ddir, cfg, file_timeout_seconds=0.2, now_ts=t0 + 60.0)
                self.assertEqual(s_ver["indexed"], 1)

    def test_timeout_cap_120s_oversized_skipped_before_open_and_nul_remembered(self) -> None:
        """Timeout caps at 120s, oversized documents skip before open, and NUL is remembered."""
        self.assertAlmostEqual(extract.file_timeout_for_size(0), 5.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(30 * 1024 * 1024), 35.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(200 * 1024 * 1024), 120.0)
        self.assertAlmostEqual(extract.file_timeout_for_size(1024 * 1024 * 1024), 120.0)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs, chats, db_dir = base / "docs", base / "chats", base / "db"
            docs.mkdir()
            chats.mkdir()
            (docs / "ok.md").write_text("c5_normal_doc\n", encoding="utf-8")
            big_doc = docs / "huge_doc.md"
            with big_doc.open("wb") as fh:
                fh.truncate(extract.READ_DOCUMENT_MAX_BYTES + 1)
            nul_doc = docs / "binary_nul.md"
            nul_doc.write_bytes(b"hello\x00world\n")
            big_chat = chats / "huge_chat.jsonl"
            with big_chat.open("wb") as fh:
                fh.truncate(512 * 1024 * 1024 + 1)

            reg = config.default_config([
                {"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"},
                {"id": "chats", "root": str(chats), "kind": "claude",
                 "transcript": True, "visibility": "private"},
            ])
            opened: list[str] = []
            real_open = os.open

            def spy_open(path, flags, *args, **kwargs):
                """Record opens of the three size/binary limit test files."""
                name = os.path.basename(os.fspath(path))
                if name in (big_doc.name, big_chat.name, nul_doc.name):
                    opened.append(name)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=spy_open):
                s1 = writer.reindex(db_dir, reg)
            self.assertEqual(s1["indexed"], 1)
            self.assertNotIn(big_doc.name, opened)
            self.assertEqual(opened.count(big_chat.name), 1)  # no chat is left out because of its size
            self.assertEqual(opened.count(nul_doc.name), 1)
            st = search.internal_status(db_dir / "index.db", reg)
            by_name = {item["name"]: item["reason"] for item in st["skipped_items"]}
            self.assertEqual(by_name.get(big_doc.name), "file-too-large")
            self.assertEqual(by_name.get(big_chat.name), "binary-nul")
            self.assertEqual(by_name.get(nul_doc.name), "binary-nul")
            opened.clear()
            with mock.patch("os.open", side_effect=spy_open):
                writer.reindex(db_dir, reg)
            self.assertEqual(opened, [])

    def test_terminal_output_escapes_control_and_format_chars_and_keeps_accents(self) -> None:
        """status, search, and tty read escape control/format chars while preserving accents."""
        accents = "caf\u00e9 S\u00e3o Jo\u00e3o"
        self.assertEqual(cli.escape_terminal_text(accents), accents)
        self.assertEqual(cli.escape_terminal_text("a\x1b[31m\nb\u202ec"), "a\\x1b[31m\\nb\\u202ec")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            docs = base / "h" / "caf\u00e9_docs"
            docs.mkdir()
            (docs / "evil\x1b[31m\nWarning: fake\u202e.md").write_text("skip\n", encoding="utf-8")
            good = docs / "resum\u00e9.md"
            good.write_text(
                "# Caf\u00e9 \x1b[31mHeading\u202e\n"
                "Body\twith c6_term_needle \x1b[2J and S\u00e3o Jo\u00e3o\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", io.StringIO()):
                    rc = cli.main(["setup", "--yes", "--no-chats", "--add-folder", str(docs)])
                    self.assertEqual(rc, 0)

                st_out = io.StringIO()
                with mock.patch("sys.stdout", st_out):
                    self.assertEqual(cli.main(["status"]), 0)
                st_text = st_out.getvalue()
                self.assertNotIn("\x1b", st_text)
                self.assertNotIn("\u202e", st_text)
                self.assertIn("\\x1b[31m", st_text)
                self.assertIn("\\nWarning: fake\\u202e.md", st_text)
                self.assertIn("caf\u00e9_docs", st_text)
                self.assertFalse(any(ln.startswith("Warning: fake") for ln in st_text.splitlines()))

                sr_out = io.StringIO()
                with mock.patch("sys.stdout", sr_out):
                    self.assertEqual(cli.main(["search", "c6_term_needle"]), 0)
                sr_text = sr_out.getvalue()
                self.assertNotIn("\x1b", sr_text)
                self.assertNotIn("\u202e", sr_text)
                self.assertIn("\\x1b[2J", sr_text)
                self.assertIn("S\u00e3o Jo\u00e3o", sr_text)

                tty_out = _TtyStringIO()
                with mock.patch("sys.stdout", tty_out):
                    self.assertEqual(cli.main(["read", str(good)]), 0)
                tty_text = tty_out.getvalue()
                self.assertNotIn("\x1b", tty_text)
                self.assertNotIn("\u202e", tty_text)
                self.assertIn("\\x1b[31m", tty_text)
                self.assertIn("Body\twith", tty_text)
                self.assertGreaterEqual(len(tty_text.splitlines()), 2)
                self.assertIn("Caf\u00e9", tty_text)

                pipe_out = io.StringIO()
                with mock.patch("sys.stdout", pipe_out):
                    self.assertEqual(cli.main(["read", str(good)]), 0)
                self.assertIn("\x1b[31m", pipe_out.getvalue())

    def test_remove_cleans_index_immediately_while_ordinary_delete_does_not(self) -> None:
        """beehaus remove purges disk bytes at once while ordinary delete does not."""
        safety_text = (REPO_ROOT / "docs" / "SAFETY.md").read_text(encoding="utf-8")
        self.assertIn(
            "Single words from deleted or edited files can stay in the index file "
            "until the next `forget` or `remove`.",
            safety_text,
        )
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            env = self._env(base)
            p1 = base / "h" / "p1"
            p2 = base / "h" / "p2"
            p1.mkdir()
            p2.mkdir()
            (p1 / "a.md").write_text("c7_remove_secret_quagga\n", encoding="utf-8")
            (p2 / "b.md").write_text("c7_keep_zebra_token\n", encoding="utf-8")
            (p2 / "temp.md").write_text("c7_ordinary_del_word\n", encoding="utf-8")

            with mock.patch.dict(os.environ, env):
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(
                        cli.main([
                            "setup", "--yes", "--no-chats",
                            "--add-folder", str(p1), "--add-folder", str(p2),
                        ]),
                        0,
                    )
                ddir = config.data_dir()
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(cli.main(["remove", str(p1)]), 0)
                raw = b"".join(
                    f.read_bytes()
                    for f in ddir.iterdir()
                    if f.is_file() and f.name.startswith("index")
                )
                self.assertNotIn(b"c7_remove_secret_quagga", raw)
                self.assertIn(b"c7_keep_zebra_token", raw)

                (p2 / "temp.md").unlink()
                with mock.patch.object(
                    writer,
                    "_secure_purge_fts_and_vacuum",
                    wraps=writer._secure_purge_fts_and_vacuum,
                ) as spy:
                    writer.reindex(ddir, config.load_config())
                self.assertEqual(spy.call_count, 0)

    def test_forget_warning_says_until_the_next_refresh(self) -> None:
        """WAL checkpoint timeout warning on forget says 'until the next refresh'."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            doc = docs / "a.md"
            doc.write_text("c8_wal_warning_v1\n", encoding="utf-8")
            reg = config.default_config(
                [{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}]
            )
            ddir = base / "db"
            writer.reindex(ddir, reg)
            doc.write_text("c8_wal_warning_v2\n", encoding="utf-8")
            writer.reindex(ddir, reg)

            reader = sqlite3.connect(writer.sqlite_readonly_uri(ddir / "index.db"), uri=True)
            try:
                reader.execute("BEGIN")
                reader.execute("SELECT count(*) FROM documents").fetchone()
                detail = policy.forget_path_detailed(ddir, doc, checkpoint_timeout_seconds=0.15)
            finally:
                reader.rollback()
                reader.close()
            self.assertFalse(detail["checkpoint_complete"])
            warn = detail["warning"] or ""
            self.assertIn("until the next refresh", warn)
            self.assertNotIn("until active readers close", warn)


if __name__ == "__main__":
    unittest.main()

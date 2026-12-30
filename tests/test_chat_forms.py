"""Beehaus reads the files that Codex and Gemini CLI write today, and says so when it cannot read chats."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, extract, guards, notices, policy, register, search, sources, writer

OCTOBER = 1_791_972_000  # 14 October 2026


def zst(data: bytes) -> bytes:
    """Pack data as Zstandard without making it smaller: one frame of raw blocks, like Codex's one frame."""
    out = b"\x28\xb5\x2f\xfd\xa0" + len(data).to_bytes(4, "little")
    for start in range(0, max(1, len(data)), 131072):
        part = data[start : start + 131072]
        last = start + 131072 >= len(data)
        out += (len(part) << 3 | last).to_bytes(3, "little") + part
    return out


def codex_chat(question: str, answer: str) -> bytes:
    def message(role: str, kind: str, text: str) -> dict:
        content = [{"type": kind, "text": text}]
        return {"type": "response_item", "payload": {"type": "message", "role": role, "content": content}}

    rows = [
        {"type": "session_meta", "payload": {"id": "a1", "cwd": "/work/shop"}},
        message("user", "input_text", question),
        message("assistant", "output_text", answer),
    ]
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


def gemini_line(**fields: object) -> str:
    return json.dumps(fields) + "\n"


META = {"sessionId": "s1", "projectHash": "p1", "startTime": "2026-10-14T10:00:00Z"}


class ChatFormsCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.home, self.data = base / "home", base / "data" / "beehaus"
        self.home.mkdir()
        env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(base / "config"),
            "XDG_DATA_HOME": str(base / "data"),
            "TMPDIR": str(base),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.codex = self.home / ".codex" / "sessions" / "2026" / "10" / "14"
        self.gemini = self.home / ".gemini" / "tmp" / "shop" / "chats"

    def put(self, path: Path, data: bytes | str, when: int = OCTOBER) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        os.utime(path, (when, when))
        return path

    def settings(self, *ids: str) -> dict:
        specs = [spec["source"] for spec in sources.chat_source_specs()]
        return config.default_config([source for source in specs if source["id"] in ids])

    def refresh(self, cfg: dict, **options: object) -> dict:
        return writer.reindex(self.data, cfg, **options)

    def find(self, cfg: dict, words: str) -> list[dict]:
        return search.internal_search(self.data / "index.db", {"query": words}, cfg)["results"]

    def status(self, cfg: dict) -> dict:
        return search.internal_status(self.data / "index.db", cfg)


class CodexTest(ChatFormsCase):
    CHAT = codex_chat("Why are people logged out after paying?", "SameSite was on Strict. The cookie needs Lax.")

    def test_finds_and_reads_a_compressed_chat(self) -> None:
        path = self.put(self.codex / "rollout-2026-10-14T10-00-00-a1.jsonl.zst", zst(self.CHAT))
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        (hit,) = self.find(cfg, "SameSite cookie")
        self.assertEqual(hit["path"], str(path))
        self.assertEqual(hit["title"], "Why are people logged out after paying? [shop]")
        self.assertTrue(hit["modified_time"].startswith("2026-10-14"))
        read = guards.read_guarded(str(path), session=None, registry=cfg, db_dir=self.data, require_session=False)
        self.assertIn("The cookie needs Lax.", read["content"])
        self.assertNotIn("appended", read)

    def test_finds_an_archived_compressed_chat(self) -> None:
        self.put(self.home / ".codex" / "archived_sessions" / "rollout-x.jsonl.zst", zst(self.CHAT))
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        self.assertEqual(len(self.find(cfg, "SameSite cookie")), 1)

    def test_a_chat_stays_findable_once_when_it_is_compressed_and_unpacked_again(self) -> None:
        plain = self.codex / "rollout-a1.jsonl"
        packed = self.codex / "rollout-a1.jsonl.zst"
        cfg = self.settings("codex-chats")
        seen = []
        for path, data in ((plain, self.CHAT), (packed, zst(self.CHAT)), (plain, self.CHAT)):
            for old in (plain, packed):
                old.unlink(missing_ok=True)
            self.put(path, data)
            self.refresh(cfg)
            (hit,) = self.find(cfg, "SameSite cookie")
            self.assertEqual(hit["path"], str(path))
            seen.append((hit["title"], hit["modified_time"]))
        self.assertEqual(len(set(seen)), 1)

    def test_the_plain_file_counts_if_both_are_there(self) -> None:
        plain = self.put(self.codex / "rollout-a1.jsonl", self.CHAT)
        self.put(self.codex / "rollout-a1.jsonl.zst", zst(codex_chat("An older state", "SameSite cookie")))
        cfg = self.settings("codex-chats")
        self.assertEqual(self.refresh(cfg)["indexed"], 1)
        self.assertEqual([hit["path"] for hit in self.find(cfg, "SameSite cookie")], [str(plain)])

    def test_keys_are_cut_out_of_a_compressed_chat(self) -> None:
        secret = "Xk9mQ2vL8pR4tN7w"
        path = self.put(self.codex / "rollout-k.jsonl.zst", zst(codex_chat("Set it up", f"password = {secret}")))
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        self.assertEqual(self.find(cfg, secret), [])
        read = guards.read_guarded(str(path), session=None, registry=cfg, db_dir=self.data, require_session=False)
        self.assertNotIn(secret, read["content"])

    def test_a_forgotten_chat_stays_forgotten_when_it_is_compressed(self) -> None:
        plain = self.put(self.codex / "rollout-a1.jsonl", self.CHAT)
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        policy.forget_path(self.data, plain, roots=[cfg["sources"][0]["root"]])
        plain.unlink()
        self.put(self.codex / "rollout-a1.jsonl.zst", zst(self.CHAT))
        self.refresh(cfg)
        self.assertEqual(self.find(cfg, "SameSite cookie"), [])
        self.assertNotIn(b"SameSite", (self.data / "index.db").read_bytes())

    def test_a_forgotten_chat_stays_forgotten_in_the_archive_and_back(self) -> None:
        name = "rollout-2026-10-14T10-00-00-a1"
        active, archive = self.codex / name, self.home / ".codex" / "archived_sessions" / name
        cfg = self.settings("codex-chats")
        for before, after in ((active, archive), (archive, active)):
            for ending in (".jsonl", ".jsonl.zst"):
                with self.subTest(after=after.parent.name, ending=ending):
                    first = self.put(before.with_name(name + ".jsonl"), self.CHAT)
                    self.refresh(cfg)
                    policy.forget_path(self.data, first, roots=[cfg["sources"][0]["root"]])
                    first.unlink()
                    moved = self.put(after.with_name(name + ending), self.CHAT if ending == ".jsonl" else zst(self.CHAT))
                    self.refresh(cfg)
                    self.assertEqual(self.find(cfg, "SameSite cookie"), [])
                    self.assertEqual(policy.unforget_path(self.data, moved, roots=[cfg["sources"][0]["root"]]), [])
                    self.refresh(cfg)
                    self.assertEqual(len(self.find(cfg, "SameSite cookie")), 1)
                    moved.unlink()

    def test_an_empty_file_a_link_or_a_folder_does_not_hide_the_compressed_chat(self) -> None:
        packed = self.put(self.codex / "rollout-a1.jsonl.zst", zst(self.CHAT))
        plain = self.codex / "rollout-a1.jsonl"
        cfg = self.settings("codex-chats")
        for make, remove in (
            (lambda: plain.write_bytes(b""), plain.unlink),
            (lambda: plain.symlink_to(packed), plain.unlink),
            (plain.mkdir, plain.rmdir),
        ):
            make()
            self.refresh(cfg)
            self.assertEqual([hit["path"] for hit in self.find(cfg, "SameSite cookie")], [str(packed)])
            remove()

    def test_unforget_takes_the_present_name_of_the_file(self) -> None:
        plain = self.put(self.codex / "rollout-a1.jsonl", self.CHAT)
        cfg = self.settings("codex-chats")
        roots = [cfg["sources"][0]["root"]]
        self.refresh(cfg)
        policy.forget_path(self.data, plain, roots=roots)
        plain.unlink()
        packed = self.put(self.codex / "rollout-a1.jsonl.zst", zst(self.CHAT))
        self.assertEqual(policy.unforget_path(self.data, packed, roots=roots), [])
        self.refresh(cfg)
        self.assertEqual(len(self.find(cfg, "SameSite cookie")), 1)

    def test_a_damaged_chat_is_skipped_with_a_reason_and_not_tried_again(self) -> None:
        path = self.put(self.codex / "rollout-bad.jsonl.zst", zst(self.CHAT)[:-20])
        self.put(self.codex / "rollout-good.jsonl", self.CHAT)
        cfg = self.settings("codex-chats")
        self.assertTrue(self.refresh(cfg)["complete"])
        self.assertEqual(self.status(cfg)["skipped_items"], [{"name": path.name, "reason": "damaged-chat"}])
        with mock.patch.object(extract.zstd, "decompress", side_effect=AssertionError("read again")):
            self.assertEqual(self.refresh(cfg)["skipped"], 1)
        with mock.patch.object(extract.zstd, "decompress", side_effect=extract.zstd.ZstdError("still")) as again:
            self.refresh(cfg, retry_remembered=True)
        self.assertEqual(again.call_count, 1)
        self.put(path, zst(self.CHAT), OCTOBER + 60)
        self.assertEqual(self.refresh(cfg)["added"], 1)

    def test_read_refuses_a_damaged_chat_with_one_sentence(self) -> None:
        path = self.put(self.codex / "rollout-a1.jsonl.zst", zst(self.CHAT))
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        with mock.patch.object(extract.zstd, "decompress", side_effect=extract.zstd.ZstdError("damaged")):
            with self.assertRaises(guards.GuardError) as caught:
                guards.read_guarded(str(path), session=None, registry=cfg, db_dir=self.data, require_session=False)
        self.assertEqual(caught.exception.code, "UNREADABLE")

    def test_only_the_first_32_mib_are_unpacked(self) -> None:
        path = Path("rollout-a1.jsonl.zst")
        with mock.patch.object(extract, "TRANSCRIPT_MAX_BYTES", len(self.CHAT) - 5):
            with tempfile.TemporaryFile() as stream:
                stream.write(zst(self.CHAT))
                stream.seek(0)
                title, text = extract.extract_from_binary_stream(stream, path, "codex")
        self.assertIn("logged out", title)
        self.assertNotIn("SameSite", text)

    def test_a_compressed_chat_gets_the_time_of_the_largest_one(self) -> None:
        largest = extract.file_timeout_for_size(extract.TRANSCRIPT_MAX_BYTES)
        self.assertEqual(extract.file_timeout_for(Path("rollout-a.jsonl.zst"), 1000), largest)
        self.assertEqual(extract.file_timeout_for(Path("rollout-a.jsonl"), 1000), extract.file_timeout_for_size(1000))

    def test_compressed_files_elsewhere_are_no_chats(self) -> None:
        self.put(self.home / ".claude" / "projects" / "-shop" / "a.jsonl.zst", zst(self.CHAT))
        self.put(self.home / "notes" / "a.jsonl.zst", zst(self.CHAT))
        self.put(self.codex / "other.zst", zst(self.CHAT))
        cfg = self.settings("claude-chats", "codex-chats")
        cfg["sources"].append(sources.make_folder_source(self.home / "notes"))
        self.assertEqual(self.refresh(cfg)["indexed"], 0)


class OldSettingsTest(ChatFormsCase):
    """config.json as version 1.1.0 wrote it."""

    def old_settings(self) -> Path:
        home = str(self.home)
        chat = {"transcript": True, "optional": True, "visibility": "private"}
        old = {
            "schema_version": 1,
            "policy_version": 1,
            "sources": [
                {
                    "id": "codex-chats",
                    "root": f"{home}/.codex",
                    "kind": "codex",
                    **chat,
                    "include_dirs": ["sessions", "archived_sessions"],
                    "include_patterns": [
                        "sessions/*.jsonl",
                        "sessions/**/*.jsonl",
                        "archived_sessions/*.jsonl",
                        "archived_sessions/**/*.jsonl",
                    ],
                },
                {
                    "id": "gemini-cli-chats",
                    "root": f"{home}/.gemini/tmp",
                    "kind": "gemini-cli",
                    **chat,
                    "include_patterns": ["*/chats/session-*.json"],
                },
                {"id": "folder-notes", "root": f"{home}/notes", "kind": "doc", "include_patterns": ["*.md"]},
            ],
        }
        config.ensure_private_dir(config.config_dir())
        return self.put(config.config_path(), json.dumps(old))

    def test_an_old_installation_finds_the_new_forms_without_a_new_setup(self) -> None:
        self.old_settings()
        self.put(self.codex / "rollout-a1.jsonl.zst", zst(CodexTest.CHAT))
        self.put(
            self.gemini / "session-2026-10-14T10-00-s1.jsonl",
            gemini_line(**META) + gemini_line(id="1", type="user", content="Where is the footer color?"),
        )
        cfg = config.load_config()
        self.refresh(cfg)
        self.assertEqual(len(self.find(cfg, "SameSite cookie")), 1)
        self.assertEqual(len(self.find(cfg, "footer color")), 1)

    def test_what_was_changed_by_hand_stays(self) -> None:
        path = self.old_settings()
        chat = codex_chat("Kept out", "pelican")
        self.put(self.codex / "rollout-a1.jsonl", codex_chat("Wanted", "pelican"))
        self.put(self.home / ".codex" / "archived_sessions" / "rollout-b1.jsonl", chat)
        old = json.loads(path.read_text())
        old["sources"][0]["include_dirs"] = ["sessions"]
        path.write_text(json.dumps(old))
        config.save_config(config.load_config())
        cfg = config.load_config()
        self.assertEqual(cfg["sources"][0]["include_dirs"], ["sessions"])
        self.refresh(cfg)
        self.assertEqual([hit["title"] for hit in self.find(cfg, "pelican")], ["Wanted [shop]"])
        old["sources"][0].update(root=f"{self.home}/.codex/sessions", include_patterns=["*.jsonl"], include_dirs=None)
        path.write_text(json.dumps(old))
        cfg = config.load_config()
        self.refresh(cfg)
        self.assertEqual([hit["title"] for hit in self.find(cfg, "pelican")], ["Wanted [shop]"])

    def test_odd_values_end_in_one_sentence(self) -> None:
        path = self.old_settings()
        good = json.loads(path.read_text())
        for key, value in (("include_patterns", [1]), ("include_patterns", 5), ("include_patterns", {"a": 1}), ("include_dirs", 5)):
            with self.subTest(key=key, value=value):
                bad = {**good, "sources": [{**good["sources"][0], key: value}]}
                path.write_text(json.dumps(bad))
                with self.assertRaisesRegex(config.ConfigError, "malformed source entry"):
                    config.load_config()

    def test_loading_changes_neither_the_file_nor_other_sources(self) -> None:
        path = self.old_settings()
        before = path.read_bytes()
        cfg = config.load_config()
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(cfg["sources"][2]["include_patterns"], ["*.md"])
        self.assertEqual(cfg["sources"][0]["root"], f"{self.home}/.codex")

    def test_settings_do_not_share_their_lists(self) -> None:
        first = config.chat_files("codex-chats")
        first["include_patterns"].append("x")
        self.assertNotIn("x", config.chat_files("codex-chats")["include_patterns"])


class MovedFoldersTest(ChatFormsCase):
    def setup_quietly(self, *arguments: str) -> dict:
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(cli.main(["setup", "--yes", "--no-note", *arguments]), 0)
        return config.load_config()

    def test_setup_finds_the_usual_and_the_moved_folder(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl", codex_chat("Usual place", "pelican"))
        work = self.home / "work"
        said = json.dumps({"type": "user", "message": {"role": "user", "content": "pelican in Claude Code"}}) + "\n"
        self.put(work / "claude" / "projects" / "-shop" / "a.jsonl", said)
        self.put(work / "codex" / "sessions" / "2026" / "rollout-b1.jsonl.zst", zst(codex_chat("Moved", "pelican")))
        self.put(
            work / "gemini" / ".gemini" / "tmp" / "shop" / "chats" / "session-a.jsonl",
            gemini_line(id="1", type="user", content="pelican in Gemini CLI"),
        )
        env = {
            "CLAUDE_CONFIG_DIR": str(work / "claude"),
            "CODEX_HOME": str(work / "codex"),
            "GEMINI_CLI_HOME": str(work / "gemini"),
        }
        with mock.patch.dict(os.environ, env):
            cfg = self.setup_quietly()
        self.assertEqual(
            [source["id"] for source in cfg["sources"]],
            ["codex-chats", "claude-chats-moved", "codex-chats-moved", "gemini-cli-chats-moved"],
        )
        self.assertEqual(len(self.find(cfg, "pelican")), 4)
        self.assertEqual(self.setup_quietly()["sources"], cfg["sources"])

    def test_a_variable_that_names_the_usual_folder_adds_nothing(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl", CodexTest.CHAT)
        with mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home / ".codex") + "/", "CLAUDE_CONFIG_DIR": " "}):
            self.assertEqual([source["id"] for source in self.setup_quietly()["sources"]], ["codex-chats"])

    def test_codex_and_the_lines_to_paste_say_where_the_settings_are(self) -> None:
        places = {"XDG_CONFIG_HOME": "/a/config", "XDG_DATA_HOME": "/a/data"}
        with mock.patch.object(register.shutil, "which", return_value=None):
            with mock.patch.dict(os.environ, places):
                command = register.register_agent("codex", "/bin/beehaus")["command"]
                snippet = json.loads(register.mcp_json_snippet("/bin/beehaus"))
            with mock.patch.dict(os.environ):
                for name in places:
                    del os.environ[name]
                usual_command = register.register_agent("codex", "/bin/beehaus")["command"]
                usual_snippet = json.loads(register.mcp_json_snippet("/bin/beehaus"))
        start = ["codex", "mcp", "add", "beehaus"]
        where = ["--env", "XDG_CONFIG_HOME=/a/config", "--env", "XDG_DATA_HOME=/a/data"]
        self.assertEqual(command, [*start, *where, "--", "/bin/beehaus", "serve"])
        self.assertEqual(usual_command, [*start, "--", "/bin/beehaus", "serve"])
        self.assertEqual(snippet["mcpServers"]["beehaus"]["env"], places)
        self.assertNotIn("env", usual_snippet["mcpServers"]["beehaus"])


class GeminiTest(ChatFormsCase):
    def title_and_text(self, *lines: str) -> tuple[str, list[str]]:
        path = self.put(self.gemini / "session-a.jsonl", "".join(lines))
        title, text = extract.extract(path, "gemini-cli")
        return title, text.split("\n")

    def test_finds_a_chat_and_the_chat_of_its_subagent(self) -> None:
        said = gemini_line(id="1", type="user", content=[{"text": "The footer color is wrong"}])
        answer = gemini_line(id="2", type="gemini", content="It is teal now.")
        main = self.put(self.gemini / "session-2026-10-14T10-00-s1.jsonl", gemini_line(**META) + said + answer)
        sub = self.put(self.gemini / "s1" / "s2.jsonl", gemini_line(id="1", type="user", content="Look for teal"))
        cfg = self.settings("gemini-cli-chats")
        self.refresh(cfg)
        self.assertEqual({hit["path"] for hit in self.find(cfg, "teal")}, {str(main), str(sub)})
        read = guards.read_guarded(str(main), session=None, registry=cfg, db_dir=self.data, require_session=False)
        self.assertEqual(read["content"], "The footer color is wrong\nIt is teal now.")

    def test_a_message_counts_once_with_its_longest_text(self) -> None:
        _, text = self.title_and_text(
            gemini_line(id="1", type="user", content="Question"),
            gemini_line(id="2", type="gemini", content="It is"),
            gemini_line(id="3", type="user", content="Next question"),
            gemini_line(id="2", type="gemini", content="It is the cookie."),
            gemini_line(id="2", type="gemini", content="[cut]"),
        )
        self.assertEqual(text, ["Question", "It is the cookie.", "Next question"])

    def test_what_was_rewound_or_removed_stays(self) -> None:
        _, text = self.title_and_text(
            gemini_line(id="1", type="user", content="First try"),
            gemini_line(id="2", type="gemini", content="First answer"),
            json.dumps({"$rewindTo": "1"}) + "\n",
            gemini_line(id="3", type="user", content="Second try"),
            json.dumps({"$patch": {"removeIds": ["3"], "orderIds": ["2"]}}) + "\n",
        )
        self.assertEqual(text, ["First try", "First answer", "Second try"])

    def test_a_patch_can_add_to_an_answer(self) -> None:
        _, text = self.title_and_text(
            gemini_line(id="1", type="user", content="Why?"),
            gemini_line(id="2", type="gemini", content="Because"),
            json.dumps({"$patch": {"id": "2", "content": [{"text": "Because of the cookie"}]}}) + "\n",
            json.dumps({"$patch": {"updates": [{"id": "1", "content": "Why? " + "file " * 90}, {"id": "9"}]}}) + "\n",
        )
        self.assertEqual(text, ["Why?", "Because of the cookie"])

    def test_messages_in_a_set_record_and_in_the_first_line(self) -> None:
        first = dict(META, messages=[{"id": "1", "type": "user", "content": "From the first line"}])
        later = {"$set": {"messages": [{"id": "2", "type": "gemini", "content": "From a set record"}]}}
        _, text = self.title_and_text(json.dumps(first) + "\n", json.dumps(later) + "\n")
        self.assertEqual(text, ["From the first line", "From a set record"])

    def test_thoughts_tools_files_and_notes_of_the_program_are_left_out(self) -> None:
        parts = [
            {"text": "I think", "thought": True},
            {"functionCall": {"name": "ls"}},
            {"functionResponse": {"response": {"output": "secret list"}}},
            {"inlineData": {"data": "AAAA"}},
            {"text": "Done."},
        ]
        _, text = self.title_and_text(
            gemini_line(id="0", type="user", content="<session_context>\nToday is Tuesday"),
            gemini_line(id="1", type="gemini", content=parts, thoughts=[{"subject": "x"}]),
            gemini_line(id="2", type="info", content="Update available"),
            gemini_line(id="3", type="error", content="Quota"),
        )
        self.assertEqual(text, ["Done."])

    def test_what_the_person_typed_counts_and_not_the_files_around_it(self) -> None:
        _, text = self.title_and_text(
            gemini_line(id="1", type="user", content="Look at @a.txt\n--- a.txt ---\n1000 lines", displayContent="Look at @a.txt")
        )
        self.assertEqual(text, ["Look at @a.txt"])

    def test_the_title_is_the_summary_or_the_first_real_question(self) -> None:
        question = gemini_line(id="2", type="user", content="Why is the shop slow?")
        command = gemini_line(id="1", type="user", content="/model")
        self.assertEqual(self.title_and_text(command, question)[0], "Why is the shop slow?")
        summary = json.dumps({"$set": {"summary": "Slow shop"}}) + "\n"
        self.assertEqual(self.title_and_text(command, question, summary)[0], "Slow shop")

    def test_damaged_lines_are_left_out(self) -> None:
        lines = ["{broken\n", "[1, 2]\n", "null\n", json.dumps({"$patch": {"id": ["x"], "updates": 5}}) + "\n"]
        odd = json.dumps({"$set": {"messages": [None, 3, {"id": {}, "type": "user", "content": None}]}}) + "\n"
        _, text = self.title_and_text(*lines, odd, gemini_line(id="1", type="user", content="Still here"))
        self.assertEqual(text, ["Still here"])

    def test_the_old_form_is_still_read(self) -> None:
        messages = [
            {"id": "1", "type": "user", "content": [{"text": "Old question"}]},
            {"id": "2", "type": "gemini", "content": "Old answer"},
        ]
        path = self.put(self.gemini / "session-old.json", json.dumps({**META, "messages": messages}, indent=2))
        self.assertEqual(extract.extract(path, "gemini-cli"), ("Old question", "Old question\nOld answer"))

    def test_an_old_chat_that_goes_on_in_the_new_form_is_found_once(self) -> None:
        message = {"id": "1", "type": "user", "content": "Where is the teal footer?"}
        self.put(self.gemini / "session-a.json", json.dumps({**META, "messages": [message]}))
        new = self.put(self.gemini / "session-a.jsonl", gemini_line(**META) + gemini_line(**message))
        cfg = self.settings("gemini-cli-chats")
        self.refresh(cfg)
        self.assertEqual([hit["path"] for hit in self.find(cfg, "teal footer")], [str(new)])


    def test_a_file_with_only_its_first_line_does_not_hide_the_old_chat(self) -> None:
        message = {"id": "1", "type": "user", "content": "Where is the teal footer?"}
        old = self.put(self.gemini / "session-a.json", json.dumps({**META, "messages": [message]}))
        cfg = self.settings("gemini-cli-chats")
        self.refresh(cfg)
        new = self.put(self.gemini / "session-a.jsonl", gemini_line(**META))
        self.refresh(cfg)
        self.assertEqual([hit["path"] for hit in self.find(cfg, "teal footer")], [str(old)])
        self.put(new, gemini_line(**META) + gemini_line(**message), OCTOBER + 60)
        self.refresh(cfg)
        self.assertEqual([hit["path"] for hit in self.find(cfg, "teal footer")], [str(new)])


class SubagentsAndProjectsTest(ChatFormsCase):
    ID = "0a1b2c3d-1111-4222-8333-444455556666"

    def test_forgetting_a_chat_covers_the_chats_of_its_subagents(self) -> None:
        claude = self.home / ".claude" / "projects" / "-work-shop"

        def said(text: str) -> str:
            return json.dumps({"type": "user", "message": {"role": "user", "content": text}}) + "\n"

        def gemini(text: str) -> str:
            return gemini_line(id="1", type="user", content=text)

        cfg = self.settings("claude-chats", "gemini-cli-chats")
        for main, sub, other, chat in (
            (claude / f"{self.ID}.jsonl", claude / self.ID / "subagents" / "agent-1.jsonl", claude / "b.jsonl", said),
            (
                self.gemini / "session-2026-10-14T10-00-0a1b2c3d.jsonl",
                self.gemini / self.ID / "s2.jsonl",
                self.gemini / "session-2026-10-14T10-00-ffffffff.jsonl",
                gemini,
            ),
        ):
            with self.subTest(main=main.name):
                for path in (main, sub, other):
                    self.put(path, chat(f"teal footer in {path.name}"))
                self.refresh(cfg)
                self.assertEqual(len(self.find(cfg, "teal footer")), 3)
                policy.forget_path(self.data, main, roots=[source["root"] for source in cfg["sources"]])
                self.assertEqual([hit["path"] for hit in self.find(cfg, "teal footer")], [str(other)])
                self.put(sub.with_name("later.jsonl"), chat("teal footer, later"))
                self.refresh(cfg)
                self.assertEqual([hit["path"] for hit in self.find(cfg, "teal footer")], [str(other)])
                other.unlink()

    def test_a_project_may_have_any_name(self) -> None:
        names = ("shop", "build", "data", "history", "target", "vendor", "backup", "tmp", "external-secrets", "credentials-api")
        said = json.dumps({"type": "user", "message": {"role": "user", "content": "teal footer"}}) + "\n"
        for name in names:
            chats = self.home / ".gemini" / "tmp" / name / "chats"
            self.put(chats / "session-a.jsonl", gemini_line(id="1", type="user", content="teal footer"))
            self.put(self.home / ".claude" / "projects" / f"-Users-anna-{name}" / "a.jsonl", said)
        cfg = self.settings("claude-chats", "gemini-cli-chats")
        self.assertEqual(self.refresh(cfg)["indexed"], 2 * len(names))
        path = self.home / ".claude" / "projects" / "-Users-anna-external-secrets" / "a.jsonl"
        read = guards.read_guarded(str(path), session=None, registry=cfg, db_dir=self.data, require_session=False)
        self.assertEqual(read["content"], "teal footer")

    def test_a_chat_file_with_the_name_of_a_secret_stays_out(self) -> None:
        said = json.dumps({"type": "user", "message": {"role": "user", "content": "teal footer"}}) + "\n"
        for name in ("my-secrets.jsonl", "credentials.jsonl", "a.jsonl.bak"):
            self.put(self.home / ".claude" / "projects" / "-work-shop" / name, said)
        self.assertEqual(self.refresh(self.settings("claude-chats"))["indexed"], 0)


class NoticesTest(ChatFormsCase):
    def warnings(self, cfg: dict) -> list[str]:
        self.refresh(cfg)
        return self.status(cfg)["warnings"]

    def test_nothing_to_say_if_all_chats_are_read(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl.zst", zst(CodexTest.CHAT))
        self.assertEqual(self.warnings(self.settings("codex-chats")), [])

    def test_an_agent_that_is_not_in_the_settings(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl", CodexTest.CHAT)
        self.put(self.gemini / "session-a.jsonl", gemini_line(id="1", type="user", content="Hello"))
        self.assertEqual(
            self.warnings(self.settings("codex-chats")),
            ["Gemini CLI has 1 chat here that Beehaus does not search. Run 'beehaus setup' to add them."],
        )

    def test_chats_with_an_ending_nobody_knows(self) -> None:
        for number in range(notices.MIN_UNREADABLE):
            self.put(self.codex / f"rollout-{number}.jsonl.br", b"\x01\x02")
        cfg = self.settings("codex-chats")
        self.assertEqual(
            self.warnings(cfg),
            ["Codex has 3 chats that this version of Beehaus cannot read (.jsonl.br). An update may help."],
        )
        self.assertEqual(self.status(cfg)["skipped_files"], 3)

    def test_files_that_an_agent_is_working_on_are_no_chats(self) -> None:
        for name in ("rollout-1.jsonl.zst.tmp", "rollout-1.jsonl.lock", "session-1.jsonl.tmp-99", ".jsonl", "notes.txt"):
            self.put(self.codex / name, b"x")
        cfg = self.settings("codex-chats")
        self.assertEqual(self.warnings(cfg), [])
        self.assertEqual(self.status(cfg)["skipped_files"], 0)

    def test_an_agent_that_changed_its_form_is_noticed_although_all_old_chats_can_be_read(self) -> None:
        for number in range(30):
            self.put(self.codex / f"rollout-old-{number}.jsonl", codex_chat(f"Question {number}", "Answer"), OCTOBER + number)
        cfg = self.settings("codex-chats")
        self.assertEqual(self.warnings(cfg), [])
        for number in range(9):
            new_form = json.dumps({"kind": "new form", "body": str(number) * notices.MIN_BYTES}) + "\n"
            self.put(self.codex / f"rollout-new-{number}.jsonl", new_form, OCTOBER + 1000 + number)
        expected = [
            "Beehaus found no text in 9 of the 10 newest Codex chats. Their form may have changed. "
            "Please report it: https://github.com/iterbase-eu/beehaus/issues"
        ]
        self.assertEqual(self.warnings(cfg), expected)
        self.assertEqual(self.warnings(cfg), expected)

    def test_a_few_empty_chats_are_normal(self) -> None:
        for number in range(notices.MIN_WITHOUT_TEXT + 3):
            large = "{}\n" * notices.MIN_BYTES
            self.put(self.codex / f"rollout-{number}.jsonl", large, OCTOBER + 2 * number)
            if number % 4 == 0:
                self.put(self.codex / f"rollout-good-{number}.jsonl", codex_chat(f"Question {number}", "Answer"))
        self.put(self.codex / "rollout-last.jsonl", CodexTest.CHAT, OCTOBER + 100)
        self.put(self.codex / "rollout-one-before.jsonl", codex_chat("Another", "Answer"), OCTOBER + 99)
        self.assertEqual(self.warnings(self.settings("codex-chats")), [])

    def test_imported_chats_are_left_out_and_no_reason_to_worry(self) -> None:
        imports = {"records": [{"imported_thread_id": f"i{number}"} for number in range(9)]}
        self.put(self.home / ".codex" / "external_agent_session_imports.json", json.dumps(imports))
        for number in range(9):
            chat = CodexTest.CHAT.replace(b'"id": "a1"', b'"id": "i%d"' % number)
            self.put(self.codex / f"rollout-i{number}.jsonl.zst", zst(chat))
        cfg = self.settings("codex-chats")
        self.assertEqual(self.warnings(cfg), [])
        self.assertEqual((self.status(cfg)["files"], self.status(cfg)["skipped_files"]), (0, 0))

    def test_files_without_a_chat_are_not_read_again_until_they_change(self) -> None:
        self.put(self.home / ".codex" / "external_agent_session_imports.json", '{"records": [{"imported_thread_id": "a1"}]}')
        self.put(self.codex / "rollout-imported.jsonl.zst", zst(CodexTest.CHAT))
        empty = self.put(self.codex / "rollout-empty.jsonl", "{}\n")
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        with mock.patch.object(writer, "extract_from_binary_stream", side_effect=AssertionError("read again")):
            self.assertTrue(self.refresh(cfg)["complete"])
        self.put(empty, CodexTest.CHAT.replace(b'"id": "a1"', b'"id": "a2"'), OCTOBER + 60)
        self.refresh(cfg)
        self.assertEqual(len(self.find(cfg, "SameSite cookie")), 1)

    def test_a_chat_that_is_no_longer_in_the_list_of_imports_comes_back_with_a_refresh_by_hand(self) -> None:
        imports = self.home / ".codex" / "external_agent_session_imports.json"
        self.put(imports, '{"records": [{"imported_thread_id": "a1"}]}')
        self.put(self.codex / "rollout-a1.jsonl", CodexTest.CHAT)
        cfg = self.settings("codex-chats")
        self.assertEqual(self.refresh(cfg)["indexed"], 0)
        imports.unlink()
        self.assertEqual(self.refresh(cfg, retry_remembered=True)["indexed"], 1)

    def test_notes_in_the_folder_of_an_agent_are_no_chats(self) -> None:
        for number in range(4):
            self.put(self.home / ".claude" / "projects" / "-shop" / "memory" / f"session-{number}.md", "note")
            self.put(self.home / ".claude" / "projects" / "-shop" / "tool-results" / f"session-{number}.json", "{}")
            self.put(self.home / ".gemini" / "antigravity" / "brain" / f"b{number}" / "rollout-plan.md", "plan")
            self.put(self.home / ".gemini" / "tmp" / "shop" / "logs" / f"session-{number}.log", "log")
            self.put(self.codex / f"rollout-{number}.md", "note")
        cfg = self.settings("claude-chats", "codex-chats", "antigravity-chats", "gemini-cli-chats")
        cfg["retention_asked"] = ["claude", "gemini-cli"]
        self.assertEqual(self.warnings(cfg), [])
        self.assertEqual(self.status(cfg)["skipped_files"], 0)

    def test_chats_that_were_opened_and_never_used_are_normal(self) -> None:
        self.put(self.gemini / "session-good.jsonl", gemini_line(id="1", type="user", content="Hello"))
        for number in range(9):
            self.put(self.gemini / f"session-{number}.jsonl", gemini_line(**META), OCTOBER + 60 + number)
        cfg = self.settings("gemini-cli-chats")
        cfg["retention_asked"] = ["gemini-cli"]
        self.assertEqual(self.warnings(cfg), [])

    def test_damaged_compressed_chats_are_named(self) -> None:
        for number in range(notices.MIN_UNREADABLE):
            self.put(self.codex / f"rollout-{number}.jsonl.zst", zst(CodexTest.CHAT)[:-9])
        self.assertEqual(
            self.warnings(self.settings("codex-chats")),
            ["Codex has 3 chats that this version of Beehaus cannot read (.jsonl.zst). An update may help."],
        )

    def test_who_said_no_is_not_asked_by_every_status(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl", CodexTest.CHAT)
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(cli.main(["setup", "--yes", "--no-chats", "--no-index"]), 0)
        cfg = config.load_config()
        self.assertEqual(cfg["declined_chats"], ["codex-chats"])
        self.assertEqual(self.warnings(cfg), [])
        self.put(self.gemini / "session-a.jsonl", gemini_line(id="1", type="user", content="Hello"))
        self.assertEqual(len(self.warnings(cfg)), 1)
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(cli.main(["setup", "--yes", "--no-index"]), 0)
        self.assertNotIn("declined_chats", config.load_config())

    def test_a_forgotten_agent_is_not_named(self) -> None:
        self.put(self.gemini / "session-a.jsonl", gemini_line(id="1", type="user", content="Hello"))
        cfg = self.settings("codex-chats")
        self.refresh(cfg)
        policy.forget_path(self.data, self.home / ".gemini", roots=[str(self.home)])
        self.assertEqual(self.warnings(cfg), [])

    def test_status_works_before_the_first_index(self) -> None:
        self.put(self.codex / "rollout-a1.jsonl", CodexTest.CHAT)
        warnings = search.internal_status(self.data / "index.db", config.default_config([]))["warnings"]
        self.assertEqual(len(warnings), 1)
        self.assertTrue(warnings[0].startswith("Codex has 1 chat here"))


if __name__ == "__main__":
    unittest.main()

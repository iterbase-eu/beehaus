"""Tests for importing ChatGPT and claude.ai browser chat exports."""

from __future__ import annotations

import datetime
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import cli, config, exports, guards, mcp_server, policy, search, writer


def _make_chatgpt_conv(
    conv_id: str,
    title: str,
    messages: list[tuple[str, str, float]],
    *,
    extra_branch: tuple[str, str, float] | None = None,
    extra_nodes: list[dict] | None = None,
) -> dict:
    """Build an invented ChatGPT conversation dict with mapping tree and current_node."""
    mapping: dict[str, dict] = {
        "root": {"id": "root", "parent": None, "children": [], "message": None}
    }
    parent_id = "root"
    for idx, (role, text, ts) in enumerate(messages, 1):
        nid = f"n{idx}"
        mapping[parent_id]["children"].append(nid)
        mapping[nid] = {
            "id": nid,
            "parent": parent_id,
            "children": [],
            "message": {
                "id": nid,
                "author": {"role": role},
                "create_time": ts,
                "recipient": "all",
                "content": {"content_type": "text", "parts": [text]},
                "metadata": {},
            },
        }
        parent_id = nid

    current_node = parent_id

    if extra_branch is not None:
        b_role, b_text, b_ts = extra_branch
        branch_parent = "n1" if "n1" in mapping else "root"
        bid = "abandoned-branch"
        mapping[branch_parent]["children"].append(bid)
        mapping[bid] = {
            "id": bid,
            "parent": branch_parent,
            "children": [],
            "message": {
                "id": bid,
                "author": {"role": b_role},
                "create_time": b_ts,
                "recipient": "all",
                "content": {"content_type": "text", "parts": [b_text]},
                "metadata": {},
            },
        }

    if extra_nodes:
        for idx, msg in enumerate(extra_nodes, 1):
            eid = f"extra{idx}"
            mapping[current_node]["children"].append(eid)
            mapping[eid] = {
                "id": eid,
                "parent": current_node,
                "children": [],
                "message": msg,
            }
            current_node = eid

    first_ts = messages[0][2] if messages else 1700000000.0
    last_ts = messages[-1][2] if messages else first_ts
    return {
        "conversation_id": conv_id,
        "title": title,
        "create_time": first_ts,
        "update_time": last_ts,
        "current_node": current_node,
        "mapping": mapping,
    }


def _make_claude_conv(
    uuid: str,
    name: str,
    messages: list[dict],
    *,
    created_at: str = "2025-02-10T10:00:00Z",
    updated_at: str = "2025-02-10T10:15:00Z",
) -> dict:
    """Build an invented claude.ai conversation dict."""
    return {
        "uuid": uuid,
        "name": name,
        "summary": "",
        "created_at": created_at,
        "updated_at": updated_at,
        "chat_messages": messages,
    }


class ExportsTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name).resolve()
        self.home = self.base / "home"
        self.home.mkdir()
        self.cfg_home = self.base / "cfg"
        self.data_home = self.base / "data"
        self.cache_home = self.base / "cache"
        self.tmp_dir = self.base / "tmp"
        self.tmp_dir.mkdir()
        self.env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.cfg_home),
            "XDG_DATA_HOME": str(self.data_home),
            "XDG_CACHE_HOME": str(self.cache_home),
            "CLAUDE_CONFIG_DIR": str(self.base / "claude"),
            "CODEX_HOME": str(self.base / "codex"),
            "GEMINI_CLI_HOME": str(self.base / "gemini"),
            "TMPDIR": str(self.tmp_dir),
        }
        self._env_patch = mock.patch.dict(os.environ, self.env, clear=False)
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str], *, stdin_text: str = "") -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch("sys.stderr", err),
            mock.patch("sys.stdin", io.StringIO(stdin_text)),
        ):
            rc = cli.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _write_zip(self, path: Path, files: dict[str, bytes]) -> Path:
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                zf.writestr(name, content)
        return path

    def test_import_chatgpt_zip_auto_detected(self) -> None:
        conv = _make_chatgpt_conv(
            "cg-1",
            "Postgres pool choice",
            [
                ("user", "Should we use pgbouncer for aurora_pool_77?", 1700000000.0),
                ("assistant", "Yes, transaction pooling fits aurora_pool_77.", 1700000060.0),
            ],
        )
        archive = self._write_zip(
            self.base / "chatgpt.zip",
            {
                "conversations.json": json.dumps([conv]).encode("utf-8"),
                "chat.html": b"<html>viewer</html>",
            },
        )
        rc, out, err = self._run_cli(["import", str(archive), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("ChatGPT, 1 chat", out)
        rc_s, out_s, _ = self._run_cli(["search", "aurora_pool_77", "--json"])
        self.assertEqual(rc_s, 0)
        res = json.loads(out_s)
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["results"][0]["kind"], "chatgpt")

    def test_import_claude_zip_auto_detected(self) -> None:
        conv = _make_claude_conv(
            "cl-1",
            "Cache design",
            [
                {
                    "uuid": "m1",
                    "sender": "human",
                    "created_at": "2025-04-01T12:00:00Z",
                    "content": [{"type": "text", "text": "Let us compare redis_shard_88 options."}],
                },
                {
                    "uuid": "m2",
                    "sender": "assistant",
                    "created_at": "2025-04-01T12:01:00Z",
                    "content": [{"type": "text", "text": "Start with a single redis_shard_88 instance."}],
                },
            ],
        )
        archive = self._write_zip(
            self.base / "claude.zip",
            {
                "conversations.json": json.dumps([conv]).encode("utf-8"),
                "projects.json": json.dumps([{"uuid": "p1", "name": "Ignored Project"}]).encode("utf-8"),
            },
        )
        rc, out, err = self._run_cli(["import", str(archive), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("claude.ai, 1 chat", out)
        rc_s, out_s, _ = self._run_cli(["search", "redis_shard_88", "--json"])
        self.assertEqual(rc_s, 0)
        res = json.loads(out_s)
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["results"][0]["kind"], "claude-ai")

    def test_import_unpacked_folder_with_split_files(self) -> None:
        folder = self.base / "unpacked"
        folder.mkdir()
        c0 = _make_chatgpt_conv("s0", "Shard zero", [("user", "shard_zero_kestrel", 1700000000.0)])
        c1 = _make_chatgpt_conv("s1", "Shard one", [("user", "shard_one_falcon", 1710000000.0)])
        (folder / "conversations-000.json").write_text(json.dumps([c0]), encoding="utf-8")
        (folder / "conversations-001.json").write_text(json.dumps([c1]), encoding="utf-8")
        macos = folder / "__MACOSX"
        macos.mkdir()
        (macos / "._conversations-000.json").write_bytes(b"\x00\x05\x16\x07junk")

        rc, out, err = self._run_cli(["import", str(folder), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("ChatGPT, 2 chats", out)
        self.assertEqual(json.loads(self._run_cli(["search", "shard_zero_kestrel", "--json"])[1])["count"], 1)
        self.assertEqual(json.loads(self._run_cli(["search", "shard_one_falcon", "--json"])[1])["count"], 1)

    def test_import_single_conversations_json(self) -> None:
        c = _make_claude_conv(
            "single-1",
            "Single file chat",
            [{"uuid": "m1", "sender": "human", "text": "direct_json_quartz_19", "created_at": "2025-05-01T08:00:00Z"}],
        )
        json_file = self.base / "conversations.json"
        json_file.write_text(json.dumps([c]), encoding="utf-8")

        rc, out, err = self._run_cli(["import", str(json_file), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("claude.ai, 1 chat", out)
        self.assertEqual(json.loads(self._run_cli(["search", "direct_json_quartz_19", "--json"])[1])["count"], 1)

    def test_import_preview_and_prompt_writes_nothing_on_no(self) -> None:
        now_dt = datetime.datetime.now(tz=datetime.timezone.utc)
        now = now_dt.timestamp()
        march_2023 = datetime.datetime(2023, 3, 15, 10, 0, tzinfo=datetime.timezone.utc).timestamp()
        convs = [
            _make_chatgpt_conv("p1", "Old chat", [("user", "old_preview_token", march_2023)]),
            _make_chatgpt_conv("p2", "New chat", [("user", "new_preview_token", now)]),
        ]
        f = self.base / "conversations.json"
        f.write_text(json.dumps(convs), encoding="utf-8")

        rc_no, out_no, err_no = self._run_cli(["import", str(f)], stdin_text="n\n")
        self.assertEqual(rc_no, 0, err_no)
        end_label = f"{exports._MONTHS[now_dt.month - 1]} {now_dt.year}"
        self.assertIn(f"ChatGPT, 2 chats from March 2023 to {end_label}", out_no)
        self.assertIn("Import cancelled.", out_no)
        self.assertFalse((config.data_dir() / "imports").exists())
        self.assertFalse(config.config_path().exists())

        rc_yes, out_yes, err_yes = self._run_cli(["import", str(f)], stdin_text="y\n")
        self.assertEqual(rc_yes, 0, err_yes)
        self.assertIn("Added 2", out_yes)
        self.assertTrue((config.data_dir() / "imports" / "chatgpt").is_dir())

    def test_imported_files_location_permissions_and_format(self) -> None:
        conv = _make_chatgpt_conv(
            "perm-1",
            "API layout",
            [
                ("user", "Pick REST or gRPC?", 1715000000.0),
                ("assistant", "Pick REST for simple clients.", 1715000120.0),
            ],
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([conv]), encoding="utf-8")
        rc, _, err = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc, 0, err)

        imports_dir = config.data_dir() / "imports"
        kind_dir = imports_dir / "chatgpt"
        self.assertEqual(stat.S_IMODE(os.lstat(imports_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(kind_dir).st_mode), 0o700)

        files = list(kind_dir.glob("*.txt"))
        self.assertEqual(len(files), 1)
        chat_file = files[0]
        self.assertEqual(stat.S_IMODE(os.lstat(chat_file).st_mode), 0o600)
        text = chat_file.read_text(encoding="utf-8")
        self.assertIn("Title: API layout", text)
        self.assertIn("Date: 2024-05-06 12:55 UTC", text)
        self.assertIn("User, 2024-05-06 12:53 UTC:\nPick REST or gRPC?", text)
        self.assertIn("Assistant, 2024-05-06 12:55 UTC:\nPick REST for simple clients.", text)

    def test_secrets_redacted_before_writing_to_disk(self) -> None:
        secret_tok = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        conv = _make_chatgpt_conv(
            "sec-1",
            f"Token {secret_tok}",
            [("user", f"My key is {secret_tok} and password=MyS3cretPass!99", 1715000000.0)],
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([conv]), encoding="utf-8")
        rc, _, err = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc, 0, err)

        chat_file = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        on_disk = chat_file.read_text(encoding="utf-8")
        self.assertNotIn(secret_tok, on_disk)
        self.assertNotIn("MyS3cretPass!99", on_disk)

    def test_file_mtime_matches_last_message_for_since_and_timeline(self) -> None:
        now = int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp())
        old_ts = float(now - 60 * 86400)
        recent_ts = float(now - 3600)
        c_old = _make_chatgpt_conv(
            "old-1",
            "Old discussion",
            [("user", "timeline_old_needle", old_ts - 600), ("assistant", "old answer", old_ts)],
        )
        c_recent = _make_chatgpt_conv(
            "rec-1",
            "Recent discussion",
            [("user", "timeline_recent_needle", old_ts), ("assistant", "recent answer", recent_ts)],
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([c_old, c_recent]), encoding="utf-8")
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)

        files = sorted((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        mtimes = {int(os.lstat(p).st_mtime) for p in files}
        self.assertEqual(mtimes, {int(old_ts), int(recent_ts)})

        since_hits = json.loads(
            self._run_cli(["search", "timeline_recent_needle", "--since", "2d", "--json"])[1]
        )
        self.assertEqual(since_hits["count"], 1)
        old_since_hits = json.loads(
            self._run_cli(["search", "timeline_old_needle", "--since", "2d", "--json"])[1]
        )
        self.assertEqual(old_since_hits["count"], 0)

        cfg = config.load_config()
        assert cfg is not None
        tl = search.internal_timeline(
            config.data_dir() / "index.db",
            {"since": "2d", "chats": "only"},
            cfg,
        )
        self.assertEqual(tl["count"], 1)
        self.assertEqual(tl["results"][0]["kind"], "chatgpt")

    def test_chatgpt_keeps_only_current_node_branch(self) -> None:
        conv = _make_chatgpt_conv(
            "branch-1",
            "Branched chat",
            [
                ("user", "Question kept_branch_root", 1715000000.0),
                ("assistant", "Final kept_branch_winner", 1715000100.0),
            ],
            extra_branch=("assistant", "Discarded abandoned_branch_loser", 1715000050.0),
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([conv]), encoding="utf-8")
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)

        chat_file = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        text = chat_file.read_text(encoding="utf-8")
        self.assertIn("kept_branch_winner", text)
        self.assertNotIn("abandoned_branch_loser", text)

    def test_chatgpt_leaves_out_pictures_files_tool_output_and_hidden_system(self) -> None:
        extra_nodes = [
            {
                "id": "e1",
                "author": {"role": "system"},
                "create_time": 1715000200.0,
                "recipient": "all",
                "content": {"content_type": "text", "parts": ["hidden_system_prompt_drop"]},
                "metadata": {},
            },
            {
                "id": "e2",
                "author": {"role": "user"},
                "create_time": 1715000210.0,
                "recipient": "all",
                "content": {"content_type": "text", "parts": ["visually_hidden_drop"]},
                "metadata": {"is_visually_hidden_from_conversation": True},
            },
            {
                "id": "e3",
                "author": {"role": "assistant"},
                "create_time": 1715000220.0,
                "recipient": "python",
                "content": {"content_type": "code", "text": "tool_call_code_drop"},
                "metadata": {},
            },
            {
                "id": "e4",
                "author": {"role": "tool"},
                "create_time": 1715000230.0,
                "recipient": "all",
                "content": {"content_type": "execution_output", "text": "tool_output_drop"},
                "metadata": {},
            },
            {
                "id": "e5",
                "author": {"role": "user"},
                "create_time": 1715000240.0,
                "recipient": "all",
                "content": {
                    "content_type": "multimodal_text",
                    "parts": [
                        {"content_type": "image_asset_pointer", "asset_pointer": "file-service://file-img99"},
                        "kept_caption_with_cite \ue200cite\ue202turn0search1\ue201",
                    ],
                },
                "metadata": {},
            },
        ]
        conv = _make_chatgpt_conv(
            "filter-1",
            "Filtered chat",
            [("user", "visible_first_turn", 1715000100.0)],
            extra_nodes=extra_nodes,
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([conv]), encoding="utf-8")
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)

        text = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt")).read_text(encoding="utf-8")
        self.assertIn("visible_first_turn", text)
        self.assertIn("kept_caption_with_cite", text)
        self.assertNotIn("hidden_system_prompt_drop", text)
        self.assertNotIn("visually_hidden_drop", text)
        self.assertNotIn("tool_call_code_drop", text)
        self.assertNotIn("tool_output_drop", text)
        self.assertNotIn("file-img99", text)
        self.assertNotIn("\ue200", text)

    def test_claude_leaves_out_thinking_tool_output_and_attachments(self) -> None:
        conv = _make_claude_conv(
            "cf-1",
            "Claude filtered",
            [
                {
                    "uuid": "m1",
                    "sender": "human",
                    "created_at": "2025-05-01T10:00:00Z",
                    "content": [{"type": "text", "text": "claude_visible_prompt"}],
                    "attachments": [{"file_name": "secret_attach.pdf", "extracted_content": "attach_drop"}],
                    "files": [{"file_name": "photo.png"}],
                },
                {
                    "uuid": "m2",
                    "sender": "assistant",
                    "created_at": "2025-05-01T10:01:00Z",
                    "text": "should_not_use_raw_fallback_when_content_blocks_exist",
                    "content": [
                        {"type": "thinking", "thinking": "internal_thinking_drop"},
                        {"type": "tool_use", "name": "web_search", "input": {"q": "tool_use_drop"}},
                        {"type": "tool_result", "content": [{"type": "text", "text": "tool_result_drop"}]},
                        {"type": "text", "text": "claude_visible_answer"},
                    ],
                },
            ],
        )
        f = self.base / "conversations.json"
        f.write_text(json.dumps([conv]), encoding="utf-8")
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)

        text = next((config.data_dir() / "imports" / "claude-ai").glob("*.txt")).read_text(encoding="utf-8")
        self.assertIn("claude_visible_prompt", text)
        self.assertIn("claude_visible_answer", text)
        self.assertNotIn("internal_thinking_drop", text)
        self.assertNotIn("tool_use_drop", text)
        self.assertNotIn("tool_result_drop", text)
        self.assertNotIn("attach_drop", text)
        self.assertNotIn("should_not_use_raw_fallback", text)

    def test_imported_chats_work_with_chats_only_status_read_and_remove(self) -> None:
        notes = self.home / "notes"
        notes.mkdir()
        (notes / "doc.md").write_text("shared_quasar_term in project note\n", encoding="utf-8")
        self.assertEqual(self._run_cli(["setup", "--yes", "--no-chats", "--add-folder", str(notes)])[0], 0)

        cg = self.base / "cg.json"
        cg.write_text(
            json.dumps([_make_chatgpt_conv("q1", "CG Quasar", [("user", "shared_quasar_term chatgpt", 1715000000.0)])]),
            encoding="utf-8",
        )
        cl = self.base / "cl.json"
        cl.write_text(
            json.dumps(
                [
                    _make_claude_conv(
                        "q2",
                        "CL Quasar",
                        [{"uuid": "m1", "sender": "human", "text": "shared_quasar_term claude", "created_at": "2025-05-02T10:00:00Z"}],
                    )
                ]
            ),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(cg), "--yes"])[0], 0)
        self.assertEqual(self._run_cli(["import", str(cl), "--yes"])[0], 0)

        only_chats = json.loads(self._run_cli(["search", "shared_quasar_term", "--chats", "only", "--json"])[1])
        self.assertEqual({h["kind"] for h in only_chats["results"]}, {"chatgpt", "claude-ai"})

        no_chats = json.loads(self._run_cli(["search", "shared_quasar_term", "--chats", "exclude", "--json"])[1])
        self.assertEqual({h["kind"] for h in no_chats["results"]}, {"doc"})

        st = json.loads(self._run_cli(["status", "--json"])[1])
        self.assertEqual(st["files_by_kind"].get("chatgpt"), 1)
        self.assertEqual(st["files_by_kind"].get("claude-ai"), 1)

        cg_path = next(h["path"] for h in only_chats["results"] if h["kind"] == "chatgpt")
        rc_r, out_r, err_r = self._run_cli(["read", cg_path, "--json"])
        self.assertEqual(rc_r, 0, err_r)
        read_data = json.loads(out_r)
        self.assertEqual(read_data["kind"], "chatgpt")
        self.assertIn("shared_quasar_term chatgpt", read_data["content"])

        cg_folder = str(config.data_dir() / "imports" / "chatgpt")
        rc_rm, _, err_rm = self._run_cli(["remove", cg_folder])
        self.assertEqual(rc_rm, 0, err_rm)
        after_rm = json.loads(self._run_cli(["search", "shared_quasar_term", "--chats", "only", "--json"])[1])
        self.assertEqual({h["kind"] for h in after_rm["results"]}, {"claude-ai"})

    def test_data_dir_exception_allows_only_import_folders_and_blocks_everything_else(self) -> None:
        cg = self.base / "cg.json"
        cg.write_text(
            json.dumps([_make_chatgpt_conv("iso-1", "Iso", [("user", "iso_chat_token", 1715000000.0)])]),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(cg), "--yes"])[0], 0)

        ddir = config.data_dir()
        other_in_data = ddir / "other"
        other_in_data.mkdir()
        (other_in_data / "secret.txt").write_text("other_data_dir_secret\n", encoding="utf-8")
        other_import = ddir / "imports" / "other"
        other_import.mkdir()
        (other_import / "leak.txt").write_text("other_import_dir_secret\n", encoding="utf-8")

        # add and setup --add-folder must still refuse everything inside data_dir
        for bad in (ddir, ddir / "imports", ddir / "imports" / "chatgpt", other_in_data, other_import):
            self.assertNotEqual(self._run_cli(["add", str(bad)])[0], 0)
            self.assertNotEqual(self._run_cli(["setup", "--yes", "--no-chats", "--add-folder", str(bad)])[0], 0)

        # Tampered config sources pointing anywhere else in data_dir must be rejected by validate_source_root
        tampered_sources = [
            {"id": "t1", "root": str(ddir), "kind": "doc", "visibility": "local"},
            {"id": "t2", "root": str(ddir / "imports"), "kind": "chatgpt", "transcript": True},
            {"id": "t3", "root": str(other_import), "kind": "chatgpt", "transcript": True},
            {"id": "t4", "root": str(ddir / "imports" / "chatgpt"), "kind": "doc", "visibility": "local"},
            {"id": "wrong-id", "root": str(ddir / "imports" / "chatgpt"), "kind": "chatgpt", "transcript": True},
        ]
        for src in tampered_sources:
            ok, _reason, _ = config.validate_source_root(src, beehaus_data_dir=ddir, require_exists=True)
            self.assertFalse(ok, f"Expected tampered source to be refused: {src}")

        # Symlink inside imports/chatgpt pointing to index.db must never be indexed or read
        sneaky_link = ddir / "imports" / "chatgpt" / "sneaky.txt"
        sneaky_link.symlink_to(ddir / "index.db")
        self.assertEqual(self._run_cli(["refresh"])[0], 0)

        cfg = config.load_config()
        assert cfg is not None
        for forbidden_path in (
            ddir / "index.db",
            ddir / "forgotten.json",
            ddir / ".beehaus-marker",
            other_in_data / "secret.txt",
            other_import / "leak.txt",
            sneaky_link,
        ):
            with self.assertRaises(guards.GuardError):
                guards.read_guarded(
                    str(forbidden_path),
                    session=None,
                    registry=cfg,
                    db_dir=ddir,
                    require_session=False,
                )

    def test_reimport_newer_export_updates_known_adds_new_keeps_older(self) -> None:
        v1 = self.base / "v1.json"
        v1.write_text(
            json.dumps(
                [
                    _make_chatgpt_conv("k1", "Keep old", [("user", "older_kept_only_v1", 1710000000.0)]),
                    _make_chatgpt_conv("k2", "Will change", [("user", "version_one_body", 1710001000.0)]),
                ]
            ),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(v1), "--yes"])[0], 0)

        v2 = self.base / "v2.json"
        v2.write_text(
            json.dumps(
                [
                    _make_chatgpt_conv("k2", "Changed title", [("user", "version_two_updated_body", 1715000000.0)]),
                    _make_chatgpt_conv("k3", "Brand new", [("user", "brand_new_v2_body", 1716000000.0)]),
                ]
            ),
            encoding="utf-8",
        )
        rc, out, err = self._run_cli(["import", str(v2), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Added 1, updated 1, unchanged 0", out)

        self.assertEqual(json.loads(self._run_cli(["search", "older_kept_only_v1", "--json"])[1])["count"], 1)
        self.assertEqual(json.loads(self._run_cli(["search", "version_two_updated_body", "--json"])[1])["count"], 1)
        self.assertEqual(json.loads(self._run_cli(["search", "version_one_body", "--json"])[1])["count"], 0)
        self.assertEqual(json.loads(self._run_cli(["search", "brand_new_v2_body", "--json"])[1])["count"], 1)

    def test_reimport_same_export_twice_changes_nothing(self) -> None:
        f = self.base / "same.json"
        f.write_text(
            json.dumps([_make_chatgpt_conv("idem-1", "Idempotent", [("user", "same_twice_token", 1715000000.0)])]),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)
        chat_file = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        before = os.lstat(chat_file)

        rc2, out2, err2 = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc2, 0, err2)
        self.assertIn("Added 0, updated 0, unchanged 1", out2)
        after = os.lstat(chat_file)
        self.assertEqual((before.st_ino, before.st_mtime_ns, before.st_ctime_ns), (after.st_ino, after.st_mtime_ns, after.st_ctime_ns))

    def test_zip_paths_never_used_as_filenames_and_nothing_unpacked_to_disk(self) -> None:
        conv = _make_chatgpt_conv(
            "../../etc/passwd",
            "../../../.env",
            [("user", "safe_opaque_name_token", 1715000000.0)],
        )
        archive = self._write_zip(
            self.base / "hostile.zip",
            {
                "export-dir/conversations.json": json.dumps([conv]).encode("utf-8"),
                "../../escape.txt": b"should never unpack",
                "chat.html": b"<html>should never unpack</html>",
                "photo.png": b"\x89PNGfake",
            },
        )
        rc, _, err = self._run_cli(["import", str(archive), "--yes"])
        self.assertEqual(rc, 0, err)

        kind_dir = config.data_dir() / "imports" / "chatgpt"
        names = [p.name for p in kind_dir.iterdir()]
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r"^chat-[0-9a-f]{24}\.txt$")
        self.assertFalse((config.data_dir() / "chat.html").exists())
        self.assertFalse((config.data_dir() / "photo.png").exists())
        self.assertFalse((self.base / "escape.txt").exists())

    def test_zip_bomb_ends_with_one_sentence(self) -> None:
        # 20 MB of spaces compresses to ~20 KB (> 500x ratio)
        bomb = self._write_zip(
            self.base / "bomb.zip",
            {"conversations.json": b"[" + (b" " * (20 * 1024 * 1024)) + b"]"},
        )
        rc, _out, err = self._run_cli(["import", str(bomb), "--yes"])
        self.assertEqual(rc, 2)
        err_lines = [line for line in err.splitlines() if line.strip()]
        self.assertEqual(len(err_lines), 1, err)
        self.assertIn("ZIP bomb", err_lines[0])
        self.assertFalse((config.data_dir() / "imports").exists())

    def test_deep_json_ends_with_one_sentence(self) -> None:
        deep = self.base / "deep.json"
        deep.write_text("[" * 400_000, encoding="utf-8")  # 50,000 are no problem for Python 3.14 on a Mac
        rc, _out, err = self._run_cli(["import", str(deep), "--yes"])
        self.assertEqual(rc, 2)
        err_lines = [line for line in err.splitlines() if line.strip()]
        self.assertEqual(len(err_lines), 1, err)
        self.assertIn("deeply", err_lines[0].lower())

    def test_size_and_chat_count_limits_enforced(self) -> None:
        f = self.base / "too_big.json"
        convs = [_make_chatgpt_conv(f"c{i}", f"T{i}", [("user", f"msg {i}", 1715000000.0)]) for i in range(5)]
        f.write_text(json.dumps(convs), encoding="utf-8")

        with mock.patch.object(exports, "MAX_JSON_BYTES", 50):
            rc1, _, err1 = self._run_cli(["import", str(f), "--yes"])
            self.assertEqual(rc1, 2)
            self.assertEqual(len([l for l in err1.splitlines() if l.strip()]), 1)

        with mock.patch.object(exports, "MAX_CHATS", 3):
            rc2, _, err2 = self._run_cli(["import", str(f), "--yes"])
            self.assertEqual(rc2, 2)
            self.assertEqual(len([l for l in err2.splitlines() if l.strip()]), 1)

    def test_a_block_may_end_anywhere(self) -> None:
        chats = [{"title": "\U0001f600 \\ \"a\"\n\u00e9", "mapping": {"x": [True, None, -1.5e-7]}}, {"mapping": {}}]
        for indent in (None, 30):
            raw = json.dumps(chats, indent=indent).encode()
            for size in range(1, 60):
                with self.subTest(indent=indent, size=size), mock.patch.object(exports, "_CHUNK_BYTES", size):
                    self.assertEqual(list(exports._read_json_list(io.BytesIO(raw))), [(chat, None) for chat in chats])

    def test_damaged_chat_left_out_and_counted(self) -> None:
        good1 = json.dumps(_make_chatgpt_conv("g1", "Good one", [("user", "good_one_survives", 1715000000.0)]))
        good2 = json.dumps(_make_chatgpt_conv("g2", "Good two", [("user", "good_two_survives", 1715000100.0)]))
        # Valid JSON items that are damaged chats are left out one by one and counted
        raw = f'[{good1}, null, {{"title": "no mapping"}}, {good2}]'
        f = self.base / "mixed.json"
        f.write_text(raw, encoding="utf-8")

        rc, out, err = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("2 chats", out)
        self.assertIn("2 damaged left out", out)
        self.assertIn("damaged left out 2", out)
        self.assertEqual(json.loads(self._run_cli(["search", "good_one_survives", "--json"])[1])["count"], 1)
        self.assertEqual(json.loads(self._run_cli(["search", "good_two_survives", "--json"])[1])["count"], 1)

        # Broken JSON syntax in the middle keeps what came before and says after how many chats it stopped
        good3 = json.dumps(_make_chatgpt_conv("g3", "Before break", [("user", "before_break_survives", 1715000200.0)]))
        broken = self.base / "broken_mid.json"
        broken.write_text(f'[{good3}, {{"bad": broken}}, {good2}]', encoding="utf-8")
        rc_b, out_b, err_b = self._run_cli(["import", str(broken), "--yes"])
        self.assertEqual(rc_b, 0, err_b)
        self.assertIn("Stopped after 1 chat", err_b)
        self.assertEqual(len([l for l in err_b.splitlines() if l.strip()]), 1)
        self.assertEqual(json.loads(self._run_cli(["search", "before_break_survives", "--json"])[1])["count"], 1)

    def test_forget_imported_chat_asks_and_deletes_file(self) -> None:
        f = self.base / "forget_me.json"
        f.write_text(
            json.dumps([_make_chatgpt_conv("fg-1", "Forgettable", [("user", "forget_deleted_needle", 1715000000.0)])]),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)
        chat_file = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        self.assertTrue(chat_file.exists())

        # Answering no leaves the file and keeps it searchable; prompt says it deletes the file
        rc_no, out_no, err_no = self._run_cli(["forget", str(chat_file)], stdin_text="n\n")
        self.assertEqual(rc_no, 0, err_no)
        self.assertIn("belongs to Beehaus", out_no)
        self.assertIn("delete", out_no.lower())
        self.assertTrue(chat_file.exists())
        self.assertEqual(json.loads(self._run_cli(["search", "forget_deleted_needle", "--json"])[1])["count"], 1)

        # Answering yes forgets it and deletes the file
        rc_yes, out_yes, err_yes = self._run_cli(["forget", str(chat_file)], stdin_text="y\n")
        self.assertEqual(rc_yes, 0, err_yes)
        self.assertFalse(chat_file.exists())
        self.assertEqual(json.loads(self._run_cli(["search", "forget_deleted_needle", "--json"])[1])["count"], 0)
        self.assertIn("deleted", out_yes)

        # Re-importing the same export does not bring back the forgotten chat
        rc_re, out_re, err_re = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc_re, 0, err_re)
        self.assertIn("forgotten skipped 1", out_re)
        self.assertFalse(chat_file.exists())

    def test_uninstall_shows_and_removes_imported_chats(self) -> None:
        f = self.base / "un.json"
        f.write_text(
            json.dumps(
                [
                    _make_chatgpt_conv("u1", "Chat 1", [("user", "uninstall_one", 1715000000.0)]),
                    _make_chatgpt_conv("u2", "Chat 2", [("user", "uninstall_two", 1715000100.0)]),
                ]
            ),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(f), "--yes"])[0], 0)
        self.assertTrue((config.data_dir() / "imports" / "chatgpt").is_dir())

        rc_u, out_u, err_u = self._run_cli(["uninstall", "--yes"])
        self.assertEqual(rc_u, 0, err_u)
        self.assertIn("2 imported chats", out_u)
        self.assertFalse((config.data_dir() / "imports").exists())
        self.assertFalse(config.data_dir().exists())
        self.assertFalse(config.config_dir().exists())

    def test_forget_with_yes_flag_and_split_duplicate_keeps_newest(self) -> None:
        folder = self.base / "split_dup"
        folder.mkdir()
        older = _make_chatgpt_conv("dup-1", "Old title", [("user", "older_dup_body", 1700000000.0)])
        newer = _make_chatgpt_conv("dup-1", "New title", [("user", "newer_dup_body", 1720000000.0)])
        (folder / "conversations-000.json").write_text(json.dumps([older]), encoding="utf-8")
        (folder / "conversations-001.json").write_text(json.dumps([newer]), encoding="utf-8")

        rc, out, err = self._run_cli(["import", str(folder), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Added 1, updated 0, unchanged 0", out)
        self.assertEqual(json.loads(self._run_cli(["search", "newer_dup_body", "--json"])[1])["count"], 1)
        self.assertEqual(json.loads(self._run_cli(["search", "older_dup_body", "--json"])[1])["count"], 0)

        chat_file = next((config.data_dir() / "imports" / "chatgpt").glob("*.txt"))
        rc_f, out_f, err_f = self._run_cli(["forget", str(chat_file), "--yes"])
        self.assertEqual(rc_f, 0, err_f)
        self.assertEqual(json.loads(out_f)["deleted"], 1)
        self.assertFalse(chat_file.exists())

    def test_stream_chunk_boundary_inside_string_and_escape(self) -> None:
        conv1 = _make_chatgpt_conv("cb-1", "Chunk one", [("user", 'say "hello \\"world\\"" {not: [a,b]}', 1715000000.0)])
        conv2 = _make_chatgpt_conv("cb-2", "Chunk two", [("user", "second_chunk_token_55", 1715000100.0)])
        f = self.base / "tiny_chunks.json"
        f.write_text(json.dumps([conv1, conv2]), encoding="utf-8")

        # Force tiny 7-byte reads so escapes, quotes, and braces split across chunks
        with mock.patch.object(exports, "_CHUNK_BYTES", 7):
            rc, out, err = self._run_cli(["import", str(f), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Added 2", out)
        self.assertEqual(json.loads(self._run_cli(["search", "second_chunk_token_55", "--json"])[1])["count"], 1)

    def test_mcp_search_timeline_read_status_return_imported_kinds(self) -> None:
        from beehaus import mcp_server

        now = float(int(datetime.datetime.now(tz=datetime.timezone.utc).timestamp()) - 120)
        cg = self.base / "mcp_cg.json"
        cg.write_text(
            json.dumps([_make_chatgpt_conv("mcp-1", "MCP ChatGPT", [("user", "mcp_imported_zircon", now)])]),
            encoding="utf-8",
        )
        self.assertEqual(self._run_cli(["import", str(cg), "--yes"])[0], 0)

        server = mcp_server.BeehausMcpServer()
        server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                }
            )
        )
        r_search = server.handle_message(
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "mcp_imported_zircon", "chats": "only"}}})
        )
        r_status = server.handle_message(
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "status", "arguments": {}}})
        )
        r_timeline = server.handle_message(
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "timeline", "arguments": {"since": "1d", "chats": "only"}}})
        )
        assert isinstance(r_search, dict) and isinstance(r_status, dict) and isinstance(r_timeline, dict)
        search_res = json.loads(r_search["result"]["content"][0]["text"])
        status_res = json.loads(r_status["result"]["content"][0]["text"])
        timeline_res = json.loads(r_timeline["result"]["content"][0]["text"])
        self.assertEqual(search_res["hits"][0]["kind"], "chatgpt")
        self.assertEqual(status_res["files_by_kind"]["chatgpt"], 1)
        self.assertEqual(timeline_res["items"][0]["kind"], "chatgpt")

        r_read = server.handle_message(
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read", "arguments": {"path": search_res["hits"][0]["path"]}}})
        )
        assert isinstance(r_read, dict)
        read_res = json.loads(r_read["result"]["content"][0]["text"])
        self.assertEqual(read_res["kind"], "chatgpt")
        self.assertIn("mcp_imported_zircon", read_res["content"])


    def _export(self, name: str, chats: list[dict]) -> Path:
        target = self.base / name
        target.write_text(json.dumps(chats), encoding="utf-8")
        return target

    def _saved(self, data: Path) -> str:
        return "\n".join(p.read_text(encoding="utf-8") for p in sorted((data / "imports").glob("*/*.txt")))

    def test_a_password_at_the_cut_of_a_made_title_is_filtered(self) -> None:
        # A title is cut after 80 characters. Here the cut lies inside the password and inside the key.
        for number, (secret, said) in enumerate((
            ("SuperSecret", "Please connect to our production database with this: https://admin:SuperSecretPass99@db.internal/app"),
            ("11223344", "Please connect to our tool, the key for the next time is this: ghp_" + "11223344556677889900AaBbCc"),
        )):
            with self.subTest(secret=secret):
                data = self.base / f"cut{number}"
                chat = _make_chatgpt_conv("c1", "", [("user", said, 1715000000.0)])
                exports.write_chats(self._export("cut.json", [chat]), data)
                self.assertIn("Title: Please connect to our", self._saved(data))
                self.assertNotIn(secret, self._saved(data))

    def test_a_zero_character_costs_nothing_and_hides_nothing(self) -> None:
        said = "before\x00after password=Super\x00SecretPass99"
        for number, chat in enumerate((
            _make_chatgpt_conv("c1", "zero\x00 title", [("user", said, 1715000000.0)]),
            _make_claude_conv("c1", "zero\x00 title", [{"sender": "human", "text": said}]),
        )):
            with self.subTest(number=number):
                data = self.base / f"zero{number}"
                exports.write_chats(self._export("zero.json", [chat]), data)
                self.assertIn("Title: zero title", self._saved(data))
                self.assertIn("beforeafter", self._saved(data))
                self.assertNotIn("SecretPass99", self._saved(data))
                self.assertNotIn("\x00", self._saved(data))

    def test_an_older_export_never_replaces_a_newer_chat(self) -> None:
        data = self.base / "older"
        first, later = ("user", "one", 1715000000.0), ("assistant", "zebrafinch", 1716000000.0)
        newer = self._export("newer.json", [_make_chatgpt_conv("c1", "t", [first, later])])
        older = self._export("older.json", [_make_chatgpt_conv("c1", "t", [first])])
        self.assertEqual(exports.write_chats(newer, data)["added"], 1)
        self.assertEqual(exports.write_chats(older, data)["unchanged"], 1)
        self.assertIn("zebrafinch", self._saved(data))

    def test_many_small_entries_of_a_zip_bomb_count_together(self) -> None:
        bomb = self.base / "small.zip"
        with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for number in range(8):
                archive.writestr(f"conversations-{number}.json", b"[" + b" " * 3_000_000 + b"]")
        with self.assertRaisesRegex(exports.ExportError, "ZIP bomb"):
            exports.count_chats(bomb)
        with mock.patch.object(exports, "MAX_ZIP_BYTES", 20_000_000):
            with self.assertRaisesRegex(exports.ExportError, "4 GB"):
                exports.count_chats(bomb)

    def test_a_chat_without_a_known_end_goes_to_its_last_message(self) -> None:
        for end in ("does-not-exist", None, 5, ["n1"]):
            with self.subTest(end=end):
                chat = _make_chatgpt_conv("c1", "t", [("user", "one", 1715000000.0), ("assistant", "two", 1715000001.0)])
                chat["current_node"] = end
                parsed = exports._parse_chatgpt(chat)
                assert parsed is not None
                self.assertEqual(parsed[3], [("User", "one", 1715000000.0), ("Assistant", "two", 1715000001.0)])
        self.assertEqual(exports._chatgpt_branch({}, None), [])

    def test_the_text_of_claude_counts_only_without_blocks_because_it_holds_the_thinking(self) -> None:
        messages = [
            {"sender": "human", "content": [], "text": "from the text"},
            {"sender": "assistant", "content": [{"type": "thinking", "thinking": "let me see"}], "text": "let me see"},
            {"sender": "assistant", "content": [{"type": "text", "text": "said"}], "text": "let me see\n\nsaid"},
        ]
        parsed = exports._parse_claude({"uuid": "c1", "name": "t", "chat_messages": messages})
        assert parsed is not None
        self.assertEqual([body for _who, body, _when in parsed[3]], ["from the text", "said"])

    def test_every_message_keeps_its_own_time(self) -> None:
        day = 86400.0
        chat = _make_chatgpt_conv("c1", "t", [
            ("user", "first swallow " + "words of the first day " * 200, 1715000000.0),
            ("assistant", "then a zebrafinch " + "words of the last day " * 200, 1715000000.0 + 30 * day),
        ])
        rc, _out, err = self._run_cli(["import", str(self._export("days.json", [chat])), "--yes"])
        self.assertEqual(rc, 0, err)
        saved = self._saved(config.data_dir())
        self.assertIn("\nUser, 2024-05-06 12:53 UTC:\nfirst swallow", saved)
        self.assertIn("\nAssistant, 2024-06-05 12:53 UTC:\nthen a zebrafinch", saved)
        for word, day_said in (("swallow", "2024-05-06T12:53:00Z"), ("zebrafinch", "2024-06-05T12:53:00Z")):
            rc, out, err = self._run_cli(["search", word, "--json"])
            self.assertEqual([hit["modified_time"] for hit in json.loads(out)["results"]], [day_said], err)

    def test_answers_for_an_agent_have_these_fields_and_every_date_as_a_date(self) -> None:
        chat = _make_chatgpt_conv("c1", "t", [("user", "one swallow", 1715000000.0)])
        rc, out, err = self._run_cli(["import", str(self._export("one.json", [chat])), "--yes"])
        self.assertEqual((rc, out.splitlines()[0]), (0, "ChatGPT, 1 chat from May 2024"), err)
        server = mcp_server.BeehausMcpServer()

        def ask(tool: str, **arguments: object) -> dict:
            call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
            answer = server.handle_message(json.dumps(call))
            assert isinstance(answer, dict)
            return json.loads(answer["result"]["content"][0]["text"])

        found = ask("search", query="swallow")
        self.assertEqual(list(found), ["query_sent", "rung", "relaxed", "count", "refreshing", "hits"])
        hit = found["hits"][0]
        self.assertEqual(
            list(hit), ["path", "title", "snippet", "heading", "start_line", "end_line", "modified_time", "kind"]
        )
        near = ask("timeline", around_path=hit["path"])
        self.assertEqual(list(near), ["count", "center_time", "window_seconds", "refreshing", "items"])
        self.assertEqual(list(near["items"][0]), ["path", "title", "modified_time", "delta_seconds", "kind"])
        self.assertEqual({hit["modified_time"], near["center_time"], near["items"][0]["modified_time"]}, {"2024-05-06T12:53:00Z", "2024-05-06T12:53:20Z"})
        self.assertIsNone(ask("timeline", since="1d")["center_time"])

    def test_every_form_of_a_time_counts_on_every_python(self) -> None:
        noon = datetime.datetime(2025, 5, 1, 12, tzinfo=datetime.timezone.utc).timestamp()
        for text in ("2025-05-01T12:00:00Z", "2025-05-01T12:00:00.5Z", "2025-05-01T12:00:00.12345Z"):
            self.assertEqual(exports._iso_time(text), noon, text)
        self.assertIsNone(exports._iso_time("0001-01-01T00:00:00Z"))

    def test_a_damaged_zip_entry_ends_with_one_sentence(self) -> None:
        broken = self.base / "broken.zip"
        chat = _make_chatgpt_conv("c1", "t", [("user", "hello " * 200, 1715000000.0)])
        with zipfile.ZipFile(broken, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("conversations.json", json.dumps([chat]))
        raw = bytearray(broken.read_bytes())
        raw[60:63] = bytes(byte ^ 0xFF for byte in raw[60:63])
        broken.write_bytes(bytes(raw))
        rc, _out, err = self._run_cli(["import", str(broken), "--yes"])
        self.assertEqual((rc, len(err.strip().splitlines())), (2, 1), err)

    def test_a_full_disk_ends_with_one_sentence_and_the_next_import_goes_on(self) -> None:
        chats = [_make_chatgpt_conv(f"c{i}", "t", [("user", f"swallow {i}", 1715000000.0)]) for i in range(3)]
        export, saved, write = self._export("full.json", chats), [], exports._write_chat_file

        def full_after_one(*args: object) -> str:
            if saved:
                raise OSError(28, "No space left on device")
            saved.append(args)
            return write(*args)

        with mock.patch.object(exports, "_write_chat_file", side_effect=full_after_one):
            rc, _out, err = self._run_cli(["import", str(export), "--yes"])
        self.assertEqual((rc, len(err.strip().splitlines())), (2, 1), err)
        self.assertIn("No space left on device", err)
        rc, out, err = self._run_cli(["import", str(export), "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Added 2, updated 0, unchanged 1", out)

    def test_uninstall_removes_what_a_stopped_import_left_and_follows_no_link(self) -> None:
        data = config.ensure_private_dir(self.base / "stopped")
        (data / "imports" / "chatgpt").mkdir(parents=True)
        (data / "imports" / "chatgpt" / ".chat.abc").write_bytes(b"Title: half")
        self.assertEqual(cli._remove_beehaus_dir_files(data), (True, []))
        data, outside = config.ensure_private_dir(self.base / "linked"), self.base / "outside"
        outside.mkdir()
        (outside / ".chat.keep").write_bytes(b"not ours")
        (data / "imports").mkdir()
        (data / "imports" / "chatgpt").symlink_to(outside)
        self.assertEqual(cli._remove_beehaus_dir_files(data)[0], False)
        self.assertTrue((outside / ".chat.keep").exists())


if __name__ == "__main__":
    unittest.main()

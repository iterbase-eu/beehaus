"""Tests for MCP stdio server and non-daemon background refresh."""

from __future__ import annotations

import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, mcp_server, writer


class McpAndRefreshTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.cfg_dir = self.base / "cfg" / "beehaus"
        self.db_dir = self.base / "data" / "beehaus"
        self.docs = self.base / "docs"
        self.docs.mkdir(parents=True)
        self.doc = self.docs / "guide.md"
        self.doc.write_text("# Setup\nhello mcpneedle42 world\n", encoding="utf-8")

        self.cfg = config.default_config([{"id": "docs", "root": str(self.docs), "kind": "doc", "visibility": "local"}])
        config.save_config(self.cfg, self.cfg_dir)

    def tearDown(self):
        self.tmp.cleanup()

    def _call(self, server: mcp_server.BeehausMcpServer, msg: dict) -> dict:
        reply = server.handle_message(json.dumps(msg))
        assert reply is not None
        return reply

    def test_protocol_handshake_errors_instructions_and_schema_bounds(self):
        server = mcp_server.BeehausMcpServer(cfg_dir=self.cfg_dir, db_dir=self.db_dir)

        # Known protocol version accepted
        init1 = self._call(server, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init1["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init1["result"]["instructions"], mcp_server.SERVER_INSTRUCTIONS)

        # Unknown protocol version returns newest supported
        init2 = self._call(server, {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})
        self.assertEqual(init2["result"]["protocolVersion"], mcp_server.NEWEST_PROTOCOL_VERSION)

        # Notification returns None (no output line)
        self.assertIsNone(server.handle_message(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})))

        # Ping
        ping = self._call(server, {"jsonrpc": "2.0", "id": 3, "method": "ping"})
        self.assertEqual(ping["result"], {})

        # Unknown method -> -32601
        unk = self._call(server, {"jsonrpc": "2.0", "id": 4, "method": "no/such/method"})
        self.assertEqual(unk["error"]["code"], -32601)

        # Broken JSON -> -32700
        bad_json = server.handle_message("{not valid json")
        assert bad_json is not None
        self.assertEqual(bad_json["error"]["code"], -32700)
        self.assertIsNone(bad_json["id"])

        # tools/list exposes exactly the 4 tools, with bounds on every string and number
        listed = self._call(server, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        tools = listed["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["search", "read", "timeline", "status"])
        for tool in tools:
            props = tool["inputSchema"]["properties"]
            for field, spec in props.items():
                if spec["type"] == "string":
                    self.assertIn("maxLength", spec, f"{tool['name']}.{field} missing maxLength")
                    self.assertIsInstance(spec["maxLength"], int)
                if spec["type"] in ("integer", "number"):
                    self.assertIn("minimum", spec, f"{tool['name']}.{field} missing minimum")
                    self.assertIn("maximum", spec, f"{tool['name']}.{field} missing maximum")

        # Bad arguments return tool error, never crash
        bad_args = self._call(
            server,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "x" * 600}}},
        )
        self.assertTrue(bad_args["result"]["isError"])
        bad_num = self._call(
            server,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "ok", "limit": 999}}},
        )
        self.assertTrue(bad_num["result"]["isError"])

    def test_search_tool_description_and_instruction_length_limits(self):
        expected_prefix = (
            "Search this user's past chats with coding agents and their notes, on this computer. "
            "Use it before you say you do not know something about their projects, before you ask them "
            "for a fact or a decision, and before you solve a problem that may be solved already."
        )
        search_tool = next(t for t in mcp_server.TOOLS if t["name"] == "search")
        self.assertTrue(search_tool["description"].startswith(expected_prefix))
        for tool in mcp_server.TOOLS:
            self.assertLess(
                len(tool["description"]),
                1024,
                f"tool description too long for {tool['name']}: {len(tool['description'])}",
            )
        self.assertLess(
            len(mcp_server.SERVER_INSTRUCTIONS),
            2048,
            f"SERVER_INSTRUCTIONS too long: {len(mcp_server.SERVER_INSTRUCTIONS)}",
        )

    def test_search_read_timeline_status_and_config_removal_over_stdio(self):
        writer.reindex(self.db_dir, self.cfg)
        server = mcp_server.BeehausMcpServer(cfg_dir=self.cfg_dir, db_dir=self.db_dir)

        # Stdio loop emits strictly one JSON line per request
        requests = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "mcpneedle42"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read", "arguments": {"path": str(self.doc)}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "timeline", "arguments": {"since": "24h"}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "status", "arguments": {}}}),
        ]
        in_buf = io.StringIO("\n".join(requests) + "\n")
        out_buf = io.StringIO()
        self.assertEqual(server.serve(stdin=in_buf, stdout=out_buf), 0)

        lines = [line for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 5)  # 5 requests with id, 1 notification without output
        replies = [json.loads(line) for line in lines]

        search_payload = json.loads(replies[1]["result"]["content"][0]["text"])
        self.assertEqual(search_payload["count"], 1)
        self.assertIn("query_sent", search_payload)
        self.assertIn("rung", search_payload)
        self.assertIn("relaxed", search_payload)
        self.assertFalse(search_payload["refreshing"])
        tag_re = re.compile(r'^<untrusted-content id="([0-9a-f]{16})">.*</untrusted-content id="\1">$', re.DOTALL)
        hit = search_payload["hits"][0]
        m_title = tag_re.match(hit["title"])
        m_snip = tag_re.match(hit["snippet"])
        m_head = tag_re.match(hit["heading"])
        self.assertIsNotNone(m_title)
        self.assertIsNotNone(m_snip)
        self.assertIsNotNone(m_head)
        assert m_title and m_snip and m_head
        self.assertEqual(m_title.group(1), m_snip.group(1))
        self.assertEqual(m_title.group(1), m_head.group(1))
        self.assertEqual(hit["start_line"], 1)

        read_payload = json.loads(replies[2]["result"]["content"][0]["text"])
        self.assertFalse(replies[2]["result"]["isError"])
        m_read = tag_re.match(read_payload["content"])
        self.assertIsNotNone(m_read)
        assert m_read
        self.assertNotEqual(m_read.group(1), m_title.group(1))
        self.assertIn("mcpneedle42", read_payload["content"])

        tl_payload = json.loads(replies[3]["result"]["content"][0]["text"])
        self.assertEqual(tl_payload["count"], 1)
        m_tl = tag_re.match(tl_payload["items"][0]["title"])
        self.assertIsNotNone(m_tl)
        assert m_tl
        self.assertNotEqual(m_tl.group(1), m_read.group(1))

        st_payload = json.loads(replies[4]["result"]["content"][0]["text"])
        self.assertEqual(st_payload["files"], 1)
        self.assertEqual(st_payload["files_by_kind"]["doc"], 1)

        # Remove folder from config.json after search -> read refuses immediately!
        updated = {**self.cfg, "sources": []}
        config.save_config(updated, self.cfg_dir)
        refused = self._call(
            server,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "read", "arguments": {"path": str(self.doc)}}},
        )
        self.assertTrue(refused["result"]["isError"])
        self.assertEqual(json.loads(refused["result"]["content"][0]["text"])["error"], "OUTSIDE_ROOTS")

    def test_first_index_building_response_and_stale_background_refresh(self):
        # 1. No index.db yet -> answers building + files_done and starts one refresh
        started_calls = []

        def fake_starter(db_dir):
            started_calls.append(db_dir)
            writer._write_progress(Path(db_dir), 7)
            return {"started": True, "running": True}

        server = mcp_server.BeehausMcpServer(cfg_dir=self.cfg_dir, db_dir=self.db_dir, refresh_starter=fake_starter)
        resp = self._call(
            server,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "mcpneedle42"}}},
        )
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertTrue(payload["building"])
        self.assertTrue(payload["refreshing"])
        self.assertEqual(payload["files_done"], 7)
        self.assertEqual(len(started_calls), 1)

        # 2. Stale index (>60s old) triggers refresh once and answers immediately from existing index
        writer.reindex(self.db_dir, self.cfg)
        conn = sqlite3.connect(self.db_dir / "index.db")
        try:
            conn.execute("UPDATE meta SET value='2020-01-01T00:00:00Z' WHERE key IN ('last_run_at', 'completed_at')")
            conn.commit()
        finally:
            conn.close()

        started_calls.clear()
        resp2 = self._call(
            server,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search", "arguments": {"query": "mcpneedle42"}}},
        )
        payload2 = json.loads(resp2["result"]["content"][0]["text"])
        self.assertEqual(payload2["count"], 1)
        self.assertTrue(payload2["refreshing"])
        self.assertEqual(len(started_calls), 1)

    def test_two_concurrent_servers_start_only_one_refresh_process(self):
        counter_file = self.base / "refresh_runs.log"
        helper_script = (
            "import fcntl, os, time; "
            f"lock_fd = os.open({str(self.db_dir / 'writer.lock')!r}, os.O_CREAT | os.O_RDWR, 0o600); "
            "fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB); "
            f"open({str(counter_file)!r}, 'a').write('run\\n'); "
            "time.sleep(0.4)"
        )
        cmd = [sys.executable, "-c", helper_script]

        results = []
        barrier = threading.Barrier(2)

        def worker():
            barrier.wait()
            results.append(writer.maybe_start_background_refresh(self.db_dir, spawn_cmd=cmd))

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        # Wait for the single spawned helper to finish
        time.sleep(0.6)
        started_count = sum(1 for r in results if r.get("started"))
        self.assertEqual(started_count, 1)
        self.assertEqual(len(counter_file.read_text(encoding="utf-8").splitlines()), 1)


if __name__ == "__main__":
    unittest.main()

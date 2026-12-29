"""Verify docs/REFERENCE.md documents every CLI command, option, and MCP tool."""

from __future__ import annotations

import argparse
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from beehaus import cli, config, mcp_server, register

REFERENCE_TEXT = (REPO_ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")


class ReferenceDocCoverageTest(unittest.TestCase):
    def test_every_cli_command_and_visible_option_is_documented(self) -> None:
        parser = cli.build_parser()
        subparsers_action = next(
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        self.assertGreater(len(subparsers_action.choices), 0)
        for cmd_name, subparser in sorted(subparsers_action.choices.items()):
            self.assertIn(
                f"`beehaus {cmd_name}`",
                REFERENCE_TEXT,
                f"CLI command missing from docs/REFERENCE.md: {cmd_name}",
            )
            for action in subparser._actions:
                if action.help is argparse.SUPPRESS:
                    continue
                for opt in action.option_strings:
                    if opt in ("-h", "--help"):
                        continue
                    self.assertIn(
                        f"`{opt}",
                        REFERENCE_TEXT,
                        f"CLI option {opt} for {cmd_name} missing from docs/REFERENCE.md",
                    )

    def test_every_mcp_tool_and_argument_is_documented(self) -> None:
        self.assertGreater(len(mcp_server.TOOLS), 0)
        for tool in mcp_server.TOOLS:
            name = tool["name"]
            self.assertIn(
                f"### `{name}`",
                REFERENCE_TEXT,
                f"MCP tool heading missing from docs/REFERENCE.md: {name}",
            )
            props = tool.get("inputSchema", {}).get("properties", {})
            for arg_name in props:
                self.assertIn(
                    f"`{arg_name}`",
                    REFERENCE_TEXT,
                    f"MCP tool argument {name}.{arg_name} missing from docs/REFERENCE.md",
                )

    def test_every_folder_name_that_is_left_out_is_documented(self) -> None:
        start = REFERENCE_TEXT.index("### `beehaus add`")
        section = REFERENCE_TEXT[start : REFERENCE_TEXT.index("###", start + 5)]
        for name in config.DEFAULT_DENY_SEGMENTS:
            self.assertIn(f"`{name}`", section)

    def test_connect_another_agent_note_matches_agent_note(self) -> None:
        section_start = REFERENCE_TEXT.index("## Connect another MCP agent")
        section = REFERENCE_TEXT[section_start:]
        match = re.search(r"```markdown\n(.*?)\n```", section, re.DOTALL)
        self.assertIsNotNone(match, "missing markdown note block in docs/REFERENCE.md")
        assert match is not None
        self.assertEqual(match.group(1), register.AGENT_NOTE)


if __name__ == "__main__":
    unittest.main()

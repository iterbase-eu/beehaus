"""Verify no module in beehaus imports any network or async networking library."""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

FORBIDDEN_MODULES = {
    "socket",
    "ssl",
    "http",
    "urllib.request",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "telnetlib",
    "asyncio",
}


class NoNetworkTest(unittest.TestCase):
    def test_no_forbidden_network_imports_anywhere_in_package(self):
        pkg_root = Path(__file__).resolve().parents[1] / "src" / "beehaus"
        py_files = sorted(pkg_root.rglob("*.py"))
        self.assertGreater(len(py_files), 0)

        violations = []
        for path in py_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        name = alias.name
                        if name in FORBIDDEN_MODULES or name.split(".")[0] in FORBIDDEN_MODULES:
                            violations.append(f"{path.name}: import {name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod in FORBIDDEN_MODULES or mod.split(".")[0] in FORBIDDEN_MODULES:
                        violations.append(f"{path.name}: from {mod} import ...")
                    for alias in node.names:
                        full = f"{mod}.{alias.name}" if mod else alias.name
                        if full in FORBIDDEN_MODULES:
                            violations.append(f"{path.name}: from {mod} import {alias.name}")
        self.assertEqual(violations, [], f"Forbidden network imports found: {violations}")


if __name__ == "__main__":
    unittest.main()

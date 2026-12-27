"""Every way to write a secret, mixed with the text that can stand before and after it.

Single examples missed common lines such as 'password: VALUE user=ann'. This test takes a fixed
random sample of all combinations. To add a new way of writing a secret, add one row to FORMS.
"""

from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact

SAMPLE_SIZE = 40_000

VALUES = (
    "Autumn7Harvest",
    "plum4plum",
    "mN4#tR8!wB2z",
    "4b7e1d9c0a3f5826",
    "Wd6yHs3nJx9pGc2fTk5r",
    "b1ueb3rry",
    "Gr4nd&piano",
    "s0ft-pillow-key-31",
)
NAMES = (
    "password",
    "DB_PASSWORD",
    "api_key",
    "apiKey",
    "token",
    "client_secret",
    "AUTH_TOKEN",
    "passwd",
    "secretKey",
    "access-token",
    "dbPassword",
    "SMTP_PASS",
    "pwd",
    "refresh_token",
    "X-Api-Key",
    "privateKey",
    "ENCRYPTION_KEY",
)
FORMS = (
    "{n}={v}",
    "{n}: {v}",
    "{n}:{v}",
    "{n} = {v}",
    '{n} = "{v}"',
    "{n}='{v}'",
    '"{n}": "{v}"',
    '"{n}":"{v}"',
    "'{n}': '{v}'",
    '{n} => "{v}"',
    "--{n}={v}",
    "--{n} {v}",
    "export {n}={v}",
    "`{n}={v}`",
    "**{n}**: {v}",
    "**{n}:** {v}",
    "<{n}>{v}</{n}>",
    '{n}="{v}"',
    '{n}: "{v}"',
    '\\"{n}\\": \\"{v}\\"',
    "{n} -> {v}",
    "-e {n}={v}",
    "-D{n}={v}",
    'process.env.{n} = "{v}"',
    'os.environ["{n}"] = "{v}"',
    "config['{n}'] = '{v}'",
    'const {n} = "{v}"',
    '{n} := "{v}"',
    '{n}: str = "{v}"',
    'connect({n}="{v}")',
    "{n}: ${{SOME_NAME:-{v}}}",
    "process.env.{n} || '{v}'",
    "process.env.{n} ?? '{v}'",
    'os.environ.get("{n}") or "{v}"',
    "{n}: {v}<br>",
    '{{"key": "{n}", "value": "{v}"}}',
    '<add key="{n}" value="{v}" />',
)
BEFORE = (
    "",
    "login ok ",
    "{",
    "- ",
    "// ",
    "> ",
    "user=ann ",
    "a: b, ",
    "| ",
    "$ ",
    "[info] ",
    "host: db1 | ",
    "(",
    "x = 1; ",
    "user: ann, ",
    "user='ann', ",
    '{"user": "ann", ',
    "env:\n  ",
    "export A=1 ",
    "a=b&",
    "\\n",
    "# ",
    "x, y, ",
    "user=ann, ",
    "user=ann,",
    "user: ann | ",
)
AFTER = (
    "",
    " user=ann",
    ", user=ann",
    "; x=1",
    " | env=prod",
    " | Env: prod",
    " # note",
    ", port: 5432",
    "}",
    ")",
    " and then restart",
    " -> ok",
    "\nnext line",
    ', "a": 1',
    " && ls",
    " id: 7",
    " | grep x",
    "&b=c",
    ",",
    "\r\n",
    "</x>",
    "\\nuser=ann",
    ". Then",
    " // c",
)


class RedactCrossTest(unittest.TestCase):
    def test_no_combination_lets_a_value_through(self) -> None:
        rng = random.Random(20261227)
        leaks: list[str] = []
        for _ in range(SAMPLE_SIZE):
            form = rng.choice(FORMS)
            before = rng.choice(BEFORE)
            after = rng.choice(AFTER)
            value = rng.choice(VALUES)
            if form == "{n} = {v}" and after.startswith(" ="):
                continue
            if form.startswith("<") and "&" in value:
                continue
            text = before + form.format(n=rng.choice(NAMES), v=value) + after
            out = redact.redact_text(text)
            self.assertEqual(out.count("\n"), text.count("\n"), text)
            if value in out:
                leaks.append(text)
        self.assertEqual(leaks[:10], [], f"{len(leaks)} of {SAMPLE_SIZE} texts leak")


if __name__ == "__main__":
    unittest.main()

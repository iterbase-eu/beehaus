"""Tests for preserving harmless text during secret redaction."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact


class RedactHarmlessTextTest(unittest.TestCase):
    def test_compact_json_and_boolean_null_number_literals(self) -> None:
        keep = [
            '{"pass":true,"output":"PASS all 12"}',
            '{"pass":false,"count":0}',
            '{"password":null,"other":"ok"}',
            '{"token":12345678,"status":"ok"}',
            '{"secret":3.14159265,"next":1}',
            '[{"pass":true},{"pass":false}]',
            '{"pass":100000}',
            "token = 987654321",
            "pass = -42",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Six or more digits after a password word are a password, not a counter
        self.assertEqual(redact.redact_text("password: 123456"), "password: [removed: SECRET]")

        # Compact JSON with a real secret still redacts cleanly without eating neighbors
        self.assertEqual(
            redact.redact_text('{"pass":"RealJsonPass99","output":"PASS all 12"}'),
            '{"pass":"[removed: SECRET]","output":"PASS all 12"}',
        )
        self.assertEqual(
            redact.redact_text('{"pass":RealBarePass99,"output":"PASS all 12"}'),
            '{"pass":[removed: SECRET],"output":"PASS all 12"}',
        )

    def test_prose_sentences_after_is(self) -> None:
        keep = [
            "The token is URL-restricted.",
            "The secret is written to disk.",
            "if passwd is None:",
            "if password_mgr is None:",
            "The token is MyCamelWord.",
            "The api_key is Read-Only.",
            "The password is written to the vault.",
            "The password was reset.",
            "changed the password to something.",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Real secrets after 'is' are still redacted
        redact_cases = [
            ("my password is Tr0ub4dor&3 ok", "my password is [removed: SECRET] ok"),
            ("the password is MySecretPass today", "the password is [removed: SECRET] today"),
            ('the token is "QuotedTokenVal"', 'the token is "[removed: SECRET]"'),
            ("the token is k9M2pQ7rT4xV8wZ1", "the token is [removed: SECRET]"),
        ]
        for sample, expected in redact_cases:
            with self.subTest(redact=sample):
                self.assertEqual(redact.redact_text(sample), expected)

    def test_authorization_unknown_scheme_requirements(self) -> None:
        keep = [
            "AUTHORIZATION: Anna (the owner) approved this.",
            '"AUTHORIZATION: Anna (the owner) approved this."',
            "Authorization: CustomScheme ShortPass99",
            "Authorization: CustomScheme alllowercasestringhere",
            "Authorization: CustomScheme Internationalization",
            "Authorization: Anna approved this change",
            "Authorization: CustomScheme a=1 b=2 c=3 d=4",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Unknown scheme with >= 16 non-space chars and digit or mixed letters IS redacted
        self.assertEqual(
            redact.redact_text("Authorization: CustomScheme AbCdEf0123456789"),
            "Authorization: CustomScheme [removed: AUTH]",
        )
        self.assertEqual(
            redact.redact_text("Authorization: CustomScheme a1b2c3d4e5f6g7h8"),
            "Authorization: CustomScheme [removed: AUTH]",
        )
        self.assertEqual(
            redact.redact_text("Authorization: CustomScheme AbCdEfGhIjKlMnOp"),
            "Authorization: CustomScheme [removed: AUTH]",
        )
        # Known schemes still work with shorter tokens and key=value params
        self.assertEqual(
            redact.redact_text("Authorization: Token OpaqueTok9988"),
            "Authorization: Token [removed: AUTH]",
        )
        self.assertEqual(
            redact.redact_text('Authorization: Digest username="bob", response="9f86d081884c"'),
            "Authorization: Digest [removed: AUTH]",
        )

    def test_variable_names_as_values_and_20_char_mixed_exception(self) -> None:
        keep = [
            "self.token = nextchar",
            "passwd = password_mgr",
            "self.passwd = password_mgr",
            "getpass = unix_getpass",
            "getpass = fallback_getpass",
            "cache_token = current_token",
            "tls_password = tls_key_password",
            "TOKEN_ENDS = TSPECIALS | WSP",
            "api_key = default_handler",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # 20+ mixed-case letter run, digits, password=non-secret-var, and quoted values still redact
        redact_cases = [
            ("self.token = AbCdEfGhIjKlMnOpQrSt", "self.token = [removed: SECRET]"),
            ("passwd = AbCdEfGhIjKlMnOpQrSt", "passwd = [removed: SECRET]"),
            ("passwd = my_AbCdEfGhIjKlMnOpQrSt_pw", "passwd = [removed: SECRET]"),
            ("passwd = hunter", "passwd = [removed: SECRET]"),
            ("password = supersecret", "password = [removed: SECRET]"),
            ("self.token = AbCd1234", "self.token = [removed: SECRET]"),
            ('self.token = "nextchar"', 'self.token = "[removed: SECRET]"'),
        ]
        for sample, expected in redact_cases:
            with self.subTest(redact=sample):
                self.assertEqual(redact.redact_text(sample), expected)

    def test_css_names_type_unions_fetch_words_and_option_after_option(self) -> None:
        keep = [
            "| token | --bg-color |",
            "| Role | Token |\n| --- | --- |\n| background | --bg-color |\n",
            "| token | `--text-primary` |",
            "cookie: number | null = null",
            "cookie: string | undefined = undefined",
            "cookie: str | None = None",
            "token: number | null = null",
            "token: string|null",
            "password: str | None",
            "password: CustomType | null",
            "fetch(url, { credentials: 'same-origin' })",
            'fetch(url, { credentials: "include" })',
            'fetch(url, { credentials: "omit" })',
            "credentials: same-origin",
            'parser.error("--tls-key requires --tls-cert to be set")',
            "--tls-key requires --tls-cert",
            "--tls-key conflicts with --tls-cert",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Real cookies, real typed assignments, and real CLI flag values still redact
        self.assertEqual(
            redact.redact_text("Cookie: session=abc987def654; theme=dark"),
            "Cookie: session=[removed: COOKIE]; theme=[removed: COOKIE]",
        )
        self.assertEqual(
            redact.redact_text('password: str | None = "HardcodedSecret99"'),
            'password: str | None = "[removed: SECRET]"',
        )
        self.assertEqual(
            redact.redact_text("app --password Sup3rFlagPass99 --port 8080"),
            "app --password [removed: SECRET] --port 8080",
        )

    def test_value_repeating_own_name(self) -> None:
        keep = [
            "'getpass': 'getpass#module-getpass',",
            "'pwd': 'pwd#module-pwd',",
            "'secrets': 'secrets#module-secrets',",
            "'spwd': 'spwd#module-spwd',",
            "'token': 'token#module-token',",
            "'api_key': 'api_key#section-api_key'",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Weak passwords with digits or non-self-ref text still redact
        self.assertEqual(
            redact.redact_text("password = 'password123'"),
            "password = '[removed: SECRET]'",
        )
        self.assertEqual(
            redact.redact_text("password = 'password-admin'"),
            "password = '[removed: SECRET]'",
        )

    def test_tightened_letters_only_keys_and_code_contexts(self) -> None:
        keep = [
            "self.token = defaultHandler",
            "self.token = DefaultHandler",
            "connect(api_key=default_handler)",
            "connect(host='db', api_key=defaultHandler)",
            "connect(password=password_mgr)",
            "API_TOKEN=none",
            "apiKey=default",
            "get_credentials=get_credentials",
            "_id_token = id_token",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        redact_cases = [
            ("--apiKey=AbCdEfGhIjKl", "--apiKey=[removed: SECRET]"),
            ("--apiKey=default_handler", "--apiKey=[removed: SECRET]"),
            ("API_TOKEN=AbCdEfGhIjKl", "API_TOKEN=[removed: SECRET]"),
            ("API_TOKEN=default_handler", "API_TOKEN=[removed: SECRET]"),
            ("apiKey=AbCdEfGhIjKl", "apiKey=[removed: SECRET]"),
            ("apiKey=defaultHandler", "apiKey=[removed: SECRET]"),
            ("password=LongSecretValue", "password=[removed: SECRET]"),
            ("export API_TOKEN = default_handler", "export API_TOKEN = [removed: SECRET]"),
            ("export API_TOKEN=default_handler", "export API_TOKEN=[removed: SECRET]"),
            ("env API_TOKEN = default_handler", "env API_TOKEN = [removed: SECRET]"),
            ("ENV API_TOKEN = default_handler", "ENV API_TOKEN = [removed: SECRET]"),
            ("self.token = aBcDeFgHiJkL", "self.token = [removed: SECRET]"),
            ("self.token = xY_abcDef", "self.token = [removed: SECRET]"),
            ("connect(api_key=aBcDeFgHiJkL)", "connect(api_key=[removed: SECRET])"),
            ('log("API_TOKEN=default_handler")', 'log("API_TOKEN=[removed: SECRET]")'),
        ]
        for sample, expected in redact_cases:
            with self.subTest(redact=sample):
                self.assertEqual(redact.redact_text(sample), expected)

    def test_quoted_call_pair_pass_and_space_values(self) -> None:
        keep = [
            '["PASS", "Native size renders are fine"]',
            'results.append(["PASS", "Native size renders are fine"])',
            'report("PASS", "Native size renders are fine")',
            'report(1, "PASS", "Native size renders are fine")',
            'put("pass", "NoSpaceValue")',
            'put("db_password", "Native size renders are fine")',
            'put("api_key", "Native size renders are fine")',
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Real quoted call pairs still redact, and embedded secrets in spaced text still redact
        redact_cases = [
            ('put("pass", "NoSpaceValue99")', 'put("pass", "[removed: SECRET]")'),
            ('put("PASS", "NoSpaceValue99")', 'put("PASS", "[removed: SECRET]")'),
            ('put("db_pass", "NoSpaceValue99")', 'put("db_pass", "[removed: SECRET]")'),
            ('put("db_password", "NoSpaceValue99")', 'put("db_password", "[removed: SECRET]")'),
            ('put("api_key", "AbCdEfGh123456")', 'put("api_key", "[removed: SECRET]")'),
            (
                'report("PASS", "failed password=InnerPass99")',
                'report("PASS", "failed password=[removed: SECRET]")',
            ),
        ]
        for sample, expected in redact_cases:
            with self.subTest(redact=sample):
                self.assertEqual(redact.redact_text(sample), expected)


if __name__ == "__main__":
    unittest.main()

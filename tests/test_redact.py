"""Tests for secret redaction: every secret kind, safe non-secrets, line preservation, speed, and seeded corpora."""

from __future__ import annotations

import base64
import json
import random
import sqlite3
import string
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from beehaus import config, redact, search, sources, writer


def _rand_str(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


class RedactTest(unittest.TestCase):
    def test_every_required_secret_kind_is_removed_and_line_count_preserved(self):
        private_key = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAvSyntheticLineOne1234567890\n"
            "MIIEowIBAAKCAQEAvSyntheticLineTwo1234567890\n"
            "-----END RSA PRIVATE KEY-----"
        )
        cut_private_key = (
            "-----BEGIN EC PRIVATE KEY-----\n"
            "MHcCAQEEIPSyntheticCutKeyLineOne1234567890\n"
            "Q2l0eVRva2VuVmFsdWU5SyntheticLineTwo987654\n"
            "After key normal prose stays."
        )
        cases = [
            ("PRIVATE_KEY", private_key, "MIIEowIBAAKCAQEAvSyntheticLineOne1234567890"),
            ("PRIVATE_KEY", cut_private_key, "MHcCAQEEIPSyntheticCutKeyLineOne1234567890"),
            ("ANTHROPIC", "key = sk-ant-api03-" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
            ("OPENAI", "key = sk-proj-" "ZxYvWuTsRqPoNmLkJiHgFeDcBa9876543210", "ZxYvWuTsRqPoNmLkJiHgFeDcBa9876543210"),
            ("OPENAI", "legacy = sk-AbCdEfGhIjKlMnOpQrStUvWx1234", "sk-AbCdEfGhIjKlMnOpQrStUvWx1234"),
            ("GITHUB", "gh = ghp_1234567890AbCdEfGhIjKlMnOpQrStUv", "ghp_1234567890AbCdEfGhIjKlMnOpQrStUv"),
            ("GITHUB", "pat = github_pat_11ABCDEFG0123456789_AbCdEfGhIjKlMnOpQrStUv", "github_pat_11ABCDEFG"),
            ("GITLAB", "gl = glpat-" "AbCdEfGhIjKlMnOpQrStUvWx", "glpat-" "AbCdEfGhIjKlMnOpQrStUvWx"),
            ("SLACK", "sl = xoxb-" "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx", "xoxb-123456789012"),
            ("STRIPE", "s1 = sk_live_" "1234567890AbCdEfGhIjKl", "sk_live_" "1234567890"),
            ("STRIPE", "s2 = rk_live_" "1234567890AbCdEfGhIjKl", "rk_live_" "1234567890"),
            ("STRIPE", "s3 = whsec_1234567890AbCdEfGhIjKl", "whsec_1234567890"),
            ("AWS", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
            ("AWS", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"),
            ("AWS", "AKIA" "1234567890ABCDEF wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210", "wJalrXUtnFEMI"),
            ("GOOGLE_API", "g = AIza" "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456", "AIzaSyAbCdEfGhIjKlMnOp"),
            ("NPM", "n = npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123", "npm_AbCdEfGhIjKl"),
            ("PYPI", "p = pypi-AgEIcHlwaS5vcmcCsyntheticTokenValue1234567890", "pypi-AgEIcHlwaS5vcmcC"),
            ("HUGGINGFACE", "h = hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345", "hf_AbCdEfGhIjKlMnOp"),
            ("TELEGRAM", "tg = 123456789:" "AAH_AbCdEfGhIjKlMnOpQrStUvWxYz01234", "AAH_AbCdEfGhIjKlMnOp"),
            ("JWT", "jwt = eyJhbGciOiJIUzI1NiJ9." "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV", "SflKxwRJSMeKKF2QT4fwp"),
            ("BEARER", "Authorization: Bearer opaqueSecretBearer987654", "opaqueSecretBearer987654"),
            ("BASIC", "Authorization: Basic dXNlcjpwYXNzMTIzNDU2", "dXNlcjpwYXNzMTIzNDU2"),
            ("COOKIE", "Cookie: session=eyJ1c2VyIjoxMjM0NTY3ODkw; theme=dark", "eyJ1c2VyIjoxMjM0NTY3ODkw"),
            ("COOKIE", "Set-Cookie: sid=abc987def654; Path=/; HttpOnly; Secure", "abc987def654"),
            ("URL_CRED", "postgres://dbuser:s3cr3tPass99@db.example.test:5432/app", "s3cr3tPass99"),
            ("SECRET", 'password = "MySuperSecretPass99"', "MySuperSecretPass99"),
            ("SECRET", "api_key: k9M2pQ7rT4xV8wZ1", "k9M2pQ7rT4xV8wZ1"),
            ("SECRET", 'token: "t8N3qR5sU6yW9zA2"', "t8N3qR5sU6yW9zA2"),
            ("SECRET", "client_secret='c7L1oP4qS5vX8yB3'", "c7L1oP4qS5vX8yB3"),
            ("SECRET", "secret = 550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4"),
            ("SECRET", "token = 0123456789abcdef0123456789abcdef01234567", "0123456789abcdef"),
            ("SECRET", "export JWT_SECRET=" + "9f3c" * 16, "9f3c" * 8),
            ("SECRET", "app --password Sup3rFlagPass99 --port 8080", "Sup3rFlagPass99"),
            ("SECRET", "password: my-S3cretPassw0rd!", "S3cretPassw0rd"),
            ("SECRET", "password=ab,cd;ef)ghi!99", "ghi!99"),
            ("SECRET", '{\\"password\\": \\"hunter2hunter2\\"}', "hunter2hunter2"),
            ("SECRET", "my password is Tr0ub4dor&3 ok", "Tr0ub4dor"),
            ("SECRET", "the password for staging-db is P@ssw0rd99!", "P@ssw0rd99!"),
            ("SECRET", "passphrase is correct-horse-9", "correct-horse-9"),
            ("SECRET", "dbPass=Sup3rDbPass1", "Sup3rDbPass1"),
            ("SECRET", "PWD_DB pwd=Sup3rS3cret", "Sup3rS3cret"),
            ("SECRET", "awsAccessKey: J8lM1nO4pQ7rS0tU", "J8lM1nO4pQ7rS0tU"),
            ("SECRET", "rsaPrivateKey = K9mN2pQ5rS8tU1vW", "K9mN2pQ5rS8tU1vW"),
            ("SECRET", "serviceCredential = M4nO7pQ0rS3tU6vW", "M4nO7pQ0rS3tU6vW"),
            ("SECRET", "hmacAuthKey = N5oP8qR1sT4uV7wX", "N5oP8qR1sT4uV7wX"),
            ("SECRET", "aesEncryptionKey = P6qR9sT2uV5wX8yZ", "P6qR9sT2uV5wX8yZ"),
            ("SECRET", "jwtSigningKey = Q7rS0tU3vW6xY9zA", "Q7rS0tU3vW6xY9zA"),
        ]
        for expected_kind, sample, forbidden in cases:
            with self.subTest(kind=expected_kind, sample=sample[:45]):
                cleaned = redact.redact_text(sample)
                self.assertIn(f"[removed: {expected_kind}]", cleaned)
                self.assertNotIn(forbidden, cleaned)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"))

        # Cut private key preserves trailing prose line
        cleaned_cut = redact.redact_text(cut_private_key)
        self.assertIn("After key normal prose stays.", cleaned_cut)
        self.assertNotIn("Q2l0eVRva2Vu", cleaned_cut)

        # Cookie headers keep names and Set-Cookie attributes
        c_out = redact.redact_text("Cookie: session=eyJ1c2VyIjoxMjM0NTY3ODkw; a=b")
        self.assertIn("session=[removed: COOKIE]", c_out)
        self.assertIn("a=[removed: COOKIE]", c_out)
        sc_out = redact.redact_text("Set-Cookie: sid=secretval99; Path=/; HttpOnly; SameSite=Lax")
        self.assertIn("sid=[removed: COOKIE]", sc_out)
        self.assertIn("Path=/; HttpOnly; SameSite=Lax", sc_out)

        # Trailing delimiters stay in place
        self.assertEqual(redact.redact_text("password=ab,cd;ef)ghi!99,"), "password=[removed: SECRET],")
        self.assertEqual(redact.redact_text("password=ab,cd;ef)ghi!99;"), "password=[removed: SECRET];")
        self.assertEqual(redact.redact_text("(password=ab,cd;ef)ghi!99)"), "(password=[removed: SECRET])")
        self.assertEqual(redact.redact_text("[password=ab,cd;ef)ghi!99]"), "[password=[removed: SECRET]]")
        self.assertEqual(redact.redact_text("{password=ab,cd;ef)ghi!99}"), "{password=[removed: SECRET]}")
        self.assertEqual(redact.redact_text('password = "abc\\"def\\"ghi"'), 'password = "[removed: SECRET]"')

    def test_non_secrets_and_placeholders_stay_intact(self):
        safe_lines = [
            "commit = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "id = 550e8400-e29b-41d4-a716-446655440000",
            "Normal prose mentions a password policy and token expiry in plain English.",
            "config_path = /var/lib/app/settings/config.yaml",
            "version = v2.14.3-rc.1",
            "api_key = YOUR_KEY",
            'token = "YOUR_API_TOKEN_HERE"',
            "api_key = my_api_key",
            "password = xxxxxxxx",
            "secret = xxxx",
            "password = changeme",
            "token = placeholder",
            "secret = example",
            "password = redacted",
            "api_key = <insert-key>",
            "api_key = ${OPENAI_API_KEY}",
            "api_key = $OPENAI_API_KEY",
            "Authorization: Bearer YOUR_TOKEN",
            'password = "must contain letters and digits"',
            "https://docs.example.test:8443/guide?contact=team@example.test",
            "token = /etc/app/token.txt",
            "Basic knowledge of networking",
            "use basic authentication here",
            "we need Bearer authentication for this",
            'api_key=os.environ["OPENAI_API_KEY"]',
            "const token = process.env.GITHUB_TOKEN",
            "token = get_token(session)",
            "token: Optional[str] = None",
            "password: required",
            "secret: optional",
            "api_key: nullable",
            "token: string",
            "password: enabled",
            "password: disabled",
            "max_tokens: 200000",
            "token_count = 150000",
            "tokenizer = cl100k_base",
            "bypass = abcdef123456",
            "compass = north-east-12345",
        ]
        joined = "\n".join(safe_lines) + "\n"
        cleaned = redact.redact_text(joined)
        self.assertEqual(cleaned, joined)

    def test_linear_time_on_five_megabyte_single_lines(self):
        inputs = {
            "5M_letters": "a" * 5_000_000,
            "5M_base64url": "eyJ" * 1_666_666,
            "5M_dashes": "xapp-1-" + "a-" * 2_500_000,
            "5M_digits": "1" * 5_000_000,
        }
        for label, payload in inputs.items():
            with self.subTest(case=label):
                t0 = time.process_time()
                out = redact.redact_text(payload)
                elapsed = time.process_time() - t0
                self.assertLessEqual(elapsed, 2.0, f"{label} took {elapsed:.2f}s (> 2.0s)")
                self.assertEqual(out.count("\n"), payload.count("\n"))

    def test_seeded_200_secrets_per_kind_never_survive(self):
        rng = random.Random(20260501)
        alnum = string.ascii_letters + string.digits
        url64 = alnum + "_-"
        hexchars = "0123456789abcdef"

        def make_uuid() -> str:
            return (
                f"{_rand_str(rng, hexchars, 8)}-{_rand_str(rng, hexchars, 4)}-"
                f"4{_rand_str(rng, hexchars, 3)}-a{_rand_str(rng, hexchars, 3)}-{_rand_str(rng, hexchars, 12)}"
            )

        def make_pw() -> str:
            # Mix upper, lower, digit, and punctuation so every generated password is realistic
            core = (
                _rand_str(rng, string.ascii_uppercase, 3)
                + _rand_str(rng, string.ascii_lowercase, 4)
                + _rand_str(rng, string.digits, 3)
                + rng.choice(["!", "@", "#", "%", "&", "-", "_"])
                + _rand_str(rng, alnum, 4)
            )
            return core

        secret_names = [
            "password",
            "passwd",
            "passphrase",
            "db_pass",
            "dbPass",
            "app_pwd",
            "userPwd",
            "api_key",
            "myApiKey",
            "access_key",
            "awsAccessKey",
            "private_key",
            "rsaPrivateKey",
            "client_secret",
            "oauthClientSecret",
            "credential",
            "serviceCredential",
            "auth_key",
            "hmacAuthKey",
            "encryption_key",
            "aesEncryptionKey",
            "signing_key",
            "jwtSigningKey",
            "api_token",
            "sessionToken",
        ]

        def wrap_in_context(idx: int, secret_expr: str) -> str:
            mode = idx % 6
            if mode == 0:
                return f'{{"env": "staging", "entry": "{secret_expr}"}}'
            if mode == 1:
                return f"service:\n  note: {secret_expr}\n  enabled: true"
            if mode == 2:
                return f"#!/bin/sh\n# deploy step {idx}\n{secret_expr}\n"
            if mode == 3:
                return f"On host node-{idx}, operator noted {secret_expr} during triage."
            if mode == 4:
                return f"cfg = dict(item={idx})\n# {secret_expr}\nreturn cfg"
            return f'log="nested payload: {secret_expr} end"'

        kinds = [
            "private_key",
            "cut_private_key",
            "anthropic",
            "openai",
            "github",
            "gitlab",
            "slack",
            "stripe",
            "aws_pair",
            "google_api",
            "npm",
            "pypi",
            "huggingface",
            "telegram",
            "jwt",
            "bearer",
            "basic",
            "url_cred",
            "cookie",
            "set_cookie",
            "assign_eq",
            "assign_json",
            "assign_escaped_json",
            "assign_yaml",
            "assign_export",
            "assign_flag",
            "assign_prose",
            "assign_hex",
            "assign_uuid",
        ]

        for kind in kinds:
            for i in range(200):
                name = secret_names[i % len(secret_names)]
                if kind == "private_key":
                    body1 = _rand_str(rng, alnum, 40)
                    body2 = _rand_str(rng, alnum, 40)
                    sample = f"-----BEGIN RSA PRIVATE KEY-----\n{body1}\n{body2}\n-----END RSA PRIVATE KEY-----"
                    forbidden = body1
                elif kind == "cut_private_key":
                    body1 = _rand_str(rng, alnum, 36)
                    body2 = _rand_str(rng, alnum, 36)
                    sample = f"-----BEGIN PRIVATE KEY-----\n{body1}\n{body2}\ntrailing ok"
                    forbidden = body1
                elif kind == "anthropic":
                    tok = "sk-ant-api03-" + _rand_str(rng, url64, 32)
                    sample, forbidden = wrap_in_context(i, tok), tok[-16:]
                elif kind == "openai":
                    tok = ("sk-proj-" if i % 2 == 0 else "sk-") + _rand_str(rng, alnum, 28)
                    sample, forbidden = wrap_in_context(i, tok), tok[-16:]
                elif kind == "github":
                    tok = ("ghp_" if i % 2 == 0 else "github_pat_") + _rand_str(rng, alnum, 30)
                    sample, forbidden = wrap_in_context(i, tok), tok[-16:]
                elif kind == "gitlab":
                    tok = "glpat-" + _rand_str(rng, url64, 24)
                    sample, forbidden = wrap_in_context(i, tok), tok[-16:]
                elif kind == "slack":
                    if i % 2 == 0:
                        tok = f"xoxb-{_rand_str(rng, string.digits, 10)}-{_rand_str(rng, alnum, 16)}"
                    else:
                        tok = f"xapp-1-A{_rand_str(rng, string.digits, 9)}-{_rand_str(rng, string.digits, 10)}-{_rand_str(rng, alnum, 20)}"
                    sample, forbidden = wrap_in_context(i, tok), tok[-12:]
                elif kind == "stripe":
                    prefix = ("sk_live_", "rk_live_", "whsec_")[i % 3]
                    tok = prefix + _rand_str(rng, alnum, 24)
                    sample, forbidden = wrap_in_context(i, tok), tok[-16:]
                elif kind == "aws_pair":
                    ak = "AKIA" + _rand_str(rng, string.ascii_uppercase + string.digits, 16)
                    sk = _rand_str(rng, alnum + "+/", 40)
                    sample = f"aws_access_key_id={ak}\naws_secret_access_key={sk}\n"
                    forbidden = sk[:20]
                elif kind == "google_api":
                    tok = "AIza" + _rand_str(rng, url64, 35)
                    sample, forbidden = wrap_in_context(i, tok), tok[4:24]
                elif kind == "npm":
                    tok = "npm_" + _rand_str(rng, alnum, 28)
                    sample, forbidden = wrap_in_context(i, tok), tok[4:20]
                elif kind == "pypi":
                    tok = "pypi-" + _rand_str(rng, url64, 28)
                    sample, forbidden = wrap_in_context(i, tok), tok[5:21]
                elif kind == "huggingface":
                    tok = "hf_" + _rand_str(rng, alnum, 28)
                    sample, forbidden = wrap_in_context(i, tok), tok[3:19]
                elif kind == "telegram":
                    tok = f"{_rand_str(rng, string.digits, 9)}:{_rand_str(rng, url64, 35)}"
                    sample, forbidden = wrap_in_context(i, tok), tok.split(":")[1][:16]
                elif kind == "jwt":
                    tok = f"eyJ{_rand_str(rng, url64, 16)}.eyJ{_rand_str(rng, url64, 20)}.{_rand_str(rng, url64, 24)}"
                    sample, forbidden = wrap_in_context(i, tok), tok.split(".")[2][:16]
                elif kind == "bearer":
                    tok = _rand_str(rng, string.ascii_letters, 10) + _rand_str(rng, string.digits, 6) + _rand_str(rng, alnum, 6)
                    sample = f"Authorization: Bearer {tok}" if i % 2 == 0 else f"Bearer {tok}"
                    forbidden = tok[:14]
                elif kind == "basic":
                    raw = f"user{i}:{make_pw()}"
                    b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
                    sample = f"Authorization: Basic {b64}" if i % 2 == 0 else f"Basic {b64}"
                    forbidden = b64[:14]
                elif kind == "url_cred":
                    pw = make_pw().replace("#", "X")
                    sample = f"postgres://svc{i}:{pw}@db{i}.internal:5432/app"
                    forbidden = pw
                elif kind == "cookie":
                    val = _rand_str(rng, alnum, 20)
                    sample = f"Cookie: session_{i}={val}; pref=compact"
                    forbidden = val
                elif kind == "set_cookie":
                    val = _rand_str(rng, alnum, 20)
                    sample = f"Set-Cookie: sid_{i}={val}; Path=/; HttpOnly"
                    forbidden = val
                elif kind == "assign_eq":
                    pw = make_pw()
                    sample = f"{name}={pw}"
                    forbidden = pw
                elif kind == "assign_json":
                    pw = make_pw()
                    sample = json.dumps({name: pw, "ok": True})
                    forbidden = pw
                elif kind == "assign_escaped_json":
                    pw = make_pw()
                    sample = f'{{\\"{name}\\": \\"{pw}\\"}}'
                    forbidden = pw
                elif kind == "assign_yaml":
                    pw = make_pw()
                    sample = f"config:\n  {name}: {pw}\n"
                    forbidden = pw
                elif kind == "assign_export":
                    pw = make_pw()
                    sample = f'export {name.upper()}="{pw}"'
                    forbidden = pw
                elif kind == "assign_flag":
                    pw = make_pw()
                    flag = "--" + name.replace("_", "-")
                    sample = f"tool {flag} {pw} --verbose"
                    forbidden = pw
                elif kind == "assign_prose":
                    pw = make_pw()
                    prose_key = ("password", "passphrase", "secret", "token")[i % 4]
                    if i % 2 == 0:
                        sample = f"the {prose_key} for service-{i} is {pw} in staging"
                    else:
                        sample = f"my {prose_key} is {pw} right now"
                    forbidden = pw
                elif kind == "assign_hex":
                    hv = _rand_str(rng, hexchars, 64 if i % 2 == 0 else 40)
                    sample = f"{name}={hv}"
                    forbidden = hv[:20]
                elif kind == "assign_uuid":
                    uv = make_uuid()
                    sample = f"{name}: {uv}"
                    forbidden = uv[:18]
                else:
                    raise AssertionError(kind)

                cleaned = redact.redact_text(sample)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"), f"line count changed for {kind} #{i}")
                self.assertNotIn(forbidden, cleaned, f"leaked {kind} #{i}: {sample!r} -> {cleaned!r}")

    def test_200_normal_technical_sentences_stay_unchanged(self):
        rng = random.Random(20260502)
        hexchars = "0123456789abcdef"
        sentences: list[str] = []

        templates = [
            lambda i: f"Basic knowledge of TCP congestion control helps tune worker-{i}.",
            lambda i: f"Services should use basic authentication only behind TLS termination on port {8000 + i}.",
            lambda i: f"We need Bearer authentication for microservice-{i} gateway calls.",
            lambda i: f'api_key = os.environ["SERVICE_{i}_API_KEY"]',
            lambda i: f"const token = process.env.SERVICE_{i}_TOKEN;",
            lambda i: f"token = get_token(session_{i})",
            lambda i: f"def connect_{i}(token: Optional[str] = None, password: str = '') -> bool:",
            lambda i: f"schema_field_{i}: password: required",
            lambda i: f"git commit {_rand_str(rng, hexchars, 40)} fixed migration {i}",
            lambda i: (
                f"request_id {_rand_str(rng, hexchars, 8)}-{_rand_str(rng, hexchars, 4)}-"
                f"4{_rand_str(rng, hexchars, 3)}-9{_rand_str(rng, hexchars, 3)}-{_rand_str(rng, hexchars, 12)}"
            ),
            lambda i: f"max_tokens: {100000 + i * 1024}",
            lambda i: f"token_count = {50000 + i * 100}",
            lambda i: f"tokenizer = cl100k_base_{i}",
            lambda i: f"API_KEY=YOUR_KEY",
            lambda i: f"password = my_api_key",
            lambda i: f"secret = <replace-in-env-{i}>",
            lambda i: f"token = ${{SERVICE_{i}_TOKEN}}",
            lambda i: f"password = $DB_PASSWORD_{i}",
            lambda i: f"The password for service-{i} is validated before issuing a cookie.",
            lambda i: f"The passphrase for backup-{i} is encrypted with Argon2id and stored offline.",
            lambda i: f"password = config.auth.password",
            lambda i: f'client_secret = settings["oauth_{i}"]',
            lambda i: f"token: Optional[str], password: SecretStr",
            lambda i: f"passphrase: optional; encryption_key: nullable; auth_key: disabled",
            lambda i: f"pwd: /var/lib/beehaus/workspace_{i}",
            lambda i: f"release version = v2.{i % 20}.{i % 10}-rc.1",
            lambda i: f"Docs live at https://docs.example.test/v{i}?contact=ops@example.test",
            lambda i: f"Set-Cookie: session=placeholder; Path=/; HttpOnly",
            lambda i: f"bypass = route_fast_{i}_enabled",
            lambda i: f"password = changeme",
        ]

        for i in range(200):
            sentences.append(templates[i % len(templates)](i))

        self.assertEqual(len(sentences), 200)
        for idx, sentence in enumerate(sentences):
            with self.subTest(idx=idx, sentence=sentence):
                self.assertEqual(redact.redact_text(sentence), sentence)

    def test_secrets_are_redacted_before_indexing_title_headings_and_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            chats = base / "chats"
            chats.mkdir()
            db_dir = base / "db"

            secret_val = "ghp_99887766554433221100AaBbCcDdEeFf"
            heading_secret = "sk-ant-api03-" "HeadingSecretValue1234567890abcdef"
            doc = docs / "runbook.md"
            doc.write_text(
                f"# Setup {heading_secret}\nline two\nkey = {secret_val}\nline four marker99\n",
                encoding="utf-8",
            )
            chat = chats / "c.jsonl"
            chat.write_text(
                json.dumps({"type": "user", "message": {"content": f"Rotate {secret_val} now"}}) + "\n",
                encoding="utf-8",
            )
            reg = config.default_config([
                sources.make_folder_source(docs),
                {"id": "claude-chats", "root": str(chats), "kind": "claude", "transcript": True, "visibility": "private"},
            ])
            writer.reindex(db_dir, reg)

            conn = sqlite3.connect(db_dir / "index.db")
            try:
                all_docs = conn.execute("SELECT title FROM documents").fetchall()
                all_chunks = conn.execute("SELECT body, section_heading, start_line, end_line FROM chunks").fetchall()
                all_fts = conn.execute("SELECT path_text, title, headings FROM docs_fts").fetchall()
            finally:
                conn.close()

            blob = json.dumps({"docs": all_docs, "chunks": all_chunks, "fts": all_fts})
            self.assertNotIn(secret_val, blob)
            self.assertNotIn(heading_secret, blob)
            self.assertIn("[removed: GITHUB]", blob)
            self.assertIn("[removed: ANTHROPIC]", blob)

            res = search.internal_search(db_dir / "index.db", {"query": "marker99"}, reg)
            self.assertEqual(len(res["results"]), 1)
            self.assertEqual(res["results"][0]["start_line"], 1)
            self.assertEqual(res["results"][0]["end_line"], 4)

    def test_secret_urls_keep_host_and_remove_secret_part(self):
        slack = "webhook = https://hooks.slack.com/services/" "T01234ABC/B09876DEF/AbCdEfGhIjKlMnOpQrStUvWx"
        slack_out = redact.redact_text(slack)
        self.assertIn("hooks.slack.com", slack_out)
        self.assertIn("[removed: SLACK_WEBHOOK]", slack_out)
        self.assertNotIn("AbCdEfGhIjKlMnOpQrStUvWx", slack_out)
        self.assertNotIn("T01234ABC", slack_out)

        discord = "POST https://discord.com/api/webhooks/123456789012345678/XyZwVuTsRqPoNmLkJiHgFeDcBa9876543210"
        discord_out = redact.redact_text(discord)
        self.assertIn("discord.com", discord_out)
        self.assertIn("[removed: DISCORD_WEBHOOK]", discord_out)
        self.assertNotIn("XyZwVuTsRqPoNmLkJiHgFeDcBa9876543210", discord_out)

        tg = "curl https://api.telegram.org/bot123456789:" "AAH_AbCdEfGhIjKlMnOpQrStUvWxYz01234/sendMessage"
        tg_out = redact.redact_text(tg)
        self.assertIn("api.telegram.org", tg_out)
        self.assertIn("/sendMessage", tg_out)
        self.assertIn("[removed: TELEGRAM]", tg_out)
        self.assertNotIn("AAH_AbCdEfGhIjKlMnOpQrStUvWxYz01234", tg_out)

    def test_command_substitutions_stay_intact_while_nested_secrets_are_removed(self):
        keep_lines = [
            "API_TOKEN=$(cat /run/secrets/api_token)",
            'API_TOKEN="$(cat /run/secrets/api_token)"',
            "API_TOKEN=$(vault read -field=value secret/prod/api)",
            "API_TOKEN=`cat /run/secrets/api_token`",
            'API_TOKEN="`vault read -field=value secret/prod/api`"',
            "export DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id prod)",
            "ENV API_TOKEN $(cat /etc/token)",
            "set API_TOKEN $(pass show prod/api)",
            "curl -u admin:$(cat /etc/pass) https://api.example.test/v1",
            "<DB_PASSWORD>$(cat /etc/dbpass)</DB_PASSWORD>",
            "AccountKey=$(cat /etc/azure_key)",
        ]
        for line in keep_lines:
            with self.subTest(keep=line):
                self.assertEqual(redact.redact_text(line), line)

        nested_cases = [
            (
                "API_TOKEN=$(vault read --password MyVaultPass99 secret/app)",
                "MyVaultPass99",
                "API_TOKEN=$(vault read --password [removed: SECRET] secret/app)",
            ),
            (
                'API_TOKEN="$(mytool --token InnerSecret123456)"',
                "InnerSecret123456",
                'API_TOKEN="$(mytool --token [removed: SECRET])"',
            ),
            (
                "API_TOKEN=`mytool --password BacktickPass99`",
                "BacktickPass99",
                "API_TOKEN=`mytool --password [removed: SECRET]`",
            ),
            (
                "API_TOKEN=$(curl -u alice:CurlInnerPass99 https://vault.example.test/tok)",
                "CurlInnerPass99",
                "API_TOKEN=$(curl -u alice:[removed: SECRET] https://vault.example.test/tok)",
            ),
            (
                'API_TOKEN=$(curl -H "Authorization: Bearer nestedBearerToken987654" https://vault.example.test)',
                "nestedBearerToken987654",
                'API_TOKEN=$(curl -H "Authorization: Bearer [removed: BEARER]" https://vault.example.test)',
            ),
            (
                'API_TOKEN=$(echo ghp_1234567890AbCdEfGhIjKlMnOpQrStUv)',
                "ghp_1234567890AbCdEfGhIjKlMnOpQrStUv",
                "API_TOKEN=$(echo [removed: GITHUB])",
            ),
            (
                'DB_PASSWORD=$(echo "password=NestedAssignPass99")',
                "NestedAssignPass99",
                'DB_PASSWORD=$(echo "password=[removed: SECRET]")',
            ),
        ]
        for sample, forbidden, expected in nested_cases:
            with self.subTest(nested=sample):
                cleaned = redact.redact_text(sample)
                self.assertNotIn(forbidden, cleaned)
                self.assertEqual(cleaned, expected)

    def test_seeded_50_secrets_per_provider_generic_url_pgp_cli_and_connstr_never_survive(self):
        rng = random.Random(20260601)
        alnum = string.ascii_letters + string.digits
        url64 = alnum + "_-"
        hexchars = "0123456789abcdef"
        bech32_upper = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"

        def make_mixed(length: int) -> str:
            parts = list(
                _rand_str(rng, string.ascii_lowercase, 6)
                + _rand_str(rng, string.ascii_uppercase, 6)
                + _rand_str(rng, string.digits, 6)
                + _rand_str(rng, alnum, max(0, length - 18))
            )
            rng.shuffle(parts)
            return "".join(parts)

        def wrap_varied(idx: int, expr: str) -> str:
            mode = idx % 5
            if mode == 0:
                return f'{{"service": "worker-{idx}", "value": "{expr}"}}'
            if mode == 1:
                return f"deploy:\n  note: {expr}\n  active: true"
            if mode == 2:
                return f"#!/bin/sh\n# step {idx}\nprintf '%s' {expr}\n"
            if mode == 3:
                return f"On node-{idx} operator logged {expr} during incident."
            return f"cfg_{idx} = '{expr}'\n# done"

        h1_kinds = [
            "sendgrid",
            "google_oauth_secret",
            "google_oauth_refresh",
            "digitalocean",
            "openrouter",
            "groq",
            "linear",
            "notion_ntn",
            "notion_secret",
            "supabase",
            "vercel",
            "cloudflare",
            "tailscale",
            "doppler",
            "shopify",
            "square",
            "mailgun",
            "sentry",
            "grafana",
            "databricks",
            "atlassian",
            "figma",
            "fly_fm2",
            "fly_v1",
            "replicate",
            "xai",
            "perplexity",
            "age",
            "generic_prefixed",
            "slack_webhook",
            "discord_webhook",
            "telegram_url",
            "pgp_private_key",
            "pgp_private_key_cut",
            "curl_u",
            "cli_user_flag",
            "conn_account_key",
            "conn_shared_access_key",
        ]

        generic_prefixes = [
            "acme_",
            "zeta-",
            "vendor_",
            "k9_",
            "bravo-",
            "orbit_live_",
            "nebula-v2-",
            "pk_prod_",
            "vault_",
            "mesh-",
        ]

        for kind in h1_kinds:
            for i in range(50):
                keep_host: str | None = None
                if kind == "sendgrid":
                    tok = f"SG.{_rand_str(rng, url64, 22)}.{_rand_str(rng, url64, 43)}"
                    sample, forbidden = wrap_varied(i, tok), tok.split(".")[2][:20]
                elif kind == "google_oauth_secret":
                    tok = "GOCSPX-" + _rand_str(rng, url64, 28)
                    sample, forbidden = wrap_varied(i, tok), tok[7:25]
                elif kind == "google_oauth_refresh":
                    tok = "1//0" + _rand_str(rng, url64, 44)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "digitalocean":
                    pref = ("dop_v1_", "doo_v1_", "dor_v1_")[i % 3]
                    tok = pref + _rand_str(rng, hexchars, 64)
                    sample, forbidden = wrap_varied(i, tok), tok[7:27]
                elif kind == "openrouter":
                    tok = "sk-or-v1-" + _rand_str(rng, hexchars, 64)
                    sample, forbidden = wrap_varied(i, tok), tok[9:29]
                elif kind == "groq":
                    tok = "gsk_" + _rand_str(rng, alnum, 52)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "linear":
                    pref = ("lin_api_", "lin_oauth_")[i % 2]
                    tok = pref + _rand_str(rng, alnum, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "notion_ntn":
                    tok = "ntn_" + _rand_str(rng, alnum, 46)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "notion_secret":
                    tok = "secret_" + _rand_str(rng, alnum, 43)
                    sample, forbidden = wrap_varied(i, tok), tok[7:27]
                elif kind == "supabase":
                    pref = ("sbp_", "sb_secret_")[i % 2]
                    tok = pref + _rand_str(rng, alnum, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "vercel":
                    pref = ("vcp_", "vci_", "vca_")[i % 3]
                    tok = pref + _rand_str(rng, url64, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "cloudflare":
                    pref = ("cfut_", "cfat_", "cfk_")[i % 3]
                    tok = pref + _rand_str(rng, url64, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "tailscale":
                    seg = ("auth-", "api-", "client-")[i % 3]
                    tok = f"tskey-{seg}k{_rand_str(rng, alnum, 10)}-{_rand_str(rng, alnum, 24)}"
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "doppler":
                    pref = ("dp.pt.", "dp.st.", "dp.st.prd.")[i % 3]
                    tok = pref + _rand_str(rng, alnum, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "shopify":
                    pref = ("shpat_", "shpss_", "shpca_", "shppa_")[i % 4]
                    tok = pref + _rand_str(rng, hexchars, 32)
                    sample, forbidden = wrap_varied(i, tok), tok[6:26]
                elif kind == "square":
                    pref = ("sq0atp-", "sq0csp-")[i % 2]
                    tok = pref + _rand_str(rng, url64, 32)
                    sample, forbidden = wrap_varied(i, tok), tok[7:27]
                elif kind == "mailgun":
                    tok = "key-" + _rand_str(rng, hexchars, 32)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "sentry":
                    pref = ("sntrys_", "sntryu_")[i % 2]
                    tok = pref + _rand_str(rng, alnum, 48)
                    sample, forbidden = wrap_varied(i, tok), tok[7:27]
                elif kind == "grafana":
                    pref = ("glsa_", "glc_")[i % 2]
                    tok = pref + _rand_str(rng, alnum, 44)
                    sample, forbidden = wrap_varied(i, tok), tok[-20:]
                elif kind == "databricks":
                    tok = "dapi" + _rand_str(rng, hexchars, 32) + ("-2" if i % 2 == 0 else "")
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "atlassian":
                    tok = "ATATT3" + _rand_str(rng, alnum + "_-", 64)
                    sample, forbidden = wrap_varied(i, tok), tok[6:26]
                elif kind == "figma":
                    tok = "figd_" + _rand_str(rng, url64, 40)
                    sample, forbidden = wrap_varied(i, tok), tok[5:25]
                elif kind == "fly_fm2":
                    tok = "fm2_" + _rand_str(rng, alnum + "+/=", 48)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "fly_v1":
                    inner = _rand_str(rng, alnum, 36)
                    tok = f"FlyV1 {inner}"
                    sample = f"Authorization: {tok}" if i % 2 == 0 else f'FLY_API_TOKEN="{tok}"'
                    forbidden = inner[:20]
                elif kind == "replicate":
                    tok = "r8_" + _rand_str(rng, alnum, 37)
                    sample, forbidden = wrap_varied(i, tok), tok[3:23]
                elif kind == "xai":
                    tok = "xai-" + _rand_str(rng, alnum, 48)
                    sample, forbidden = wrap_varied(i, tok), tok[4:24]
                elif kind == "perplexity":
                    tok = "pplx-" + _rand_str(rng, alnum, 48)
                    sample, forbidden = wrap_varied(i, tok), tok[5:25]
                elif kind == "age":
                    tok = "AGE-SECRET-KEY-1" + _rand_str(rng, bech32_upper, 58)
                    sample, forbidden = wrap_varied(i, tok), tok[16:36]
                elif kind == "generic_prefixed":
                    pref = generic_prefixes[i % len(generic_prefixes)]
                    body = make_mixed(28 + (i % 16))
                    tok = pref + body
                    sample, forbidden = wrap_varied(i, tok), body[:20]
                elif kind == "slack_webhook":
                    t_id = "T" + _rand_str(rng, string.ascii_uppercase + string.digits, 9)
                    b_id = "B" + _rand_str(rng, string.ascii_uppercase + string.digits, 9)
                    sec = _rand_str(rng, alnum, 24)
                    url = f"https://hooks.slack.com/services/{t_id}/{b_id}/{sec}"
                    sample, forbidden, keep_host = wrap_varied(i, url), sec, "hooks.slack.com"
                elif kind == "discord_webhook":
                    wid = _rand_str(rng, string.digits, 18)
                    sec = _rand_str(rng, url64, 48)
                    url = f"https://discord.com/api/webhooks/{wid}/{sec}"
                    sample, forbidden, keep_host = wrap_varied(i, url), sec[:20], "discord.com"
                elif kind == "telegram_url":
                    bot_id = _rand_str(rng, string.digits, 9)
                    sec = _rand_str(rng, url64, 35)
                    url = f"https://api.telegram.org/bot{bot_id}:{sec}/sendMessage"
                    sample, forbidden, keep_host = wrap_varied(i, url), sec[:20], "api.telegram.org"
                elif kind == "pgp_private_key":
                    b1 = _rand_str(rng, alnum, 48)
                    b2 = _rand_str(rng, alnum, 48)
                    crc = "=" + _rand_str(rng, alnum, 4)
                    sample = (
                        f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                        f"Version: GnuPG v2\n\n{b1}\n{b2}\n{crc}\n"
                        f"-----END PGP PRIVATE KEY BLOCK-----"
                    )
                    forbidden = b1
                elif kind == "pgp_private_key_cut":
                    b1 = _rand_str(rng, alnum, 48)
                    b2 = _rand_str(rng, alnum, 48)
                    sample = (
                        f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                        f"Version: GnuPG v2\n\n{b1}\n{b2}\n"
                        f"Normal note after truncated key."
                    )
                    forbidden = b1
                elif kind == "curl_u":
                    sec = make_mixed(14)
                    if i % 3 == 0:
                        sample = f"curl -sS -u svc{i}:{sec} https://api.example.test/v1"
                    elif i % 3 == 1:
                        sample = f'curl -X POST -u "svc{i}:{sec}" https://api.example.test/v1'
                    else:
                        sample = f"curl -X POST https://api.example.test/v1 \\\n  -u svc{i}:{sec}"
                    forbidden = sec
                elif kind == "cli_user_flag":
                    sec = make_mixed(14)
                    if i % 3 == 0:
                        sample = f"curl --user svc{i}:{sec} https://api.example.test/v1"
                    elif i % 3 == 1:
                        sample = f"curl --user=svc{i}:{sec} https://api.example.test/v1"
                    else:
                        sample = f"tool --user 'svc{i}:{sec}' --json"
                    forbidden = sec
                elif kind == "conn_account_key":
                    sec = _rand_str(rng, alnum + "+/", 44) + "=="
                    sample = (
                        f"DefaultEndpointsProtocol=https;AccountName=store{i};"
                        f"AccountKey={sec};EndpointSuffix=core.windows.net"
                    )
                    forbidden = sec[:20]
                elif kind == "conn_shared_access_key":
                    sec = _rand_str(rng, alnum + "+/", 40) + "="
                    sample = (
                        f"Endpoint=sb://bus{i}.servicebus.windows.net/;"
                        f"SharedAccessKeyName=RootManage;SharedAccessKey={sec};EntityPath=jobs"
                    )
                    forbidden = sec[:20]
                else:
                    raise AssertionError(kind)

                cleaned = redact.redact_text(sample)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"), f"line count changed for {kind} #{i}")
                self.assertNotIn(forbidden, cleaned, f"leaked {kind} #{i}: {sample!r} -> {cleaned!r}")
                if keep_host is not None:
                    self.assertIn(keep_host, cleaned, f"host lost for {kind} #{i}: {cleaned!r}")

    def test_seeded_50_secrets_per_xml_arrow_set_dockerfile_and_netrc_form_never_survive(self):
        rng = random.Random(20260602)
        alnum = string.ascii_letters + string.digits

        def make_pw() -> str:
            return (
                _rand_str(rng, string.ascii_uppercase, 3)
                + _rand_str(rng, string.ascii_lowercase, 4)
                + _rand_str(rng, string.digits, 3)
                + _rand_str(rng, alnum, 6)
            )

        names = [
            "DB_PASSWORD",
            "api_key",
            "client_secret",
            "auth_token",
            "servicePassphrase",
            "signing_key",
            "encryption_key",
            "app_pwd",
            "user_passwd",
            "serviceCredential",
        ]

        h2_kinds = [
            "xml_element",
            "xml_cdata",
            "php_ruby_arrow",
            "shell_set",
            "win_setx",
            "docker_env",
            "docker_arg",
            "netrc_inline",
            "netrc_multiline",
        ]

        for kind in h2_kinds:
            for i in range(50):
                name = names[i % len(names)]
                pw = make_pw()
                if kind == "xml_element":
                    attr = ' env="prod"' if i % 2 == 0 else ""
                    sample = f"<config><{name}{attr}>{pw}</{name}></config>"
                elif kind == "xml_cdata":
                    sample = f"<{name}><![CDATA[{pw}]]></{name}>"
                elif kind == "php_ruby_arrow":
                    if i % 3 == 0:
                        sample = f"$cfg = ['{name}' => '{pw}', 'host' => 'db.local'];"
                    elif i % 3 == 1:
                        sample = f'opts = {{:{name.lower()} => "{pw}", :timeout => 30}}'
                    else:
                        sample = f'"{name}" => "{pw}",'
                elif kind == "shell_set":
                    if i % 3 == 0:
                        sample = f"set {name} {pw}"
                    elif i % 3 == 1:
                        sample = f'set -gx {name} "{pw}"'
                    else:
                        sample = f"echo start && set {name} {pw}"
                elif kind == "win_setx":
                    if i % 2 == 0:
                        sample = f'setx {name} "{pw}"'
                    else:
                        sample = f"setx /M {name} {pw}"
                elif kind == "docker_env":
                    sample = f"FROM python:3.12-slim\nENV {name} {pw}\nRUN echo ok"
                elif kind == "docker_arg":
                    sample = f"FROM python:3.12-slim\nARG {name} {pw}\nRUN echo ok"
                elif kind == "netrc_inline":
                    if i % 3 == 0:
                        sample = f"machine git{i}.example.test login bot{i} {name.lower()} {pw}"
                    elif i % 3 == 1:
                        sample = f"login bot{i} password {pw}"
                    else:
                        sample = f"default login admin{i} password {pw}"
                elif kind == "netrc_multiline":
                    sample = f"machine api{i}.example.test\n  login svc{i}\n  {name.lower()} {pw}\n"
                else:
                    raise AssertionError(kind)

                cleaned = redact.redact_text(sample)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"), f"line count changed for {kind} #{i}")
                self.assertNotIn(pw, cleaned, f"leaked {kind} #{i}: {sample!r} -> {cleaned!r}")
                self.assertIn("[removed: SECRET]", cleaned, f"missing marker for {kind} #{i}: {cleaned!r}")

    def test_100_additional_normal_lines_identifiers_and_checksums_stay_unchanged(self):
        rng = random.Random(20260603)
        alnum = string.ascii_letters + string.digits

        def make_mixed(length: int) -> str:
            parts = list(
                _rand_str(rng, string.ascii_lowercase, 6)
                + _rand_str(rng, string.ascii_uppercase, 6)
                + _rand_str(rng, string.digits, 6)
                + _rand_str(rng, alnum, max(0, length - 18))
            )
            rng.shuffle(parts)
            return "".join(parts)

        templates = [
            lambda i: f'integrity="sha256-{make_mixed(43)}="',
            lambda i: f'integrity="sha512-{make_mixed(64)}="',
            lambda i: f"tool_use_id: toolu_{make_mixed(32)}",
            lambda i: f"message_id = msg_{make_mixed(32)}",
            lambda i: f"request_id = req_{make_mixed(32)}",
            lambda i: f"function_call = call_{make_mixed(32)}",
            lambda i: f"completion = chatcmpl-{make_mixed(32)}",
            lambda i: f"response_id = resp_{make_mixed(32)}",
            lambda i: f"agent_run = run_{make_mixed(32)}",
            lambda i: f"thread_id = thread_{make_mixed(32)}",
            lambda i: f"attachment = file-{make_mixed(32)}",
            lambda i: f"API_TOKEN=$(cat /run/secrets/service_{i}_token)",
            lambda i: f'DB_PASSWORD="$(vault read -field=pw secret/svc_{i})"',
            lambda i: f"AUTH_TOKEN=`pass show ops/service_{i}`",
            lambda i: f"You must set password requirements carefully for cluster {i}.",
            lambda i: f"Users login with password validation enabled on node-{i}.",
            lambda i: f"git diff -u HEAD:src/module_{i}.py",
            lambda i: f"const check_{i} = password => password.trim().length > 8;",
            lambda i: f"<max_tokens>{100000 + i * 500}</max_tokens>",
            lambda i: f"ENV MAX_TOKENS {128000 + i * 100}",
            lambda i: f"ARG PASSWORD_POLICY strict_v{i}",
            lambda i: f"$opts = ['token_limit' => '{50000 + i}', 'password' => getenv('DB_PASS_{i}')];",
            lambda i: f"prefix_{_rand_str(rng, string.ascii_lowercase, 34)}",
            lambda i: f"prefix-{_rand_str(rng, string.ascii_uppercase, 34)}",
            lambda i: f"DefaultEndpointsProtocol=https;AccountName=dev{i};AccountKey=YOUR_ACCOUNT_KEY;EndpointSuffix=core.windows.net",
        ]

        lines = [templates[i % len(templates)](i) for i in range(100)]
        self.assertEqual(len(lines), 100)
        for idx, line in enumerate(lines):
            with self.subTest(idx=idx, line=line):
                self.assertEqual(redact.redact_text(line), line)


if __name__ == "__main__":
    unittest.main()

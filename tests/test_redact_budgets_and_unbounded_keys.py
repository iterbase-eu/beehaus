"""Tests for fail-closed per-line budgets, unbounded key lengths, additional secret shapes, and safe text."""

from __future__ import annotations

import re
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact


class RedactBudgetsAndUnboundedKeysTest(unittest.TestCase):
    def test_odd_xml_counts_real_chars_and_never_fails_open(self):
        xml_attack = ("<password>x" * 100) + "</x>\npassword=RealSecretAfterXml99\n"
        out, work = redact.redact_with_work(xml_attack)
        self.assertEqual(out.count("\n"), xml_attack.count("\n"))
        self.assertNotIn("RealSecretAfterXml99", out)
        self.assertIn("password=[removed: SECRET]", out)
        self.assertLess(work, len(xml_attack) * 8)

        cdata_attack = ("<password><![CDATA[" * 500) + "]]>\npassword=AfterCdataSecret99\n"
        t0 = time.process_time()
        out_cd, work_cd = redact.redact_with_work(cdata_attack)
        self.assertLess(time.process_time() - t0, 0.5)
        self.assertNotIn("AfterCdataSecret99", out_cd)
        self.assertIn("password=[removed: SECRET]", out_cd)
        self.assertLessEqual(work_cd, len(cdata_attack) * redact.WORK_LIMIT_FACTOR)

    def test_per_line_budget_overrun_fails_closed_and_next_line_starts_fresh(self):
        # Whole-line overrun in an early pass replaces that line with TOO_COMPLEX; next line stays fresh.
        sample = (
            "https://alice:Line1UrlSecret99@db.example.test "
            "https://hooks.slack.com/services/" "T111/B222/SlackSecret99 "
            "Authorization: Bearer BearerSecret998877 "
            + ("x" * 200)
            + "\n"
            "password=FreshLine2Secret99\n"
            "normal harmless line 3\n"
        )
        with mock.patch.object(redact, "WORK_LIMIT_FACTOR", 3):
            out = redact.redact_text(sample)
        out_lines = out.splitlines()
        self.assertEqual(len(out_lines), 3)
        self.assertEqual(out_lines[0], "[removed: TOO_COMPLEX]")
        self.assertNotIn("Line1UrlSecret99", out)
        self.assertNotIn("SlackSecret99", out)
        self.assertNotIn("BearerSecret998877", out)
        self.assertEqual(out_lines[1], "password=[removed: SECRET]")
        self.assertEqual(out_lines[2], "normal harmless line 3")

        # Mid-line overrun in Pass 5 keeps the already-checked prefix and replaces the rest with TOO_COMPLEX.
        line1 = (
            "ok_start password=FirstSecret99 "
            + ("<password>x" * 60)
            + "</x> password=TailSecret88"
        )
        sample_mid = line1 + "\npassword=SecondLineFresh77\n"
        with mock.patch.object(redact, "WORK_LIMIT_FACTOR", 3):
            out_mid = redact.redact_text(sample_mid)
        mid_lines = out_mid.splitlines()
        self.assertEqual(len(mid_lines), 2)
        self.assertIn("ok_start password=[removed: SECRET]", mid_lines[0])
        self.assertTrue(mid_lines[0].endswith("[removed: TOO_COMPLEX]"))
        self.assertNotIn("FirstSecret99", mid_lines[0])
        self.assertNotIn("TailSecret88", mid_lines[0])
        self.assertEqual(mid_lines[1], "password=[removed: SECRET]")

        # Private key pass also fails closed when budget is exhausted.
        pem_sample = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAvSyntheticLineOne1234567890\n"
            "-----END RSA PRIVATE KEY-----\n"
            "password=AfterPemSecret99\n"
        )
        with mock.patch.object(redact, "WORK_LIMIT_FACTOR", 0):
            out_pem = redact.redact_text(pem_sample)
        self.assertNotIn("MIIEowIBAAKCAQEA", out_pem)
        self.assertNotIn("AfterPemSecret99", out_pem)
        self.assertEqual(out_pem.count("\n"), pem_sample.count("\n"))

    def test_unbounded_key_lengths_and_github_ghs_token(self):
        # New GitHub Actions ghs_ token (~520 chars with letters, digits, '.', '-', '_' and two dots).
        ghs_new = "ghs_" + ("Ab1_" * 40) + "." + ("Cd2-" * 45) + "." + ("Ef3_" * 45)
        self.assertGreater(len(ghs_new), 500)
        self.assertEqual(
            redact.redact_text(f"GITHUB_TOKEN={ghs_new}."),
            "GITHUB_TOKEN=[removed: GITHUB].",
        )
        # Classic ghs_ token without dots still matches at any length.
        ghs_classic = "ghs_" + ("A1b2C3d4" * 50)
        self.assertEqual(
            redact.redact_text(f"tok={ghs_classic} end"),
            "tok=[removed: GITHUB] end",
        )
        # Long JWT (6,000+ chars).
        long_jwt = "eyJ" + ("A" * 1500) + ".eyJ" + ("B" * 3000) + "." + ("C" * 1500)
        self.assertEqual(
            redact.redact_text(f"jwt={long_jwt} done"),
            "jwt=[removed: JWT] done",
        )
        # Generic prefixed key longer than 256 chars.
        long_generic = "acme_" + ("aB3" * 120)
        self.assertEqual(
            redact.redact_text(f"k={long_generic} done"),
            "k=[removed: KEY] done",
        )

        # Every non-exact row of KEY_FORMATS must redact keys longer than 400 chars.
        exact_kinds = {"AWS", "GOOGLE_API"}
        for kind, _pattern, example in redact.KEY_FORMATS:
            with self.subTest(kind=kind):
                if kind in exact_kinds:
                    self.assertEqual(
                        redact.redact_text(f"v={example} ok"),
                        f"v=[removed: {kind}] ok",
                    )
                    continue
                if kind == "MAILGUN":
                    long_ex = "key-" + ("0123456789abcdef" * 30)
                elif kind == "DATABRICKS":
                    long_ex = "dapi" + ("0123456789abcdef" * 30) + "-2"
                elif kind == "AGE":
                    long_ex = example + ("QPZRY9X8" * 50)
                elif kind == "JWT":
                    long_ex = example + ("AbCdEf01" * 50)
                else:
                    long_ex = example + ("AbCdEf01" * 50)
                self.assertGreater(len(long_ex), 400)
                out = redact.redact_text(f"v={long_ex} ok")
                self.assertEqual(out, f"v=[removed: {kind}] ok")

    def test_adversarial_unbounded_key_patterns_stay_linear(self):
        payloads = {
            "xoxb_underscore": "xoxb-" * 10_000 + "_",
            "jwt_dashes": ("eyJ" + "a" * 10 + "-") * 5_000 + ".eyJaaaa.a",
            "ghs_dashes": ("ghs_" + "a" * 10 + "-") * 5_000 + ".b.c",
            "long_jwt_20k": "eyJ" + "A" * 6000 + ".eyJ" + "B" * 8000 + "." + "C" * 6000,
        }
        for label, sample in payloads.items():
            with self.subTest(case=label):
                t0 = time.process_time()
                out, work = redact.redact_with_work(sample)
                self.assertLess(time.process_time() - t0, 0.5)
                self.assertEqual(out.count("\n"), sample.count("\n"))
                self.assertLessEqual(work, len(sample) * redact.WORK_LIMIT_FACTOR)

    def test_additional_secret_shapes_are_removed(self):
        cases = [
            # SQL
            ("sql_pw_upper", "CREATE USER bob WITH PASSWORD 'SqlSecret99';", "SqlSecret99"),
            ("sql_pw_lower", "alter role app password 'LowerSqlPass88';", "LowerSqlPass88"),
            ("sql_idby_upper", "CREATE USER 'bob'@'localhost' IDENTIFIED BY 'MySqlIdPass77';", "MySqlIdPass77"),
            ("sql_idby_lower", "grant all on db.* to 'app'@'%' identified by 'LowerIdPass66';", "LowerIdPass66"),
            ("sql_idby_dquote", 'ALTER USER svc IDENTIFIED BY "DoubleQuotePass55";', "DoubleQuotePass55"),
            # Commands from COMMAND_FLAGS table + --password for every command
            ("docker_login_p", "docker login -u alice -p DockerPass99 registry.io", "DockerPass99"),
            ("docker_login_eq", "docker login -p=DockerEqPass99 registry.io", "DockerEqPass99"),
            ("docker_login_cont", "docker login \\\n  -p DockerContPass99 registry.io", "DockerContPass99"),
            ("podman_login_p", "podman login -u alice -p PodmanPass99 quay.io", "PodmanPass99"),
            ("redis_cli_a", "redis-cli -h 127.0.0.1 -p 6379 -a RedisPass99", "RedisPass99"),
            ("mongosh_p", "mongosh -u admin -p MongoPass99", "MongoPass99"),
            ("ldapsearch_w", "ldapsearch -x -D cn=admin -w LdapPass99", "LdapPass99"),
            ("any_cmd_password_flag", "mycustomcli --host db --password AnyCmdPass99", "AnyCmdPass99"),
            ("any_cmd_password_eq", "mycustomcli --password=AnyCmdEqPass88", "AnyCmdEqPass88"),
            # Authorization header with any scheme
            ("auth_token", "Authorization: Token OpaqueTok9988", "OpaqueTok9988"),
            ("auth_apikey", "Authorization: ApiKey KeySecret9988", "KeySecret9988"),
            ("auth_api_dash_key", "Authorization: Api-Key DashSecret9988", "DashSecret9988"),
            ("auth_bot", "Authorization: Bot MTIzNDU2Nzg5.AbCdEf.GhIjKlMnOp", "MTIzNDU2Nzg5"),
            ("auth_digest", 'Authorization: Digest username="bob", response="9f86d081884c"', "9f86d081884c"),
            ("auth_aws4", "Authorization: AWS4-HMAC-SHA256 Credential=abc/us, Signature=deadbeef01234567", "deadbeef01234567"),
            ("auth_oauth", 'Authorization: OAuth oauth_token="OauthSecret99", oauth_signature="Sig99"', "OauthSecret99"),
            ("auth_proxy", "Proxy-Authorization: CustomScheme ProxySecret99", "ProxySecret99"),
            ("auth_curl_h", 'curl -H "Authorization: Token CurlTok9988" https://api.example.test', "CurlTok9988"),
            ("auth_json", '{"Authorization": "ApiKey JsonKey9988"}', "JsonKey9988"),
            # JSON inside JSON at arbitrary backslash depths (3, 7, 15 backslashes)
            ("json_depth_3", r'{\"password\": \"Depth1Pass99\"}', "Depth1Pass99"),
            ("json_depth_3_bs", r'{\\\"password\\\": \\\"Depth3Pass99\\\"}', "Depth3Pass99"),
            ("json_depth_7_bs", r'{\\\\\\\"api_key\\\\\\\": \\\\\\\"Depth7Key99\\\\\\\"}', "Depth7Key99"),
            ("json_depth_15_bs", r'{\\\\\\\\\\\\\\\"secret\\\\\\\\\\\\\\\": \\\\\\\\\\\\\\\"Depth15Sec99\\\\\\\\\\\\\\\"}', "Depth15Sec99"),
            ("json_k8s_depth_3", r'{\\\"name\\\": \\\"DB_PASSWORD\\\", \\\"value\\\": \\\"K8sDepth3Pass99\\\"}', "K8sDepth3Pass99"),
            # YAML anchor and tag
            ("yaml_anchor", "password: &db_pw AnchorPass99", "AnchorPass99"),
            ("yaml_tag", "password: !secret TagPass99", "TagPass99"),
            ("yaml_double_tag", 'password: !!str "QuotedTagPass99"', "QuotedTagPass99"),
            ("yaml_anchor_and_tag", "password: &db_pw !secret BothPass99", "BothPass99"),
            ("yaml_tag_and_anchor", "password: !secret &db_pw ReversedPass99", "ReversedPass99"),
            ("yaml_anchor_block", "password: &db_pw |\n  BlockAnchorPass99\n", "BlockAnchorPass99"),
            ("yaml_tag_nextline", "password: !vault\n  NextLineTagPass99\n", "NextLineTagPass99"),
            ("yaml_list_anchor", "password:\n  - &item1 ListAnchorPass99\n  - !secret ListTagPass88\n", "ListAnchorPass99"),
            ("yaml_bang_secret", "password: !BangPass99", "BangPass99"),
            # Quoted secret name + comma + quoted value in a call
            ("call_put_double", 'put("db_password", "CallPass99")', "CallPass99"),
            ("call_set_single", "headers.set('api_key', 'CallKey123456')", "CallKey123456"),
            ("call_ctx_arg", 'store.put(ctx, "client_secret", "CtxSecret99")', "CtxSecret99"),
            ("call_aws_secret", 'put("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")', "wJalrXUtnFEMI"),
            # Token-only URL credentials before @
            ("url_token_only", "https://AbCdEf0123456789GhIjKl@github.com/org/repo.git", "AbCdEf0123456789"),
            ("url_hex40_token", "https://0123456789abcdef0123456789abcdef01234567@git.example.test/app.git", "0123456789abcdef"),
        ]
        for name, sample, secret in cases:
            with self.subTest(case=name):
                out = redact.redact_text(sample)
                self.assertEqual(out.count("\n"), sample.count("\n"))
                self.assertNotIn(secret, out, f"{name} leaked {secret!r}: {out!r}")

        # Verify nested json.dumps at depths 1 through 5 all redact the secret cleanly
        import json as _json

        payload = _json.dumps({"password": "NestedJsonDepthSecret99"})
        for depth in range(1, 6):
            with self.subTest(json_depth=depth):
                cleaned = redact.redact_text(payload)
                self.assertNotIn("NestedJsonDepthSecret99", cleaned)
                self.assertIn("[removed: SECRET]", cleaned)
            payload = _json.dumps(payload)

        # Verify surrounding syntax survives
        self.assertIn("-p 6379", redact.redact_text("redis-cli -h 127.0.0.1 -p 6379 -a RedisPass99"))
        self.assertIn("https://api.example.test", redact.redact_text('curl -H "Authorization: Token CurlTok9988" https://api.example.test'))
        self.assertIn("&db_pw", redact.redact_text("password: &db_pw AnchorPass99"))
        self.assertIn("!secret", redact.redact_text("password: !secret TagPass99"))
        self.assertEqual(redact.redact_text('put("db_password", "CallPass99")'), 'put("db_password", "[removed: SECRET]")')
        self.assertEqual(
            redact.redact_text("https://AbCdEf0123456789GhIjKl@github.com/org/repo.git"),
            "https://[removed: URL_CRED]@github.com/org/repo.git",
        )

    def test_harmless_text_stays_intact(self):
        keep = [
            # set, setx, setenv scope + "Set the ..."
            "Set the user password policy to enforce a strong passphrase immediately.",
            "Set the API token expiry and secret rotation window.",
            "set FOO bar and password baz",
            "setx OTHER_VAR value password something",
            "setenv OTHER_VAR value token something",
            # Code calls, indexes, chains, multi-name assignments
            'password = get_password("prod", "admin")',
            'api_key = config.get("api_key", default_key)',
            'secret = vault["prod"]["db pass"].strip()',
            'password = obj.get("db", {}).get("password")',
            "token = TokenList()",
            "self.authkey = process.AuthenticationString(authkey)",
            'password = a.b(c("x", "y")).d[0]',
            "password = backup_password = default_password",
            "a = password = c",
            "user, password = user, password",
            "password, token = raw_password, raw_token",
            "self.user, self.password = user, password",
            # Templates, bare and quoted
            "password: {{ name }}",
            'password = "{{ name }}"',
            "password: {{ secrets.DB_PASSWORD }}",
            "password: <%= name %>",
            "password = '<%= name %>'",
            "password: %(name)s",
            'password = "%(name)s"',
            "password: {name}",
            'password = "{name}"',
            "password: {cfg.password}",
            "password: %NAME%",
            'password = "%DB_PASSWORD%"',
            # Relative plain-word paths after NAME=
            "DB_PASSWORD= scripts/run.sh",
            "API_TOKEN= bin/deploy-worker --dry-run",
            "SECRET_KEY= tools/ci/check.py",
            # Plain lists of words stay (not call key-value pairs)
            '["password", "username", "email"]',
            '("password", "secret", "token")',
            '{"password", "username"}',
            'func("password", "username", "email")',
            'put("db_password", "YOUR_PASSWORD")',
            'put("db_password", "default")',
            'put("db_host", "prod.internal")',
            # Non-login docker/podman, safe auth headers, safe URLs
            "docker run -p 8080:80 nginx",
            "podman run -p 8080:80 nginx",
            "mongosh -p --authenticationDatabase admin",
            "Authorization: Token YOUR_TOKEN",
            "Authorization: ApiKey {{ api_key }}",
            "Authorization: required",
            "Authorization: see documentation for details",
            "https://alice@example.test/repo",
            "ssh://deploy-user-production@host.example.test",
            "https://12345678901234567890@host.example.test",
            "https://example.test/users/very_long_email_user12345@example.test",
            "CREATE USER bob WITH PASSWORD 'YOUR_PASSWORD';",
            "CREATE USER bob IDENTIFIED BY '{{ db_pass }}';",
        ]
        for sample in keep:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_text(sample), sample)

        # Verify nested secrets inside safe constructs are still redacted
        self.assertEqual(
            redact.redact_text("API_TOKEN= scripts/run.sh --password RealPass99"),
            "API_TOKEN= scripts/run.sh --password [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text('password = secret = "HardcodedSecret99"'),
            'password = secret = "[removed: SECRET]"',
        )
        self.assertEqual(
            redact.redact_text('token = connect(password="InnerSecret99")'),
            'token = connect(password="[removed: SECRET]")',
        )


if __name__ == "__main__":
    unittest.main()

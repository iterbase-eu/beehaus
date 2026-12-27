"""Tests for structured secret redaction: tables, YAML, next-line values, arrows, edge cases, and table rows."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact
from beehaus.redact import CommandFlag, formats, words


class RedactStructuredFormatsTest(unittest.TestCase):
    def test_markdown_tables_csv_pgpass_yaml_and_key_blocks_run_all_rules(self) -> None:
        # Markdown tables with outer pipes
        md_cases = [
            (
                "| step | export DB_PASSWORD=TableCmdPass99 |",
                ["TableCmdPass99"],
                "| step | export DB_PASSWORD=[removed: SECRET] |",
            ),
            (
                "| login | curl -u bob:TableCurlPass99 https://h |",
                ["TableCurlPass99"],
                "| login | curl -u bob:[removed: SECRET] https://h |",
            ),
            (
                "| password | TableCellPass99 | token=TableSecondPass88 |",
                ["TableCellPass99", "TableSecondPass88"],
                "| password | [removed: SECRET] | token=[removed: SECRET] |",
            ),
            (
                "|step|export DB_PASSWORD=TightPipePass99|other|",
                ["TightPipePass99"],
                "|step|export DB_PASSWORD=[removed: SECRET]|other|",
            ),
        ]
        for sample, secrets, expected in md_cases:
            with self.subTest(md=sample):
                out = redact.redact_text(sample)
                for sec in secrets:
                    self.assertNotIn(sec, out)
                self.assertEqual(out, expected)

        # Markdown tables without outer pipes
        no_outer = (
            "step | command | note\n"
            "--- | --- | ---\n"
            "1 | export DB_PASSWORD=NoOuterPass99 | ok\n"
            "2 | curl -u bob:NoOuterCurl88 https://h | ok\n"
            "password | NoOuterVal77 | token=NoOuterTok66\n"
        )
        out_no_outer = redact.redact_text(no_outer)
        for sec in ("NoOuterPass99", "NoOuterCurl88", "NoOuterVal77", "NoOuterTok66"):
            self.assertNotIn(sec, out_no_outer)
        self.assertEqual(out_no_outer.count("\n"), no_outer.count("\n"))

        # CSV rows: column secret AND command / assignment in another cell
        csv_doc = (
            "service,password,note,host\n"
            "db,CsvPass99,token=CsvExtraSecret88,db.local\n"
            'api,CsvPass77,"curl -u bob:CsvCurlPass66 https://h",api.local\n'
        )
        out_csv = redact.redact_text(csv_doc)
        for sec in ("CsvPass99", "CsvExtraSecret88", "CsvPass77", "CsvCurlPass66"):
            self.assertNotIn(sec, out_csv)
        self.assertIn(",db.local", out_csv)
        self.assertIn(",api.local", out_csv)

        # .pgpass lines go through general rules too
        self.assertEqual(
            redact.redact_text("localhost:5432:app:bob:PgSecret99"),
            "localhost:5432:app:bob:[removed: PGPASS]",
        )
        self.assertEqual(
            redact.redact_text("localhost:5432:password:bob:PgSecret99"),
            "localhost:5432:password:bob:[removed: PGPASS]",
        )
        pg_extra = redact.redact_text("localhost:5432:app:bob:PgSecret99 # token=ExtraPg88")
        self.assertNotIn("PgSecret99", pg_extra)
        self.assertNotIn("ExtraPg88", pg_extra)
        pg_fallthrough = redact.redact_text("localhost:5432:password:PgFall99:YOUR_PASSWORD")
        self.assertNotIn("PgFall99", pg_fallthrough)

        # YAML blocks: comments on the key line and unredacted list items go through all rules
        yaml_blk = (
            "password: | # token=YamlHeadComment99\n"
            "  YamlBlockSecret88\n"
            "secret: # export DB_PASSWORD=YamlHashComment77\n"
            "  YamlScalarSecret66\n"
            "passphrase:\n"
            "  - $(curl -u bob:YamlListCmd55 https://h)\n"
            "  - YamlListPlain44\n"
        )
        out_yaml = redact.redact_text(yaml_blk)
        for sec in (
            "YamlHeadComment99",
            "YamlBlockSecret88",
            "YamlHashComment77",
            "YamlScalarSecret66",
            "YamlListCmd55",
            "YamlListPlain44",
        ):
            self.assertNotIn(sec, out_yaml, f"YAML leaked {sec}: {out_yaml!r}")
        self.assertEqual(out_yaml.count("\n"), yaml_blk.count("\n"))

        # Key blocks: surrounding secrets on BEGIN, END, inline PEM, and post-cutoff lines
        pem_cases = [
            (
                "export DB_PASSWORD=BeforePem99 -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEowIBAAKCAQEA7V5k9abcDEF0123456789\n"
                "-----END RSA PRIVATE KEY----- token=AfterPemEnd88\n",
                ["BeforePem99", "MIIEowIBAAKCAQEA", "AfterPemEnd88"],
            ),
            (
                '{"k":"-----BEGIN PRIVATE KEY-----\\n'
                'MIIEowIBAAKCAQEA7V5k9abcDEF0123456789\\n","token":"AfterInlinePem77"}',
                ["MIIEowIBAAKCAQEA", "AfterInlinePem77"],
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEowIBAAKCAQEA7V5k9abcDEF0123456789\n"
                "export DB_PASSWORD=AfterCutoff66\n",
                ["MIIEowIBAAKCAQEA", "AfterCutoff66"],
            ),
        ]
        for sample, secrets in pem_cases:
            out_pem = redact.redact_text(sample)
            for sec in secrets:
                self.assertNotIn(sec, out_pem)
            self.assertEqual(out_pem.count("\n"), sample.count("\n"))

    def test_next_line_standalone_value_after_name_colon(self) -> None:
        redact_cases = [
            ("Password:\nNextLinePass99\n", "Password:\n[removed: SECRET]\n"),
            ("Password:\nMyMixedPass\n", "Password:\n[removed: SECRET]\n"),
            ("API Key:\nApiNextLine9988\n", "API Key:\n[removed: SECRET]\n"),
            ("**Password:**\nBoldNextPass99\n", "**Password:**\n[removed: SECRET]\n"),
            ("  Password:\n  SameIndent99\n", "  Password:\n  [removed: SECRET]\n"),
        ]
        for sample, expected in redact_cases:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_text(sample), expected)

        keep_cases = [
            "Password:",
            "Password:\n",
            "Password:\nnext\n",
            "Password:\nSubmit\n",
            "Password:\nREQUIRED\n",
            "Password:\nhas space 99\n",
            "Password:\nDB_HOST=db1\n",
            "Password:\nuser: alice\n",
            "Password:\nURL-restricted\n",
        ]
        for sample in keep_cases:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)

    def test_ascii_and_unicode_arrows_after_secret_name(self) -> None:
        cases = [
            ("password -> ArrowPass99", "password -> [removed: SECRET]"),
            ("password \u2192 UnicodeArrow99", "password \u2192 [removed: SECRET]"),
            ("password->TightArrow99", "password->[removed: SECRET]"),
            ("password\u2192TightUni99", "password\u2192[removed: SECRET]"),
            ("api_key -> ArrowApiKey9988", "api_key -> [removed: SECRET]"),
            ("token \u2192 UniToken998877", "token \u2192 [removed: SECRET]"),
        ]
        for sample, expected in cases:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_text(sample), expected)

    def test_known_key_edges_escapes_ansi_percent_italics_and_suffixes(self) -> None:
        keys = [
            ("GITHUB", "ghp_1234567890AbCdEfGhIjKlMnOpQrStUv", False),
            ("ANTHROPIC", "sk-ant-api03-" "AbCdEfGhIjKlMnOpQrStUvWx012345", False),
            ("STRIPE", "sk_live_" "1234567890AbCdEfGhIjKlMnOp", False),
            ("AWS", "AKIAIOSFODNN7EXAMPLE", True),
            ("GOOGLE_API", "AIza" "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123456", True),
        ]
        for kind, key, is_fixed in keys:
            samples = [
                f"a\\n{key}",
                f"a\\r{key}",
                f"a\\t{key}",
                f"\x1b[31m{key}\x1b[0m",
                f"\x1b[1;38;5;196m{key}\x1b[0m",
                f"\\x1b[31m{key}",
                f"\\033[32m{key}",
                f"%20{key}",
                f"%3D{key}",
                f"%3d{key}",
                f"_{key}_",
                f"{key}_x",
                f"{key}-x",
            ]
            for sample in samples:
                with self.subTest(kind=kind, sample=sample):
                    out = redact.redact_text(sample)
                    self.assertNotIn(key, out, f"leaked {kind} in {sample!r} -> {out!r}")
                    self.assertIn(f"[removed: {kind}]", out)
            # Fixed-length keys leave _x/-x; variable-length keys absorb _x/-x
            if is_fixed:
                self.assertEqual(redact.redact_text(f"{key}_x"), f"[removed: {kind}]_x")
                self.assertEqual(redact.redact_text(f"{key}-x"), f"[removed: {kind}]-x")
            else:
                self.assertEqual(redact.redact_text(f"{key}_x"), f"[removed: {kind}]")
                self.assertEqual(redact.redact_text(f"{key}-x"), f"[removed: {kind}]")
            # Glued letters/digits before a key never trigger the provider key rule
            self.assertNotIn(f"[removed: {kind}]", redact.redact_text(f"from{key}"))
            self.assertNotIn(f"[removed: {kind}]", redact.redact_text(f"abc{key}"))
        self.assertEqual(
            redact.redact_text("fromAKIAIOSFODNN7EXAMPLE"), "fromAKIAIOSFODNN7EXAMPLE"
        )
        self.assertEqual(
            redact.redact_text("abcAKIAIOSFODNN7EXAMPLE"), "abcAKIAIOSFODNN7EXAMPLE"
        )

    def test_nbsp_and_unicode_whitespace_never_crash(self) -> None:
        samples = [
            "Default values are fine.\n\u00a0\nnext",
            "Default values are fine.\n\u3000\nnext",
            "machine example.test\n\u00a0\nnext",
            "Default config\n\x0c\nnext",
            "Default config\n\u2028\nnext",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                out = redact.redact_text(sample)
                self.assertEqual(out, sample)

    def test_one_invented_row_per_table_works(self) -> None:
        # 1. Invented key format row (both formats.KEY_FORMATS and redact.KEY_FORMATS)
        inv_key = "zrb_0123456789abcdef012345"
        self.assertEqual(redact.redact_text(f"v={inv_key}"), f"v={inv_key}")
        new_formats = formats.KEY_FORMATS + (
            ("ZORBO", r"zrb_[0-9a-f]{20,}", inv_key),
        )
        with mock.patch.object(formats, "KEY_FORMATS", new_formats):
            self.assertEqual(redact.redact_text(f"v={inv_key}"), "v=[removed: ZORBO]")
        with mock.patch.object(redact, "KEY_FORMATS", new_formats):
            self.assertEqual(redact.redact_text(f"v={inv_key}"), "v=[removed: ZORBO]")

        # 2. Invented secret name row (single_words, password_words, key_prefixes)
        self.assertEqual(redact.redact_text("florb=InventedSec9988"), "florb=InventedSec9988")
        with mock.patch.dict(
            words.SECRET_NAMES,
            {
                "single_words": words.SECRET_NAMES["single_words"] | {"florb"},
                "password_words": words.SECRET_NAMES["password_words"] | {"blargpw"},
                "key_prefixes": words.SECRET_NAMES["key_prefixes"] | {"quux"},
            },
        ):
            self.assertEqual(redact.redact_text("florb=InventedSec9988"), "florb=[removed: SECRET]")
            self.assertEqual(redact.redact_text("blargpw=Ab12"), "blargpw=[removed: SECRET]")
            self.assertEqual(redact.redact_text("QUUX_KEY=InventedKey9988"), "QUUX_KEY=[removed: SECRET]")

        # 3. Invented command, second flag for known command, and two-dash long flag
        extra_cmds = words.COMMAND_FLAGS + (
            CommandFlag("quuxcli", "-z", glued=False),
            CommandFlag("redis-cli", "-k", glued=False),
            CommandFlag("quuxcli", "--quux-cred", glued=False),
        )
        with mock.patch.object(words, "COMMAND_FLAGS", extra_cmds):
            self.assertEqual(
                redact.redact_text("quuxcli -z InvCmdPass99"),
                "quuxcli -z [removed: SECRET]",
            )
            self.assertEqual(
                redact.redact_text("redis-cli -a FirstFlag99 -k SecondFlag88"),
                "redis-cli -a [removed: SECRET] -k [removed: SECRET]",
            )
            self.assertEqual(
                redact.redact_text("quuxcli --quux-cred LongFlagPass77"),
                "quuxcli --quux-cred [removed: SECRET]",
            )
            self.assertEqual(
                redact.redact_text("quuxcli --quux-cred=LongEqPass66"),
                "quuxcli --quux-cred=[removed: SECRET]",
            )

    def test_every_row_of_every_table_redacts_its_example(self) -> None:
        # Every KEY_FORMATS row
        for kind, _pat, example in redact.KEY_FORMATS:
            with self.subTest(table="KEY_FORMATS", kind=kind, example=example[:16]):
                out = redact.redact_text(f"val={example} end")
                self.assertEqual(out, f"val=[removed: {kind}] end")

        # Every COMMAND_FLAGS row
        for rule in redact.COMMAND_FLAGS:
            with self.subTest(table="COMMAND_FLAGS", command=rule.command, flag=rule.flag):
                sec = "RowCheckPass99"
                if rule.user_colon_pass:
                    sample = f"{rule.command} {rule.flag} bob:{sec} https://h"
                elif rule.glued:
                    sample = f"{rule.command} {rule.flag}{sec} target"
                else:
                    sample = f"{rule.command} {rule.flag} {sec} target"
                self.assertNotIn(sec, redact.redact_text(sample))

        # Every secret-bearing entry in SECRET_NAMES
        secret_buckets = (
            "password_words",
            "phrase_words",
            "phrase_pairs",
            "multi_pw",
            "single_words",
            "key_prefixes",
            "aws_names",
            "glued_pw",
            "glued_extra",
        )
        for bucket in secret_buckets:
            for entry in redact.SECRET_NAMES[bucket]:
                with self.subTest(table="SECRET_NAMES", bucket=bucket, entry=entry):
                    sec = "RowSecretVal9988"
                    if bucket == "key_prefixes":
                        name = f"{entry}_key"
                    elif bucket in ("glued_pw", "glued_extra"):
                        name = f"my{entry}"
                    else:
                        name = entry
                    sample = f"{name}: {sec}"
                    out = redact.redact_text(sample)
                    self.assertNotIn(sec, out, f"{bucket}/{entry} leaked: {out!r}")

    def test_four_slow_inputs_under_0_2s_with_counted_work(self) -> None:
        payloads = {
            "auth_many_spaces": "Authorization:" + (" " * 99_986),
            "auth_many_spaces_x": "Authorization:" + (" " * 99_985) + "X",
            "http_many_at": "http://" + ("@" * 99_993),
            "http_many_at_slash": "http://a:b" + ("@/" * 49_995),
            "pgpass_many_spaces": "h:1:b:c:x" + (" " * 99_990) + "a",
            "auth_digest_repeat": ("Authorization: Digest a " * 4_200)[:100_000],
        }
        for label, payload in payloads.items():
            with self.subTest(case=label):
                self.assertEqual(len(payload), 100_000)
                t0 = time.process_time()
                out, work = redact.redact_with_work(payload)
                elapsed = time.process_time() - t0
                self.assertLess(elapsed, 0.2, f"{label} took {elapsed:.3f}s (>= 0.2s)")
                self.assertEqual(out.count("\n"), payload.count("\n"))
                self.assertGreater(work, 0)
                self.assertLessEqual(work, len(payload) * redact.WORK_LIMIT_FACTOR)

    def test_values_starting_with_hash_gt_or_pipe_after_colon(self) -> None:
        cases = [
            ("password: #HashSecret99", "password: [removed: SECRET]"),
            ("password: >GtSecret99", "password: [removed: SECRET]"),
            ("password: |PipeSecret99", "password: [removed: SECRET]"),
            ("password: |#BlockHash99", "password: [removed: SECRET]"),
            ("password: >#GtHash99", "password: [removed: SECRET]"),
            ("password: &anc #AncHash99", "password: &anc [removed: SECRET]"),
        ]
        for sample, expected in cases:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_text(sample), expected)

        # Real YAML comments and block signs still work
        self.assertEqual(
            redact.redact_text("password: # a comment\n  IndentedPass99\n"),
            "password: # a comment\n  [removed: SECRET]\n",
        )
        self.assertEqual(
            redact.redact_text("password: |\n  BlockVal99\n"),
            "password: |\n  [removed: SECRET]\n",
        )
        self.assertEqual(
            redact.redact_text("password: >-\n  FoldVal99\n"),
            "password: >-\n  [removed: SECRET]\n",
        )

    def test_extra_names_key_rows_calls_sentences_and_commands(self) -> None:
        # New names
        for name in ("RAILS_MASTER_KEY", "APP_KEY", "DEPLOY_KEY", "OPENAI_KEY", "masterKey"):
            with self.subTest(name=name):
                self.assertEqual(
                    redact.redact_text(f"{name}=MySecretVal9988"),
                    f"{name}=[removed: SECRET]",
                )

        # New key rows
        key_cases = [
            ("DOCKER", "dckr_pat_" "AbCdEfGhIjKlMnOpQrStUvWxYz01"),
            ("RESEND", "re_Ab12Cd34Ef56Gh78Ij90Kl12"),
            ("RESEND", "re_12345678_" "9AbCdEfGhIjKlMnOpQrStUvWxYz"),
            ("NVIDIA", "nvapi-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
            ("GITLAB", "glptt-AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
            ("GOOGLE_API", "AQ.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
            ("GOOGLE_API", "AQ." + ("AbCdEf01" * 60)),
        ]
        for kind, tok in key_cases:
            with self.subTest(kind=kind, tok=tok[:20]):
                self.assertEqual(redact.redact_text(f"k={tok} ok"), f"k=[removed: {kind}] ok")

        # Resend negative cases: must have digit AND mixed letters
        for safe_re in (
            "re_alllowercasecharactersthatarelong",
            "re_MixedCaseLettersWithoutAnyDigits",
            "re_1234567890123456789012345",
            "re_alllower123456789012345",
        ):
            with self.subTest(safe_re=safe_re):
                self.assertEqual(redact.redact_text(safe_re), safe_re)

        # Calls
        call_cases = [
            ('cfg.setPassword("CallPass99")', 'cfg.setPassword("[removed: SECRET]")'),
            ('req.password("CallPass88")', 'req.password("[removed: SECRET]")'),
            ("set_password('CallPass77')", "set_password('[removed: SECRET]')"),
            (
                'Client().setPassword("ChainPass66").build()',
                'Client().setPassword("[removed: SECRET]").build()',
            ),
        ]
        for sample, expected in call_cases:
            with self.subTest(call=sample):
                self.assertEqual(redact.redact_text(sample), expected)

        for safe_call in (
            'getpass.getpass("Password: ")',
            'get_password("prod", "admin")',
            'vault.read_secret("db_prod")',
        ):
            self.assertEqual(redact.redact_text(safe_call), safe_call)

        # Sentences
        self.assertEqual(
            redact.redact_text("the password was WasSecret99"),
            "the password was [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text("changed the password to ToSecret99"),
            "changed the password to [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text("we updated the password for db to ToSecret88"),
            "we updated the password for db to [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text("The password was changed."),
            "The password was changed.",
        )
        self.assertEqual(
            redact.redact_text("Enter the password to MyApp."),
            "Enter the password to MyApp.",
        )

        # Commands
        self.assertEqual(
            redact.redact_text("curl -uuser:GluedCurl99 https://h"),
            "curl -uuser:[removed: SECRET] https://h",
        )
        self.assertEqual(
            redact.redact_text('curl -sS -u"user:GluedQ99" https://h'),
            'curl -sS -u"user:[removed: SECRET]" https://h',
        )
        self.assertEqual(
            redact.redact_text("az login -p AzSecret99"),
            "az login -p [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text("az login -u alice@example.test -p AzSecret88"),
            "az login -u alice@example.test -p [removed: SECRET]",
        )
        self.assertEqual(
            redact.redact_text("az account show -p something"),
            "az account show -p something",
        )

    def test_trailing_period_and_bare_self_name_stay_intact(self) -> None:
        keep = [
            "pageToken: Optional. The page token",
            "api_key: Required. Must be provided.",
            "token: Optional[str].",
            "api_key: YOUR_KEY.",
            "get_credentials=get_credentials",
            "_id_token = id_token",
            "id_token = _id_token",
            "self._id_token = id_token",
            "connect(db_password=db_password)",
        ]
        for sample in keep:
            with self.subTest(keep=sample):
                self.assertEqual(redact.redact_text(sample), sample)


if __name__ == "__main__":
    unittest.main()

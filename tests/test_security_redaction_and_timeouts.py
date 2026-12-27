"""Security tests for linear redaction/extraction fuzzing, per-file timeouts,
secret classes, BOM/NUL shared decoder, NAME= commands, and 100 documentation sentences."""

from __future__ import annotations

import base64
import json
import random
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import config, extract, guards, redact, search, writer


class SecurityRedactionAndTimeoutsTest(unittest.TestCase):
    def test_known_slow_inputs_and_400_seeded_200kb_fragments_are_linear(self):
        # 1. Known pathological patterns from review
        known = {
            "setx": "setx" + " /a" * 60 + ' "token x',
            "brackets": "password=" + ")" * 300_000,
            "token_x": "token x " * 5_000,
            "dash_u": " -u a" * 20_000,
            "curl_dash_u": "curl" + " -u a" * 20_000,
            "json_desc": '{"description":"the token field"},' * 3_500,
            "open_untrusted": "<untrusted-content>" * 20_000,
            "open_sysrem": "<system-reminder>" * 20_000,
            "open_agymeta": "<ADDITIONAL_METADATA>" * 10_000,
            "open_userreq": "<USER_REQUEST>" * 15_000,
            "open_input": "<input>" * 25_000,
            "open_message": "[Message] foo " * 15_000,
            "unclosed_quotes": 'password=" ' * 20_000,
            "unclosed_xml": "<password " * 20_000,
            "many_urls": "http://a:b@ " * 15_000,
            "many_pems": "-----BEGIN PRIVATE KEY-----\\n" * 5_000,
            "many_auths": '{"auths":{"a":{"auth":"x"}}},' * 6_000,
            "many_pipes": "| password | x " * 12_000,
            "many_colons": "a:1:b:c:" * 25_000,
            "token_eq_removed": "token=" * 13_000 + "[removed:",
        }
        for label, payload in known.items():
            t0 = time.process_time()
            _, work = redact.redact_with_work(payload)
            extract._strip_untrusted(payload)
            extract._strip_agy_noise(payload)
            extract._extract_agy_user_request(payload)
            extract._extract_agy_sysmsg_content(payload)
            extract._claude_clean_title_candidate([payload])
            elapsed = time.process_time() - t0
            self.assertLess(elapsed, 1.0, f"{label} took {elapsed:.2f}s (>= 1.0s)")
            self.assertLessEqual(
                work,
                max(4096, len(payload) * redact.WORK_LIMIT_FACTOR),
                f"{label} touched {work} chars for len {len(payload)}",
            )

        # 2. Seeded 400 random fragments from trigger characters and words, repeated to 200 KB on one line
        #    and to 200 KB on many lines, each run strictly under 1 second with linear character work.
        rng = random.Random(20261227)
        atoms = [
            "password", "passwd", "pwd", "passphrase", "secret", "token", "api_key",
            "seed phrase", "recovery phrase", "mnemonic", "client-key-data", "_authToken", "_auth",
            "auths", "auth", "Bearer", "Basic", "Cookie:", "Set-Cookie:", "AccountKey=",
            "SharedAccessKey=", "curl", "-u", "--user", "setx", "setenv", "set", "/a", "-gx",
            "ENV", "ARG", "machine", "login", "default", "is", "for",
            "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "\\n",
            "://", "@", ":", "=", "=>", ":=", "|", ">", "|-", ">-", "#", "/", "\\",
            '"', "'", "`", "**", "__", "*", "_", "(", ")", "[", "]", "{", "}", "<", ">", "</",
            ";", ",", ".", "$", "${", "}", " ", "\t",
            "sk-ant-", "ghp_", "eyJ", "xapp-1-", "AKIA", "hooks.slack.com/services/",
            "discord.com/api/webhooks/", "api.telegram.org/bot",
            "<untrusted-content>", "</untrusted-content>", "<system-reminder>",
            "<ADDITIONAL_METADATA>", "<USER_REQUEST>", "<input>", "[Message]", "content=",
            "a", "x", "1", "hunter2", "Ym9iOnBhc3M=",
        ]
        target_size = 200 * 1024
        small_size = 50 * 1024
        for idx in range(400):
            k = rng.randint(2, 6)
            frag = "".join(rng.choice(atoms) for _ in range(k))
            if not frag:
                frag = "x"
            reps_one = max(1, (target_size // len(frag)) + 1)
            one_line = (frag * reps_one)[:target_size]

            line_unit = frag + "\n"
            reps_many = max(1, (target_size // len(line_unit)) + 1)
            many_lines = (line_unit * reps_many)[:target_size]

            for mode, sample in (("one_line", one_line), ("many_lines", many_lines)):
                t0 = time.process_time()
                out_r, work_big = redact.redact_with_work(sample)
                extract._strip_untrusted(sample)
                elapsed = time.process_time() - t0
                self.assertLess(
                    elapsed,
                    1.0,
                    f"fragment #{idx} ({mode}, frag={frag!r}) took {elapsed:.3f}s (>= 1.0s)",
                )
                self.assertEqual(out_r.count("\n"), sample.count("\n"))
                self.assertLessEqual(
                    work_big,
                    target_size * redact.WORK_LIMIT_FACTOR,
                    f"fragment #{idx} ({mode}) exceeded work budget: {work_big}",
                )
                if idx < 40:
                    _, work_small = redact.redact_with_work(sample[:small_size])
                    self.assertLessEqual(
                        work_big,
                        max(4096, work_small * 5),
                        f"fragment #{idx} ({mode}) work grew superlinearly: 50K={work_small}, 200K={work_big}",
                    )

    def test_per_file_timeouts_stop_regex_work_in_refresh_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"
            slow_doc = docs / "aaa_slow.md"
            good_doc = docs / "zzz_good.md"
            slow_doc.write_text("TRIGGER_SLOW_REGEX slow_marker\n", encoding="utf-8")
            good_doc.write_text("good_after_timeout_marker\n", encoding="utf-8")
            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])

            real_redact = redact.redact_text

            def slow_regex_redact(text: str) -> str:
                if "TRIGGER_SLOW_REGEX" in text:
                    # Catastrophic regex that would take minutes if not interrupted by SIGALRM
                    re.search(r"(a+)+$", "a" * 45 + "!")
                return real_redact(text)

            # 1. Refresh time limit skips the slow file, counts it in status, and indexes the other file
            t0 = time.monotonic()
            with mock.patch.object(writer, "redact_text", side_effect=slow_regex_redact):
                summary = writer.reindex(db_dir, reg, file_timeout_seconds=0.25)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0, f"refresh did not interrupt slow regex promptly ({elapsed:.2f}s)")
            self.assertEqual(summary["indexed"], 1)
            self.assertGreaterEqual(summary["skipped"], 1)
            st = search.internal_status(db_dir / "index.db", reg)
            self.assertEqual(st["files"], 1)
            self.assertGreaterEqual(st["skipped_files"], 1)
            hits = search.internal_search(db_dir / "index.db", {"query": "good_after_timeout_marker"}, reg)
            self.assertEqual(hits["count"], 1)

            # 2. Index slow_doc normally first, then trigger slow regex inside `read` -> clear READ_TIMEOUT error
            writer.reindex(db_dir, reg)
            t1 = time.monotonic()
            with mock.patch.object(guards, "redact_text", side_effect=slow_regex_redact):
                with self.assertRaises(guards.GuardError) as ctx:
                    guards.read_guarded(
                        str(slow_doc),
                        session=None,
                        registry=reg,
                        db_dir=db_dir,
                        require_session=False,
                        read_timeout_seconds=0.25,
                    )
            elapsed_read = time.monotonic() - t1
            self.assertLess(elapsed_read, 2.0, f"read did not interrupt slow regex promptly ({elapsed_read:.2f}s)")
            self.assertEqual(ctx.exception.code, "READ_TIMEOUT")

            # Verify defaults match size-scaled timeout policy (5s base + 1s/MB, same in refresh and read)
            self.assertEqual(writer.REFRESH_FILE_TIMEOUT_SECONDS, 5.0)
            self.assertEqual(guards.READ_FILE_TIMEOUT_SECONDS, 5.0)
            self.assertAlmostEqual(extract.file_timeout_for_size(30 * 1024 * 1024), 35.0)

    def test_all_secret_classes_and_variants(self):
        pem_a = "-----BEGIN PRIVATE KEY-----\\n" + ("AAAA1111" * 6) + "\\n-----END PRIVATE KEY-----"
        pem_b = "-----BEGIN RSA PRIVATE KEY-----\\n" + ("BBBB2222" * 6) + "\\n-----END RSA PRIVATE KEY-----"
        pem_trunc = "-----BEGIN EC PRIVATE KEY-----\\n" + ("CCCC3333" * 6)
        cases = [
            # 1. Several key blocks on one line, in any mix
            ("two_keys_one_line", f'{{"a":"{pem_a}","b":"{pem_b}"}}', ["AAAA1111", "BBBB2222"]),
            ("three_keys_mixed", f'{{"a":"{pem_a}","b":"{pem_trunc}","c":"{pem_b}"}}', ["AAAA1111", "BBBB2222", "CCCC3333"]),
            # 2. URL credentials: empty user, @, /, :, # in password (last @ before host counts)
            ("url_empty_user", "redis://:Sup3rS3cretPw99@localhost:6379/0", ["Sup3rS3cret"]),
            ("url_at_in_pw", "postgres://bob:Pa55@w0rdTail77@db.internal:5432/app", ["Pa55", "w0rdTail77"]),
            ("url_slash_in_pw", "postgres://bob:Pa55/w0rdTail77@db/mydb", ["Pa55", "w0rdTail77"]),
            ("url_colon_in_pw", "postgres://bob:Pa55:w0rdTail77@db", ["Pa55", "w0rdTail77"]),
            ("url_hash_in_pw", "postgres://bob:Pa55#w0rdTail77@db", ["Pa55", "w0rdTail77"]),
            ("url_all_specials", "amqp://:p@s/s:w#rd99@broker.local/vhost?heartbeat=30", ["w#rd99", "p@s"]),
            # 3. 4+ char values after password-like names
            ("short_pw_7", "password: hunter2", ["hunter2"]),
            ("short_pw_4", "password=ab12", ["ab12"]),
            ("short_passwd_4", "passwd: x9k2", ["x9k2"]),
            ("short_pwd_4", "db_pwd = f00b", ["f00b"]),
            ("short_passphrase_5", "passphrase: z9y8x", ["z9y8x"]),
            ("short_secret_4", "secret = q7w8", ["q7w8"]),
            # 4. $NAME mixed-case secret vs all-upper/all-lower variable
            ("dollar_mixed_quoted", 'password: "$ecretPassw0rd"', ["ecretPassw0rd"]),
            ("dollar_mixed_unquoted", "password = $SuperSecret1", ["SuperSecret1"]),
            # 5. Quoted words after passphrase, seed phrase, recovery phrase, mnemonic
            ("passphrase_words", 'passphrase = "correct horse battery staple"', ["battery", "staple"]),
            ("seed_phrase_words", 'seed phrase: "abandon ability able about above absent"', ["abandon", "absent"]),
            ("seed_phrase_snake", 'seed_phrase = "alpha bravo charlie delta echo"', ["charlie"]),
            ("recovery_phrase_words", 'recovery phrase = "winter summer autumn spring river"', ["autumn"]),
            ("recovery_phrase_camel", 'recoveryPhrase: "north south east west center"', ["south"]),
            ("mnemonic_words", 'mnemonic = "apple banana cherry date elderberry"', ["cherry"]),
            ("mnemonic_phrase_words", 'mnemonic phrase: "one two three four five six"', ["three"]),
            # 6. Value on next deeper line and YAML blocks (|, >)
            ("yaml_next_line", "password:\n  hunter2hunter2\n", ["hunter2hunter2"]),
            ("yaml_block_pipe", "password: |\n  hunter2hunter2\n", ["hunter2hunter2"]),
            ("yaml_block_fold", "secret: >-\n  mySecretBlockLine1\n  mySecretBlockLine2\n", ["mySecretBlockLine1", "mySecretBlockLine2"]),
            ("yaml_nested_block", "db:\n  passphrase: |\n    correct horse battery\n  host: db.local\n", ["battery"]),
            # 7. Markdown bold, backticks, table cells
            ("md_bold_inside", "**Password:** hunter2hunter2", ["hunter2hunter2"]),
            ("md_bold_outside", "**Password**: hunter2hunter2", ["hunter2hunter2"]),
            ("md_italic", "*Secret:* myVal99", ["myVal99"]),
            ("md_backticks", "password: `hunter2hunter2`", ["hunter2hunter2"]),
            ("md_bold_backticks", "**API Key:** `Sup3rApiKey123456`", ["Sup3rApiKey123456"]),
            ("md_table_kv", "| password | hunter2 |", ["hunter2"]),
            ("md_table_kv_bold_bt", "| **Password** | `hunter2hunter2` |", ["hunter2hunter2"]),
            ("md_table_col_header", "| Service | Password | Host |\n| --- | --- | --- |\n| db | hunter2 | db.local |\n", ["hunter2"]),
            # 8. Docker auths, kubeconfig, .npmrc, .netrc, .pgpass
            ("docker_auth_json", '{"auths":{"x.io":{"auth":"Ym9iOmh1bnRlcjJodW50ZXIy"}}}', ["Ym9iOmh1bnRl"]),
            ("docker_auth_yaml", "auths:\n  ghcr.io:\n    auth: dXNlcjpwYXNzMTIzNA==\n", ["dXNlcjpwYXNz"]),
            ("kube_client_key_data", "client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk", ["LS0tLS1CRUdJ"]),
            ("kube_token", "users:\n- name: admin\n  user:\n    token: kubeSecretToken99887766\n", ["kubeSecretToken99887766"]),
            ("npmrc_auth_token", "//registry.npmjs.org/:_authToken=npmSecretValue123456", ["npmSecretValue123456"]),
            ("npmrc_auth", "//registry.example.test/:_auth=dXNlcjpwYXNzMTIzNDU2", ["dXNlcjpwYXNzMTIzNDU2"]),
            ("netrc_single", "machine api.example.test login bob password hunter2", ["hunter2"]),
            ("netrc_multi", "machine api.example.test\n  login bob\n  password hunter2\n", ["hunter2"]),
            ("pgpass_host", "localhost:5432:appdb:postgres:hunter2", ["hunter2"]),
            ("pgpass_wild", "*:5432:*:admin:Sup3rPgPass99", ["Sup3rPgPass99"]),
            ("pgpass_all_wild", "*:*:*:ops:p@ssword123", ["p@ssword123"]),
            ("pgpass_ipv4", "10.0.0.5:5432:prod:etl:Secr3tVal", ["Secr3tVal"]),
        ]
        for name, sample, forbiddens in cases:
            with self.subTest(case=name):
                cleaned = redact.redact_text(sample)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"), f"line count changed for {name}")
                for bad in forbiddens:
                    self.assertNotIn(bad, cleaned, f"{name} leaked {bad!r}: {cleaned!r}")

        # Verify surrounding non-secret fields survive in structured formats
        self.assertIn("host: db.local", redact.redact_text("db:\n  passphrase: |\n    correct horse battery\n  host: db.local\n"))
        self.assertIn("db.local", redact.redact_text("| Service | Password | Host |\n| --- | --- | --- |\n| db | hunter2 | db.local |\n"))
        self.assertIn("localhost:5432:appdb:postgres:[removed: PGPASS]", redact.redact_text("localhost:5432:appdb:postgres:hunter2"))

        # Keep NAME= path-command as it is, while redacting NAME= VALUE and secrets in args
        for keep_cmd in (
            "API_TOKEN= ./run.sh",
            "API_TOKEN= /usr/bin/python3 script.py",
            "PASSWORD= env",
            "DB_SECRET= ../scripts/test.sh",
            "AWS_SECRET_ACCESS_KEY= ~/bin/check.sh",
        ):
            self.assertEqual(redact.redact_text(keep_cmd), keep_cmd)
        self.assertEqual(redact.redact_text("DB_PASSWORD= MyRealValue99"), "DB_PASSWORD= [removed: SECRET]")
        self.assertEqual(
            redact.redact_text("AWS_SECRET_ACCESS_KEY= wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            "AWS_SECRET_ACCESS_KEY= [removed: AWS]",
        )
        mixed_cmd = "API_TOKEN= ./run.sh --password RealPass99"
        self.assertEqual(redact.redact_text(mixed_cmd), "API_TOKEN= ./run.sh --password [removed: SECRET]")

        # Keep all-uppercase and all-lowercase $VAR variables intact
        for var_line in (
            "password: $DB_PASSWORD",
            "password: $db_password_1",
            "secret: $_secret_val",
            "api_key: $OPENAI_API_KEY",
        ):
            self.assertEqual(redact.redact_text(var_line), var_line)

    def test_utf16_utf32_bom_and_nul_rejection_shared_between_index_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / "docs"
            docs.mkdir()
            db_dir = base / "db"

            # UTF-16 LE/BE and UTF-32 LE/BE with BOM
            (docs / "u16.txt").write_bytes("kestrel16 password=Hunter2Hunter2\n".encode("utf-16"))
            (docs / "u16be.txt").write_bytes(b"\xfe\xff" + "kestrel16be password=SecretBe99\n".encode("utf-16-be"))
            (docs / "u32.txt").write_bytes("kestrel32 password=Hunter32Secret\n".encode("utf-32"))
            # Text file with raw NUL byte (no BOM) -> skipped on index, refused on read
            (docs / "nul.txt").write_bytes(b"kestrelnul\x00password=RawNulSecret99\n")
            # UTF-16 with BOM that still contains an embedded NUL character -> skipped
            (docs / "u16nul.txt").write_bytes("kestrel16nul\x00secret".encode("utf-16"))

            reg = config.default_config([{"id": "docs", "root": str(docs), "kind": "doc", "visibility": "local"}])
            summary = writer.reindex(db_dir, reg)
            self.assertEqual(summary["indexed"], 3)
            self.assertGreaterEqual(summary["skipped"], 2)

            conn = sqlite3.connect(db_dir / "index.db")
            try:
                all_bodies = "".join(row[0] for row in conn.execute("SELECT body FROM chunks"))
            finally:
                conn.close()
            self.assertNotIn("Hunter2Hunter2", all_bodies.replace("\0", ""))
            self.assertNotIn("SecretBe99", all_bodies.replace("\0", ""))
            self.assertNotIn("Hunter32Secret", all_bodies.replace("\0", ""))
            self.assertNotIn("RawNulSecret99", all_bodies.replace("\0", ""))
            self.assertIn("kestrel16", all_bodies)
            self.assertIn("kestrel16be", all_bodies)
            self.assertIn("kestrel32", all_bodies)

            # Read uses the exact same decoder -> decodes UTF-16/UTF-32 and redacts secrets identically
            for fname, marker, secret in (
                ("u16.txt", "kestrel16", "Hunter2Hunter2"),
                ("u16be.txt", "kestrel16be", "SecretBe99"),
                ("u32.txt", "kestrel32", "Hunter32Secret"),
            ):
                rd = guards.read_guarded(str(docs / fname), session=None, registry=reg, db_dir=db_dir, require_session=False)
                self.assertIn(marker, rd["content"])
                self.assertNotIn(secret, rd["content"])
                self.assertIn("[removed: SECRET]", rd["content"])

    def test_100_additional_real_documentation_sentences_stay_unchanged(self):
        doc_lines = [
            "Run `API_TOKEN= ./run.sh` to start the worker without an inherited token.",
            "Set `PASSWORD= env` to verify empty credentials trigger fallback mode.",
            "Use `DB_PASSWORD= /usr/bin/python3 scripts/check.py` during local dry runs.",
            "Invoke `SECRET_KEY= ../scripts/run-tests.sh` in CI so no production secret is inherited.",
            "Export `export TOKEN=$AUTH_TOKEN` before calling the CLI.",
            "In shell scripts write `password=$db_password` or `password=${DB_PASSWORD}`.",
            "Default configuration uses `password: required` for admin accounts.",
            "Schema entry `secret: optional` allows anonymous read access.",
            "Documentation specifies `password: hidden` in audit logs.",
            "Set `password: masked` when printing diagnostic summaries.",
            "The column `password: hashed` stores only Argon2id digests.",
            "The field `password: encrypted` indicates KMS envelope encryption.",
            "Pass `password: prompt` to ask interactively on the terminal.",
            "Configure `auth: oauth2` for single sign-on gateways.",
            "Configure `auth: oidc` with PKCE enabled on mobile clients.",
            "Configure `auth: basic` only on loopback health endpoints.",
            "Configure `auth: bearer` for service-to-service JWT calls.",
            "Use `token: jwt` when validating stateless session assertions.",
            "The example table row `| password | required |` documents mandatory fields.",
            "The schema table `| Field | Type |\n| --- | --- |\n| password | string |\n| token | Optional[str] |` stays intact.",
            "The docs table `| Setting | Default |\n| --- | --- |\n| passphrase | optional |\n| secret | none |` stays intact.",
            "The config map `password:\n  min_length: 12\n  require_digits: true` defines policy rules.",
            "The nested YAML `secrets:\n  provider: vault\n  mount: kv` points to Vault.",
            "The nested YAML `auth:\n  type: oauth2\n  enabled: true` configures auth mode.",
            "PostgreSQL .pgpass format is `hostname:port:database:username:password`.",
            "Example .pgpass placeholder: `localhost:5432:mydb:postgres:YOUR_PASSWORD`.",
            "Example .pgpass template: `db.internal:5432:app:svc:<password>`.",
            "Example .npmrc placeholder: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`.",
            "Example .npmrc variable: `//registry.npmjs.org/:_authToken=$NPM_TOKEN`.",
            "Example kubeconfig key file path: `client-key: /etc/kubernetes/pki/client.key`.",
            "Example TLS private key path: `tls_key_path: /etc/ssl/private/server.key`.",
            "Example Docker config placeholder: `{\"auths\":{\"x.io\":{\"auth\":\"YOUR_TOKEN\"}}}`.",
            "Set `token: `get_token(session)`` in the Markdown API reference.",
            "In docs write ``api_key: `os.environ[\"API_KEY\"]` `` for Python examples.",
            "In docs write ``token: `process.env.API_TOKEN` `` for Node examples.",
            "In docs write ``password: `YOUR_PASSWORD` `` for onboarding steps.",
            "In docs write **Password:** `YOUR_PASSWORD` as a bold placeholder.",
            "In docs write **Password:** required in the field checklist.",
            "In docs write **Passphrase:** optional when key encryption is off.",
            "In docs write **API Key:** `<insert-api-key>` in quickstart guides.",
            "In docs write **Secret:** `${APP_SECRET}` for Docker Compose.",
            "Use `password = \"must contain letters and digits\"` for validation hints.",
            "Use `aws secretsmanager get-secret-value --secret-id prod` in runbooks.",
            "Pass `--secret-id staging-db` to fetch the secret metadata.",
            "Configure `secret_name = db-credentials` in Terraform modules.",
            "Configure `secret_arn = arn:aws:secretsmanager:us-east-1:123456789012:secret:app` in IAM.",
            "Set `token_ttl = 3600` seconds for short-lived access tokens.",
            "Set `token_expiry = 86400` seconds for refresh sessions.",
            "Set `password_length = 24` when generating random credentials.",
            "Set `password_policy = strict` for privileged roles.",
            "Set `max_tokens = 128000` in the model request payload.",
            "Set `prompt_tokens = 4096` and `completion_tokens = 1024` in benchmarks.",
            "Set `token_budget = 32000` for context window compaction.",
            "Set `token_limit = 64000` for batch embedding jobs.",
            "Set `token_rate = 100` requests per minute on the gateway.",
            "The tokenizer uses `tokenizer = o200k_base` for chunk sizing.",
            "Store the signing algorithm as `signing_algorithm = ed25519`.",
            "Store the encryption algorithm as `encryption_alg = aes256gcm`.",
            "Store the key format as `private_key_format = pkcs8`.",
            "Reference the credential file via `credential_file = /etc/app/creds.json`.",
            "Reference the password path via `password_path = /run/secrets/db_pass`.",
            "Reference the token endpoint via `token_url = https://auth.example.test/oauth/token`.",
            "Reference the auth endpoint via `auth_uri = https://auth.example.test/authorize`.",
            "Contact support at `https://docs.example.test:8443/help?email=ops@example.test`.",
            "Check release `https://releases.example.test/v2?notify=team@example.test`.",
            "IPv6 address `2001:0db8:85a3:0000:0000:8a2e:0370:7334` is reserved for docs.",
            "MAC address `00:11:22:33:44:55` identifies the loopback interface in tests.",
            "Timestamp `2026-12-01T10:20:30Z` marks the deployment window.",
            "Unix passwd format `root:x:0:0:root:/root:/bin/bash` has no secret.",
            "Maven artifact `org.example:service-core:2.1.0:jar:sources` builds offline.",
            "AWS ARN `arn:aws:s3:us-east-1:123456789012:bucket/logs` is public metadata.",
            "Git commit `0123456789abcdef0123456789abcdef01234567` updated the schema.",
            "Correlation UUID `550e8400-e29b-41d4-a716-446655440000` links trace spans.",
            "Integrity hash `sha256-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdef=` verifies wheels.",
            "Random `seed = 42` ensures deterministic unit test fixtures.",
            "Set `random_seed = 20260501` in simulation benchmarks.",
            "Set `recovery_mode = automatic` on standby replicas.",
            "Set `recovery_window = 7d` for point-in-time snapshots.",
            "Use `bypass = fast_path_enabled` for health probes.",
            "Use `multipass = true` during two-stage optimization.",
            "Use `lowpass = 4000` Hz for audio preprocessing.",
            "Check `if password == expected:` before granting access.",
            "Check `if token == None:` to detect missing headers.",
            "Function `def verify(password: str, token: Optional[str] = None) -> bool:` validates input.",
            "Type hint `api_key: SecretStr = Field(...)` hides values in repr.",
            "Type hint `secret: Optional[bytes] = None` allows unset keys.",
            "Call `secret = vault.read_secret(path)` inside startup hooks.",
            "Call `password = keyring.get_password(service, user)` on macOS.",
            "Call `token = config.auth.token` from settings objects.",
            "Call `api_key = os.getenv('API_KEY')` with safe fallback.",
            "Call `passphrase = getpass.getpass()` in interactive prompts.",
            "Note that the password is validated before creating a session.",
            "Note that the password is encrypted with Argon2id at rest.",
            "Note that the passphrase is required when unlocking backups.",
            "Note that the token is expired after fifteen minutes.",
            "Note that the secret is rotated automatically every thirty days.",
            "Basic knowledge of HTTP headers helps debug proxy rules.",
            "Enable basic authentication only over mutually authenticated TLS.",
            "Use Bearer authentication with short-lived OIDC access tokens.",
            "Run `git diff -u main:src/app.py` to inspect unified patches.",
        ]
        self.assertEqual(len(doc_lines), 100)
        for idx, line in enumerate(doc_lines):
            with self.subTest(idx=idx, line=line):
                self.assertEqual(redact.redact_text(line), line)


if __name__ == "__main__":
    unittest.main()

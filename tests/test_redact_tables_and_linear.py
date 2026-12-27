"""Tests for table-driven forward-only redaction: key formats, package layout, command flags, and linear work."""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from beehaus import redact


class RedactTablesAndLinearTest(unittest.TestCase):
    def test_key_formats_table_examples_and_bounded_patterns(self):
        self.assertGreaterEqual(len(redact.KEY_FORMATS), 35)
        seen_examples: set[str] = set()
        for kind, pattern, example in redact.KEY_FORMATS:
            with self.subTest(kind=kind):
                self.assertTrue(kind and kind == kind.upper())
                self.assertNotIn(example, seen_examples)
                seen_examples.add(example)
                # Verify repeats are bounded (no unescaped * or + outside character classes)
                no_esc = re.sub(r"\\.", "", pattern)
                no_cls = re.sub(r"\[[^\]]*\]", "", no_esc)
                self.assertNotIn("*", no_cls, f"unbounded '*' in {kind}: {pattern}")
                self.assertNotIn("+", no_cls, f"unbounded '+' in {kind}: {pattern}")
                self.assertIsNotNone(re.fullmatch(pattern, example), f"{kind} pattern did not match its example")
                out = redact.redact_text(f"token={example} done")
                self.assertEqual(out, f"token=[removed: {kind}] done")

    def test_tables_package_layout_and_style(self):
        self.assertIsInstance(redact.SECRET_NAMES, dict)
        self.assertIsInstance(redact.NON_SECRET_WORDS, frozenset)
        self.assertIsInstance(redact.COMMAND_FLAGS, tuple)
        self.assertGreaterEqual(len(redact.COMMAND_FLAGS), 5)

        pkg_dir = REPO_ROOT / "src" / "beehaus" / "redact"
        self.assertTrue(pkg_dir.is_dir(), "src/beehaus/redact/ package directory missing")
        expected_mods = {
            "__init__.py",
            "formats.py",
            "words.py",
            "judge.py",
            "readers.py",
            "passes.py",
            "names.py",
        }
        actual_mods = {p.name for p in pkg_dir.glob("*.py")}
        self.assertEqual(actual_mods, expected_mods)

        for py_file in sorted(pkg_dir.glob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            for lineno, line in enumerate(src.splitlines(), 1):
                self.assertLessEqual(
                    len(line), 100, f"{py_file.name}:{lineno} exceeds 100 columns ({len(line)})"
                )
            tree = ast.parse(src, filename=str(py_file))
            stmt_lines: dict[int, list[str]] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.stmt):
                    stmt_lines.setdefault(node.lineno, []).append(type(node).__name__)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assert node.end_lineno is not None
                    fn_len = node.end_lineno - node.lineno + 1
                    self.assertLessEqual(
                        fn_len, 60, f"{py_file.name}:{node.name} is {fn_len} lines (> 60)"
                    )
                    doc = ast.get_docstring(node)
                    self.assertTrue(
                        bool(doc and doc.splitlines()[0].strip()),
                        f"{py_file.name}:{node.name} missing one-line docstring",
                    )
                    if py_file.name == "readers.py":
                        assert doc is not None
                        self.assertIn(
                            "Example:", doc, f"readers.py:{node.name} missing Example in docstring"
                        )
                if isinstance(node, ast.IfExp):
                    for child in ast.walk(node):
                        if child is not node:
                            self.assertNotIsInstance(
                                child, ast.IfExp, f"{py_file.name}:{node.lineno} nested IfExp"
                            )
                        self.assertNotIsInstance(
                            child, ast.NamedExpr, f"{py_file.name}:{node.lineno} := in IfExp"
                        )
                if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                    for child in ast.walk(node):
                        self.assertNotIsInstance(
                            child, ast.NamedExpr, f"{py_file.name}:{node.lineno} := in comprehension"
                        )
            for lineno, names in stmt_lines.items():
                self.assertEqual(
                    len(names), 1, f"{py_file.name}:{lineno} has multiple statements: {names}"
                )

    def test_command_flags_table(self):
        for rule in redact.COMMAND_FLAGS:
            with self.subTest(command=rule.command, flag=rule.flag):
                secret = "CmdTablePass99"
                if rule.user_colon_pass:
                    sample = f"{rule.command} {rule.flag} alice:{secret} https://api.example.test"
                    cleaned = redact.redact_text(sample)
                    self.assertNotIn(secret, cleaned)
                    self.assertIn("alice:[removed: SECRET]", cleaned)
                elif rule.glued:
                    sample_glued = f"{rule.command} {rule.flag}{secret} appdb"
                    cleaned_glued = redact.redact_text(sample_glued)
                    self.assertNotIn(secret, cleaned_glued)
                    self.assertIn(f"{rule.flag}[removed: SECRET]", cleaned_glued)
                    sample_spaced = f"{rule.command} {rule.flag} appdb"
                    self.assertEqual(redact.redact_text(sample_spaced), sample_spaced)
                else:
                    sample_spaced = f"{rule.command} {rule.flag} {secret} target"
                    cleaned_spaced = redact.redact_text(sample_spaced)
                    self.assertNotIn(secret, cleaned_spaced)
                    self.assertIn(f"{rule.flag} [removed: SECRET]", cleaned_spaced)

    def test_work_count_grows_linearly_with_length(self):
        generators = {
            "token_eq_removed": lambda n: ("token=" * (n // 6 + 1))[: n - 9] + "[removed:",
            "token_eq_space": lambda n: ("token= " * (n // 7 + 1))[: n - 9] + "[removed:",
            "unclosed_quote": lambda n: 'password = "' + ("secret=abc " * (n // 11 + 1))[: n - 12],
            "repeated_urls": lambda n: ("postgres://a:b@" * (n // 15 + 1))[:n],
            "repeated_pems": lambda n: ("-----BEGIN PRIVATE KEY----- " * (n // 28 + 1))[:n],
            "repeated_cookies": lambda n: ("Cookie: a=1; b=2; " * (n // 18 + 1))[:n],
            "k8s_yaml": lambda n: ("- name: DB_PASSWORD\n  value: SecretVal99\n" * (n // 41 + 1))[:n],
            "csv_table": lambda n: "service,password,host\n" + ("db,SecretVal99,db.local\n" * (n // 24 + 1))[: n - 22],
        }
        for name, make_input in generators.items():
            with self.subTest(case=name):
                s_small = make_input(20_000)
                s_big = make_input(80_000)
                _, w_small = redact.redact_with_work(s_small)
                _, w_big = redact.redact_with_work(s_big)
                self.assertLessEqual(w_big, len(s_big) * redact.WORK_LIMIT_FACTOR)
                self.assertLessEqual(
                    w_big,
                    max(4096, w_small * 5),
                    f"{name}: work grew superlinearly (20K={w_small}, 80K={w_big})",
                )

    def test_table_driven_secret_shapes_are_removed(self):
        cases = [
            ("mongo_multi_host", "mongodb://bob:MongoPass99@h1:27017,h2:27017/db", ["MongoPass99"]),
            ("pg_env_host", "postgres://bob:PgEnvPass99@${DB_HOST}:5432/x", ["PgEnvPass99"]),
            ("url_qmark_pw", "postgres://bob:Pa55?Word99@db.local:5432/app", ["Pa55?Word99"]),
            ("url_qmark_and_query", "postgres://bob:Pa55?Word99@db.local:5432/app?ssl=1&u=a@b", ["Pa55?Word99"]),
            ("db_password_space", "DB_PASSWORD= MyRealSecret99", ["MyRealSecret99"]),
            ("aws_secret_space", "AWS_SECRET_ACCESS_KEY= wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", ["wJalrXUtnFEMI"]),
            ("k8s_yaml", "- name: DB_PASSWORD\n  value: K8sYamlPass99\n", ["K8sYamlPass99"]),
            ("k8s_yaml_comment", "- name: DB_PASSWORD\n  # prod secret\n  value: K8sCommentPass99\n", ["K8sCommentPass99"]),
            ("k8s_json_inline", '{"name": "DB_PASSWORD", "value": "K8sJsonPass99"}', ["K8sJsonPass99"]),
            ("k8s_json_pretty", '{\n  "name": "DB_PASSWORD",\n  "value": "K8sPrettyPass99"\n}', ["K8sPrettyPass99"]),
            ("k8s_json_escaped", '{\\"name\\": \\"DB_PASSWORD\\", \\"value\\": \\"K8sEscPass99\\"}', ["K8sEscPass99"]),
            ("yaml_list_same_depth", "password:\n- SameDepthPass99\n- SecondPass88\nhost: db.local\n", ["SameDepthPass99", "SecondPass88"]),
            ("yaml_list_indented", "  password:\n  - IndentedPass99\n  host: db.local\n", ["IndentedPass99"]),
            ("password_passphrase_words", 'password = "correct horse battery staple"', ["battery", "staple"]),
            ("mysql_p_attached", "mysql -u root -pMySqlSecret99 appdb", ["MySqlSecret99"]),
            ("sshpass_p_spaced", "sshpass -p SshSecret99 ssh ops@db.local", ["SshSecret99"]),
            ("auth_tuple_single", "requests.get(url, auth=('bob', 'TuplePass99'))", ["TuplePass99"]),
            ("auth_tuple_double", 'requests.get(url, auth=("bob", "TuplePass88"))', ["TuplePass88"]),
            ("auth_tuple_var_user", "requests.get(url, auth=(username, 'TuplePass77'))", ["TuplePass77"]),
            ("pipe_table_no_outer", "Service | Password | Host\n--- | --- | ---\ndb | PipePass99 | db.local\n", ["PipePass99"]),
            ("csv_secret_header", "service,password,host\ndb,CsvPass99,db.local\n", ["CsvPass99"]),
            ("csv_quoted_comma", 'service,password,host\ndb,"Csv,Pass88",db.local\n', ["Csv,Pass88"]),
            ("pw_short_key", "pw: ShortPw99", ["ShortPw99"]),
            ("pt_senha", "senha: MinhaSenha99", ["MinhaSenha99"]),
            ("pt_palavra_passe", "palavra-passe: MinhaPasse99", ["MinhaPasse99"]),
            ("es_contrasena_tilde", "contraseña: MiClaveSecreta99", ["MiClaveSecreta99"]),
            ("es_contrasena_ascii", "contrasena: MiClaveSecreta88", ["MiClaveSecreta88"]),
            ("es_clave", "clave: MiClaveSecreta77", ["MiClaveSecreta77"]),
            ("fr_mot_de_passe", "mot de passe: MonMotDePasse99", ["MonMotDePasse99"]),
            ("fr_mdp", "mdp: MonMotDePasse88", ["MonMotDePasse88"]),
            ("de_passwort", "passwort: MeinPasswort99", ["MeinPasswort99"]),
            ("de_kennwort", "kennwort: MeinKennwort99", ["MeinKennwort99"]),
            ("it_parola_dordine", "parola d'ordine: MiaParola99", ["MiaParola99"]),
            ("it_parola_chiave", "parola chiave: MiaChiave99", ["MiaChiave99"]),
            ("it_chiave", "chiave: MiaChiave88", ["MiaChiave88"]),
            (
                "quoted_cutoff_pem",
                "> -----BEGIN RSA PRIVATE KEY-----\n"
                "> MIIEowIBAAKCAQEA7V5k9abcDEF0123456789\n"
                "> abcDEF0123456789xyzXYZ9876543210\n"
                ">\n"
                "> Normal quoted follow-up text.\n",
                ["MIIEowIBAAKCAQEA", "xyzXYZ9876543210"],
            ),
        ]
        for name, sample, secrets in cases:
            with self.subTest(case=name):
                cleaned = redact.redact_text(sample)
                self.assertEqual(cleaned.count("\n"), sample.count("\n"))
                for sec in secrets:
                    self.assertNotIn(sec, cleaned, f"{name} leaked {sec!r}: {cleaned!r}")

        # Verify surrounding non-secret fields survive
        self.assertIn("h1:27017,h2:27017/db", redact.redact_text("mongodb://bob:MongoPass99@h1:27017,h2:27017/db"))
        self.assertIn("${DB_HOST}:5432/x", redact.redact_text("postgres://bob:PgEnvPass99@${DB_HOST}:5432/x"))
        self.assertIn("host: db.local", redact.redact_text("password:\n- SameDepthPass99\nhost: db.local\n"))
        self.assertIn("db.local", redact.redact_text("Service | Password | Host\n--- | --- | ---\ndb | PipePass99 | db.local\n"))
        self.assertIn("db.local", redact.redact_text("service,password,host\ndb,CsvPass99,db.local\n"))
        self.assertIn("Normal quoted follow-up text.", redact.redact_text("> -----BEGIN RSA PRIVATE KEY-----\n> MIIEowIBAAKCAQEA7V5k9abcDEF0123456789\n>\n> Normal quoted follow-up text.\n"))

    def test_table_driven_keywords_and_path_commands_stay_intact(self):
        keep = [
            "const secret = await getSecret(name)",
            "const token = new TokenManager(opts)",
            "const password = yield fetchPassword()",
            "const password = yield* passwordStream()",
            "password = return defaultPassword",
            "const secret = async () => getSecret()",
            'password = "must contain letters and digits"',
            '{"name": "DB_HOST", "value": "prod.internal"}',
            "- name: DB_HOST\n  value: prod.internal\n",
            "DB_PASSWORD= ./run.sh",
            "DB_PASSWORD= ../run.sh",
            "DB_PASSWORD= /usr/bin/env",
            "AWS_SECRET_ACCESS_KEY= ~/bin/check.sh",
        ]
        for sample in keep:
            with self.subTest(sample=sample):
                self.assertEqual(redact.redact_text(sample), sample)


if __name__ == "__main__":
    unittest.main()

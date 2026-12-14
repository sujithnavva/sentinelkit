import contextlib
import io
import json
import os
import tempfile
import unittest

from sentinelkit.cli import main
from sentinelkit.secrets import (
    REDACTED,
    analyze_lines,
    analyze_path,
    redact,
    scan_line,
    scan_text,
)

# Fake credentials, assembled at runtime so no credential-shaped
# literal sits in the repo for scanners (or readers) to trip over.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
GH_TOKEN = "ghp_" + "A" * 36
GH_PAT = "github_pat_" + "B" * 30
STRIPE_KEY = "sk_live_" + "C" * 24
SLACK_TOKEN = "xoxb-" + "1234567890-abcdefghij"
GOOGLE_KEY = "AIza" + "D" * 35
JWT = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
PRIVATE_KEY = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def types(text):
    return [f.type for f in scan_text(text)]


class TestPatterns(unittest.TestCase):
    def test_known_credential_shapes(self):
        cases = [
            (f'aws = "{AWS_KEY}"', "aws-access-key", "critical"),
            (f"token: {GH_TOKEN}", "github-token", "critical"),
            (GH_PAT, "github-token", "critical"),
            (STRIPE_KEY, "stripe-live-key", "critical"),
            (SLACK_TOKEN, "slack-token", "high"),
            (GOOGLE_KEY, "google-api-key", "high"),
            (f"session={JWT}", "jwt", "high"),
            (PRIVATE_KEY, "private-key", "critical"),
            ("Authorization: Bearer " + "e" * 24, "bearer-token", "high"),
        ]
        for text, type_, severity in cases:
            with self.subTest(type=type_):
                findings = scan_text(text)
                self.assertEqual([f.type for f in findings], [type_])
                self.assertEqual(findings[0].severity, severity)

    def test_generic_assignments_quoted_and_env_style(self):
        self.assertEqual(types('password = "hunter2hunter2"'),
                         ["generic-secret"])
        self.assertEqual(types("api_key: 's3cr3t-value-123'"),
                         ["generic-secret"])
        self.assertEqual(types("DATABASE_PASSWORD=correcthorsebattery"),
                         ["generic-secret"])

    def test_specific_type_wins_over_generic_overlap(self):
        # One leaked key, reported once under its precise type.
        self.assertEqual(types(f'api_key = "{AWS_KEY}"'),
                         ["aws-access-key"])

    def test_multiple_findings_one_line_sorted_by_column(self):
        findings = scan_line(f"{GH_TOKEN} and {AWS_KEY}", line_no=7)
        self.assertEqual([f.type for f in findings],
                         ["github-token", "aws-access-key"])
        self.assertEqual(findings[0].line, 7)
        self.assertLess(findings[0].column, findings[1].column)

    def test_clean_text_and_short_values_ignored(self):
        self.assertEqual(scan_text("hello world\nnothing to see"), [])
        self.assertEqual(scan_text('password = "short"'), [])
        self.assertEqual(scan_text("token count is 42"), [])


class TestRedactionAndPlaceholders(unittest.TestCase):
    def test_values_never_appear_in_findings_or_report(self):
        text = f'aws = "{AWS_KEY}"\npassword = "hunter2hunter2"'
        for finding in scan_text(text):
            self.assertEqual(finding.redacted, REDACTED)
            self.assertNotIn("hunter2", repr(finding))
            self.assertNotIn(AWS_KEY, repr(finding))
        report = analyze_lines(text.splitlines(), source="config.py")
        dumped = json.dumps(report)
        self.assertNotIn(AWS_KEY, dumped)
        self.assertNotIn("hunter2", dumped)
        self.assertEqual(redact("anything-at-all"), REDACTED)

    def test_placeholders_ignored_for_generic_assignments(self):
        for text in ('api_key = "your-key-here-1234"',
                     'password = "changeme-please"',
                     'secret = "example-secret-value"',
                     'token = "${API_TOKEN}"',
                     'password = "xxxxxxxxxxxx"',
                     'api_key = "aaaaaaaaaaaaaaaa"'):
            with self.subTest(text=text):
                self.assertEqual(scan_text(text), [])

    def test_report_shape(self):
        report = analyze_lines(
            [f'aws = "{AWS_KEY}"', "clean", 'password = "hunter2hunter2"'],
            source="app.env")
        self.assertEqual(report["module"], "secrets")
        self.assertEqual((report["lines"], report["total"]), (3, 2))
        self.assertEqual(report["by_type"],
                         {"aws-access-key": 1, "generic-secret": 1})
        self.assertEqual(report["findings"][0]["value"], REDACTED)
        json.dumps(report)  # must stay JSON-serializable


class TestSecretsCommand(unittest.TestCase):
    def run_cli(self, lines, extra=()):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as handle:
            handle.write("\n".join(lines) + "\n")
            path = handle.name
        self.addCleanup(os.unlink, path)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["secrets", path, *extra])
        return code, out.getvalue()

    def test_finding_exits_one_and_stays_redacted(self):
        code, out = self.run_cli([f'aws = "{AWS_KEY}"'])
        self.assertEqual(code, 1)
        self.assertIn("[FOUND] aws-access-key", out)
        self.assertIn(REDACTED, out)
        self.assertNotIn(AWS_KEY, out)

    def test_clean_file_exits_zero(self):
        code, out = self.run_cli(["just some text"])
        self.assertEqual(code, 0)
        self.assertIn("Clean. No secrets found.", out)

    def test_json_output(self):
        code, out = self.run_cli(['password = "hunter2hunter2"'],
                                 extra=("--json",))
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["total"], 1)
        self.assertNotIn("hunter2", out)

    def test_missing_file_exits_two(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["secrets", "/nonexistent/config.env"]), 2)
        self.assertIn("error:", err.getvalue())


class TestFolderScan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def write(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(text, bytes) else "w"
        with open(path, mode) as handle:
            handle.write(text)
        return path

    def test_recursive_scan_tags_findings_with_relative_file(self):
        self.write("app/config.py", f'aws = "{AWS_KEY}"\n')
        self.write(".env", 'password = "hunter2hunter2"\n')
        self.write("readme.txt", "nothing here\n")
        report = analyze_path(self.root)
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual(report["total"], 2)
        self.assertEqual(
            [(f["file"], f["type"]) for f in report["findings"]],
            [(".env", "generic-secret"),
             (os.path.join("app", "config.py"), "aws-access-key")])
        self.assertNotIn("hunter2", json.dumps(report))
        self.assertNotIn(AWS_KEY, json.dumps(report))

    def test_default_ignored_dirs_and_binary_and_large_skipped(self):
        secret = 'password = "hunter2hunter2"\n'
        self.write(".git/config", secret)
        self.write("node_modules/pkg/index.js", secret)
        self.write("__pycache__/mod.py", secret)
        self.write("image.png", secret)
        self.write("blob.bin", b"\x00\x01" + secret.encode())
        self.write("big.txt", "x" * 2048 + "\n" + secret)
        self.write("ok.txt", "clean\n")
        report = analyze_path(self.root, max_file_size=1024)
        self.assertEqual(report["total"], 0)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["skipped"]["ignored-dir"], 3)
        self.assertEqual(report["skipped"]["binary"], 2)
        self.assertEqual(report["skipped"]["too-large"], 1)

    def test_ignore_globs_and_sentinelignore_file(self):
        secret = 'password = "hunter2hunter2"\n'
        self.write("fixtures/fake.py", secret)
        self.write("app/debug.log", secret)
        self.write("app/real.py", secret)
        self.write(".sentinelignore", "# fixtures are fake\nfixtures/\n")
        report = analyze_path(self.root, ignore=["*.log"])
        self.assertEqual([f["file"] for f in report["findings"]],
                         [os.path.join("app", "real.py")])
        self.assertEqual(report["skipped"]["ignored"], 2)

    def test_inline_ignore_skips_line(self):
        self.assertEqual(
            scan_text('password = "hunter2hunter2"  # sentinelkit:ignore'),
            [])
        self.write("fixture.py",
                   'password = "hunter2hunter2"  # sentinelkit:ignore\n')
        self.assertEqual(analyze_path(self.root)["total"], 0)

    def test_symlinks_not_followed(self):
        outside = self.write("outside/secret.py",
                             'password = "hunter2hunter2"\n')
        try:
            os.symlink(outside, os.path.join(self.root, "link.py"))
            os.symlink(os.path.join(self.root, "outside"),
                       os.path.join(self.root, "linkdir"))
        except OSError:
            self.skipTest("symlinks unavailable")
        report = analyze_path(self.root)
        # Only the real file is scanned, exactly once.
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["skipped"]["symlink"], 2)

    def test_explicit_file_scanned_even_if_binary_named(self):
        path = self.write("creds.png", f'aws = "{AWS_KEY}"\n')
        report = analyze_path(path)
        self.assertEqual(report["total"], 1)
        self.assertEqual(report["files_scanned"], 1)

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            analyze_path(os.path.join(self.root, "nope"))

    def test_cli_folder_exit_codes(self):
        self.write("a.py", f'aws = "{AWS_KEY}"\n')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["secrets", self.root])
        self.assertEqual(code, 1)
        self.assertIn("[FOUND] aws-access-key at a.py:1:", out.getvalue())
        self.assertIn("Scanned 1 file(s)", out.getvalue())
        self.assertNotIn(AWS_KEY, out.getvalue())

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["secrets", self.root, "--ignore", "*.py", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["total"], 0)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["secrets", os.path.join(self.root, "missing")])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

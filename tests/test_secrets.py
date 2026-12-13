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


if __name__ == "__main__":
    unittest.main()

import contextlib
import io
import unittest
from unittest import mock

from sentinelkit import cli
from sentinelkit.cli import MODULES, main
from sentinelkit.headers import CHECKS, FetchError, FetchResult


class TestCli(unittest.TestCase):
    def test_modules_registered(self):
        self.assertEqual(set(MODULES), {"headers", "logs", "secrets", "scan", "ui"})

    def test_modules_command(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["modules"]), 0)


class TestHeadersCommand(unittest.TestCase):
    def run_cli(self, headers):
        result = FetchResult(url="https://example.com/", status=200, headers=headers)
        out = io.StringIO()
        with mock.patch.object(cli, "fetch_headers", return_value=result), \
                contextlib.redirect_stdout(out):
            code = main(["headers", "example.com"])
        return code, out.getvalue()

    def test_all_present_exits_zero(self):
        code, out = self.run_cli({name: "x" for name, _ in CHECKS})
        self.assertEqual(code, 0)
        self.assertIn(f"{len(CHECKS)}/{len(CHECKS)} security headers present", out)

    def test_missing_headers_exit_one(self):
        code, out = self.run_cli({"X-Frame-Options": "DENY"})
        self.assertEqual(code, 1)
        self.assertIn("[MISS] Content-Security-Policy", out)

    def test_fetch_failure_exits_two(self):
        err = io.StringIO()
        with mock.patch.object(cli, "fetch_headers",
                               side_effect=FetchError("boom")), \
                contextlib.redirect_stderr(err):
            self.assertEqual(main(["headers", "example.invalid"]), 2)
        self.assertIn("boom", err.getvalue())


if __name__ == "__main__":
    unittest.main()


class TestHeadersJsonOutput(unittest.TestCase):
    def run_cli(self, headers, extra=()):
        result = FetchResult(url="https://example.com/", status=200, headers=headers)
        out = io.StringIO()
        with mock.patch.object(cli, "fetch_headers", return_value=result), \
                contextlib.redirect_stdout(out):
            code = main(["headers", "example.com", *extra])
        return code, out.getvalue()

    def test_text_output_shows_score_and_grade(self):
        code, out = self.run_cli({name: "x" for name, _ in CHECKS})
        self.assertEqual(code, 0)
        self.assertIn("Score: 100/100  Grade: A", out)

    def test_json_output(self):
        import json
        code, out = self.run_cli({"X-Frame-Options": "DENY"}, extra=("--json",))
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["module"], "headers")
        self.assertEqual(report["score"], 15)
        self.assertEqual(report["grade"], "F")
        self.assertEqual(len(report["findings"]), len(CHECKS))

    def test_json_fetch_failure_exits_two_with_error_object(self):
        import json
        out = io.StringIO()
        with mock.patch.object(cli, "fetch_headers",
                               side_effect=FetchError("boom")), \
                contextlib.redirect_stdout(out):
            code = main(["headers", "example.invalid", "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue()),
                         {"module": "headers", "error": "boom"})

import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinelkit.cli import main
from sentinelkit.html_report import render_html, write_html_report
from sentinelkit.report import REDACTED, build_report

WHEN = datetime(2026, 12, 17, 8, 30, tzinfo=timezone(timedelta(hours=8)))
XSS = '<script>alert("x")</script>'


def headers_report():
    return {"module": "headers", "url": f"https://example.test/{XSS}",
            "status": 200, "score": 35, "grade": "F", "present": 2,
            "total": 6, "findings": [
                {"header": "Strict-Transport-Security", "present": True,
                 "value": "max-age=63072000",
                 "why_it_matters": "Forces HTTPS"},
                {"header": "X-Frame-Options", "present": False,
                 "value": None, "why_it_matters": "Stops clickjacking"}]}


def logs_report():
    return {"module": "logs", "lines": 21, "events": 20, "failures": 17,
            "successes": 3, "threshold": 5, "allowlist": [], "suspects": [
                {"ip": "203.0.113.7", "failures": 12,
                 "users": ["admin", XSS], "first_line": 2, "last_line": 13,
                 "severity": "high", "successes_after_failures": 1,
                 "possible_compromise": True}]}


def secrets_report():
    return {"module": "secrets", "source": "app", "files_scanned": 3,
            "skipped_total": 1, "skipped": {"binary": 1}, "lines": 40,
            "total": 1, "by_type": {"aws-access-key": 1}, "errors": [],
            "findings": [{"type": "aws-access-key", "severity": "critical",
                          "file": f"app/{XSS}.py", "line": 3, "column": 1,
                          "value": REDACTED}]}


def full_document(**kwargs):
    return build_report(
        [headers_report(), logs_report(), secrets_report()],
        generated_at=WHEN, **kwargs)


class TestRenderHtml(unittest.TestCase):
    def test_standalone_document_with_all_sections(self):
        page = render_html(full_document())
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("default-src 'none'", page)
        self.assertIn("<style>", page)
        # No scripts and nothing loaded from outside the file.
        self.assertNotIn("<script", page)
        self.assertNotIn("src=", page)
        self.assertNotIn("href=", page)
        for text in ("SentinelKit security report", "Unified risk",
                     "Summary", "Security headers", "Log analysis",
                     "Secrets scan", "203.0.113.7",
                     "Possible compromise", "aws-access-key", REDACTED,
                     "2026-12-17T00:30:00Z", "complete scan"):
            self.assertIn(text, page)

    def test_report_values_are_escaped(self):
        page = render_html(full_document())
        self.assertNotIn(XSS, page)
        self.assertIn("&lt;script&gt;", page)

    def test_incomplete_scan_is_labelled_with_errors(self):
        doc = build_report([logs_report()],
                           errors={"headers": f"fetch failed {XSS}"},
                           generated_at=WHEN)
        page = render_html(doc)
        self.assertIn("Incomplete scan", page)
        self.assertIn("incomplete scan", page)
        self.assertIn("headers", page)
        self.assertNotIn(XSS, page)

    def test_errors_only_report_has_no_score(self):
        doc = build_report([], errors={"scan": "nothing to scan"},
                           generated_at=WHEN)
        page = render_html(doc)
        self.assertIn("no risk score", page)
        self.assertIn("nothing to scan", page)

    def test_unredacted_secret_is_refused(self):
        doc = full_document()
        doc["modules"]["secrets"]["findings"][0]["value"] = \
            "AKIA-EXAMPLE-NOT-REAL"
        with self.assertRaises(ValueError):
            render_html(doc)

    def test_rejects_non_report_documents(self):
        for bad in (None, [], {}, {"schema_version": "2.0"}):
            with self.assertRaises(ValueError):
                render_html(bad)


class TestWriteHtmlReport(unittest.TestCase):
    def test_write_creates_parents_and_overwrites_atomically(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "report.html"
            write_html_report(full_document(), path)
            self.assertIn("Unified risk", path.read_text())
            write_html_report(
                build_report([], errors={"scan": "x"}), path)
            self.assertIn("Incomplete scan", path.read_text())
            self.assertEqual([p.name for p in path.parent.iterdir()],
                             ["report.html"])


class TestScanHtmlCli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def _log(self, tmp):
        log = Path(tmp) / "auth.log"
        log.write_text("Accepted password for a from 192.0.2.1 port 22\n")
        return log

    def test_html_and_json_reports_agree(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "out" / "report.html"
            json_path = Path(tmp) / "out" / "report.json"
            code, out, _ = self.run_cli(
                ["scan", "--log", str(self._log(tmp)),
                 "--report", str(json_path), "--html", str(html_path)])
            self.assertEqual(code, 0)
            self.assertIn(f"HTML report written to {html_path}", out)
            doc = json.loads(json_path.read_text())
            page = html_path.read_text()
            self.assertIn(f"{doc['risk']['score']}/100", page)
            self.assertIn("complete scan", page)

    def test_failed_check_still_writes_incomplete_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "report.html"
            code, _, err = self.run_cli(
                ["scan", "--log", "/nonexistent/auth.log",
                 "--html", str(html_path)])
            self.assertEqual(code, 2)
            self.assertIn("error: logs:", err)
            page = html_path.read_text()
            self.assertIn("Incomplete scan", page)
            self.assertIn("logs", page)

    def test_unwritable_html_path_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("a file, not a folder")
            code, _, err = self.run_cli(
                ["scan", "--log", str(self._log(tmp)),
                 "--html", str(blocker / "report.html")])
            self.assertEqual(code, 2)
            self.assertIn("could not write html report", err)

    def test_json_stdout_stays_pure_with_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "report.html"
            code, out, _ = self.run_cli(
                ["scan", "--log", str(self._log(tmp)),
                 "--html", str(html_path), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["module"], "scan")
            self.assertTrue(html_path.exists())


if __name__ == "__main__":
    unittest.main()

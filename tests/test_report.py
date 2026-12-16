import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinelkit import __version__
from sentinelkit.cli import main
from sentinelkit.report import (
    REDACTED, SCHEMA_VERSION, build_report, dumps_report, read_report,
    validate_report, write_report,
)

WHEN = datetime(2026, 12, 16, 8, 30, tzinfo=timezone(timedelta(hours=8)))


def headers_report(score=35):
    return {"module": "headers", "score": score, "present": 2, "total": 6,
            "findings": [{"header": "X-Frame-Options", "present": False,
                          "value": None}]}


def logs_report():
    return {"module": "logs", "suspects": [
        {"ip": "192.0.2.9", "severity": "high",
         "possible_compromise": False}]}


def secrets_report(value=REDACTED):
    return {"module": "secrets", "errors": [], "findings": [
        {"type": "aws-access-key", "severity": "critical",
         "value": value, "line": 3, "column": 1}]}


class TestBuildReport(unittest.TestCase):
    def test_document_shape_and_summary(self):
        doc = build_report(
            [secrets_report(), headers_report(), logs_report()],
            generated_at=WHEN)
        self.assertEqual(doc["schema_version"], SCHEMA_VERSION)
        self.assertEqual(doc["tool"],
                         {"name": "sentinelkit", "version": __version__})
        # +08:00 input is normalised to UTC.
        self.assertEqual(doc["generated_at"], "2026-12-16T00:30:00Z")
        self.assertTrue(doc["complete"])
        # Modules keyed in canonical order regardless of input order.
        self.assertEqual(list(doc["modules"]),
                         ["headers", "logs", "secrets"])
        self.assertEqual([r["module"] for r in doc["reports"]],
                         ["headers", "logs", "secrets"])
        summary = doc["summary"]
        self.assertEqual(summary["modules_run"],
                         ["headers", "logs", "secrets"])
        self.assertEqual(summary["modules_failed"], [])
        self.assertEqual(summary["risk_score"], doc["risk"]["score"])
        self.assertEqual(summary["counts"], {
            "headers_missing": 4, "log_suspects": 1, "secret_findings": 1})
        self.assertTrue(validate_report(doc))
        json.dumps(doc)  # serializable

    def test_partial_scan_is_never_complete(self):
        doc = build_report([logs_report()],
                           errors={"headers": "could not fetch"})
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["summary"]["modules_failed"], ["headers"])
        self.assertEqual(doc["risk"]["score"], 70)  # logs only
        errors_only = build_report([], errors={"scan": "nothing to scan"})
        self.assertIsNone(errors_only["risk"])
        self.assertIsNone(errors_only["summary"]["risk_score"])
        self.assertTrue(validate_report(errors_only))

    def test_secret_values_are_force_redacted(self):
        leaked = secrets_report(value="AKIA-EXAMPLE-NOT-REAL")
        leaked["findings"][0]["token"] = "also-not-real"
        doc = build_report([leaked])
        finding = doc["modules"]["secrets"]["findings"][0]
        self.assertEqual(finding["value"], REDACTED)
        self.assertEqual(finding["token"], REDACTED)
        self.assertNotIn("AKIA-EXAMPLE", dumps_report(doc))
        # The caller's report is not mutated.
        self.assertEqual(leaked["findings"][0]["value"],
                         "AKIA-EXAMPLE-NOT-REAL")

    def test_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            build_report([])
        with self.assertRaises(ValueError):
            build_report([logs_report()], errors={"logs": "boom"})
        with self.assertRaises(ValueError):
            build_report([], errors={"nope": "boom"})
        with self.assertRaises(ValueError):
            build_report([], errors={"scan": ""})
        with self.assertRaises(ValueError):
            build_report([logs_report(), logs_report()])  # duplicate
        with self.assertRaises(ValueError):
            build_report([logs_report()],
                         generated_at=datetime(2026, 12, 16))  # naive
        bad = logs_report()
        bad["suspects"][0]["ip"] = object()
        with self.assertRaises(ValueError):
            build_report([bad])  # not JSON-serializable


class TestWriteReadValidate(unittest.TestCase):
    def test_round_trip_creates_parents_and_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "report.json"
            write_report(build_report([logs_report()], generated_at=WHEN),
                         path)
            self.assertTrue(path.read_text().endswith("\n"))
            doc = read_report(path)
            self.assertEqual(doc["summary"]["risk_score"], 70)
            write_report(build_report([], errors={"scan": "x"}), path)
            self.assertFalse(read_report(path)["complete"])
            # No temporary files left behind.
            self.assertEqual([p.name for p in path.parent.iterdir()],
                             ["report.json"])

    def test_validate_rejects_tampered_documents(self):
        doc = build_report([secrets_report()])
        for mutate in (
                lambda d: d.update(schema_version="2.0"),
                lambda d: d.pop("summary"),
                lambda d: d.update(complete=False),
                lambda d: d["modules"].update(nope={}),
                lambda d: d["modules"]["secrets"]["findings"][0].update(
                    value="AKIA-EXAMPLE-NOT-REAL"),
        ):
            tampered = json.loads(dumps_report(doc))
            mutate(tampered)
            with self.assertRaises(ValueError):
                validate_report(tampered)

    def test_read_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text("{not json")
            with self.assertRaises(ValueError):
                read_report(path)


class TestScanReportCli(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_report_file_and_json_stdout_agree(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text("Accepted password for a from 192.0.2.1 "
                           "port 22\n")
            report = Path(tmp) / "out" / "report.json"
            code, out, _ = self.run_cli(
                ["scan", "--log", str(log), "--report", str(report)])
            self.assertEqual(code, 0)
            self.assertIn(f"Report written to {report}", out)
            doc = read_report(report)
            self.assertEqual(doc["schema_version"], SCHEMA_VERSION)
            self.assertTrue(doc["complete"])
            code, out, _ = self.run_cli(
                ["scan", "--log", str(log), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["module"], "scan")
            self.assertEqual(payload["summary"], doc["summary"])
            self.assertEqual(payload["reports"][0]["module"], "logs")

    def test_failed_check_still_writes_incomplete_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            code, _, err = self.run_cli(
                ["scan", "--log", "/nonexistent/auth.log",
                 "--report", str(report)])
            self.assertEqual(code, 2)
            self.assertIn("error: logs:", err)
            doc = read_report(report)
            self.assertFalse(doc["complete"])
            self.assertIn("logs", doc["errors"])

    def test_nothing_to_scan_writes_error_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            code, _, err = self.run_cli(["scan", "--report", str(report)])
            self.assertEqual(code, 2)
            self.assertIn("nothing to scan", err)
            self.assertIn("scan", read_report(report)["errors"])

    def test_unwritable_report_path_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text("Accepted password for a from 192.0.2.1 "
                           "port 22\n")
            blocker = Path(tmp) / "blocker"
            blocker.write_text("a file, not a folder")
            code, _, err = self.run_cli(
                ["scan", "--log", str(log),
                 "--report", str(blocker / "report.json")])
            self.assertEqual(code, 2)
            self.assertIn("could not write report", err)


if __name__ == "__main__":
    unittest.main()

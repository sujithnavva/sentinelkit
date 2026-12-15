import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinelkit import cli
from sentinelkit.cli import main
from sentinelkit.headers import FetchResult
from sentinelkit.risk import module_risk, risk_level, unified_risk


def headers_report(score=100):
    return {"module": "headers", "score": score,
            "present": 6 if score == 100 else 0, "total": 6,
            "findings": []}


def logs_report(*severities, compromise=False):
    return {"module": "logs", "suspects": [
        {"ip": f"192.0.2.{i + 1}", "severity": severity,
         "possible_compromise": compromise and i == 0}
        for i, severity in enumerate(severities)]}


def secrets_report(*severities, errors=None):
    return {"module": "secrets", "errors": errors or [], "findings": [
        {"type": "test", "severity": severity, "value": "[REDACTED]"}
        for severity in severities]}


class TestRiskLevel(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(
            [risk_level(s) for s in (0, 1, 24, 25, 49, 50, 74, 75, 100)],
            ["none", "low", "low", "medium", "medium", "high", "high",
             "critical", "critical"])

    def test_rejects_out_of_range_and_non_int(self):
        for bad in (-1, 101, "50", 50.0, True):
            with self.assertRaises(ValueError):
                risk_level(bad)


class TestModuleRisk(unittest.TestCase):
    def test_headers_inverts_score(self):
        self.assertEqual(module_risk(headers_report(100))["risk"], 0)
        entry = module_risk(headers_report(35))
        self.assertEqual((entry["risk"], entry["level"]), (65, "high"))
        self.assertIn("missing", entry["detail"])

    def test_headers_rejects_bad_score(self):
        for bad in (-1, 101, None, "80"):
            with self.assertRaises(ValueError):
                module_risk(headers_report(bad))

    def test_logs_clean_and_severity_bases(self):
        self.assertEqual(module_risk(logs_report())["risk"], 0)
        self.assertEqual(module_risk(logs_report("medium"))["risk"], 40)
        self.assertEqual(module_risk(logs_report("high"))["risk"], 70)
        self.assertEqual(module_risk(logs_report("critical"))["risk"], 100)

    def test_logs_extra_suspects_and_compromise_bonus(self):
        # high base 70 + 5 for second suspect + 15 compromise = 90
        entry = module_risk(logs_report("high", "medium", compromise=True))
        self.assertEqual(entry["risk"], 90)
        self.assertIn("possible compromise", entry["detail"])
        # capped at 100
        self.assertEqual(
            module_risk(logs_report("critical", "high",
                                    compromise=True))["risk"], 100)

    def test_secrets_clean_and_severity_bases(self):
        self.assertEqual(module_risk(secrets_report())["risk"], 0)
        self.assertEqual(module_risk(secrets_report("medium"))["risk"], 30)
        self.assertEqual(module_risk(secrets_report("high"))["risk"], 60)
        self.assertEqual(module_risk(secrets_report("critical"))["risk"], 90)

    def test_secrets_extra_findings_capped(self):
        self.assertEqual(
            module_risk(secrets_report("critical", "high", "high"))["risk"],
            100)

    def test_secrets_scan_errors_refused(self):
        with self.assertRaises(ValueError):
            module_risk(secrets_report(
                errors=[{"file": "x", "error": "boom"}]))

    def test_unknown_module_error_report_and_bad_severity(self):
        with self.assertRaises(ValueError):
            module_risk({"module": "nope"})
        with self.assertRaises(ValueError):
            module_risk({"module": "logs", "error": "cannot read"})
        with self.assertRaises(ValueError):
            module_risk(logs_report("severe"))
        with self.assertRaises(ValueError):
            module_risk("not a dict")


class TestUnifiedRisk(unittest.TestCase):
    def test_all_clean_is_zero_none(self):
        result = unified_risk(
            [headers_report(), logs_report(), secrets_report()])
        self.assertEqual((result["score"], result["level"]), (0, "none"))
        self.assertEqual(set(result["modules"]),
                         {"headers", "logs", "secrets"})

    def test_single_module_is_its_own_risk(self):
        result = unified_risk([secrets_report("critical")])
        self.assertEqual(result["score"], 90)
        self.assertEqual(result["worst_module"], "secrets")

    def test_critical_not_diluted_by_clean_modules(self):
        # worst 90, weighted mean 31.5 -> round(45 + 15.75) = 61 (high)
        result = unified_risk(
            [headers_report(), logs_report(), secrets_report("critical")])
        self.assertEqual((result["score"], result["level"]), (61, "high"))

    def test_weights_renormalise_for_subset(self):
        # headers risk 100, logs risk 0: mean = 30/65*100 = 46.15,
        # unified = round(50 + 23.08) = 73
        result = unified_risk([headers_report(0), logs_report()])
        self.assertEqual(result["score"], 73)
        self.assertEqual(result["worst_module"], "headers")

    def test_empty_and_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            unified_risk([])
        with self.assertRaises(ValueError):
            unified_risk([logs_report(), logs_report()])


class TestScanCommand(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def write(self, name, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_text(text)
        return str(path)

    def test_no_inputs_exits_two(self):
        code, _, err = self.run_cli(["scan"])
        self.assertEqual(code, 2)
        self.assertIn("nothing to scan", err)

    def test_clean_secrets_scan_exits_zero(self):
        path = self.write("clean.py", "x = 1\n")
        code, out, _ = self.run_cli(["scan", "--secrets", path])
        self.assertEqual(code, 0)
        self.assertIn("Unified risk: 0/100 (none)", out)

    def test_medium_or_worse_exits_one_and_json_shape(self):
        path = self.write(
            "auth.log",
            "".join("Failed password for root from 192.0.2.9 port 22\n"
                    for _ in range(6)))
        code, out, _ = self.run_cli(["scan", "--log", path, "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["module"], "scan")
        self.assertEqual(payload["risk"]["score"], 40)
        self.assertEqual(payload["risk"]["level"], "medium")
        self.assertEqual(payload["errors"], {})
        self.assertEqual(payload["reports"][0]["module"], "logs")

    def test_missing_file_exits_two_even_with_clean_module(self):
        clean = self.write("clean.py", "x = 1\n")
        code, out, err = self.run_cli(
            ["scan", "--secrets", clean, "--log", "/nonexistent/auth.log"])
        self.assertEqual(code, 2)
        self.assertIn("Unified risk: 0/100", out)
        self.assertIn("error: logs:", err)

    def test_all_three_modules_together(self):
        log = self.write("auth.log", "Accepted password for a "
                                     "from 192.0.2.1 port 22\n")
        secret = self.write("clean.py", "x = 1\n")
        result = FetchResult(url="https://example.com/", status=200,
                             headers={})
        with mock.patch.object(cli, "fetch_headers", return_value=result):
            code, out, _ = self.run_cli(
                ["scan", "--url", "example.com", "--log", log,
                 "--secrets", secret])
        self.assertEqual(code, 1)
        self.assertIn("headers  risk 100/100", out)
        # worst 100, weighted mean 30 -> 65
        self.assertIn("Unified risk: 65/100 (high)", out)


if __name__ == "__main__":
    unittest.main()

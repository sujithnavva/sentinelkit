import contextlib
import io
import json
import os
import tempfile
import unittest

from sentinelkit.cli import main
from sentinelkit.logs import (
    analyze_lines,
    detect_brute_force,
    parse_line,
    parse_lines,
)

FAIL = "Failed password for root from 203.0.113.7 port 22 ssh2"
OK = "Accepted password for alice from 192.0.2.10 port 22 ssh2"


class TestParseLine(unittest.TestCase):
    def test_failed_password(self):
        event = parse_line(FAIL, line_no=3)
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.ip, "203.0.113.7")
        self.assertEqual(event.user, "root")
        self.assertEqual(event.line_no, 3)
        self.assertIsNone(event.timestamp)

    def test_accepted_password(self):
        event = parse_line(OK)
        self.assertEqual(event.outcome, "success")
        self.assertEqual(event.user, "alice")

    def test_invalid_user_and_syslog_timestamp(self):
        event = parse_line(
            "Dec 11 08:30:00 host sshd[1]: Failed password for invalid "
            "user admin from 198.51.100.9 port 22 ssh2")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.timestamp, "Dec 11 08:30:00")

    def test_iso_timestamp_and_http_401(self):
        event = parse_line("2026-12-11T08:30:00Z GET /login 401 10.0.0.5")
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.ip, "10.0.0.5")
        self.assertEqual(event.timestamp, "2026-12-11T08:30:00Z")

    def test_non_auth_line_ignored(self):
        self.assertIsNone(parse_line("Dec 11 08:30:00 host cron: job ran"))
        self.assertEqual(parse_lines(["noise", FAIL, "more noise"]).__len__(), 1)

    def test_invalid_ip_octets_not_attributed(self):
        event = parse_line("Failed login from 999.1.1.1")
        self.assertEqual(event.outcome, "failure")
        self.assertIsNone(event.ip)


class TestDetectBruteForce(unittest.TestCase):
    def test_at_threshold_is_suspect_below_is_not(self):
        events = parse_lines([FAIL] * 5 + [OK])
        suspects = detect_brute_force(events, threshold=5)
        self.assertEqual(len(suspects), 1)
        self.assertEqual(suspects[0].failures, 5)
        self.assertEqual(suspects[0].users, ("root",))
        self.assertEqual((suspects[0].first_line, suspects[0].last_line), (1, 5))
        self.assertEqual(detect_brute_force(events, threshold=6), [])

    def test_sorted_worst_first_and_users_collected(self):
        lines = ([FAIL] * 6
                 + ["Failed password for admin from 203.0.113.7 port 22"]
                 + ["Failed password for bob from 198.51.100.9 port 22"] * 5)
        suspects = detect_brute_force(parse_lines(lines), threshold=5)
        self.assertEqual([s.ip for s in suspects],
                         ["203.0.113.7", "198.51.100.9"])
        self.assertEqual(suspects[0].users, ("admin", "root"))

    def test_invalid_threshold_rejected(self):
        with self.assertRaises(ValueError):
            detect_brute_force([], threshold=0)

    def test_analyze_report_shape(self):
        report = analyze_lines([FAIL] * 6 + [OK, "noise"], threshold=5)
        self.assertEqual(report["module"], "logs")
        self.assertEqual((report["lines"], report["events"]), (8, 7))
        self.assertEqual((report["failures"], report["successes"]), (6, 1))
        self.assertEqual(report["suspects"][0]["ip"], "203.0.113.7")
        json.dumps(report)  # must stay JSON-serializable


class TestLogsCommand(unittest.TestCase):
    def run_cli(self, lines, extra=()):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".log", delete=False) as handle:
            handle.write("\n".join(lines) + "\n")
            path = handle.name
        self.addCleanup(os.unlink, path)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["logs", path, *extra])
        return code, out.getvalue()

    def test_suspect_exits_one(self):
        code, out = self.run_cli([FAIL] * 6 + [OK])
        self.assertEqual(code, 1)
        self.assertIn("[ALERT] 203.0.113.7 - 6 failed attempts", out)

    def test_clean_log_exits_zero(self):
        code, out = self.run_cli([FAIL, OK])
        self.assertEqual(code, 0)
        self.assertIn("No brute-force patterns", out)

    def test_json_output_and_custom_threshold(self):
        code, out = self.run_cli([FAIL] * 3, extra=("--threshold", "3", "--json"))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["suspects"][0]["failures"], 3)

    def test_missing_file_exits_two(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["logs", "/nonexistent/auth.log"]), 2)
        self.assertIn("error:", err.getvalue())




class TestThresholdsAndAllowlist(unittest.TestCase):
    def test_severity_scales_with_threshold(self):
        from sentinelkit.logs import severity_for
        self.assertEqual(severity_for(5, 5), "medium")
        self.assertEqual(severity_for(9, 5), "medium")
        self.assertEqual(severity_for(10, 5), "high")
        self.assertEqual(severity_for(20, 5), "critical")
        report = analyze_lines([FAIL] * 21, threshold=5)
        self.assertEqual(report["suspects"][0]["severity"], "critical")

    def test_threshold_must_be_positive_int(self):
        for bad in (0, -1, 2.5, "5", True, None):
            with self.assertRaises(ValueError):
                analyze_lines([FAIL], threshold=bad)

    def test_allowlist_ip_and_cidr_suppress_alerts(self):
        lines = [FAIL] * 8
        self.assertEqual(analyze_lines(lines, allowlist=["203.0.113.7"])["suspects"], [])
        report = analyze_lines(lines, allowlist=["203.0.113.0/24"])
        self.assertEqual(report["suspects"], [])
        self.assertEqual(report["allowlist"], ["203.0.113.0/24"])
        # A neighbouring range must not suppress the alert.
        self.assertEqual(len(analyze_lines(
            lines, allowlist=["198.51.100.0/24"])["suspects"]), 1)

    def test_invalid_allowlist_entry_rejected(self):
        with self.assertRaises(ValueError):
            analyze_lines([FAIL] * 8, allowlist=["not-an-ip"])

    def test_success_after_failures_flags_possible_compromise(self):
        ok_same_ip = "Accepted password for root from 203.0.113.7 port 22 ssh2"
        report = analyze_lines([FAIL] * 6 + [ok_same_ip])
        suspect = report["suspects"][0]
        self.assertTrue(suspect["possible_compromise"])
        self.assertEqual(suspect["successes_after_failures"], 1)
        # A success before the failures does not flag.
        report = analyze_lines([ok_same_ip] + [FAIL] * 6)
        self.assertFalse(report["suspects"][0]["possible_compromise"])


class TestEdgeCases(unittest.TestCase):
    def test_ipv6_source_canonicalized_and_detected(self):
        line = ("Failed password for carol from "
                "2001:0DB8:0000:0000:0000:0000:0000:0042 port 22 ssh2")
        self.assertEqual(parse_line(line).ip, "2001:db8::42")
        report = analyze_lines([line] * 5)
        self.assertEqual(report["suspects"][0]["ip"], "2001:db8::42")
        self.assertEqual(analyze_lines(
            [line] * 5, allowlist=["2001:db8::/32"])["suspects"], [])

    def test_syslog_time_is_not_mistaken_for_ipv6(self):
        event = parse_line("Dec 12 08:30:00 host sshd: authentication failure")
        self.assertEqual(event.outcome, "failure")
        self.assertIsNone(event.ip)

    def test_email_style_username(self):
        event = parse_line(
            "Failed password for alice@example.com from 192.0.2.5 port 22")
        self.assertEqual(event.user, "alice@example.com")

    def test_empty_blank_and_crlf_input(self):
        report = analyze_lines([])
        self.assertEqual((report["lines"], report["events"], report["suspects"]),
                         (0, 0, []))
        report = analyze_lines(["", "   ", FAIL + "\r\n"])
        self.assertEqual((report["lines"], report["failures"]), (3, 1))

    def test_generator_input_is_streamed(self):
        report = analyze_lines(iter([FAIL] * 5))
        self.assertEqual(report["suspects"][0]["failures"], 5)

    def test_sample_log_alerts_as_documented(self):
        sample = os.path.join(os.path.dirname(__file__), "..",
                              "examples", "sample-auth.log")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["logs", sample])
        self.assertEqual(code, 1)
        self.assertIn("[ALERT] 203.0.113.7 - 12 failed attempts "
                      "(severity: high", out.getvalue())
        self.assertIn("possible compromise", out.getvalue())

    def test_cli_allow_and_bad_threshold(self):
        code, out = TestLogsCommand().run_cli(
            [FAIL] * 8, extra=("--allow", "203.0.113.0/24"))
        self.assertEqual(code, 0)
        self.assertIn("No brute-force patterns", out)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main(["logs", "x.log", "--threshold", "0"])
        self.assertEqual(ctx.exception.code, 2)

if __name__ == "__main__":
    unittest.main()

import email.message
import unittest
import urllib.error

from sentinelkit.headers import (
    CHECKS,
    FetchError,
    evaluate_headers,
    fetch_headers,
    normalize_url,
)

ALL_HEADERS = {name: "present" for name, _ in CHECKS}


class FakeResponse:
    def __init__(self, headers, status=200, url="https://example.com/"):
        self.headers = email.message.Message()
        for key, value in headers.items():
            self.headers[key] = value
        self.status = status
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestNormalizeUrl(unittest.TestCase):
    def test_adds_https_when_scheme_missing(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")

    def test_keeps_explicit_http(self):
        self.assertEqual(normalize_url("http://example.com/a"), "http://example.com/a")

    def test_rejects_empty_and_bad_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("  ")
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")


class TestEvaluateHeaders(unittest.TestCase):
    def test_all_present(self):
        findings = evaluate_headers(ALL_HEADERS)
        self.assertEqual(len(findings), len(CHECKS))
        self.assertTrue(all(f.present for f in findings))

    def test_none_present(self):
        self.assertFalse(any(f.present for f in evaluate_headers({})))

    def test_case_insensitive_names(self):
        findings = evaluate_headers({"x-frame-options": "DENY"})
        by_name = {f.header: f for f in findings}
        self.assertTrue(by_name["X-Frame-Options"].present)
        self.assertEqual(by_name["X-Frame-Options"].value, "DENY")

    def test_empty_value_counts_as_missing(self):
        findings = evaluate_headers({"Content-Security-Policy": "   "})
        by_name = {f.header: f for f in findings}
        self.assertFalse(by_name["Content-Security-Policy"].present)
        self.assertIsNone(by_name["Content-Security-Policy"].value)


class TestFetchHeaders(unittest.TestCase):
    def test_fetch_returns_status_url_and_headers(self):
        def opener(request, timeout):
            self.assertEqual(request.full_url, "https://example.com")
            return FakeResponse({"X-Frame-Options": "DENY"})

        result = fetch_headers("example.com", opener=opener)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.url, "https://example.com/")
        self.assertEqual(result.headers["X-Frame-Options"], "DENY")

    def test_http_error_still_returns_headers(self):
        headers = email.message.Message()
        headers["X-Content-Type-Options"] = "nosniff"

        def opener(request, timeout):
            raise urllib.error.HTTPError(
                request.full_url, 404, "Not Found", headers, None)

        result = fetch_headers("https://example.com/missing", opener=opener)
        self.assertEqual(result.status, 404)
        self.assertEqual(result.headers["X-Content-Type-Options"], "nosniff")

    def test_network_failure_raises_fetch_error(self):
        def opener(request, timeout):
            raise urllib.error.URLError("name resolution failed")

        with self.assertRaises(FetchError):
            fetch_headers("https://example.invalid", opener=opener)


if __name__ == "__main__":
    unittest.main()


class TestScoring(unittest.TestCase):
    def test_weights_sum_to_100_and_cover_checks(self):
        from sentinelkit.headers import WEIGHTS
        self.assertEqual(sum(WEIGHTS.values()), 100)
        self.assertEqual(set(WEIGHTS), {name for name, _ in CHECKS})

    def test_all_present_scores_100_grade_a(self):
        from sentinelkit.headers import grade_for_score, score_findings
        score = score_findings(evaluate_headers(ALL_HEADERS))
        self.assertEqual(score, 100)
        self.assertEqual(grade_for_score(score), "A")

    def test_none_present_scores_0_grade_f(self):
        from sentinelkit.headers import grade_for_score, score_findings
        score = score_findings(evaluate_headers({}))
        self.assertEqual(score, 0)
        self.assertEqual(grade_for_score(score), "F")

    def test_weighted_partial_score(self):
        # HSTS (25) + CSP (25) only.
        from sentinelkit.headers import score_findings
        findings = evaluate_headers({
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
        })
        self.assertEqual(score_findings(findings), 50)

    def test_grade_boundaries(self):
        from sentinelkit.headers import grade_for_score
        for score, grade in [(100, "A"), (90, "A"), (89, "B"), (80, "B"),
                             (79, "C"), (70, "C"), (69, "D"), (60, "D"),
                             (59, "F"), (0, "F")]:
            self.assertEqual(grade_for_score(score), grade, score)

    def test_grade_rejects_out_of_range(self):
        from sentinelkit.headers import grade_for_score
        for bad in (-1, 101):
            with self.assertRaises(ValueError):
                grade_for_score(bad)


class TestBuildReport(unittest.TestCase):
    def test_report_shape_and_json_serializable(self):
        import json
        from sentinelkit.headers import FetchResult, build_report
        result = FetchResult(url="https://example.com/", status=200,
                             headers={"X-Frame-Options": "DENY"})
        report = build_report(result, evaluate_headers(result.headers))
        self.assertEqual(report["module"], "headers")
        self.assertEqual(report["score"], 15)
        self.assertEqual(report["grade"], "F")
        self.assertEqual((report["present"], report["total"]), (1, len(CHECKS)))
        by_name = {f["header"]: f for f in report["findings"]}
        self.assertEqual(by_name["X-Frame-Options"]["points"], 15)
        self.assertEqual(by_name["Content-Security-Policy"]["points"], 0)
        self.assertIsNone(by_name["Content-Security-Policy"]["value"])
        json.dumps(report)  # must not raise

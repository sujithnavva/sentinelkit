"""UI server tests: real HTTP against an ephemeral-port server.

Stdlib unittest only, matching the zero-dependency CI workflow
(`python -m unittest discover -s tests`).
"""
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from sentinelkit.ui import make_server


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=5) as resp:
        return resp.status, resp.read().decode()


def _post(base, path, payload):
    req = urllib.request.Request(
        base + path, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())



class TestUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls._tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def test_dashboard_and_health(self):
        status, body = _get(self.base_url, "/")
        assert status == 200
        assert "Sentinel" in body and "/api/headers" in body
        status, body = _get(self.base_url, "/api/health")
        assert json.loads(body)["status"] == "ok"


    def test_sample_log(self):
        status, body = _get(self.base_url, "/api/sample-log")
        assert status == 200 and "Failed password" in json.loads(body)["text"]


    def test_logs_api_flags_brute_force(self):
        _, sample = _get(self.base_url, "/api/sample-log")
        status, data = _post(self.base_url, "/api/logs",
                             {"text": json.loads(sample)["text"], "threshold": 5})
        assert status == 200 and data["module"] == "logs"
        assert data["suspects"] and data["suspects"][0]["ip"] == "203.0.113.7"
        assert data["suspects"][0]["possible_compromise"] is True


    def test_logs_api_validation(self):
        assert _post(self.base_url, "/api/logs", {"text": ""})[0] == 400
        assert _post(self.base_url, "/api/logs",
                     {"text": "x", "threshold": 0})[0] == 400
        assert _post(self.base_url, "/api/logs",
                     {"text": "x", "allowlist": "not-an-ip"})[0] == 400


    def test_secrets_api_redacts(self):
        status, data = _post(self.base_url, "/api/secrets",
                             {"text": 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n'})
        assert status == 200 and data["total"] >= 1
        assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(data)
        assert all(f["value"] == "[REDACTED]" for f in data["findings"])


    def test_secrets_api_path_and_safety(self):
        tmp_path = pathlib.Path(self._tmp.name)
        target = tmp_path / "config.py"
        target.write_text('password = "hunter2hunter2"\n')
        status, data = _post(self.base_url, "/api/secrets", {"path": str(target)})
        assert status == 200 and data["total"] >= 1
        assert _post(self.base_url, "/api/secrets",
                     {"path": str(tmp_path)})[0] == 400
        assert _post(self.base_url, "/api/secrets",
                     {"path": "/nonexistent/nope.py"})[0] == 400


    def test_headers_api_validation(self):
        assert _post(self.base_url, "/api/headers", {})[0] == 400
        assert _post(self.base_url, "/api/headers",
                     {"url": "file:///etc/passwd"})[0] == 400
        assert _post(self.base_url, "/api/headers",
                     {"url": "example.com", "timeout": 999})[0] == 400


    def test_headers_api_against_local_server(self):
        # The UI server itself is a handy local target with known headers.
        status, data = _post(self.base_url, "/api/headers", {"url": self.base_url + "/"})
        assert status == 200 and data["module"] == "headers"
        assert 0 <= data["score"] <= 100 and data["grade"] in "ABCDF"
        present = {f["header"] for f in data["findings"] if f["present"]}
        assert "X-Content-Type-Options" in present
        assert "Referrer-Policy" in present


    def test_unknown_routes_404(self):
        assert _post(self.base_url, "/api/nope", {})[0] == 404
        with self.assertRaises(urllib.error.HTTPError) as exc:
            _get(self.base_url, "/nope")
        assert exc.exception.code == 404


if __name__ == "__main__":
    unittest.main()

"""UI server tests: real HTTP against an ephemeral-port server."""
import json
import threading
import urllib.error
import urllib.request

import pytest

from sentinelkit.ui import make_server


@pytest.fixture(scope="module")
def base_url():
    server = make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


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


def test_dashboard_and_health(base_url):
    status, body = _get(base_url, "/")
    assert status == 200
    assert "Sentinel" in body and "/api/headers" in body
    status, body = _get(base_url, "/api/health")
    assert json.loads(body)["status"] == "ok"


def test_sample_log(base_url):
    status, body = _get(base_url, "/api/sample-log")
    assert status == 200 and "Failed password" in json.loads(body)["text"]


def test_logs_api_flags_brute_force(base_url):
    _, sample = _get(base_url, "/api/sample-log")
    status, data = _post(base_url, "/api/logs",
                         {"text": json.loads(sample)["text"], "threshold": 5})
    assert status == 200 and data["module"] == "logs"
    assert data["suspects"] and data["suspects"][0]["ip"] == "203.0.113.7"
    assert data["suspects"][0]["possible_compromise"] is True


def test_logs_api_validation(base_url):
    assert _post(base_url, "/api/logs", {"text": ""})[0] == 400
    assert _post(base_url, "/api/logs",
                 {"text": "x", "threshold": 0})[0] == 400
    assert _post(base_url, "/api/logs",
                 {"text": "x", "allowlist": "not-an-ip"})[0] == 400


def test_secrets_api_redacts(base_url):
    status, data = _post(base_url, "/api/secrets",
                         {"text": 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n'})
    assert status == 200 and data["total"] >= 1
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(data)
    assert all(f["value"] == "[REDACTED]" for f in data["findings"])


def test_secrets_api_path_and_safety(base_url, tmp_path):
    target = tmp_path / "config.py"
    target.write_text('password = "hunter2hunter2"\n')
    status, data = _post(base_url, "/api/secrets", {"path": str(target)})
    assert status == 200 and data["total"] >= 1
    assert _post(base_url, "/api/secrets",
                 {"path": str(tmp_path)})[0] == 400
    assert _post(base_url, "/api/secrets",
                 {"path": "/nonexistent/nope.py"})[0] == 400


def test_headers_api_validation(base_url):
    assert _post(base_url, "/api/headers", {})[0] == 400
    assert _post(base_url, "/api/headers",
                 {"url": "file:///etc/passwd"})[0] == 400
    assert _post(base_url, "/api/headers",
                 {"url": "example.com", "timeout": 999})[0] == 400


def test_headers_api_against_local_server(base_url):
    # The UI server itself is a handy local target with known headers.
    status, data = _post(base_url, "/api/headers", {"url": base_url + "/"})
    assert status == 200 and data["module"] == "headers"
    assert 0 <= data["score"] <= 100 and data["grade"] in "ABCDF"
    present = {f["header"] for f in data["findings"] if f["present"]}
    assert "X-Content-Type-Options" in present
    assert "Referrer-Policy" in present


def test_unknown_routes_404(base_url):
    assert _post(base_url, "/api/nope", {})[0] == 404
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(base_url, "/nope")
    assert exc.value.code == 404

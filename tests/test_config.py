import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from sentinelkit import cli, config as config_module
from sentinelkit.cli import main
from sentinelkit.config import (
    ConfigError, discover_config, empty_config, load_config, validate_config,
)
from sentinelkit.headers import CHECKS, FetchResult

HAS_TOMLLIB = sys.version_info >= (3, 11)

LOG_3_FAILURES = "\n".join(
    f"Dec 12 08:02:0{i} host sshd[102]: Failed password for root "
    f"from 203.0.113.7 port 4100{i} ssh2" for i in range(3)) + "\n"


def write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


class TestValidateConfig(unittest.TestCase):
    def test_empty_config_has_all_sections(self):
        config = empty_config()
        self.assertEqual(
            set(config), {"headers", "logs", "secrets", "scan", "ui"})
        self.assertTrue(all(not values for values in config.values()))

    def test_valid_config_is_normalised(self):
        config = validate_config({
            "headers": {"timeout": 5},
            "logs": {"threshold": 3, "allow": ["10.0.0.0/8"]},
            "secrets": {"ignore": ["*.log"]},
            "scan": {"log": "auth.log"},
            "ui": {"port": 9000},
        })
        self.assertEqual(config["headers"]["timeout"], 5.0)
        self.assertEqual(config["logs"]["threshold"], 3)
        self.assertEqual(config["scan"]["log"], "auth.log")

    def test_unknown_section_and_key_fail_loudly(self):
        with self.assertRaisesRegex(ConfigError, "unknown section"):
            validate_config({"header": {"timeout": 5}})
        with self.assertRaisesRegex(ConfigError, "unknown key 'treshold'"):
            validate_config({"logs": {"treshold": 3}})

    def test_bad_values_are_rejected(self):
        bad = [
            {"logs": {"threshold": 0}},
            {"logs": {"threshold": True}},
            {"logs": {"threshold": "3"}},
            {"headers": {"timeout": -1}},
            {"headers": {"timeout": "5"}},
            {"ui": {"port": 0}},
            {"ui": {"port": 70000}},
            {"logs": {"allow": "10.0.0.0/8"}},
            {"logs": {"allow": [42]}},
            {"secrets": {"ignore": [""]}},
            {"scan": {"url": "  "}},
            {"logs": 3},
        ]
        for data in bad:
            with self.subTest(data=data):
                with self.assertRaises(ConfigError):
                    validate_config(data)


class TestLoadConfig(unittest.TestCase):
    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_explicit_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "team.toml"),
                         "[logs]\nthreshold = 3\n")
            config, used = load_config(path)
            self.assertEqual(used, path)
            self.assertEqual(config["logs"]["threshold"], 3)

    def test_missing_explicit_file_is_an_error(self):
        with self.assertRaisesRegex(ConfigError, "not found"):
            load_config("/nonexistent/team.toml")

    def test_config_file_without_tomllib_is_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "team.toml"), "[logs]\\nthreshold = 3\\n")
            with mock.patch.object(config_module, "tomllib", None):
                with self.assertRaisesRegex(ConfigError, "need Python 3.11"):
                    load_config(path)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_invalid_toml_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "bad.toml"), "[logs\n")
            with self.assertRaisesRegex(ConfigError, "invalid TOML"):
                load_config(path)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_auto_discovery_and_absence(self):
        with tempfile.TemporaryDirectory() as tmp:
            config, used = load_config(cwd=tmp)
            self.assertIsNone(used)
            self.assertEqual(config, empty_config())
            path = write(os.path.join(tmp, "sentinelkit.toml"),
                         "[ui]\nport = 9000\n")
            self.assertEqual(discover_config(tmp), path)
            config, used = load_config(cwd=tmp)
            self.assertEqual(used, path)
            self.assertEqual(config["ui"]["port"], 9000)


class TestConfigCli(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_config_command_shows_effective_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "team.toml"),
                         "[logs]\nthreshold = 3\n")
            code, out, _ = self.run_main(["--config", path, "config"])
            self.assertEqual(code, 0)
            document = json.loads(out)
            self.assertEqual(document["config_file"], path)
            self.assertEqual(document["effective"]["logs"]["threshold"], 3)
            self.assertEqual(document["effective"]["headers"]["timeout"], 10.0)
            self.assertEqual(document["effective"]["ui"]["port"], 8765)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_config_threshold_applies_and_flag_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = write(os.path.join(tmp, "auth.log"), LOG_3_FAILURES)
            path = write(os.path.join(tmp, "team.toml"),
                         "[logs]\nthreshold = 3\n")
            code, _, _ = self.run_main(["--config", path, "logs", log])
            self.assertEqual(code, 1)  # 3 failures meet config threshold
            code, _, _ = self.run_main(
                ["--config", path, "logs", log, "--threshold", "5"])
            self.assertEqual(code, 0)  # flag wins over config
            code, _, _ = self.run_main(["--no-config", "logs", log])
            self.assertEqual(code, 0)  # default threshold is 5

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_scan_targets_come_from_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = write(os.path.join(tmp, "auth.log"), LOG_3_FAILURES)
            path = write(os.path.join(tmp, "team.toml"),
                         f'[scan]\nlog = "{log}"\n[logs]\nthreshold = 3\n')
            code, out, _ = self.run_main(["--config", path, "scan"])
            self.assertEqual(code, 1)
            self.assertIn("Unified risk:", out)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_no_config_ignores_discovered_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "sentinelkit.toml"),
                  "[logs]\nthreshold = 3\n")
            log = write(os.path.join(tmp, "auth.log"), LOG_3_FAILURES)
            with mock.patch.object(os, "getcwd", return_value=tmp):
                code, _, _ = self.run_main(["logs", log])
                self.assertEqual(code, 1)
                code, _, _ = self.run_main(["--no-config", "logs", log])
                self.assertEqual(code, 0)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_headers_timeout_from_config_and_flag(self):
        result = FetchResult(url="https://example.com/", status=200,
                             headers={name: "x" for name, _ in CHECKS})
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "team.toml"),
                         "[headers]\ntimeout = 2.5\n")
            with mock.patch.object(cli, "fetch_headers",
                                   return_value=result) as fetch:
                self.run_main(["--config", path, "headers", "example.com"])
                fetch.assert_called_once_with("example.com", timeout=2.5)
                self.run_main(["--config", path, "headers", "example.com",
                               "--timeout", "7"])
                fetch.assert_called_with("example.com", timeout=7.0)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_secrets_ignore_from_config_flag_replaces_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Fake credential in a fixture file, assembled at runtime so
            # this test file itself stays clean when the repo is scanned.
            write(os.path.join(tmp, "fixture.txt"),
                  "pass" + 'word = "hunter2hunter2"\n')
            path = write(os.path.join(tmp, "team.toml"),
                         '[secrets]\nignore = ["fixture.txt"]\n')
            code, _, _ = self.run_main(["--config", path, "secrets", tmp])
            self.assertEqual(code, 0)
            code, _, _ = self.run_main(
                ["--config", path, "secrets", tmp, "--ignore", "other.txt"])
            self.assertEqual(code, 1)  # flag list replaces config list

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_ui_host_and_port_from_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "team.toml"),
                         '[ui]\nhost = "127.0.0.1"\nport = 9001\n')
            with mock.patch("sentinelkit.ui.serve", return_value=0) as serve:
                code, _, _ = self.run_main(["--config", path, "ui"])
                self.assertEqual(code, 0)
                serve.assert_called_once_with(host="127.0.0.1", port=9001)

    @unittest.skipUnless(HAS_TOMLLIB, "config files need Python 3.11+ tomllib")
    def test_bad_config_exits_two_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(os.path.join(tmp, "bad.toml"),
                         "[logs]\ntreshold = 3\n")
            code, _, err = self.run_main(["--config", path, "logs", "x.log"])
            self.assertEqual(code, 2)
            self.assertIn("unknown key 'treshold'", err)
            code, out, _ = self.run_main(
                ["--config", path, "logs", "x.log", "--json"])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["module"], "logs")
            self.assertIn("treshold", json.loads(out)["error"])

    def test_invalid_timeout_and_port_are_rejected(self):
        for argv in (["headers", "example.com", "--timeout", "0"],
                     ["ui", "--port", "0"],
                     ["ui", "--port", "70000"]):
            with self.subTest(argv=argv):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as caught:
                        main(argv)
                self.assertEqual(caught.exception.code, 2)

    def test_help_shows_examples_and_config_flags(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as caught:
                main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("examples:", out.getvalue())
        self.assertIn("--no-config", out.getvalue())


if __name__ == "__main__":
    unittest.main()

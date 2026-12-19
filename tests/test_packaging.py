"""Packaging, CI, and README-example checks (Day 12).

These guard the promises the README makes: zero runtime dependencies,
a ``sentinelkit`` console script whose version matches the package,
CI across the supported Python range, and bundled examples that
actually run.
"""

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import sentinelkit
from sentinelkit.cli import main

ROOT = Path(__file__).resolve().parent.parent


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


@unittest.skipUnless(
    hasattr(__import__("sys"), "version_info")
    and __import__("sys").version_info >= (3, 11),
    "tomllib needs Python 3.11+",
)
class PyprojectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tomllib

        cls.data = tomllib.loads(read("pyproject.toml"))
        cls.project = cls.data["project"]

    def test_version_matches_package(self):
        self.assertEqual(self.project["version"], sentinelkit.__version__)

    def test_zero_runtime_dependencies(self):
        self.assertEqual(self.project["dependencies"], [])

    def test_console_script_entry_point(self):
        self.assertEqual(
            self.project["scripts"]["sentinelkit"], "sentinelkit.cli:main"
        )
        self.assertTrue(callable(main))

    def test_requires_python_floor(self):
        self.assertEqual(self.project["requires-python"], ">=3.10")

    def test_only_package_ships_not_tests(self):
        find = self.data["tool"]["setuptools"]["packages"]["find"]
        self.assertEqual(find["include"], ["sentinelkit*"])


class CiWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = read(".github/workflows/tests.yml")

    def test_matrix_covers_supported_pythons(self):
        for version in ("3.10", "3.11", "3.12", "3.13"):
            self.assertIn(f"'{version}'", self.workflow)

    def test_least_privilege_and_no_persisted_credentials(self):
        self.assertIn("contents: read", self.workflow)
        self.assertIn("persist-credentials: false", self.workflow)

    def test_install_smoke_test_present(self):
        self.assertIn("pip install --no-deps .", self.workflow)
        self.assertIn("sentinelkit --version", self.workflow)


class ReadmeExampleTests(unittest.TestCase):
    def test_bundled_examples_exist(self):
        self.assertTrue((ROOT / "examples" / "sample-auth.log").is_file())
        self.assertTrue((ROOT / "examples" / "sentinelkit.toml").is_file())

    def test_sample_log_example_runs_and_alerts(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--no-config", "logs", "examples/sample-auth.log"])
        self.assertEqual(code, 1)  # brute-force suspect in the sample
        self.assertIn("possible compromise", out.getvalue())

    def test_readme_documents_install_and_examples(self):
        readme = read("README.md")
        self.assertIn("pip install .", readme)
        self.assertIn("examples/sample-auth.log", readme)


if __name__ == "__main__":
    unittest.main()

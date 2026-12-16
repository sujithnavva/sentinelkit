"""Versioned JSON report generator for SentinelKit scans.

Day 8 gave ``scan`` an ad-hoc ``--json`` payload. This module turns that
into a stable, shareable report document that other tools (the Day 10
HTML renderer, CI gates, dashboards) can rely on:

- ``schema_version`` — consumers pin to the major version; fields are
  only added within a major version, never renamed or removed.
- ``tool`` / ``generated_at`` — provenance: which SentinelKit produced
  the report, and when (UTC, ISO 8601).
- ``complete`` — ``False`` when any requested check failed, so a
  partial scan can never be mistaken for a clean one. Failed checks
  are named under ``errors``; the risk score covers only the modules
  that actually ran.
- ``summary`` — headline numbers (risk score/level, modules run and
  failed, finding counts) without walking every module report.
- ``risk`` / ``modules`` / ``reports`` — the unified risk breakdown,
  the module reports keyed by name (headers, logs, secrets order),
  and the same reports as a list, as ``scan --json`` emitted before.

Redaction is enforced here, not just trusted: secret finding values
are forced to ``[REDACTED]`` and values under obviously sensitive keys
(``password``, ``token``, ...) anywhere in a module report are replaced
before the document is built, so a report file is safe to attach to an
issue or store as a CI artifact.
"""
import copy
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .risk import WEIGHTS, unified_risk

SCHEMA_VERSION = "1.0"
REDACTED = "[REDACTED]"

_MODULE_ORDER = tuple(WEIGHTS)  # headers, logs, secrets
_ERROR_SOURCES = frozenset(_MODULE_ORDER) | {"scan"}
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "credential", "credentials",
    "api_key", "apikey", "private_key", "raw", "raw_value", "raw_secret",
})


def _sanitize(value, *, in_secrets_findings=False):
    """Deep-copy ``value``, redacting anything that looks like a secret."""
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if lowered in _SENSITIVE_KEYS and item not in (None, ""):
                clean[key] = REDACTED
            elif in_secrets_findings and lowered == "value":
                clean[key] = REDACTED
            else:
                clean[key] = _sanitize(item)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, in_secrets_findings=in_secrets_findings)
                for item in value]
    return copy.deepcopy(value)


def _sanitize_module_report(report):
    clean = _sanitize(report)
    if clean.get("module") == "secrets" and isinstance(
            clean.get("findings"), list):
        clean["findings"] = _sanitize(clean["findings"],
                                       in_secrets_findings=True)
    return clean


def _count(value):
    return len(value) if isinstance(value, list) else 0


def _summary(modules, errors, risk):
    headers = modules.get("headers", {})
    total, present = headers.get("total"), headers.get("present")
    if isinstance(total, int) and isinstance(present, int):
        headers_missing = max(total - present, 0)
    else:
        headers_missing = sum(
            1 for f in headers.get("findings", [])
            if isinstance(f, dict) and not f.get("present"))
    return {
        "complete": not errors,
        "modules_run": [name for name in _MODULE_ORDER if name in modules],
        "modules_failed": sorted(errors),
        "risk_score": risk["score"] if risk else None,
        "risk_level": risk["level"] if risk else None,
        "worst_module": risk["worst_module"] if risk else None,
        "counts": {
            "headers_missing": headers_missing,
            "log_suspects": _count(modules.get("logs", {}).get("suspects")),
            "secret_findings": _count(
                modules.get("secrets", {}).get("findings")),
        },
    }


def _timestamp(generated_at):
    if generated_at is None:
        moment = datetime.now(timezone.utc)
    elif isinstance(generated_at, datetime):
        if generated_at.tzinfo is None:
            raise ValueError("generated_at must be timezone-aware")
        moment = generated_at.astimezone(timezone.utc)
    else:
        raise ValueError(
            f"generated_at must be a datetime, got {generated_at!r}")
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def build_report(reports, errors=None, generated_at=None) -> dict:
    """Build the versioned JSON report document for a scan.

    ``reports`` is any subset of the headers/logs/secrets module
    reports (at most one per module, as in :func:`unified_risk`);
    ``errors`` maps a module name (or ``"scan"``) to why that check
    could not run. At least one of the two must be non-empty. The
    result is JSON-serializable and secret values are redacted.
    """
    reports = list(reports)
    errors = dict(errors or {})
    if not reports and not errors:
        raise ValueError(
            "a report needs at least one module report or error")
    for source, message in errors.items():
        if source not in _ERROR_SOURCES:
            raise ValueError(f"unknown error source in report: {source!r}")
        if not isinstance(message, str) or not message:
            raise ValueError(
                f"error for {source!r} must be a non-empty string")
    # unified_risk validates module names, duplicates, error reports,
    # severities, and refuses an incomplete secrets scan.
    risk = unified_risk(reports) if reports else None
    modules = {}
    for report in reports:
        clean = _sanitize_module_report(report)
        if clean["module"] in errors:
            raise ValueError(
                f"{clean['module']} is both a report and an error")
        modules[clean["module"]] = clean
    modules = {name: modules[name] for name in _MODULE_ORDER
               if name in modules}
    document = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "sentinelkit", "version": __version__},
        "generated_at": _timestamp(generated_at),
        "module": "scan",
        "complete": not errors,
        "summary": _summary(modules, errors, risk),
        "risk": risk,
        "errors": {name: errors[name] for name in sorted(errors)},
        "modules": modules,
        "reports": list(modules.values()),
    }
    try:
        json.dumps(document)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"report is not JSON-serializable: {exc}") from exc
    return document


def dumps_report(document, indent=2) -> str:
    """Serialize a report document deterministically, newline-terminated."""
    validate_report(document)
    return json.dumps(document, indent=indent, ensure_ascii=False) + "\n"


def write_report(document, path) -> Path:
    """Write ``document`` as JSON to ``path`` atomically.

    Parent directories are created. The file is written to a temporary
    sibling and renamed over the target, so a reader never sees a
    half-written report and a failed write leaves any previous report
    intact. Returns the path written.
    """
    text = dumps_report(document)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(
        dir=target.parent, prefix=target.name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as tmp:
            tmp.write(text)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def validate_report(document) -> bool:
    """Check a parsed report document against schema major version 1.

    Raises ``ValueError`` describing the first problem found; returns
    ``True`` when the document is usable. This is the contract the
    HTML renderer and other consumers read against.
    """
    if not isinstance(document, dict):
        raise ValueError(f"report must be a JSON object, got {document!r}")
    version = document.get("schema_version")
    if not isinstance(version, str) or version.split(".")[0] != \
            SCHEMA_VERSION.split(".")[0]:
        raise ValueError(f"unsupported report schema_version: {version!r}")
    for key in ("tool", "generated_at", "complete", "summary",
                "risk", "errors", "modules", "reports"):
        if key not in document:
            raise ValueError(f"report is missing {key!r}")
    if not isinstance(document["modules"], dict) or \
            not isinstance(document["reports"], list) or \
            not isinstance(document["errors"], dict):
        raise ValueError("report modules/reports/errors have wrong types")
    unknown = set(document["modules"]) - set(_MODULE_ORDER)
    if unknown:
        raise ValueError(f"report has unknown modules: {sorted(unknown)}")
    if document["complete"] != (not document["errors"]):
        raise ValueError("report complete flag disagrees with its errors")
    if document["modules"] and document["risk"] is None:
        raise ValueError("report has module results but no risk score")
    if not document["modules"] and not document["errors"]:
        raise ValueError("report has neither results nor errors")
    # No unredacted secret finding may survive in a valid report.
    secrets = document["modules"].get("secrets", {})
    for finding in secrets.get("findings", []):
        if isinstance(finding, dict) and \
                finding.get("value") not in (None, REDACTED):
            raise ValueError("report contains an unredacted secret value")
    return True


def read_report(path) -> dict:
    """Load and validate a JSON report file written by ``write_report``."""
    with open(path, encoding="utf-8") as handle:
        try:
            document = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    validate_report(document)
    return document

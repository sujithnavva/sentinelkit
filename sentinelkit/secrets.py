"""Leaked-secret detection: patterns and redaction.

Zero-dependency (stdlib only). Text is scanned line by line against
known credential shapes (cloud keys, VCS tokens, private keys, JWTs,
and generic ``name = "value"`` assignments). A finding records only
the type, location, and severity — the matched value is never stored
or returned, so reports are safe to share. Obvious placeholders
(``example``, ``changeme``, ``your-key-here``, ``${ENV}`` lookups...)
are ignored for generic assignments to keep false positives down.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

REDACTED = "[REDACTED]"

# (type, pattern, severity). Specific credential shapes come first;
# the generic assignment pattern runs last and any match overlapping
# a specific finding is dropped, so one leaked key is reported once,
# under its most precise type. Where a pattern has a capture group,
# group 1 is the secret value (used only for placeholder checks and
# overlap spans — never stored).
_PATTERNS = (
    ("private-key",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "critical"),
    ("aws-access-key",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "critical"),
    ("github-token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
     "critical"),
    ("stripe-live-key",
     re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
     "critical"),
    ("slack-token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     "high"),
    ("google-api-key",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "high"),
    ("jwt",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                r"\.[A-Za-z0-9_-]{10,}\b"),
     "high"),
    ("bearer-token",
     re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/-]{16,})"),
     "high"),
    ("generic-secret",
     re.compile(r"(?i)(?<![A-Za-z])(?:[A-Za-z0-9]+_)?(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?"
                r"|password|passwd|auth[_-]?token|token)\b\s*[:=]\s*"
                r"['\"]([^'\"]{8,})['\"]"),
     "medium"),
    ("generic-secret",
     re.compile(r"(?<![A-Za-z])(?:[A-Z0-9]+_)?(?:API[_-]?KEY|ACCESS[_-]?KEY|SECRET(?:[_-]?KEY)?"
                r"|PASSWORD|PASSWD|AUTH[_-]?TOKEN|TOKEN)\b\s*=\s*"
                r"([^\s#'\";]{12,})"),
     "medium"),
)

# Values that look like documentation placeholders, not real secrets.
# Only applied to generic assignments: a string shaped exactly like an
# AWS key is reported even if it happens to contain "EXAMPLE".
_PLACEHOLDER_RE = re.compile(
    r"(?i)example|changeme|change-me|placeholder|your[-_]|xxxx"
    r"|redacted|dummy|sample|insert[-_]|replace[-_]|todo"
    r"|^\$\{|^\$\(|^<.*>$|environ|getenv|process\.env"
)


@dataclass(frozen=True)
class SecretFinding:
    """One potential leaked secret. The value itself is never kept."""

    type: str
    line: int            # 1-based line number
    column: int          # 1-based column where the match starts
    severity: str        # medium | high | critical
    redacted: str = REDACTED


def redact(_value: str = "") -> str:
    """Return the only representation of a secret we ever emit.

    Fully redacted on purpose: even a short prefix/suffix preview can
    help an attacker confirm a guessed credential, and the type plus
    location is enough to find and rotate the real value.
    """
    return REDACTED


def _is_placeholder(value: str) -> bool:
    if _PLACEHOLDER_RE.search(value):
        return True
    # "aaaaaaaaaaaa" / "111111111111" style fillers.
    return len(set(value)) == 1


def scan_line(line: str, line_no: int = 1) -> list[SecretFinding]:
    """Findings on one line, left to right, overlaps resolved."""
    accepted = []  # (start, end, finding)
    for type_, pattern, severity in _PATTERNS:
        for match in pattern.finditer(line):
            value = match.group(1) if match.groups() else match.group(0)
            if type_ == "generic-secret" and _is_placeholder(value):
                continue
            start, end = match.span(1) if match.groups() else match.span()
            if any(start < other_end and other_start < end
                   for other_start, other_end, _ in accepted):
                continue  # already reported under a more specific type
            accepted.append((start, end, SecretFinding(
                type=type_, line=line_no, column=start + 1,
                severity=severity)))
    return [finding for _, _, finding in sorted(accepted)]


def scan_lines(lines) -> list[SecretFinding]:
    """Scan an iterable of lines; values are never retained."""
    findings = []
    for line_no, line in enumerate(lines, start=1):
        findings.extend(scan_line(line, line_no))
    return findings


def scan_text(text: str) -> list[SecretFinding]:
    """Scan a block of text."""
    return scan_lines(text.splitlines())


def analyze_lines(lines, source: str = "<text>") -> dict:
    """JSON-serializable report for an iterable of lines.

    This is the per-module shape the unified report generator (Day 9)
    will embed; keep keys stable. Findings carry no secret values.
    """
    findings = []
    line_count = 0
    for line_no, line in enumerate(lines, start=1):
        line_count = line_no
        findings.extend(scan_line(line, line_no))
    by_type: dict[str, int] = {}
    for finding in findings:
        by_type[finding.type] = by_type.get(finding.type, 0) + 1
    return {
        "module": "secrets",
        "source": source,
        "lines": line_count,
        "total": len(findings),
        "by_type": dict(sorted(by_type.items())),
        "findings": [
            {
                "type": f.type,
                "line": f.line,
                "column": f.column,
                "severity": f.severity,
                "value": f.redacted,
            }
            for f in findings
        ],
    }


def analyze_file(path) -> dict:
    """Scan one file; undecodable bytes are ignored, not fatal.

    The file is streamed line by line, so large files are not loaded
    into memory whole. Folder scanning arrives on Day 7.
    """
    with open(path, encoding="utf-8", errors="ignore") as handle:
        return analyze_lines(handle, source=str(path))

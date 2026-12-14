"""Leaked-secret detection: patterns and redaction.

Zero-dependency (stdlib only). Text is scanned line by line against
known credential shapes (cloud keys, VCS tokens, private keys, JWTs,
and generic ``name = "value"`` assignments). A finding records only
the type, location, and severity — the matched value is never stored
or returned, so reports are safe to share. Obvious placeholders
(``example``, ``changeme``, ``your-key-here``, ``${ENV}`` lookups...)
are ignored for generic assignments to keep false positives down.

Day 7 adds folder scanning: a directory is walked recursively,
skipping VCS/dependency/build directories, binary and oversized
files, and symlinks. Extra ignore rules come from repeatable
``--ignore GLOB`` flags and an optional ``.sentinelignore`` file in
the scanned folder; a line carrying ``sentinelkit:ignore`` is
skipped (for test fixtures with fake credentials).
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

REDACTED = "[REDACTED]"

INLINE_IGNORE = "sentinelkit:ignore"
IGNORE_FILENAME = ".sentinelignore"
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MiB; larger files are skipped

# Directories never worth scanning: VCS internals, virtualenvs,
# dependency trees, caches, and build output. Hidden files such as
# ``.env`` are still scanned — only these directories are pruned.
DEFAULT_IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".tox",
    "dist", "build", ".eggs", "target", ".idea", ".vscode",
})

# Extensions that are binary by construction; content sniffing
# (NUL byte) catches the rest.
BINARY_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".xz", ".bz2", ".7z", ".exe", ".dll", ".so", ".dylib",
    ".class", ".jar", ".woff", ".woff2", ".ttf", ".otf", ".mp3",
    ".mp4", ".mov", ".avi", ".bin", ".dat", ".pyc", ".o", ".a",
})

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
    if INLINE_IGNORE in line:
        return []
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
    into memory whole.
    """
    with open(path, encoding="utf-8", errors="ignore") as handle:
        return analyze_lines(handle, source=str(path))


def _matches_ignore(rel_posix: str, name: str, patterns) -> bool:
    """True if a relative path matches any ignore glob.

    A pattern matches the full relative path (``docs/*.md``), the
    bare filename (``*.log``), or a leading directory component
    (``fixtures`` / ``fixtures/`` ignores everything under it).
    """
    parts = rel_posix.split("/")
    for pattern in patterns:
        pat = pattern.strip().strip("/")
        if not pat:
            continue
        if (fnmatch.fnmatch(rel_posix, pat)
                or fnmatch.fnmatch(name, pat)
                or pat in parts[:-1]
                or any(fnmatch.fnmatch(part, pat) for part in parts[:-1])):
            return True
    return False


def load_ignore_patterns(root) -> list[str]:
    """Patterns from ``<root>/.sentinelignore`` (``#`` comments ok)."""
    ignore_file = Path(root) / IGNORE_FILENAME
    try:
        lines = ignore_file.read_text(
            encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines
            if line.strip() and not line.strip().startswith("#")]


def _is_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as handle:
            return b"\x00" in handle.read(8192)
    except OSError:
        return False  # let the scan attempt surface the real error


def analyze_path(path, ignore=(), max_file_size: int = MAX_FILE_SIZE) -> dict:
    """Scan a file or, recursively, a folder.

    Returns one aggregate report: files scanned/skipped (with skip
    reasons), total lines, findings tagged with their file (relative
    to the scanned folder), and per-file read errors. An explicitly
    named file is always scanned, even if it would be ignored inside
    a folder. Symlinks are never followed, so a scan cannot escape
    the tree or loop. Raises OSError if ``path`` itself is missing
    or unreadable; errors on individual files inside a folder are
    collected in ``errors`` instead of aborting the scan.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"no such file or folder: {path}")

    findings: list[dict] = []
    errors: list[dict] = []
    skipped: dict[str, int] = {}
    files_scanned = 0
    total_lines = 0

    def note_skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    def scan_one(file_path: Path, display: str) -> None:
        nonlocal files_scanned, total_lines
        report = analyze_file(file_path)
        files_scanned += 1
        total_lines += report["lines"]
        for finding in report["findings"]:
            findings.append({"file": display, **finding})

    if root.is_file():
        scan_one(root, str(root))
    elif root.is_dir():
        patterns = list(ignore) + load_ignore_patterns(root)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            kept = []
            for dirname in dirnames:
                full = Path(dirpath) / dirname
                rel = full.relative_to(root).as_posix()
                if dirname in DEFAULT_IGNORED_DIRS:
                    note_skip("ignored-dir")
                elif full.is_symlink():
                    note_skip("symlink")
                elif _matches_ignore(rel + "/x", dirname, patterns):
                    note_skip("ignored")
                else:
                    kept.append(dirname)
            dirnames[:] = kept
            for filename in sorted(filenames):
                full = Path(dirpath) / filename
                rel = full.relative_to(root).as_posix()
                if filename == IGNORE_FILENAME:
                    continue
                if _matches_ignore(rel, filename, patterns):
                    note_skip("ignored")
                    continue
                if full.is_symlink():
                    note_skip("symlink")
                    continue
                try:
                    if full.stat().st_size > max_file_size:
                        note_skip("too-large")
                        continue
                except OSError as exc:
                    errors.append({"file": rel, "error": str(exc)})
                    continue
                if _is_binary(full):
                    note_skip("binary")
                    continue
                try:
                    scan_one(full, rel)
                except OSError as exc:
                    errors.append({"file": rel, "error": str(exc)})
    else:
        raise OSError(f"not a regular file or folder: {path}")

    findings.sort(key=lambda f: (f["file"], f["line"], f["column"]))
    by_type: dict[str, int] = {}
    for finding in findings:
        by_type[finding["type"]] = by_type.get(finding["type"], 0) + 1
    return {
        "module": "secrets",
        "source": str(root),
        "files_scanned": files_scanned,
        "skipped_total": sum(skipped.values()),
        "skipped": dict(sorted(skipped.items())),
        "lines": total_lines,
        "total": len(findings),
        "by_type": dict(sorted(by_type.items())),
        "findings": findings,
        "errors": errors,
    }

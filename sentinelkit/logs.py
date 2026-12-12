"""Auth/access log parsing and brute-force detection.

Zero-dependency (stdlib only). Lines are parsed into structured events
(source IP, username where present, success/failure outcome); repeated
failures from one source IP at or above a threshold are reported as a
brute-force suspect, with a severity scaled to the threshold. Known-good
sources can be allowlisted by IP or CIDR range, and a success from a
suspect IP after its failures is flagged as a possible compromise.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

DEFAULT_THRESHOLD = 5

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Candidate IPv6 forms (full, compressed, loopback); every candidate is
# validated with ipaddress before use, so times like 08:30:00 never match.
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])"
    r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){1,7}:(?![0-9A-Fa-f:])"
    r"|(?<![0-9A-Fa-f:])::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?(?![0-9A-Fa-f:])"
)
_FAILURE_RE = re.compile(
    r"failed|failure|invalid user|access denied|authentication error"
    r"|\b401\b|\b403\b",
    re.IGNORECASE,
)
_SUCCESS_RE = re.compile(
    r"accepted (?:password|publickey)|successful login|login succeeded"
    r"|session opened",
    re.IGNORECASE,
)
# "Failed password for root from ...", "... for invalid user admin from ..."
_USER_FROM_RE = re.compile(r"\bfor (?:invalid user )?([A-Za-z0-9._@\\-]+) from\b")
# "user=alice", "user alice", "for user alice"
_USER_RE = re.compile(r"\buser[= ]([A-Za-z0-9._@\\-]+)")
# Leading ISO-8601 or syslog ("Dec 11 08:30:00") timestamp, kept verbatim.
_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)


@dataclass(frozen=True)
class LogEvent:
    """One parsed auth event from a log line."""

    line_no: int          # 1-based line number in the source
    outcome: str          # "failure" or "success"
    ip: str | None        # source IP (v4 or v6, canonical), if valid
    user: str | None      # username targeted/used, if present
    timestamp: str | None  # leading timestamp verbatim, if present


@dataclass(frozen=True)
class Suspect:
    """A source IP whose failures reached the brute-force threshold."""

    ip: str
    failures: int
    users: tuple          # distinct usernames targeted, sorted
    first_line: int
    last_line: int
    severity: str = "medium"        # medium | high | critical
    successes_after_failures: int = 0

    @property
    def possible_compromise(self) -> bool:
        """A success from this IP after its failures began."""
        return self.successes_after_failures > 0


def _canonical_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _find_ip(line: str) -> str | None:
    """First valid IP (v4 or v6) in the line, in canonical form."""
    candidates = [(m.start(), m.group(0)) for m in _IPV4_RE.finditer(line)]
    candidates += [(m.start(), m.group(0)) for m in _IPV6_RE.finditer(line)]
    for _, text in sorted(candidates):
        canonical = _canonical_ip(text)
        if canonical is not None:
            return canonical
    return None


def severity_for(failures: int, threshold: int) -> str:
    """Severity scaled to how far past the threshold the failures go."""
    if failures >= 4 * threshold:
        return "critical"
    if failures >= 2 * threshold:
        return "high"
    return "medium"


def _validate_threshold(threshold) -> int:
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError(f"threshold must be an integer, got {threshold!r}")
    if threshold < 1:
        raise ValueError(f"threshold must be at least 1, got {threshold}")
    return threshold


def _parse_allowlist(allowlist) -> list:
    """Parse allowlist entries (single IPs or CIDR ranges) to networks."""
    networks = []
    for entry in allowlist or ():
        try:
            networks.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            raise ValueError(f"invalid allowlist entry: {entry!r}") from None
    return networks


def parse_line(line: str, line_no: int = 1) -> LogEvent | None:
    """Parse one log line, or return None if it is not an auth event.

    A failure marker wins over a success marker on the same line (e.g.
    "session opened" after a failed attempt is still counted cautiously
    as part of that failure line only when both appear together).
    """
    if _FAILURE_RE.search(line):
        outcome = "failure"
    elif _SUCCESS_RE.search(line):
        outcome = "success"
    else:
        return None
    ip = _find_ip(line)
    user_match = _USER_FROM_RE.search(line) or _USER_RE.search(line)
    timestamp_match = _TIMESTAMP_RE.match(line.strip())
    return LogEvent(
        line_no=line_no,
        outcome=outcome,
        ip=ip,
        user=user_match.group(1) if user_match else None,
        timestamp=timestamp_match.group(1) if timestamp_match else None,
    )


def parse_lines(lines) -> list[LogEvent]:
    """Parse an iterable of lines, keeping only auth events."""
    events = []
    for line_no, line in enumerate(lines, start=1):
        event = parse_line(line, line_no)
        if event is not None:
            events.append(event)
    return events


def detect_brute_force(events, threshold: int = DEFAULT_THRESHOLD,
                       allowlist=()) -> list[Suspect]:
    """Return IPs with at least *threshold* failures, worst first.

    Failures without a source IP cannot be attributed and are ignored
    here (they still count in the report totals). IPs matching an
    *allowlist* entry (single IP or CIDR range, v4 or v6) are never
    reported — use it for monitoring hosts, NAT gateways, and scanners
    you run yourself. Ties break by IP so output is deterministic.
    """
    threshold = _validate_threshold(threshold)
    networks = _parse_allowlist(allowlist)
    failures_by_ip: dict[str, list[LogEvent]] = {}
    successes_by_ip: dict[str, list[LogEvent]] = {}
    for event in events:
        if not event.ip:
            continue
        target = failures_by_ip if event.outcome == "failure" else successes_by_ip
        target.setdefault(event.ip, []).append(event)
    suspects = []
    for ip, failures in failures_by_ip.items():
        if len(failures) < threshold:
            continue
        address = ipaddress.ip_address(ip)
        if any(address.version == net.version and address in net
               for net in networks):
            continue
        first_line = min(e.line_no for e in failures)
        suspects.append(Suspect(
            ip=ip,
            failures=len(failures),
            users=tuple(sorted({e.user for e in failures if e.user})),
            first_line=first_line,
            last_line=max(e.line_no for e in failures),
            severity=severity_for(len(failures), threshold),
            successes_after_failures=sum(
                1 for e in successes_by_ip.get(ip, ()) if e.line_no > first_line),
        ))
    return sorted(suspects, key=lambda s: (-s.failures, s.ip))


def analyze_lines(lines, threshold: int = DEFAULT_THRESHOLD,
                  allowlist=()) -> dict:
    """JSON-serializable report for an iterable of log lines.

    This is the per-module shape the unified report generator (Day 9)
    will embed; keep keys stable.
    """
    events = []
    line_count = 0
    for line_no, line in enumerate(lines, start=1):
        line_count = line_no
        event = parse_line(line, line_no)
        if event is not None:
            events.append(event)
    suspects = detect_brute_force(events, threshold, allowlist)
    return {
        "module": "logs",
        "lines": line_count,
        "events": len(events),
        "failures": sum(e.outcome == "failure" for e in events),
        "successes": sum(e.outcome == "success" for e in events),
        "threshold": threshold,
        "allowlist": [str(net) for net in _parse_allowlist(allowlist)],
        "suspects": [
            {
                "ip": s.ip,
                "failures": s.failures,
                "users": list(s.users),
                "first_line": s.first_line,
                "last_line": s.last_line,
                "severity": s.severity,
                "successes_after_failures": s.successes_after_failures,
                "possible_compromise": s.possible_compromise,
            }
            for s in suspects
        ],
    }


def analyze_file(path, threshold: int = DEFAULT_THRESHOLD, allowlist=()) -> dict:
    """Analyze a log file; undecodable bytes are ignored, not fatal.

    The file is streamed line by line, so large logs are not loaded
    into memory whole.
    """
    with open(path, encoding="utf-8", errors="ignore") as handle:
        return analyze_lines(handle, threshold, allowlist)

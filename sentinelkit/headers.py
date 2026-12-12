"""HTTP security-header checks: fetch, evaluate, score, and report.

Zero-dependency (stdlib only). Each expected header carries a weight
summing to 100, so the score is the weighted share of headers present;
the grade is derived from that score (see :func:`grade_for_score`).
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "sentinelkit/0.1 (+https://github.com/sujithnavva/sentinelkit)"
DEFAULT_TIMEOUT = 10.0

# (header name as sent on the wire, why it matters)
CHECKS = (
    ("Strict-Transport-Security",
     "Forces HTTPS and prevents protocol-downgrade attacks."),
    ("Content-Security-Policy",
     "Limits where scripts and other resources can load from."),
    ("X-Content-Type-Options",
     "Stops browsers from MIME-sniffing responses away from the declared type."),
    ("X-Frame-Options",
     "Helps prevent clickjacking by controlling framing."),
    ("Referrer-Policy",
     "Controls how much referrer data leaks to other sites."),
    ("Permissions-Policy",
     "Restricts powerful browser features such as camera and geolocation."),
)

# Points each header contributes to the 0-100 score. HSTS and CSP carry
# the most weight: they prevent downgrade attacks and script injection,
# the highest-impact classes here. Weights must sum to 100.
WEIGHTS = {
    "Strict-Transport-Security": 25,
    "Content-Security-Policy": 25,
    "X-Content-Type-Options": 15,
    "X-Frame-Options": 15,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
}

# (minimum score, grade), highest first.
GRADE_BANDS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))


@dataclass(frozen=True)
class HeaderFinding:
    """Result of evaluating one expected security header."""

    header: str
    present: bool
    value: str | None
    why_it_matters: str


@dataclass(frozen=True)
class FetchResult:
    """Headers fetched from a URL, after any redirects."""

    url: str            # final URL after redirects
    status: int | None  # HTTP status code, if known
    headers: dict = field(default_factory=dict)


class FetchError(Exception):
    """Raised when a URL cannot be fetched at all (DNS, TLS, timeout...)."""


def normalize_url(url: str) -> str:
    """Return *url* with an https:// scheme if none was given.

    Raises ValueError for empty input or non-HTTP(S) schemes, so the CLI
    fails fast instead of handing urllib something unexpected.
    """
    url = url.strip()
    if not url:
        raise ValueError("URL must not be empty")
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
        parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {parsed.scheme!r} (use http or https)")
    if not parsed.netloc:
        raise ValueError(f"URL has no host: {url!r}")
    return url


def fetch_headers(url: str, timeout: float = DEFAULT_TIMEOUT, opener=None) -> FetchResult:
    """Fetch *url* and return its response headers.

    An HTTP error status (4xx/5xx) still carries headers worth evaluating,
    so it is returned rather than raised. Network-level failures raise
    FetchError. *opener* is injectable for tests; it must accept
    ``(request, timeout=...)`` and return a response context manager with
    ``headers``, ``status`` and ``geturl()`` attributes.
    """
    url = normalize_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    open_fn = opener if opener is not None else urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            return FetchResult(
                url=response.geturl(),
                status=getattr(response, "status", None),
                headers=dict(response.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        # The server answered; evaluate the headers it sent.
        headers = dict(exc.headers.items()) if exc.headers else {}
        return FetchResult(url=exc.geturl() or url, status=exc.code, headers=headers)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(f"could not fetch {url}: {exc}") from exc


def evaluate_headers(headers: dict) -> list[HeaderFinding]:
    """Evaluate *headers* against the expected security headers.

    Header names are matched case-insensitively; a header sent with an
    empty/whitespace value counts as missing.
    """
    lowered = {str(k).lower(): v for k, v in headers.items()}
    findings = []
    for name, why in CHECKS:
        raw = lowered.get(name.lower())
        value = raw.strip() if isinstance(raw, str) and raw.strip() else None
        findings.append(HeaderFinding(
            header=name,
            present=value is not None,
            value=value,
            why_it_matters=why,
        ))
    return findings


def score_findings(findings: list[HeaderFinding]) -> int:
    """Weighted 0-100 score: sum of weights of headers present."""
    return sum(WEIGHTS.get(f.header, 0) for f in findings if f.present)


def grade_for_score(score: int) -> str:
    """Letter grade for a 0-100 score: A>=90, B>=80, C>=70, D>=60, else F."""
    if not 0 <= score <= 100:
        raise ValueError(f"score out of range: {score!r} (expected 0-100)")
    for minimum, grade in GRADE_BANDS:
        if score >= minimum:
            return grade
    return "F"


def build_report(result: FetchResult, findings: list[HeaderFinding]) -> dict:
    """JSON-serializable report for one headers check.

    This is the per-module shape the unified report generator (Day 9)
    will embed; keep keys stable.
    """
    score = score_findings(findings)
    return {
        "module": "headers",
        "url": result.url,
        "status": result.status,
        "score": score,
        "grade": grade_for_score(score),
        "present": sum(f.present for f in findings),
        "total": len(findings),
        "findings": [
            {
                "header": f.header,
                "present": f.present,
                "value": f.value,
                "why_it_matters": f.why_it_matters,
                "weight": WEIGHTS.get(f.header, 0),
                "points": WEIGHTS.get(f.header, 0) if f.present else 0,
            }
            for f in findings
        ],
    }

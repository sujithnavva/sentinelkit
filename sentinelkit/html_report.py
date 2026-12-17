"""Standalone HTML report renderer for SentinelKit scans.

Renders the versioned JSON report document (see :mod:`.report`) as a
single self-contained HTML file that can be attached to an issue,
kept as a CI artifact, or opened offline:

- No JavaScript and no external assets — all CSS is inline, and a
  ``Content-Security-Policy`` meta tag (``default-src 'none'``)
  stops the file from loading or running anything if it is opened
  in a browser.
- Every value taken from the report is HTML-escaped. Report fields
  are attacker-influenced (a scanned URL, usernames and IPs from a
  log, file paths from a secrets scan, error messages), so none of
  them may break out of the markup.
- The document is validated with :func:`.report.validate_report`
  before rendering, which refuses any report still carrying an
  unredacted secret value; secret findings are shown only as
  ``[REDACTED]``.
- An incomplete scan is labelled as such at the top, with the
  failed checks named — the HTML never dresses a partial scan up
  as a clean one.
"""
import html
import os
import tempfile
from pathlib import Path

from .report import REDACTED, validate_report

_LEVELS = ("none", "low", "medium", "high", "critical")

_CSS = """
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 2rem auto; max-width: 56rem; padding: 0 1rem;
       line-height: 1.5; }
h1 { font-size: 1.6rem; margin-bottom: .25rem; }
h2 { font-size: 1.15rem; margin-top: 2rem; }
.meta { opacity: .75; font-size: .9rem; }
.score { font-size: 2.6rem; font-weight: 700; }
.level { font-weight: 700; text-transform: uppercase;
         letter-spacing: .05em; }
.level-none, .level-low { color: #1a7f37; }
.level-medium { color: #b58900; }
.level-high { color: #d35400; }
.level-critical { color: #cf222e; }
.banner { border: 1px solid #d35400; border-radius: .5rem;
          padding: .75rem 1rem; margin: 1rem 0; }
.banner strong { color: #d35400; }
table { border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }
th, td { border: 1px solid rgba(128,128,128,.4);
         padding: .4rem .6rem; text-align: left; vertical-align: top;
         overflow-wrap: anywhere; }
th { background: rgba(128,128,128,.12); }
.pass { color: #1a7f37; font-weight: 700; }
.miss, .alert { color: #cf222e; font-weight: 700; }
.bar { background: rgba(128,128,128,.25); border-radius: .25rem;
       height: .6rem; min-width: 6rem; }
.bar > div { height: 100%; border-radius: .25rem; background: #888; }
.bar .level-none, .bar .level-low { background: #1a7f37; }
.bar .level-medium { background: #b58900; }
.bar .level-high { background: #d35400; }
.bar .level-critical { background: #cf222e; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
       font-size: .9em; }
footer { margin-top: 2.5rem; opacity: .75; font-size: .85rem; }
""".strip()


def _esc(value) -> str:
    """Escape any report value for HTML text/attribute context."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _level_class(level) -> str:
    level = str(level).lower()
    return level if level in _LEVELS else "none"


def _score(value):
    """Return ``value`` as an int clamped to 0-100, or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return max(0, min(100, int(round(value))))


def _table(headers, rows) -> str:
    head = "".join(f"<th>{_esc(header)}</th>" for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>"
        for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _risk_section(document) -> str:
    risk = document.get("risk")
    if not risk:
        return ('<p class="score">—</p>'
                '<p>No check produced a result, so there is no '
                'risk score.</p>')
    score = _score(risk.get("score"))
    level = _level_class(risk.get("level"))
    rows = []
    for name, entry in (risk.get("modules") or {}).items():
        if not isinstance(entry, dict):
            continue
        module_score = _score(entry.get("risk"))
        module_level = _level_class(entry.get("level"))
        width = module_score if module_score is not None else 0
        rows.append([
            _esc(name),
            f"{_esc(module_score)}/100" if module_score is not None else "—",
            f'<span class="level level-{module_level}">'
            f'{_esc(entry.get("level"))}</span>',
            f'<div class="bar"><div class="level-{module_level}" '
            f'style="width:{width}%"></div></div>',
            _esc(entry.get("detail")),
        ])
    table = _table(["Module", "Risk", "Level", "", "Detail"], rows) \
        if rows else ""
    worst = risk.get("worst_module")
    worst_text = f' · worst module: {_esc(worst)}' if worst else ""
    return (
        f'<p><span class="score">{_esc(score)}/100</span> '
        f'<span class="level level-{level}">{_esc(risk.get("level"))}'
        f'</span>{worst_text}</p>{table}')


def _summary_section(document) -> str:
    summary = document.get("summary") or {}
    counts = summary.get("counts") or {}
    rows = [
        ["Modules run",
         _esc(", ".join(summary.get("modules_run") or []) or "none")],
        ["Modules failed",
         _esc(", ".join(summary.get("modules_failed") or []) or "none")],
        ["Security headers missing", _esc(counts.get("headers_missing", 0))],
        ["Brute-force suspects", _esc(counts.get("log_suspects", 0))],
        ["Secret findings", _esc(counts.get("secret_findings", 0))],
    ]
    return "<h2>Summary</h2>" + _table(["", "Count / value"], rows)


def _errors_section(document) -> str:
    errors = document.get("errors") or {}
    if not errors:
        return ""
    items = "".join(
        f"<li><strong>{_esc(name)}</strong>: {_esc(message)}</li>"
        for name, message in errors.items())
    return ('<div class="banner"><strong>Incomplete scan.</strong> '
            'The checks below could not run, so this report does not '
            f'cover them:<ul>{items}</ul></div>')


def _headers_section(report) -> str:
    rows = []
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        present = bool(finding.get("present"))
        mark = ('<span class="pass">PASS</span>' if present
                else '<span class="miss">MISS</span>')
        rows.append([
            mark,
            f"<code>{_esc(finding.get('header'))}</code>",
            _esc(finding.get("value")) if present else "—",
            _esc(finding.get("why_it_matters")),
        ])
    heading = "<h2>Security headers</h2>"
    meta = ""
    if report.get("url"):
        status = report.get("status")
        status_text = f" (HTTP {_esc(status)})" if status else ""
        meta = f'<p class="meta">{_esc(report["url"])}{status_text}</p>'
    score = _score(report.get("score"))
    if score is not None:
        meta += (f"<p>Score: {score}/100 · Grade: "
                 f"{_esc(report.get('grade'))} · "
                 f"{_esc(report.get('present'))}/"
                 f"{_esc(report.get('total'))} headers present</p>")
    table = _table(["", "Header", "Value", "Why it matters"], rows) \
        if rows else "<p>No header findings.</p>"
    return heading + meta + table


def _logs_section(report) -> str:
    heading = "<h2>Log analysis</h2>"
    meta = (f"<p>{_esc(report.get('lines', 0))} lines · "
            f"{_esc(report.get('events', 0))} events · "
            f"{_esc(report.get('failures', 0))} failures · "
            f"{_esc(report.get('successes', 0))} successes · "
            f"threshold {_esc(report.get('threshold', '—'))}</p>")
    rows = []
    for suspect in report.get("suspects") or []:
        if not isinstance(suspect, dict):
            continue
        compromise = ""
        if suspect.get("possible_compromise"):
            compromise = (
                '<br><span class="alert">Possible compromise:</span> '
                f"{_esc(suspect.get('successes_after_failures', 0))} "
                "successful login(s) after the failures — investigate.")
        users = ", ".join(str(user) for user in suspect.get("users") or [])
        rows.append([
            f"<code>{_esc(suspect.get('ip'))}</code>",
            _esc(suspect.get("failures")),
            _esc(suspect.get("severity")),
            _esc(users) or "—",
            f"lines {_esc(suspect.get('first_line', '—'))}–"
            f"{_esc(suspect.get('last_line', '—'))}{compromise}",
        ])
    if not rows:
        return heading + meta + "<p>No brute-force patterns found.</p>"
    return heading + meta + _table(
        ["Source IP", "Failures", "Severity", "Users targeted", "Where"],
        rows)


def _secrets_section(report) -> str:
    heading = "<h2>Secrets scan</h2>"
    meta = ""
    if report.get("source"):
        meta = f'<p class="meta">Source: {_esc(report["source"])}</p>'
    if report.get("files_scanned") is not None:
        meta += (f"<p>{_esc(report['files_scanned'])} file(s) scanned"
                 f" · {_esc(report.get('skipped_total', 0))} skipped</p>")
    rows = []
    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        location = _esc(finding.get("file") or report.get("source") or "")
        if finding.get("line") is not None:
            location += f":{_esc(finding['line'])}"
            if finding.get("column") is not None:
                location += f":{_esc(finding['column'])}"
        # validate_report already refused unredacted values; never
        # render whatever is in "value" regardless.
        rows.append([
            _esc(finding.get("type")),
            _esc(finding.get("severity")),
            f"<code>{location}</code>",
            f"<code>{REDACTED}</code>",
        ])
    if not rows:
        body = "<p>Clean. No secrets found.</p>"
    else:
        body = _table(["Type", "Severity", "Location", "Value"], rows)
        body += ("<p>Rotate the credentials above and remove them "
                 "from the scanned files.</p>")
    return heading + meta + body


_SECTIONS = {
    "headers": _headers_section,
    "logs": _logs_section,
    "secrets": _secrets_section,
}


def render_html(document) -> str:
    """Render a validated JSON report document as standalone HTML.

    Raises ``ValueError`` (via :func:`.report.validate_report`) for a
    document that is not a usable schema-1 report — including one
    still carrying an unredacted secret value.
    """
    validate_report(document)
    tool = document.get("tool") or {}
    modules = document.get("modules") or {}
    sections = "".join(
        _SECTIONS[name](modules[name])
        for name in _SECTIONS if isinstance(modules.get(name), dict))
    complete = "complete" if document.get("complete") else "incomplete"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" \
content="default-src 'none'; style-src 'unsafe-inline'">
<title>SentinelKit report — {_esc(complete)} scan</title>
<style>
{_CSS}
</style>
</head>
<body>
<h1>SentinelKit security report</h1>
<p class="meta">Generated {_esc(document.get("generated_at"))} · \
{_esc(tool.get("name", "sentinelkit"))} \
{_esc(tool.get("version"))} · schema \
{_esc(document.get("schema_version"))} · {_esc(complete)} scan</p>
{_errors_section(document)}
<h2>Unified risk</h2>
{_risk_section(document)}
{_summary_section(document)}
{sections}
<footer>Generated by SentinelKit. Secret values are redacted; \
this file contains no scripts and loads no external resources.</footer>
</body>
</html>
"""


def write_html_report(document, path) -> Path:
    """Write ``document`` as standalone HTML to ``path`` atomically.

    Parent directories are created and the file is renamed over the
    target from a temporary sibling, matching ``write_report`` for
    JSON. Returns the path written.
    """
    text = render_html(document)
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

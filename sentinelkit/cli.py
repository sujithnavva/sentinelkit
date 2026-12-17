"""SentinelKit command-line interface."""
import argparse
import json
import sys

from . import __version__
from .logs import DEFAULT_THRESHOLD, analyze_file
from .html_report import write_html_report
from .report import build_report as build_json_report, write_report
from .risk import unified_risk
from .secrets import analyze_path as analyze_secrets_path
from .headers import (
    DEFAULT_TIMEOUT,
    FetchError,
    build_report,
    evaluate_headers,
    fetch_headers,
)

MODULES = {
    "headers": "Score HTTP security headers for a URL",
    "logs": "Detect brute-force patterns in auth/access logs",
    "secrets": "Scan files for leaked secrets (redacted output)",
    "scan": "Run checks together and report one unified risk score",
    "ui": "Launch the local web dashboard (stdlib only)",
}


def _run_headers(args):
    """Fetch a URL and report score, grade, and PASS/MISS per header.

    Exit codes: 0 = every header present, 1 = at least one missing,
    2 = the URL could not be fetched or was invalid.
    """
    try:
        result = fetch_headers(args.url, timeout=args.timeout)
    except (FetchError, ValueError) as exc:
        if args.json:
            print(json.dumps({"module": "headers", "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = evaluate_headers(result.headers)
    report = build_report(result, findings)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = f" (HTTP {result.status})" if result.status else ""
        print(f"{result.url}{status}\n")
        print(f"Score: {report['score']}/100  Grade: {report['grade']}\n")
        for finding in findings:
            mark = "PASS" if finding.present else "MISS"
            print(f"[{mark}] {finding.header} - {finding.why_it_matters}")
            if finding.present:
                print(f"       {finding.value}")
        print(f"\n{report['present']}/{report['total']} security headers present")
    return 0 if report["present"] == report["total"] else 1


def _positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError(
            f"threshold must be at least 1, got {value}")
    return value


def _run_logs(args):
    """Analyze a log file and report brute-force suspects.

    Exit codes: 0 = no suspect at/above threshold, 1 = at least one
    suspect, 2 = the file could not be read or threshold was invalid.
    """
    try:
        report = analyze_file(args.logfile, threshold=args.threshold,
                              allowlist=args.allow)
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"module": "logs", "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Lines: {report['lines']}  Events: {report['events']}  "
              f"Failures: {report['failures']}  Successes: {report['successes']}")
        for suspect in report["suspects"]:
            users = f"; users: {', '.join(suspect['users'])}" if suspect["users"] else ""
            print(f"[ALERT] {suspect['ip']} - {suspect['failures']} failed "
                  f"attempts (severity: {suspect['severity']}{users})")
            if suspect["possible_compromise"]:
                print(f"        WARNING: {suspect['successes_after_failures']} "
                      "successful login(s) from this IP after the failures "
                      "- possible compromise, investigate")
        if not report["suspects"]:
            print(f"No brute-force patterns at or above threshold {report['threshold']}.")
    return 1 if report["suspects"] else 0


def _run_secrets(args):
    """Scan a file or folder for leaked secrets; values stay redacted.

    Folders are scanned recursively, skipping VCS/dependency/build
    directories, binary and oversized files, and symlinks, plus any
    ``--ignore GLOB`` / ``.sentinelignore`` rules.

    Exit codes: 0 = nothing found, 1 = at least one finding,
    2 = the path could not be read or some files errored mid-scan
    (an incomplete scan is never reported as clean).
    """
    try:
        report = analyze_secrets_path(args.path, ignore=args.ignore)
    except OSError as exc:
        if args.json:
            print(json.dumps({"module": "secrets", "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for finding in report["findings"]:
            print(f"[FOUND] {finding['type']} at {finding['file']}:"
                  f"{finding['line']}:{finding['column']} "
                  f"(severity: {finding['severity']}) {finding['value']}")
        for error in report["errors"]:
            print(f"error: {error['file']}: {error['error']}",
                  file=sys.stderr)
        scanned = report["files_scanned"]
        skipped = report["skipped_total"]
        summary = f"Scanned {scanned} file(s)"
        if skipped:
            reasons = ", ".join(
                f"{reason} {count}"
                for reason, count in report["skipped"].items())
            summary += f", skipped {skipped} ({reasons})"
        print(summary + ".")
        if report["findings"]:
            print(f"{report['total']} potential secret(s) found - "
                  "rotate them and remove them.")
        elif not report["errors"]:
            print("Clean. No secrets found.")
    if report["errors"]:
        return 2
    return 1 if report["findings"] else 0



def _run_scan(args):
    """Run any subset of checks and report one unified risk score.

    Exit codes: 0 = unified risk below medium (<25), 1 = medium or
    worse, 2 = no check was requested, a requested check could not
    run, or the --report file could not be written (an incomplete
    scan is never reported as low risk). ``--json`` prints the
    versioned report document; ``--report PATH`` also writes it to a
    file, including when a check failed (``complete: false``).
    """
    reports = []
    errors = {}
    if args.url:
        try:
            result = fetch_headers(args.url, timeout=args.timeout)
            reports.append(build_report(
                result, evaluate_headers(result.headers)))
        except (FetchError, ValueError) as exc:
            errors["headers"] = str(exc)
    if args.logfile:
        try:
            reports.append(analyze_file(
                args.logfile, threshold=args.threshold,
                allowlist=args.allow))
        except (OSError, ValueError) as exc:
            errors["logs"] = str(exc)
    if args.secrets_path:
        try:
            report = analyze_secrets_path(
                args.secrets_path, ignore=args.ignore)
            if report["errors"]:
                errors["secrets"] = (
                    f"{len(report['errors'])} file(s) errored mid-scan; "
                    "scan incomplete")
            else:
                reports.append(report)
        except OSError as exc:
            errors["secrets"] = str(exc)
    if not reports and not errors:
        errors = {"scan": ("nothing to scan: pass at least one of "
                           "--url, --log, or --secrets")}
    document = build_json_report(reports, errors=errors)
    risk = document["risk"]
    report_errors = []
    written = []
    for path, writer, label in (
            (args.report, write_report, "Report"),
            (args.html, write_html_report, "HTML report")):
        if not path:
            continue
        try:
            writer(document, path)
            written.append(f"{label} written to {path}")
        except OSError as exc:
            report_errors.append(
                f"could not write {label.lower()} to {path}: {exc}")
    if args.json:
        print(json.dumps(document, indent=2))
    else:
        if risk:
            for name, entry in risk["modules"].items():
                print(f"{name:8} risk {entry['risk']:3}/100 "
                      f"({entry['level']}) - {entry['detail']}")
            print(f"\nUnified risk: {risk['score']}/100 "
                  f"({risk['level']}), worst module: "
                  f"{risk['worst_module']}")
        for name, message in errors.items():
            print(f"error: {name}: {message}", file=sys.stderr)
        for line in written:
            print(line)
    if report_errors:
        for message in report_errors:
            print(f"error: {message}", file=sys.stderr)
        return 2
    if errors:
        return 2
    return 1 if risk["score"] >= 25 else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sentinelkit",
        description="Unified security checks: headers, logs, and secrets",
    )
    parser.add_argument("--version", action="version",
                        version=f"sentinelkit {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("modules", help="List available check modules")
    headers = sub.add_parser("headers", help=MODULES["headers"])
    headers.add_argument("url", help="URL to check (https:// assumed if omitted)")
    headers.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                         help=f"fetch timeout in seconds (default {DEFAULT_TIMEOUT:g})")
    headers.add_argument("--json", action="store_true",
                         help="print the report as JSON instead of text")
    logs = sub.add_parser("logs", help=MODULES["logs"])
    logs.add_argument("logfile", help="path to the auth/access log to analyze")
    logs.add_argument("--threshold", type=_positive_int, default=DEFAULT_THRESHOLD,
                      help=f"failures from one IP that raise an alert (default {DEFAULT_THRESHOLD})")
    logs.add_argument("--allow", action="append", default=[], metavar="IP/CIDR",
                      help="never alert on this IP or CIDR range "
                           "(repeatable; e.g. --allow 10.0.0.0/8)")
    logs.add_argument("--json", action="store_true",
                      help="print the report as JSON instead of text")
    secrets = sub.add_parser("secrets", help=MODULES["secrets"])
    secrets.add_argument("path", help="file or folder to scan for leaked secrets")
    secrets.add_argument("--ignore", action="append", default=[],
                         metavar="GLOB",
                         help="skip paths matching this glob, e.g. "
                              "'*.log' or 'fixtures/' (repeatable; "
                              ".sentinelignore in the folder also applies)")
    secrets.add_argument("--json", action="store_true",
                         help="print the report as JSON instead of text")
    scan = sub.add_parser("scan", help=MODULES["scan"])
    scan.add_argument("--url", help="also check this URL's security headers")
    scan.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                      help=f"headers fetch timeout in seconds (default {DEFAULT_TIMEOUT:g})")
    scan.add_argument("--log", dest="logfile",
                      help="also analyze this auth/access log")
    scan.add_argument("--threshold", type=_positive_int,
                      default=DEFAULT_THRESHOLD,
                      help=f"failures from one IP that raise an alert (default {DEFAULT_THRESHOLD})")
    scan.add_argument("--allow", action="append", default=[],
                      metavar="IP/CIDR",
                      help="never alert on this IP or CIDR range (repeatable)")
    scan.add_argument("--secrets", dest="secrets_path",
                      help="also scan this file or folder for leaked secrets")
    scan.add_argument("--ignore", action="append", default=[],
                      metavar="GLOB",
                      help="skip secret-scan paths matching this glob (repeatable)")
    scan.add_argument("--json", action="store_true",
                      help="print the versioned JSON report instead of text")
    scan.add_argument("--report", metavar="PATH",
                      help="also write the JSON report to this file "
                           "(parent folders are created)")
    scan.add_argument("--html", metavar="PATH",
                      help="also write a standalone HTML report to "
                           "this file (no scripts, no external assets)")
    ui = sub.add_parser("ui", help=MODULES["ui"])
    ui.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1, localhost only)")
    ui.add_argument("--port", type=int, default=8765,
                    help="port to serve on (default 8765)")
    args = parser.parse_args(argv)
    if args.command == "modules":
        for name, desc in MODULES.items():
            print(f"{name:10} {desc}")
        return 0
    if args.command == "headers":
        return _run_headers(args)
    if args.command == "logs":
        return _run_logs(args)
    if args.command == "secrets":
        return _run_secrets(args)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "ui":
        from .ui import serve
        return serve(host=args.host, port=args.port)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

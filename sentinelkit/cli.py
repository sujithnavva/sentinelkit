"""SentinelKit command-line interface."""
import argparse
import json
import sys

from . import __version__
from .logs import DEFAULT_THRESHOLD, analyze_file
from .secrets import analyze_file as analyze_secrets_file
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
    """Scan one file for leaked secrets; values are always redacted.

    Exit codes: 0 = nothing found, 1 = at least one finding,
    2 = the file could not be read.
    """
    try:
        report = analyze_secrets_file(args.path)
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
            print(f"[FOUND] {finding['type']} at {report['source']}:"
                  f"{finding['line']}:{finding['column']} "
                  f"(severity: {finding['severity']}) {finding['value']}")
        if report["findings"]:
            print(f"{report['total']} potential secret(s) found - "
                  "rotate them and remove from the file.")
        else:
            print("Clean. No secrets found.")
    return 1 if report["findings"] else 0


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
    secrets.add_argument("path", help="file to scan for leaked secrets")
    secrets.add_argument("--json", action="store_true",
                         help="print the report as JSON instead of text")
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
    if args.command == "ui":
        from .ui import serve
        return serve(host=args.host, port=args.port)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

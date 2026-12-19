# SentinelKit

[![tests](https://github.com/sujithnavva/sentinelkit/actions/workflows/tests.yml/badge.svg)](https://github.com/sujithnavva/sentinelkit/actions/workflows/tests.yml)

**Securing systems at scale — one check at a time.**

SentinelKit is a unified, zero-dependency security toolkit that brings
together HTTP header checks, log analysis, and secrets scanning under one
CLI, with a unified risk score and shareable reports.

> Status: Day 12 of a 14-day build. See [ROADMAP.md](ROADMAP.md).

## Install

Zero runtime dependencies — Python 3.10+ standard library only
(config files need 3.11+ for `tomllib`). From a clone:

```bash
pip install .            # provides the `sentinelkit` command
sentinelkit --version
sentinelkit modules
```

Or skip installing and run it in place: `python -m sentinelkit ...`
(every example below works either way — swap `python -m sentinelkit`
for `sentinelkit`).

## Quick start

```bash
python -m sentinelkit --help
python -m sentinelkit modules
python -m sentinelkit headers example.com
python -m sentinelkit headers example.com --json
python -m sentinelkit logs /var/log/auth.log
python -m sentinelkit logs /var/log/auth.log --threshold 5 --json
python -m sentinelkit logs examples/sample-auth.log
python -m sentinelkit logs /var/log/auth.log --allow 10.0.0.0/8
python -m sentinelkit secrets config.py
python -m sentinelkit secrets .env --json
python -m sentinelkit secrets .                 # scan a whole folder
python -m sentinelkit secrets . --ignore '*.log' --ignore 'fixtures/'
python -m sentinelkit scan --url example.com --log /var/log/auth.log --secrets .
python -m sentinelkit scan --log examples/sample-auth.log --json
python -m sentinelkit scan --log examples/sample-auth.log --report report.json
python -m sentinelkit scan --log examples/sample-auth.log --html report.html
python -m sentinelkit ui            # local dashboard at http://127.0.0.1:8765
python -m sentinelkit config        # config file in use + effective settings
python -m sentinelkit --config team.toml scan   # settings/targets from a file
python -m sentinelkit --no-config scan --log examples/sample-auth.log
```

## Headers check

Fetches a URL (https assumed when no scheme is given) and reports PASS/MISS
for six security headers: Strict-Transport-Security, Content-Security-Policy,
X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and
Permissions-Policy. Headers are weighted (HSTS and CSP 25 each,
X-Content-Type-Options and X-Frame-Options 15 each, Referrer-Policy and
Permissions-Policy 10 each) for a 0-100 score and a letter grade
(A >= 90, B >= 80, C >= 70, D >= 60, otherwise F). Add `--json` for a
machine-readable report with per-header weight and points. Exit code is
0 when all are present, 1 when any are missing, and 2 when the URL
cannot be fetched.

## Logs check

Parses auth/access log lines into structured events (source IP — IPv4 or
IPv6, username, success/failure, timestamp where present) and flags any
source IP with at least `--threshold` failures (default 5) as a brute-force
suspect, listing the usernames targeted. Severity scales with the
threshold: medium at the threshold, high at 2x, critical at 4x. If a
suspect IP also has a successful login after its failures, that is flagged
as a possible compromise worth investigating. Known-good sources (monitoring
hosts, NAT gateways, your own scanners) can be exempted with repeatable
`--allow IP/CIDR` flags. Try it on the bundled sample:
`python -m sentinelkit logs examples/sample-auth.log`. Add `--json` for a
machine-readable report. Exit code is 0 when no suspect is found, 1 when at
least one is, and 2 when the file cannot be read or an option is invalid.

## Secrets check

Scans a file — or a whole folder — line by line for leaked credentials: AWS access keys,
GitHub and Slack tokens, Stripe live keys, Google API keys, JWTs, bearer
tokens, private-key headers, and generic `password = "..."` / `API_KEY=...`
assignments. Findings report only the type, line:column, and severity
(medium/high/critical) — the value itself is never printed or stored, only
`[REDACTED]`, so output is safe to paste into an issue. Obvious placeholders
(`your-key-here`, `changeme`, `${ENV}` lookups) are ignored, and a key that
matches a specific pattern is reported once under that type, not again as a
generic assignment. Add `--json` for a machine-readable report.

Point it at a folder to scan recursively: VCS, dependency, cache, and build
directories (`.git`, `node_modules`, `.venv`, `__pycache__`, ...) are pruned,
binary and over-5 MiB files are skipped, and symlinks are never followed —
but hidden files like `.env` are scanned. Extra rules come from repeatable
`--ignore GLOB` flags (`'*.log'`, `'fixtures/'`, `'docs/*.md'`) and an
optional `.sentinelignore` file in the scanned folder; a line marked
`sentinelkit:ignore` is skipped, for test fixtures with fake credentials.
The summary reports files scanned and skipped (with reasons). Exit code is
0 when clean, 1 when anything is found, and 2 when the path cannot be read
or some files errored mid-scan — an incomplete scan is never called clean,
which makes it safe to gate CI on.

## Unified risk score (`scan`)

`scan` runs any subset of the three checks together and reduces them to
one 0-100 risk score (higher is worse). Each module first gets its own
risk: headers invert their score (`100 - score`); logs take the worst
brute-force suspect (medium 40, high 70, critical 100, +5 per extra
suspect, +15 if a possible compromise is flagged); secrets take the
worst finding (medium 30, high 60, critical 90, +5 per extra finding),
all capped at 100. The unified score blends the worst module with the
weighted mean of the modules that ran (headers 0.30, logs 0.35, secrets
0.35): `round(0.5 * worst + 0.5 * weighted_mean)` — so one critical
finding cannot be diluted away by two clean checks. Levels: 0 none,
1-24 low, 25-49 medium, 50-74 high, 75-100 critical. Pass any of
`--url`, `--log`, `--secrets` (with the usual `--threshold`/`--allow`/
`--ignore` options) and `--json` for the full breakdown plus each
module report. Exit code is 0 below medium, 1 at medium or worse, and
2 when nothing was requested or a requested check could not run — an
incomplete scan is never reported as low risk.

## JSON report

`scan --json` prints a versioned report document (`schema_version: "1.0"`)
and `scan --report PATH` writes the same document to a file (parent
folders are created, and the write is atomic, so CI never reads a
half-written report). The document carries provenance (`tool`,
`generated_at` in UTC), a `summary` with the risk score/level, modules
run and failed, and finding counts, the unified `risk` breakdown, and
each module report under `modules` (also as the `reports` list). If a
requested check fails, the report is still written with
`complete: false` and the failure named under `errors` — a partial scan
is never dressed up as a clean one, and the exit code stays 2. Secret
values are force-redacted in the report even if a module report somehow
carried one, so the file is safe to attach to an issue or keep as a CI
artifact. Within a schema major version fields are only added, never
renamed or removed; `sentinelkit.report.read_report` loads and validates
a report file for other tools (the HTML renderer reads this format).

## HTML report

`scan --html PATH` writes the same report document as a single
standalone HTML file: unified risk score with a per-module breakdown,
summary counts, and a section per check (header PASS/MISS table,
brute-force suspects with possible-compromise warnings, redacted
secret findings). It is safe to attach to an issue or keep as a CI
artifact and open offline — all CSS is inline, there is no JavaScript
and nothing is loaded from outside the file (a
`Content-Security-Policy: default-src 'none'` meta tag enforces that
in the browser), and every value from the scan (URL, log usernames
and IPs, file paths, error messages) is HTML-escaped. Secret values
stay `[REDACTED]`; a report still carrying an unredacted value is
refused rather than rendered. If a requested check fails, the HTML is
still written, labelled an incomplete scan with the failed checks
named at the top, and the exit code stays 2. `--html` and `--report`
can be used together; `sentinelkit.html_report.render_html` renders a
report document for other tools.

## Config file

Drop a `sentinelkit.toml` in your project root and every command picks
it up automatically — no more repeating the same flags. Precedence is
command-line flag > config file > built-in default, so a one-off run can
always override the file; `--config PATH` loads a different file and
`--no-config` ignores the file entirely (handy in CI).
`python -m sentinelkit config` prints the file in use and the effective
settings. See [examples/sentinelkit.toml](examples/sentinelkit.toml):

```toml
[headers]
timeout = 5

[logs]
threshold = 5
allow = ["10.0.0.0/8"]

[secrets]
ignore = ["*.log", "fixtures/"]

[scan]               # plain `sentinelkit scan` then runs these
url = "example.com"
log = "/var/log/auth.log"
secrets = "."
report = "report.json"
html = "report.html"

[ui]
host = "127.0.0.1"
port = 8765
```

Every value is optional. Repeatable flags (`--allow`, `--ignore`)
replace the config list rather than merging with it. Unknown sections
or keys and wrong-typed values are an error (exit 2), so a typo like
`treshold` fails loudly instead of being silently ignored. Parsing uses
the stdlib `tomllib`, so config files need Python 3.11+; everything
else still runs on 3.10 with flags only.

## Web UI

```bash
python -m sentinelkit ui                 # http://127.0.0.1:8765
python -m sentinelkit ui --port 9000     # custom port
```

A local dashboard for all three checks — headers grade/score cards, log
brute-force findings with severity, and redacted secrets results, each
with JSON view/download. Built on Python's stdlib `http.server` only, so
the zero-dependency promise holds: no installs, no CDN, no external
assets. Binds `127.0.0.1` by default (localhost only); pasted input is
capped at 1 MB and file scans at 5 MB. API: `POST /api/headers`,
`POST /api/logs`, `POST /api/secrets`, `GET /api/health`.

<!-- Screenshot placeholder: add dashboard screenshot here (docs/ui.png) -->

## Examples

Bundled sample data, so you can see real output before pointing it at
your own systems:

```bash
$ python -m sentinelkit logs examples/sample-auth.log
Lines: 21  Events: 20  Failures: 17  Successes: 3
[ALERT] 203.0.113.7 - 12 failed attempts (severity: high; users: admin, root, test)
        WARNING: 1 successful login(s) from this IP after the failures - possible compromise, investigate
# exit code 1 — a suspect was found
```

```bash
# One unified risk score + shareable reports from the same sample:
python -m sentinelkit scan --log examples/sample-auth.log
python -m sentinelkit scan --log examples/sample-auth.log --report report.json --html report.html

# Gate CI on a clean secrets scan (exit 1 = findings, 2 = scan incomplete):
python -m sentinelkit secrets . --ignore '*.log' --ignore 'fixtures/'

# Settings from a file instead of flags (see examples/sentinelkit.toml):
cp examples/sentinelkit.toml sentinelkit.toml
python -m sentinelkit config
```

## Development / CI

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the suite on Python 3.10-3.13, installs the
package, and smoke-tests the `sentinelkit` console script against the
bundled sample log; the 3.12 job also builds the wheel. Dependabot
keeps the workflow actions current.

Built by [Sujith Kumar Navva](https://github.com/sujithnavva) — Cybersecurity Engineer.

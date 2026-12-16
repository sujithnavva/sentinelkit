# SentinelKit — 14-day build roadmap

Start: 2026-12-08 · Finish: 2026-12-21 · 2-3 meaningful commits per day
(feature / tests / docs). Final deliverable: project report.

| Day | Date | Milestone | Status |
|---|---|---|---|
| 1 | Dec 8 | Scaffold, core CLI, module registry, tests | ✅ done |
| 2 | Dec 9 | Headers module: fetch + evaluate | ✅ done |
| 3 | Dec 10 | Headers scoring, grades, JSON output | ✅ done |
| 4 | Dec 11 | Logs module: parser + brute-force detection | ✅ done |
| 5 | Dec 12 | Logs: thresholds, sample data, edge cases | ✅ done |
| 6 | Dec 13 | Secrets module: patterns + redaction | ✅ done |
| 7 | Dec 14 | Secrets: folder scan, ignore rules, exit codes | ✅ done |
| 8 | Dec 15 | Unified risk score across modules | ✅ done |
| 9 | Dec 16 | JSON report generator | ✅ done |
| 10 | Dec 17 | HTML report generator | 🟡 partially delivered early: web UI dashboard (Dec 14) renders results in-browser; standalone HTML report file still planned |
| 11 | Dec 18 | Config file + CLI polish |  |
| 12 | Dec 19 | CI, packaging, README examples |  |
| 13 | Dec 20 | Hardening: edge cases, docs, demo data |  |
| 14 | Dec 21 | Final report, release notes, wrap-up |  |

## Added scope
- Dec 14: local web UI (`python -m sentinelkit ui`, stdlib only) — ✅ done ahead of Day 10.

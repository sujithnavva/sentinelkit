"""Unified risk score across SentinelKit modules.

Each module report is first reduced to a 0-100 *risk* score (higher is
worse; 0 means nothing found):

- headers: ``100 - score`` — the weighted header score inverted, so a
  site missing every header is risk 100 and a perfect site is risk 0.
- logs: the worst brute-force suspect sets the base (medium 40, high 70,
  critical 100); each additional suspect adds 5 and a possible compromise
  (successful login after failures) adds 15, capped at 100.
- secrets: the worst finding sets the base (medium 30, high 60,
  critical 90); each additional finding adds 5, capped at 100. A single
  leaked critical credential is therefore already high risk on its own.

The unified score blends the worst module with the weighted mean of the
modules that ran (headers 0.30, logs 0.35, secrets 0.35, renormalised
when a module is absent)::

    unified = round(0.5 * worst + 0.5 * weighted_mean)

Blending with the worst module stops one critical finding from being
diluted away by two clean checks, while the weighted mean still rewards
fixing problems in every module. Levels: 0 none, 1-24 low, 25-49
medium, 50-74 high, 75-100 critical.
"""

WEIGHTS = {"headers": 0.30, "logs": 0.35, "secrets": 0.35}

_LOG_BASE = {"medium": 40, "high": 70, "critical": 100}
_SECRET_BASE = {"medium": 30, "high": 60, "critical": 90}
_EXTRA_FINDING = 5
_COMPROMISE_BONUS = 15


def risk_level(score: int) -> str:
    """Level band for a 0-100 risk score."""
    if isinstance(score, bool) or not isinstance(score, int):
        raise ValueError(f"risk score must be an integer, got {score!r}")
    if not 0 <= score <= 100:
        raise ValueError(f"risk score out of range: {score!r} (expected 0-100)")
    if score == 0:
        return "none"
    if score < 25:
        return "low"
    if score < 50:
        return "medium"
    if score < 75:
        return "high"
    return "critical"


def _severity_base(severity, table, module):
    try:
        return table[severity]
    except (KeyError, TypeError):
        raise ValueError(
            f"{module} report has unknown severity {severity!r}") from None


def _headers_risk(report):
    score = report.get("score")
    if isinstance(score, bool) or not isinstance(score, int) \
            or not 0 <= score <= 100:
        raise ValueError(
            f"headers report has invalid score {score!r} (expected 0-100)")
    missing = report.get("total", 0) - report.get("present", 0) \
        if isinstance(report.get("total"), int) else None
    detail = f"header score {score}/100"
    if missing:
        detail += f", {missing} header(s) missing"
    return 100 - score, detail


def _logs_risk(report):
    suspects = report.get("suspects")
    if not isinstance(suspects, list):
        raise ValueError("logs report is missing its suspects list")
    if not suspects:
        return 0, "no brute-force suspects"
    bases = [_severity_base(s.get("severity"), _LOG_BASE, "logs")
             for s in suspects]
    compromised = any(s.get("possible_compromise") for s in suspects)
    risk = max(bases) + _EXTRA_FINDING * (len(suspects) - 1)
    if compromised:
        risk += _COMPROMISE_BONUS
    worst = max(suspects, key=lambda s: _LOG_BASE[s["severity"]])
    detail = (f"{len(suspects)} brute-force suspect(s), "
              f"worst severity {worst['severity']}")
    if compromised:
        detail += ", possible compromise flagged"
    return min(risk, 100), detail


def _secrets_risk(report):
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("secrets report is missing its findings list")
    if report.get("errors"):
        # An incomplete scan must not read as low risk.
        raise ValueError(
            "secrets report has scan errors; risk would be understated")
    if not findings:
        return 0, "no secrets found"
    bases = [_severity_base(f.get("severity"), _SECRET_BASE, "secrets")
             for f in findings]
    risk = max(bases) + _EXTRA_FINDING * (len(findings) - 1)
    worst = max(findings, key=lambda f: _SECRET_BASE[f["severity"]])
    detail = (f"{len(findings)} secret finding(s), "
              f"worst severity {worst['severity']}")
    return min(risk, 100), detail


_REDUCERS = {
    "headers": _headers_risk,
    "logs": _logs_risk,
    "secrets": _secrets_risk,
}


def module_risk(report: dict) -> dict:
    """Reduce one module report to ``{module, risk, level, detail}``."""
    if not isinstance(report, dict):
        raise ValueError(f"module report must be a dict, got {report!r}")
    module = report.get("module")
    if module not in _REDUCERS:
        raise ValueError(f"unknown module in report: {module!r}")
    if "error" in report:
        raise ValueError(f"{module} report is an error, not a result: "
                         f"{report['error']}")
    risk, detail = _REDUCERS[module](report)
    return {"module": module, "risk": risk, "level": risk_level(risk),
            "detail": detail}


def unified_risk(reports) -> dict:
    """Combine module reports into one 0-100 unified risk score.

    Accepts any non-empty subset of the headers/logs/secrets reports, at
    most one per module. Returns a JSON-serializable dict with the score,
    its level, the per-module breakdown, and the worst module — the shape
    the Day 9 report generator will embed.
    """
    reports = list(reports)
    if not reports:
        raise ValueError("unified risk needs at least one module report")
    breakdown = {}
    for report in reports:
        entry = module_risk(report)
        if entry["module"] in breakdown:
            raise ValueError(
                f"duplicate {entry['module']} report in unified risk")
        breakdown[entry["module"]] = entry
    total_weight = sum(WEIGHTS[name] for name in breakdown)
    weighted_mean = sum(
        WEIGHTS[name] * entry["risk"]
        for name, entry in breakdown.items()) / total_weight
    worst_module = max(breakdown, key=lambda name: breakdown[name]["risk"])
    worst = breakdown[worst_module]["risk"]
    score = round(0.5 * worst + 0.5 * weighted_mean)
    return {
        "score": score,
        "level": risk_level(score),
        "worst_module": worst_module,
        "modules": {name: breakdown[name] for name in WEIGHTS
                    if name in breakdown},
    }

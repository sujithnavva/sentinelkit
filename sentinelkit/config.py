"""Optional TOML configuration for SentinelKit.

A ``sentinelkit.toml`` file in the current directory is picked up
automatically (disable with ``--no-config``, or point ``--config`` at
another file). Every value is optional; precedence is:

    command-line flag  >  config file  >  built-in default

Example::

    [headers]
    timeout = 5

    [logs]
    threshold = 3
    allow = ["10.0.0.0/8"]

    [secrets]
    ignore = ["*.log", "fixtures/"]

    [scan]
    url = "example.com"
    log = "/var/log/auth.log"
    secrets = "."
    report = "report.json"
    html = "report.html"

    [ui]
    host = "127.0.0.1"
    port = 8765

Unknown sections or keys are an error, so a typo (``treshold``) fails
loudly instead of being silently ignored. Parsing uses the stdlib
``tomllib`` (Python 3.11+); the rest of SentinelKit needs only 3.10,
so on 3.10 a config file raises a clear error rather than being
half-parsed.
"""
from __future__ import annotations

import os

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

CONFIG_FILENAME = "sentinelkit.toml"

# section -> {key: kind}; kind drives validation in _validate_value.
_SCHEMA = {
    "headers": {"timeout": "positive_number"},
    "logs": {"threshold": "positive_int", "allow": "string_list"},
    "secrets": {"ignore": "string_list"},
    "scan": {"url": "string", "log": "string", "secrets": "string",
             "report": "string", "html": "string"},
    "ui": {"host": "string", "port": "port"},
}


class ConfigError(ValueError):
    """The config file exists but cannot be used."""


def discover_config(cwd=None):
    """Return the auto-discovered config path in ``cwd``, or None."""
    path = os.path.join(cwd or os.getcwd(), CONFIG_FILENAME)
    return path if os.path.isfile(path) else None


def _validate_value(section, key, value, kind):
    where = f"[{section}] {key}"
    # bool is a subclass of int; True is never a valid number here.
    if kind == "positive_int":
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ConfigError(f"{where} must be an integer >= 1, got {value!r}")
    elif kind == "positive_number":
        if (isinstance(value, bool)
                or not isinstance(value, (int, float)) or value <= 0):
            raise ConfigError(f"{where} must be a number > 0, got {value!r}")
        value = float(value)
    elif kind == "port":
        if (isinstance(value, bool) or not isinstance(value, int)
                or not 1 <= value <= 65535):
            raise ConfigError(
                f"{where} must be an integer 1-65535, got {value!r}")
    elif kind == "string":
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"{where} must be a non-empty string, got {value!r}")
    elif kind == "string_list":
        if (not isinstance(value, list)
                or not all(isinstance(item, str) and item.strip()
                           for item in value)):
            raise ConfigError(
                f"{where} must be a list of non-empty strings, got {value!r}")
        value = list(value)
    return value


def validate_config(data):
    """Validate parsed TOML ``data`` and return a clean config dict.

    The result always has every section (possibly empty), so callers can
    use ``config["logs"].get("threshold")`` without KeyError guards.
    """
    if not isinstance(data, dict):
        raise ConfigError("config must be a TOML table of sections")
    config = {section: {} for section in _SCHEMA}
    for section, values in data.items():
        if section not in _SCHEMA:
            known = ", ".join(sorted(_SCHEMA))
            raise ConfigError(
                f"unknown section [{section}] (known sections: {known})")
        if not isinstance(values, dict):
            raise ConfigError(f"[{section}] must be a table, got {values!r}")
        for key, value in values.items():
            if key not in _SCHEMA[section]:
                known = ", ".join(sorted(_SCHEMA[section]))
                raise ConfigError(
                    f"unknown key {key!r} in [{section}] (known keys: {known})")
            config[section][key] = _validate_value(
                section, key, value, _SCHEMA[section][key])
    return config


def empty_config():
    """A validated config with no values set."""
    return validate_config({})


def load_config(path=None, cwd=None):
    """Load config from ``path``, else auto-discover in ``cwd``.

    Returns ``(config, path_used_or_None)``. An explicitly named file
    that is missing or invalid raises :class:`ConfigError`; a missing
    auto-discovered file simply means "no config".
    """
    explicit = path is not None
    if not explicit:
        path = discover_config(cwd)
        if path is None:
            return empty_config(), None
    if tomllib is None:
        raise ConfigError(
            f"{path}: config files need Python 3.11+ (stdlib tomllib); "
            "pass options as command-line flags instead")
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}") from None
    except OSError as exc:
        raise ConfigError(f"could not read config file {path}: {exc}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from None
    try:
        return validate_config(data), path
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from None

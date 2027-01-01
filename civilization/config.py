"""Project configuration (.civilization.toml) with strict secret rejection.

Configuration is intentionally small and safe:

* Only documented keys are accepted; typos fail loudly with a hint.
* Secrets (tokens, passwords, private keys) are rejected at load time and are
  never stored in config files, reports, or logs.
* Values are masked defensively when rendered by ``civilization config show``.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

from .common import ROOT, CivilizationError

CONFIG_FILENAME = ".civilization.toml"
MAX_CONFIG_BYTES = 2 * 1024 * 1024
LOG_FORMATS = ("text", "json")
CONTAINER_ENGINES = ("auto", "docker", "podman")
EXECUTION_POLICIES = ("default", "require-sandbox", "strict")

DEFAULTS: dict[str, Any] = {
    "workspace": None,
    "base": "auto",
    "command_timeout": 600,
    "test_timeout": 600,
    "log_format": "text",
    "publish": {
        "auto_rebase": False,
        "draft": False,
        "labels": [],
        "reviewers": [],
    },
    "review": {
        "sandbox": False,
        "container_sandbox": False,
        "container_image": None,
        "container_engine": "auto",
    },
    "security": {
        "execution_policy": "default",
        "require_sandbox": False,
        "allow_external_templates": False,
        "plugins_enabled": False,
        "plugin_allowlist": [],
        "legacy_host_acknowledged": False,
    },
    "pqc": {
        "profile": "default",
        "require_native_backend": False,
        "allowed_backends": [],
        "require_signed_workorders": False,
        "require_verified_signatures": False,
        "allow_unverified_signatures": False,
        "allow_reference_dem": True,
        "allow_pq_ots": True,
    },
    "governance": {
        "mode": "legacy",
        "approval_policy_version": "cloud-civilization/approval-policy/v1",
        "checkpoint_interval": 25,
        "allow_reference_signatures": False,
        "approval_ttl_seconds": 86400,
    },
}

_TOP_LEVEL_TYPES: dict[str, tuple[type, ...]] = {
    "workspace": (str, type(None)),
    "base": (str,),
    "command_timeout": (int,),
    "test_timeout": (int,),
    "log_format": (str,),
    "publish": (dict,),
    "review": (dict,),
    "security": (dict,),
    "pqc": (dict,),
    "governance": (dict,),
}

_NESTED_TYPES: dict[str, dict[str, tuple[type, ...]]] = {
    "publish": {
        "auto_rebase": (bool,),
        "draft": (bool,),
        "labels": (list,),
        "reviewers": (list,),
    },
    "review": {
        "sandbox": (bool,),
        "container_sandbox": (bool,),
        "container_image": (str, type(None)),
        "container_engine": (str,),
    },
    "security": {
        "execution_policy": (str,),
        "require_sandbox": (bool,),
        "allow_external_templates": (bool,),
        "plugins_enabled": (bool,),
        "plugin_allowlist": (list,),
        "legacy_host_acknowledged": (bool,),
    },
    "pqc": {
        "profile": (str,),
        "require_native_backend": (bool,),
        "allowed_backends": (list,),
        "require_signed_workorders": (bool,),
        "require_verified_signatures": (bool,),
        "allow_unverified_signatures": (bool,),
        "allow_reference_dem": (bool,),
        "allow_pq_ots": (bool,),
    },
    "governance": {
        "mode": (str,),
        "approval_policy_version": (str,),
        "checkpoint_interval": (int,),
        "allow_reference_signatures": (bool,),
        "approval_ttl_seconds": (int,),
    },
}

_SECRET_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|private[-_]?key|api[-_]?key|credential|authorization)",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
)


class ConfigError(CivilizationError):
    """Raised when .civilization.toml is missing, malformed, or unsafe."""

    def __init__(self, message: str, hint: str | None = None, *, code: str | None = None):
        super().__init__(
            message,
            hint=hint
            or "Fix the reported keys in .civilization.toml or run 'civilization config show'.",
            code=code,
        )


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in ("'", '"'):
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
            continue
        if char == "#" and quote is None:
            return line[:index]
    return line


def _split_top_level(text: str, separator: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\" and quote == '"':
            current.append(char)
            escaped = True
            continue
        if char in ("'", '"'):
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
            current.append(char)
            continue
        if quote is None:
            if char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1
            if char == separator and depth == 0:
                parts.append("".join(current).strip())
                current = []
                continue
        current.append(char)
    parts.append("".join(current).strip())
    return parts


def _parse_scalar(raw: str) -> Any:
    value = raw.strip()
    if not value:
        raise ConfigError("empty value in .civilization.toml")
    if value.startswith("{") and value.endswith("}"):
        inline: dict[str, Any] = {}
        body = value[1:-1].strip()
        if not body:
            return inline
        for item in _split_top_level(body, ","):
            key_value = _split_top_level(item, "=")
            if len(key_value) != 2:
                raise ConfigError(f"invalid inline table entry: {item!r}")
            key = key_value[0].strip().strip("'\"")
            inline[key] = _parse_scalar(key_value[1])
        return inline
    if value.startswith("[") and value.endswith("]"):
        body = value[1:-1].strip()
        if not body:
            return []
        return [_parse_scalar(item) for item in _split_top_level(body, ",") if item]
    if value.startswith('"') or value.startswith("'"):
        if len(value) < 2 or value[-1] != value[0]:
            raise ConfigError(f"unterminated string in .civilization.toml: {value!r}")
        if value[0] == "'":
            return value[1:-1]
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid string in .civilization.toml: {value!r}") from exc
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    numeric = value.replace("_", "")
    if re.fullmatch(r"[+-]?\d+", numeric):
        return int(numeric)
    raise ConfigError(
        f"unsupported TOML value in .civilization.toml: {value!r} "
        "(use strings, integers, booleans, arrays, or tables)"
    )


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Parse the small TOML subset used by .civilization.toml on Python 3.10."""
    data: dict[str, Any] = {}
    current: dict[str, Any] = data
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue
        try:
            if line.startswith("[["):
                raise ConfigError("arrays of tables are not supported in .civilization.toml")
            if line.startswith("["):
                if not line.endswith("]"):
                    raise ConfigError("unterminated table header")
                header = line[1:-1].strip()
                if not header or not re.fullmatch(r"[A-Za-z0-9_.-]+", header):
                    raise ConfigError(f"invalid table header [{header}]")
                if "." in header:
                    raise ConfigError("nested tables deeper than one level are not supported")
                current = data.setdefault(header, {})
                if not isinstance(current, dict):
                    raise ConfigError(f"table [{header}] conflicts with an earlier value")
                continue
            parts = _split_top_level(line, "=")
            if len(parts) != 2:
                raise ConfigError(f"expected 'key = value', got {line!r}")
            key = parts[0].strip().strip("'\"")
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
                raise ConfigError(f"invalid key {key!r}")
            if "." in key:
                raise ConfigError("dotted keys are not supported; use [table] headers")
            if key in current:
                raise ConfigError(f"duplicate key {key!r}")
            current[key] = _parse_scalar(parts[1])
        except ConfigError as exc:
            raise ConfigError(f"{CONFIG_FILENAME}:{line_number}: {exc}") from exc
    return data


def _parse_toml(text: str) -> dict[str, Any]:
    try:
        import tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        return _parse_toml_fallback(text)
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{CONFIG_FILENAME} is not valid TOML: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ConfigError(f"{CONFIG_FILENAME} must contain a TOML table")
    return parsed


def _scan_secrets(value: Any, location: str = "") -> list[str]:
    problems: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            child = f"{location}.{key_text}" if location else key_text
            if _SECRET_KEY_RE.search(key_text):
                problems.append(
                    f"'{child}' looks like a secret setting; "
                    "do not store secrets in .civilization.toml"
                )
            problems.extend(_scan_secrets(item, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            problems.extend(_scan_secrets(item, f"{location}[{index}]"))
    elif isinstance(value, str):
        for pattern in _SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                problems.append(
                    f"'{location or 'value'}' contains secret-like material; "
                    "use an environment variable or key file instead"
                )
                break
    return problems


def _validate_shape(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key, value in data.items():
        if key not in _TOP_LEVEL_TYPES:
            errors.append(f"unknown key '{key}'")
            continue
        allowed = _TOP_LEVEL_TYPES[key]
        if isinstance(value, bool) and bool not in allowed:
            errors.append(f"'{key}' must be {'/'.join(t.__name__ for t in allowed)}")
            continue
        if not isinstance(value, allowed):
            errors.append(f"'{key}' must be {'/'.join(t.__name__ for t in allowed)}")
            continue
        if key in _NESTED_TYPES:
            if not isinstance(value, dict):
                continue
            if key == "pqc":
                from . import pqc_policy

                errors.extend(pqc_policy.validate_policy_section(value))
                continue
            if key == "governance":
                from . import governance

                errors.extend(governance.validate_governance_section(value))
                continue
            for child_key, child_value in value.items():
                child_path = f"{key}.{child_key}"
                if child_key not in _NESTED_TYPES[key]:
                    errors.append(f"unknown key '{child_path}'")
                    continue
                child_allowed = _NESTED_TYPES[key][child_key]
                if (
                    not isinstance(child_value, child_allowed)
                    or (isinstance(child_value, bool) and bool not in child_allowed)
                ):
                    errors.append(
                        f"'{child_path}' must be "
                        f"{'/'.join(t.__name__ for t in child_allowed)}"
                    )
                    continue
                if child_allowed == (list,) and not all(
                    isinstance(item, str) for item in child_value
                ):
                    errors.append(f"'{child_path}' must be a list of strings")
        if key in ("command_timeout", "test_timeout") and isinstance(value, int):
            if value <= 0:
                errors.append(f"'{key}' must be a positive integer")
        if key == "base" and isinstance(value, str) and not value.strip():
            errors.append("'base' must not be empty")
        if key == "workspace" and isinstance(value, str) and not value.strip():
            errors.append("'workspace' must not be empty")
    log_format = data.get("log_format")
    if isinstance(log_format, str) and log_format not in LOG_FORMATS:
        errors.append("'log_format' must be 'text' or 'json'")
    publish = data.get("publish")
    if isinstance(publish, dict):
        for field in ("labels", "reviewers"):
            items = publish.get(field)
            if isinstance(items, list) and any(
                not isinstance(item, str) or not item.strip() for item in items
            ):
                errors.append(f"'publish.{field}' entries must be non-empty strings")
    review = data.get("review")
    if isinstance(review, dict):
        engine = review.get("container_engine")
        if isinstance(engine, str) and engine not in CONTAINER_ENGINES:
            errors.append("'review.container_engine' must be 'auto', 'docker', or 'podman'")
    security = data.get("security")
    if isinstance(security, dict):
        policy = security.get("execution_policy")
        if isinstance(policy, str) and policy not in EXECUTION_POLICIES:
            errors.append(
                "'security.execution_policy' must be one of: " + ", ".join(EXECUTION_POLICIES)
            )
        allowlist = security.get("plugin_allowlist")
        if isinstance(allowlist, list) and any(
            not isinstance(item, str) or not item.strip() for item in allowlist
        ):
            errors.append("'security.plugin_allowlist' entries must be non-empty strings")
    return errors


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def redact(value: Any) -> Any:
    """Return a copy of *value* with secret-looking keys/strings replaced."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if _SECRET_KEY_RE.search(str(key)):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact(item)
        return redacted
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str) and any(p.search(value) for p in _SECRET_VALUE_PATTERNS):
        return "[REDACTED]"
    return value


CONFIG_TEMPLATE = """# Cloud Civilization project configuration (.civilization.toml)
#
# Uncomment and edit the settings you need. Missing keys use the documented
# defaults; unknown keys are rejected. Never store tokens, passwords, or private
# keys here -- use environment variables or key files instead.
#
# workspace = \"workspace\"          # or env: CLOUD_CIVILIZATION_WORKSPACE
# base = \"auto\"
# command_timeout = 600
# test_timeout = 600
# log_format = \"text\"              # text or json
#
# [publish]
# auto_rebase = false
# draft = false
# labels = []
# reviewers = []
#
# [review]
# sandbox = false
# container_sandbox = false
# container_image = \"python:3.12-slim\"
# container_engine = \"auto\"        # auto, docker, or podman
#
# [security]
# execution_policy = \"default\"     # default, require-sandbox, or strict
# require_sandbox = false          # fail closed unless commands run isolated
# allow_external_templates = false # opt-in for legacy out-of-dir files[].from
# plugins_enabled = false          # opt-in for third-party entry-point plugins
# plugin_allowlist = []            # distribution names allowed to load entry points
# legacy_host_acknowledged = false # explicit ack for unsafe host execution
#
# [pqc]
# profile = \"default\"               # default or strict (strict requires native + verified signatures)
# require_native_backend = false
# allowed_backends = []             # e.g. [\"pqcrypto\"]; empty allows all
# require_signed_workorders = false
# require_verified_signatures = false
# allow_unverified_signatures = false
# allow_reference_dem = true
# allow_pq_ots = true
#
# [governance]
# mode = \"legacy\"                     # legacy, governed, or governed-strict
# approval_policy_version = \"cloud-civilization/approval-policy/v1\"
# checkpoint_interval = 25            # signed ledger checkpoint interval (0 disables periodic)
# allow_reference_signatures = false  # non-production reference ML-DSA signatures (forbidden in strict)
# approval_ttl_seconds = 86400        # default approval expiry (0 requires explicit expires_at/ttl)
"""


def render_config_template() -> str:
    """Return a commented, validated .civilization.toml starter file."""
    return CONFIG_TEMPLATE


def init_project(directory=None, force: bool = False) -> dict[str, Any]:
    """Create a starter ``.civilization.toml`` in *directory* (default cwd).

    Refuses to overwrite an existing file unless *force* is true. The generated
    template is validated before writing so it can never contain secrets or
    invalid keys.
    """
    target_dir = Path(directory or ".").expanduser().resolve()
    if target_dir.exists() and not target_dir.is_dir():
        raise ConfigError(f"init target is not a directory: {target_dir}")
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ConfigError(f"cannot create {target_dir}: {exc}") from exc

    config_path = target_dir / CONFIG_FILENAME
    existed = config_path.exists()
    if existed and not force:
        raise ConfigError(
            f"{CONFIG_FILENAME} already exists: {config_path}",
            hint="Re-run with --force to overwrite the existing file.",
            code="file_exists",
        )

    template = render_config_template()
    parsed = _parse_toml(template)
    errors = [*_scan_secrets(parsed), *_validate_shape(parsed)]
    if errors:  # pragma: no cover - guards the bundled template itself
        raise ConfigError("internal error: bundled config template is invalid: " + "; ".join(errors))

    try:
        config_path.write_text(template, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise ConfigError(f"cannot write {config_path}: {exc}") from exc

    return {
        "status": "ok",
        "action": "init",
        "directory": str(target_dir),
        "config_path": str(config_path),
        "config_file": CONFIG_FILENAME,
        "created": not existed,
        "overwritten": existed,
        "next_steps": [
            f"Edit {CONFIG_FILENAME} to enable project settings (optional).",
            "Run 'civilization doctor' to verify tools and authentication.",
        ],
    }


def find_config_path(start=None) -> Path:
    """Locate .civilization.toml in *start* (default cwd) or the project root."""
    anchor = Path(start).expanduser().resolve() if start else Path.cwd()
    local = anchor / CONFIG_FILENAME
    if local.is_file():
        return local
    root_candidate = Path(ROOT) / CONFIG_FILENAME
    if root_candidate.is_file():
        return root_candidate
    return local


def load_config(path=None, root=None) -> dict[str, Any]:
    """Load and validate configuration, returning defaults merged with user values.

    A missing file is not an error; effective values are the documented defaults.
    """
    if path is not None:
        config_path = Path(path).expanduser().resolve()
    elif root is not None:
        config_path = (Path(root).expanduser().resolve() / CONFIG_FILENAME)
    else:
        config_path = find_config_path()

    result: dict[str, Any] = {
        "path": str(config_path),
        "found": False,
        "values": {},
        "defaults": copy.deepcopy(DEFAULTS),
        "effective": copy.deepcopy(DEFAULTS),
    }
    if not config_path.exists():
        return result
    if config_path.is_dir():
        raise ConfigError(f"config path is a directory, not a file: {config_path}")
    try:
        if config_path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(
                f"config file exceeds maximum size of {MAX_CONFIG_BYTES} bytes: {config_path}"
            )
        text = config_path.read_text(encoding="utf-8-sig")
    except ConfigError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {config_path}: {exc}") from exc

    data = _parse_toml(text)
    secret_problems = _scan_secrets(data)
    errors = [*secret_problems, *_validate_shape(data)]
    if errors:
        joined = "; ".join(errors)
        raise ConfigError(f"invalid {CONFIG_FILENAME}: {joined}")
    result["found"] = True
    result["values"] = redact(data)
    result["effective"] = redact(_deep_merge(DEFAULTS, data))
    return result


def apply_cli_defaults(args, config_data: dict[str, Any]) -> None:
    """Apply config values where the CLI flag was not explicitly provided."""
    effective = config_data.get("effective") or {}
    if getattr(args, "workspace", None) in (None, "") and effective.get("workspace"):
        args.workspace = effective["workspace"]
    if getattr(args, "log_format", None) in (None, "") and effective.get("log_format"):
        args.log_format = effective["log_format"]

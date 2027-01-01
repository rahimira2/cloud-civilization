"""Optional rule plugins for Reviewer and PQC scanner.

Plugins are discovered through Python entry points so the core package keeps
zero required dependencies:

* ``civilization.reviewer_rules`` -- callable (or iterable) returning reviewer
  rule mappings/objects.
* ``civilization.pqc_scanner_rules`` -- callable (or iterable) returning
  scanner rule mappings/objects.

Plugin loading is **opt-in and allowlisted** (SEC-04): by default no entry
point is loaded and executed.  Operators enable plugins explicitly via
``--enable-plugins`` / ``[security] plugins_enabled = true`` /
``CLOUD_CIVILIZATION_ENABLE_PLUGINS=1`` and must list the trusted distribution
names in an allowlist (``--plugin-allowlist`` /
``[security] plugin_allowlist`` / ``CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST``).
Allowlist entries may pin an exact version with ``name==version``.

A rule is a mapping (or object with attributes) using the documented keys. Any
malformed plugin rule is skipped with a warning instead of crashing a scan or
review; plugin failures never bypass the human approval gate.
"""

from __future__ import annotations

import contextlib
import contextvars
import importlib.metadata
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from . import __version__

REVIEWER_GROUP = "civilization.reviewer_rules"
SCANNER_GROUP = "civilization.pqc_scanner_rules"
SEVERITIES = ("critical", "high", "medium", "low")
_RISK_BY_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

ENABLE_PLUGINS_ENV = "CLOUD_CIVILIZATION_ENABLE_PLUGINS"
PLUGIN_ALLOWLIST_ENV = "CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST"
_TRUTHY = {"1", "true", "yes", "on"}

DEFAULT_POLICY: dict[str, Any] = {"enabled": False, "allowlist": []}

_ACTIVE_POLICY: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "civilization_plugin_policy", default=None
)
_ACTIVE_REPORT: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "civilization_plugin_load_report", default=None
)

__all__ = [
    "REVIEWER_GROUP",
    "SCANNER_GROUP",
    "ReviewerRule",
    "ScannerRule",
    "current_policy",
    "load_reviewer_rules",
    "load_scanner_rules",
    "normalize_policy",
    "plugin_load_report",
    "plugin_manifest",
    "policy_from_env",
    "policy_scope",
]


@dataclass(frozen=True)
class ReviewerRule:
    """One additional Reviewer line rule."""

    id: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    message: str
    path_pattern: re.Pattern[str] | None = None


@dataclass(frozen=True)
class ScannerRule:
    """One additional PQC scanner line rule."""

    rule: str
    scheme: str
    category: str
    severity: str
    quantum_risk: str
    pattern: re.Pattern[str]
    recommendation: str
    migration_target: str
    path_pattern: re.Pattern[str] | None = None


def _normalize_distribution_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name or "").strip()).lower()


def normalize_policy(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate and merge a plugin policy over the safe defaults."""
    result: dict[str, Any] = {"enabled": False, "allowlist": []}
    if policy is None:
        return result
    if not isinstance(policy, dict):
        raise ValueError("plugin policy must be a mapping")
    for key, value in policy.items():
        if key not in result:
            raise ValueError(f"unknown plugin policy key: {key!r}")
        if key == "enabled":
            if not isinstance(value, bool):
                raise ValueError("plugin policy 'enabled' must be a boolean")
            result["enabled"] = value
        elif key == "allowlist":
            if not isinstance(value, (list, tuple)) or any(
                not isinstance(item, str) or not item.strip() for item in value
            ):
                raise ValueError(
                    "plugin policy 'allowlist' must be a list of non-empty strings "
                    "(distribution names, optionally pinned as name==version)"
                )
            result["allowlist"] = [item.strip() for item in value]
    return result


def policy_from_env(environ: dict[str, str] | None = None) -> dict[str, Any]:
    """Return the plugin policy derived from environment variables."""
    env = os.environ if environ is None else environ
    enabled = str(env.get(ENABLE_PLUGINS_ENV, "")).strip().lower() in _TRUTHY
    raw_allowlist = str(env.get(PLUGIN_ALLOWLIST_ENV, "") or "")
    allowlist = [item.strip() for item in raw_allowlist.split(",") if item.strip()]
    return normalize_policy({"enabled": enabled, "allowlist": allowlist})


def current_policy() -> dict[str, Any]:
    """Return the active plugin policy, falling back to the env-derived default."""
    active = _ACTIVE_POLICY.get()
    return normalize_policy(active) if active is not None else policy_from_env()


def _empty_report(policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "enabled": bool(policy.get("enabled")),
        "allowlist": list(policy.get("allowlist") or []),
        "plugins": [],
        "skipped": [],
    }


@contextlib.contextmanager
def policy_scope(policy: dict[str, Any] | None) -> Iterator[dict[str, Any]]:
    """Activate *policy* for the duration of the ``with`` block."""
    normalized = normalize_policy(policy)
    token = _ACTIVE_POLICY.set(normalized)
    report_token = _ACTIVE_REPORT.set(_empty_report(normalized))
    try:
        yield normalized
    finally:
        _ACTIVE_POLICY.reset(token)
        _ACTIVE_REPORT.reset(report_token)


def _active_report() -> dict[str, Any]:
    report = _ACTIVE_REPORT.get()
    if report is None:
        report = _empty_report(current_policy())
        _ACTIVE_REPORT.set(report)
    return report


def plugin_load_report() -> dict[str, Any]:
    """Return plugin load metadata for the current policy scope (or defaults)."""
    report = _ACTIVE_REPORT.get()
    if report is None:
        return _empty_report(current_policy())
    return {
        "enabled": bool(report["enabled"]),
        "allowlist": list(report["allowlist"]),
        "plugins": [dict(item) for item in report["plugins"]],
        "skipped": [dict(item) for item in report["skipped"]],
    }


def _distribution_identity(entry_point: Any) -> tuple[str, str | None]:
    dist = getattr(entry_point, "dist", None)
    if dist is not None:
        name = getattr(dist, "name", None) or getattr(dist, "metadata", {}).get("Name")
        version = getattr(dist, "version", None)
        if name:
            return str(name), (str(version) if version else None)
    return str(getattr(entry_point, "name", "<unknown>")), None


def _allowlist_match(distribution: str, version: str | None, allowlist: list[str]) -> bool:
    normalized = _normalize_distribution_name(distribution)
    for item in allowlist:
        if "==" in item:
            name_part, version_part = item.split("==", 1)
            if _normalize_distribution_name(name_part) == normalized:
                return version is not None and version == version_part.strip()
        elif _normalize_distribution_name(item) == normalized:
            return True
    return False


def _get(data: Any, key: str, default: Any = None) -> Any:
    if isinstance(data, dict):
        return data.get(key, default)
    return getattr(data, key, default)


def _compile(value: Any, label: str) -> re.Pattern[str]:
    if isinstance(value, re.Pattern):
        return value
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty regular expression string")
    return re.compile(value)


def _optional_pattern(value: Any, label: str) -> re.Pattern[str] | None:
    if value in (None, ""):
        return None
    return _compile(value, label)


def _text(data: Any, key: str, *, default: str | None = None) -> str:
    value = _get(data, key, default)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value.strip()


def _normalize_reviewer_rule(data: Any) -> ReviewerRule:
    severity = _text(data, "severity").lower()
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of: {', '.join(SEVERITIES)}")
    rule_id = _text(data, "id", default=None) if _get(data, "id") is not None else _text(data, "rule")
    return ReviewerRule(
        id=rule_id,
        severity=severity,
        category=_text(data, "category", default="plugin"),
        pattern=_compile(_get(data, "pattern"), "pattern"),
        message=_text(data, "message"),
        path_pattern=_optional_pattern(_get(data, "path_pattern"), "path_pattern"),
    )


def _normalize_scanner_rule(data: Any) -> ScannerRule:
    severity = _text(data, "severity").lower()
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of: {', '.join(SEVERITIES)}")
    rule_name = _get(data, "rule", _get(data, "id"))
    if not isinstance(rule_name, str) or not rule_name.strip():
        raise ValueError("rule must be a non-empty string")
    quantum_risk = _get(data, "quantum_risk") or _RISK_BY_SEVERITY[severity]
    if quantum_risk not in SEVERITIES:
        raise ValueError(f"quantum_risk must be one of: {', '.join(SEVERITIES)}")
    return ScannerRule(
        rule=rule_name.strip(),
        scheme=_text(data, "scheme"),
        category=_text(data, "category", default="plugin"),
        severity=severity,
        quantum_risk=quantum_risk,
        pattern=_compile(_get(data, "pattern"), "pattern"),
        recommendation=_text(
            data,
            "recommendation",
            default="Review this plugin finding and migrate to an approved post-quantum alternative.",
        ),
        migration_target=_text(
            data, "migration_target", default="review with the plugin author"
        ),
        path_pattern=_optional_pattern(_get(data, "path_pattern"), "path_pattern"),
    )


def _iter_entry_points(group: str) -> list[Any]:
    try:
        discovered = importlib.metadata.entry_points()
    except Exception:  # pragma: no cover - defensive metadata failure
        return []
    if hasattr(discovered, "select"):
        try:
            return list(discovered.select(group=group))
        except Exception:  # pragma: no cover - defensive metadata failure
            return []
    if isinstance(discovered, dict):
        return list(discovered.get(group, []))
    return [ep for ep in discovered if getattr(ep, "group", None) == group]  # pragma: no cover


def _record_skipped(entry_point: Any, group: str, reason: str) -> None:
    report = _active_report()
    distribution, version = _distribution_identity(entry_point)
    report["skipped"].append(
        {
            "distribution": distribution,
            "version": version,
            "entry_point": getattr(entry_point, "name", "<unknown>"),
            "group": group,
            "reason": reason,
        }
    )


def _load_group(group: str, normalize, logger=None) -> list[Any]:
    policy = current_policy()
    report = _active_report()
    report["enabled"] = bool(policy["enabled"])
    report["allowlist"] = list(policy["allowlist"])
    rules: list[Any] = []

    if not policy["enabled"]:
        if logger is not None:
            logger.warn(
                "plugins are disabled by default (SEC-04); enable with --enable-plugins "
                "and an explicit --plugin-allowlist to load third-party rules"
            )
        return rules
    if not policy["allowlist"]:
        if logger is not None:
            logger.warn(
                "plugins enabled but plugin_allowlist is empty; refusing to load any plugins"
            )
        for entry_point in _iter_entry_points(group):
            _record_skipped(entry_point, group, "empty allowlist")
        return rules

    for entry_point in _iter_entry_points(group):
        name = getattr(entry_point, "name", "<unknown>")
        distribution, version = _distribution_identity(entry_point)
        if not _allowlist_match(distribution, version, policy["allowlist"]):
            _record_skipped(entry_point, group, "distribution not in allowlist")
            if logger is not None:
                logger.warn(
                    f"skipping plugin {group}:{name} from unlisted distribution "
                    f"{distribution!r} (add it to plugin_allowlist to opt in)"
                )
            continue
        rule_ids: list[str] = []
        try:
            loaded = entry_point.load()
            raw_rules = loaded() if callable(loaded) else loaded
            if isinstance(raw_rules, (str, bytes, dict)):
                raw_rules = [raw_rules]
            for index, raw in enumerate(raw_rules):
                try:
                    rule = normalize(raw)
                except (TypeError, ValueError, re.error) as exc:
                    if logger is not None:
                        logger.warn(
                            f"skipping invalid plugin rule {group}:{name}[{index}]: {exc}"
                        )
                else:
                    rules.append(rule)
                    rule_ids.append(getattr(rule, "id", None) or getattr(rule, "rule", "?"))
        except Exception as exc:  # noqa: BLE001 - third-party plugin failures must not crash core
            if logger is not None:
                logger.warn(f"failed to load plugin {group}:{name}: {exc}")
            _record_skipped(entry_point, group, f"load failed: {exc}")
            continue
        report["plugins"].append(
            {
                "distribution": distribution,
                "version": version,
                "entry_point": name,
                "group": group,
                "rules": rule_ids,
            }
        )
    return rules


def load_reviewer_rules(logger=None) -> list[ReviewerRule]:
    """Return validated Reviewer rules from allowlisted entry points (opt-in)."""
    return _load_group(REVIEWER_GROUP, _normalize_reviewer_rule, logger=logger)


def load_scanner_rules(logger=None) -> list[ScannerRule]:
    """Return validated PQC scanner rules from allowlisted entry points (opt-in)."""
    return _load_group(SCANNER_GROUP, _normalize_scanner_rule, logger=logger)


def plugin_manifest() -> dict[str, Any]:
    """Return metadata about the plugin API (for explain/doctor/docs)."""
    policy = current_policy()
    return {
        "version": __version__,
        "reviewer_group": REVIEWER_GROUP,
        "scanner_group": SCANNER_GROUP,
        "enabled_by_default": False,
        "policy": policy,
    }

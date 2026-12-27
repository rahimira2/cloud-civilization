"""Optional rule plugins for Reviewer and PQC scanner.

Plugins are discovered through Python entry points so the core package keeps
zero required dependencies:

* ``civilization.reviewer_rules`` -- callable (or iterable) returning reviewer
  rule mappings/objects.
* ``civilization.pqc_scanner_rules`` -- callable (or iterable) returning
  scanner rule mappings/objects.

A rule is a mapping (or object with attributes) using the documented keys. Any
malformed plugin rule is skipped with a warning instead of crashing a scan or
review; plugin failures never bypass the human approval gate.
"""

from __future__ import annotations

import importlib.metadata
import re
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

__all__ = [
    "REVIEWER_GROUP",
    "SCANNER_GROUP",
    "ReviewerRule",
    "ScannerRule",
    "load_reviewer_rules",
    "load_scanner_rules",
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


def _load_group(group: str, normalize, logger=None) -> list[Any]:
    rules: list[Any] = []
    for entry_point in _iter_entry_points(group):
        name = getattr(entry_point, "name", "<unknown>")
        try:
            loaded = entry_point.load()
            raw_rules = loaded() if callable(loaded) else loaded
            if isinstance(raw_rules, (str, bytes, dict)):
                raw_rules = [raw_rules]
            for index, raw in enumerate(raw_rules):
                try:
                    rules.append(normalize(raw))
                except (TypeError, ValueError, re.error) as exc:
                    if logger is not None:
                        logger.warn(
                            f"skipping invalid plugin rule {group}:{name}[{index}]: {exc}"
                        )
        except Exception as exc:  # noqa: BLE001 - third-party plugin failures must not crash core
            if logger is not None:
                logger.warn(f"failed to load plugin {group}:{name}: {exc}")
    return rules


def load_reviewer_rules(logger=None) -> list[ReviewerRule]:
    """Return validated Reviewer rules from installed entry points."""
    return _load_group(REVIEWER_GROUP, _normalize_reviewer_rule, logger=logger)


def load_scanner_rules(logger=None) -> list[ScannerRule]:
    """Return validated PQC scanner rules from installed entry points."""
    return _load_group(SCANNER_GROUP, _normalize_scanner_rule, logger=logger)


def plugin_manifest() -> dict[str, Any]:
    """Return metadata about the plugin API (for explain/doctor/docs)."""
    return {
        "version": __version__,
        "reviewer_group": REVIEWER_GROUP,
        "scanner_group": SCANNER_GROUP,
    }

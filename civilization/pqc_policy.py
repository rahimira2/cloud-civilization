"""Post-quantum cryptography policy enforcement.

The policy is configured under ``[pqc]`` in ``.civilization.toml`` and can be
overridden for a single invocation with ``--require-native`` or
``--allow-reference``.  Library callers can activate a policy for a block of
code with :func:`policy_scope`; without an active policy the backward-compatible
defaults apply (native backends preferred, reference fallback allowed).

Policy keys:

``require_native_backend`` (bool)
    Fail closed instead of falling back to the pure-Python reference backend.
``allowed_backends`` (list of strings)
    Restrict operations to a subset of ``reference``, ``pqcrypto`` and ``oqs``.
    An empty list allows every backend.
``require_signed_workorders`` (bool)
    Builder/Publisher require a trusted Work Order public key and a valid
    signature, even when no trust anchor was passed on the command line.
``allow_reference_dem`` (bool)
    Permit the pure-Python ``reference-dem`` envelope construction.  When
    disabled, envelopes must use ``aes-256-gcm`` (optional ``cryptography``).
``allow_pq_ots`` (bool)
    Permit the reference-only one-time ``pq-ots`` signature scheme.
"""

from __future__ import annotations

import contextlib
import contextvars
from typing import Any, Iterator

from .pqcrypto import PQCryptoError

POLICY_BACKENDS = ("reference", "pqcrypto", "oqs")
NATIVE_BACKENDS = ("pqcrypto", "oqs")

DEFAULT_POLICY: dict[str, Any] = {
    "require_native_backend": False,
    "allowed_backends": [],
    "require_signed_workorders": False,
    "allow_reference_dem": True,
    "allow_pq_ots": True,
}

_BOOL_KEYS = (
    "require_native_backend",
    "require_signed_workorders",
    "allow_reference_dem",
    "allow_pq_ots",
)

_ACTIVE_POLICY: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "civilization_pqc_policy", default=None
)


def default_policy() -> dict[str, Any]:
    """Return a fresh copy of the default policy."""
    return {
        "require_native_backend": False,
        "allowed_backends": [],
        "require_signed_workorders": False,
        "allow_reference_dem": True,
        "allow_pq_ots": True,
    }


def normalize_policy(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate and merge *policy* over the defaults; raise ``PQCryptoError`` on bad values."""
    result = default_policy()
    if policy is None:
        return result
    if not isinstance(policy, dict):
        raise PQCryptoError("PQC policy must be a mapping")
    for key, value in policy.items():
        if key not in result:
            raise PQCryptoError(f"unknown PQC policy key: {key!r}")
        if key in _BOOL_KEYS:
            if not isinstance(value, bool):
                raise PQCryptoError(f"PQC policy '{key}' must be a boolean")
            result[key] = value
        elif key == "allowed_backends":
            if not isinstance(value, (list, tuple)):
                raise PQCryptoError("PQC policy 'allowed_backends' must be a list of strings")
            normalized: list[str] = []
            for item in value:
                if not isinstance(item, str) or item not in POLICY_BACKENDS:
                    raise PQCryptoError(
                        f"PQC policy 'allowed_backends' entries must be one of: "
                        f"{', '.join(POLICY_BACKENDS)}"
                    )
                if item not in normalized:
                    normalized.append(item)
            result["allowed_backends"] = normalized
    if result["require_native_backend"] and result["allowed_backends"]:
        if not any(name in result["allowed_backends"] for name in NATIVE_BACKENDS):
            raise PQCryptoError(
                "PQC policy 'require_native_backend' is enabled but 'allowed_backends' "
                "contains no native backend (pqcrypto/oqs)"
            )
    return result


def validate_policy_section(section: dict[str, Any]) -> list[str]:
    """Return config validation errors for a user-supplied ``[pqc]`` table."""
    errors: list[str] = []
    if not isinstance(section, dict):
        return ["'pqc' must be a table"]
    for key, value in section.items():
        if key not in DEFAULT_POLICY:
            errors.append(f"unknown key 'pqc.{key}'")
            continue
        if key in _BOOL_KEYS:
            if not isinstance(value, bool):
                errors.append(f"'pqc.{key}' must be a boolean")
            continue
        if key == "allowed_backends":
            if not isinstance(value, list):
                errors.append("'pqc.allowed_backends' must be a list of strings")
                continue
            seen: set[str] = set()
            for item in value:
                if not isinstance(item, str) or item not in POLICY_BACKENDS:
                    errors.append(
                        "'pqc.allowed_backends' entries must be one of: "
                        + ", ".join(POLICY_BACKENDS)
                    )
                    break
                if item in seen:
                    errors.append(f"'pqc.allowed_backends' contains duplicate '{item}'")
                    break
                seen.add(item)
    try:
        normalize_policy(section)
    except PQCryptoError as exc:
        errors.append(f"'pqc': {exc}")
    return errors


def policy_from_config(
    section: dict[str, Any] | None = None,
    *,
    require_native: bool = False,
    allow_reference: bool = False,
) -> dict[str, Any]:
    """Build an effective policy from config values and CLI overrides.

    ``--allow-reference`` explicitly re-enables the reference backend, even when
    the config requires a native backend or excludes ``reference`` from
    ``allowed_backends``.  ``--require-native`` enables native-only operation.
    """
    base = default_policy()
    if isinstance(section, dict):
        for key in base:
            if key in section:
                base[key] = section[key]
    policy = normalize_policy(base)
    if allow_reference:
        policy["require_native_backend"] = False
        allowed = list(policy["allowed_backends"])
        if allowed and "reference" not in allowed:
            allowed.append("reference")
        policy["allowed_backends"] = allowed
    if require_native:
        policy["require_native_backend"] = True
    return normalize_policy(policy)


def current_policy() -> dict[str, Any]:
    """Return the active policy (or the defaults outside a scope)."""
    active = _ACTIVE_POLICY.get()
    return normalize_policy(active) if active is not None else default_policy()


@contextlib.contextmanager
def policy_scope(policy: dict[str, Any] | None) -> Iterator[dict[str, Any]]:
    """Activate *policy* for the duration of the ``with`` block."""
    normalized = normalize_policy(policy)
    token = _ACTIVE_POLICY.set(normalized)
    try:
        yield normalized
    finally:
        _ACTIVE_POLICY.reset(token)


def reference_allowed(policy: dict[str, Any] | None = None) -> bool:
    """Return whether the reference backend may be selected under *policy*."""
    pol = normalize_policy(policy if policy is not None else current_policy())
    if pol["require_native_backend"]:
        return False
    allowed = pol["allowed_backends"]
    return not allowed or "reference" in allowed


def backend_allowed(name: str, policy: dict[str, Any] | None = None) -> bool:
    """Return whether an explicit backend *name* is allowed under *policy*."""
    pol = normalize_policy(policy if policy is not None else current_policy())
    if name == "reference":
        return reference_allowed(pol)
    allowed = pol["allowed_backends"]
    return not allowed or name in allowed


def allowed_native_backends(policy: dict[str, Any] | None = None) -> list[str]:
    """Return native backends in preference order that the policy permits."""
    pol = normalize_policy(policy if policy is not None else current_policy())
    allowed = pol["allowed_backends"]
    return [name for name in NATIVE_BACKENDS if not allowed or name in allowed]

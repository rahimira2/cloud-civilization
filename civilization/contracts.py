"""Versioned data contracts, dependency-free validation, and canonical JSON.

Phase 2 introduces explicit, versioned contracts for every governance and
audit artifact (principal, agent, role, permission, proposal, vote, policy,
policy_decision, audit_event, approval_attestation, review_attestation,
memory_record, benchmark_task, benchmark_run, plugin_manifest, event).

The validators in this module intentionally implement a small, dependency-free
subset of JSON Schema (Draft 2020-12 syntax) that is sufficient for the shipped
schemas in ``schema/<name>.schema.json``.  Changes to a v1 contract must be
additive (new optional fields); breaking changes require a new schema version
and an explicit migration function.

Canonical JSON is deterministic UTF-8 JSON with sorted keys, compact
separators (``,`` and ``:``), no ASCII escaping, and a hard rejection of NaN,
Infinity, non-string object keys, and non-JSON values.  All hashes bound into
the audit ledger and attestations use this canonical form.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .common import MAX_JSON_NESTING_DEPTH, now

SCHEMA_DIR_NAME = "schema"
DEFAULT_MAX_RECORD_BYTES = 2 * 1024 * 1024
MAX_VALIDATION_ERRORS = 50
MAX_VALUE_DEPTH = 32

CONTRACT_NAMES: tuple[str, ...] = (
    "agent",
    "principal",
    "role",
    "permission",
    "proposal",
    "vote",
    "policy",
    "policy_decision",
    "audit_event",
    "approval_attestation",
    "review_attestation",
    "memory_record",
    "benchmark_task",
    "benchmark_run",
    "plugin_manifest",
    "event",
)

SCHEMA_VERSION_PREFIX = "cloud-civilization"
SCHEMA_VERSION_RE = re.compile(r"^cloud-civilization/([a-z_]+)/v([0-9]+)$")

_ID_PATTERN = r"^[a-z][a-z0-9_.:-]{0,63}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_COMMIT_PATTERN = r"^[0-9a-f]{7,64}$"
_TIMESTAMP_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
_FINGERPRINT_PATTERN = r"^(?:sha3-256:)?[0-9a-f]{64}$"
_B64_PATTERN = r"^[A-Za-z0-9+/]+={0,2}$"
_ATTESTATION_ID_PATTERN = r"^[A-Za-z0-9._-]{8,128}$"
_NONCE_PATTERN = r"^[A-Za-z0-9._:-]{8,128}$"


class ContractError(ValueError):
    """Raised when a record violates a contract or cannot be canonicalized."""

    def __init__(self, message: str, *, errors: list[str] | None = None, code: str = "contract_invalid"):
        super().__init__(message)
        self.errors = list(errors or [message])
        self.code = code


def schema_version_for(name: str, version: int = 1) -> str:
    if name not in CONTRACT_NAMES:
        raise ContractError(f"unknown contract: {name!r}", code="contract_unknown")
    return f"{SCHEMA_VERSION_PREFIX}/{name}/v{version}"


def _timestamp() -> dict[str, Any]:
    return {"type": "string", "pattern": _TIMESTAMP_PATTERN}


def _identifier() -> dict[str, Any]:
    return {"type": "string", "pattern": _ID_PATTERN}


def _sha256() -> dict[str, Any]:
    return {"type": "string", "pattern": _SHA256_PATTERN}


def _string() -> dict[str, Any]:
    return {"type": "string", "minLength": 1}


def _string_list(unique: bool = True) -> dict[str, Any]:
    return {"type": "array", "items": _string(), "uniqueItems": unique}


def _key_ref() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["fingerprint", "scheme"],
        "properties": {
            "fingerprint": {"type": "string", "pattern": _FINGERPRINT_PATTERN},
            "scheme": _string(),
            "public_key_path": {"type": "string", "minLength": 1},
            "key_id": {"type": "string", "minLength": 1},
        },
        "additionalProperties": True,
    }


def _key_ref_list() -> dict[str, Any]:
    return {"type": "array", "items": _key_ref()}


def _quota() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "max_actions_per_day": {"type": ["integer", "null"], "minimum": 0},
            "max_publishes_per_day": {"type": ["integer", "null"], "minimum": 0},
            "max_reviews_per_day": {"type": ["integer", "null"], "minimum": 0},
            "max_concurrent_runs": {"type": ["integer", "null"], "minimum": 0},
        },
        "additionalProperties": True,
    }


def _signature() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["scheme", "key_fingerprint", "signature_b64"],
        "properties": {
            "scheme": _string(),
            "backend": {"type": "string", "minLength": 1},
            "key_fingerprint": {"type": "string", "pattern": _FINGERPRINT_PATTERN},
            "signature_b64": {"type": "string", "minLength": 1, "pattern": _B64_PATTERN},
            "signed_at": _timestamp(),
            "non_production": {"type": "boolean"},
        },
        "additionalProperties": True,
    }


def _signed_record_properties(extra_required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["schema_version", *extra_required, "signature"],
        "properties": {
            "schema_version": {"type": "string"},
            "signature": _signature(),
        },
        "additionalProperties": True,
    }


def _base_object(name: str, required: list[str], properties: dict[str, Any], description: str = "") -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://github.com/rahimira2/cloud-civilization/blob/main/schema/{name}.schema.json",
        "title": f"Cloud Civilization contract: {name}",
        "description": description or f"Versioned v1 {name} contract. Additive changes only within v1.",
        "x-schema-version": schema_version_for(name),
        "type": "object",
        "required": ["schema_version", *required],
        "properties": {
            "schema_version": {"type": "string", "const": schema_version_for(name)},
            **properties,
        },
        "additionalProperties": True,
    }


def _actor_properties(extra_required: list[str] | None = None, extra_properties: dict[str, Any] | None = None) -> dict[str, Any]:
    props: dict[str, Any] = {
        "id": _identifier(),
        "display_name": _string(),
        "status": {"type": "string", "enum": ["active", "suspended", "retired"]},
        "roles": _string_list(unique=False),
        "scopes": _string_list(),
        "key_refs": _key_ref_list(),
        "quotas": _quota(),
        "created_at": _timestamp(),
        "updated_at": _timestamp(),
    }
    if extra_properties:
        props.update(extra_properties)
    return props


def _build_schemas() -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}

    schemas["permission"] = _base_object(
        "permission",
        ["id", "action", "resource"],
        {
            "id": _identifier(),
            "action": _string(),
            "resource": _string(),
            "description": {"type": "string"},
        },
        "Permission definition mapping a permission id to an action on a resource.",
    )

    schemas["role"] = _base_object(
        "role",
        ["id", "permissions", "allowed_actor_kinds"],
        {
            "id": _identifier(),
            "permissions": _string_list(),
            "allowed_actor_kinds": {
                "type": "array",
                "items": {"type": "string", "enum": ["human", "agent", "service"]},
                "uniqueItems": True,
                "minItems": 1,
            },
            "description": {"type": "string"},
        },
        "Role grouping permissions and restricting which actor kinds may hold it.",
    )

    schemas["principal"] = _base_object(
        "principal",
        ["id", "kind", "display_name", "status", "roles"],
        {
            **_actor_properties(
                extra_properties={
                    "kind": {"type": "string", "const": "human"},
                    "email": {"type": "string"},
                }
            ),
            "kind": {"type": "string", "const": "human"},
        },
        "Human principal in the local identity registry.",
    )

    schemas["agent"] = _base_object(
        "agent",
        ["id", "kind", "display_name", "status", "roles", "owner"],
        {
            **_actor_properties(
                extra_properties={
                    "kind": {"type": "string", "enum": ["agent", "service"]},
                    "owner": _identifier(),
                }
            ),
            "kind": {"type": "string", "enum": ["agent", "service"]},
            "owner": _identifier(),
        },
        "Autonomous agent or service actor owned by a human principal.",
    )

    schemas["proposal"] = _base_object(
        "proposal",
        ["id", "title", "proposer", "status", "created_at"],
        {
            "id": _identifier(),
            "title": _string(),
            "proposer": _identifier(),
            "status": {"type": "string", "enum": ["draft", "open", "accepted", "rejected", "withdrawn"]},
            "created_at": _timestamp(),
            "updated_at": _timestamp(),
            "description": {"type": "string"},
            "policy_id": _identifier(),
            "subject_ids": _string_list(),
            "metadata": {"type": "object"},
        },
        "Governance proposal shown to eligible voters.",
    )

    schemas["vote"] = _base_object(
        "vote",
        ["id", "proposal_id", "voter", "choice", "cast_at"],
        {
            "id": _identifier(),
            "proposal_id": _identifier(),
            "voter": _identifier(),
            "choice": {"type": "string", "enum": ["yes", "no", "abstain"]},
            "cast_at": _timestamp(),
            "rationale": {"type": "string"},
            "weight": {"type": "integer", "minimum": 0},
            "signature": _signature(),
        },
        "Signed or unsigned vote on a proposal.",
    )

    schemas["policy"] = _base_object(
        "policy",
        ["id", "version", "title", "status", "created_at"],
        {
            "id": _identifier(),
            "version": _string(),
            "title": _string(),
            "status": {"type": "string", "enum": ["draft", "active", "retired"]},
            "created_at": _timestamp(),
            "updated_at": _timestamp(),
            "description": {"type": "string"},
            "rules": {"type": "array", "items": {"type": "object"}},
            "digest": _sha256(),
        },
        "Versioned governance or operational policy record.",
    )

    schemas["policy_decision"] = _base_object(
        "policy_decision",
        ["id", "policy_id", "policy_version", "subject_ids", "decision", "decided_at", "actor_id", "input_hash"],
        {
            "id": _identifier(),
            "policy_id": _identifier(),
            "policy_version": _string(),
            "subject_ids": {"type": "array", "items": _string(), "minItems": 1},
            "decision": {"type": "string", "enum": ["allow", "deny"]},
            "decided_at": _timestamp(),
            "actor_id": _identifier(),
            "input_hash": _sha256(),
            "rationale": {"type": "string"},
            "signature": _signature(),
        },
        "Record of a deterministic policy evaluation and its outcome.",
    )

    schemas["audit_event"] = _base_object(
        "audit_event",
        [
            "seq",
            "timestamp",
            "actor_id",
            "action",
            "subject_ids",
            "payload_hash",
            "prev_hash",
            "entry_hash",
        ],
        {
            "seq": {"type": "integer", "minimum": 1},
            "timestamp": _timestamp(),
            "actor_id": _string(),
            "actor_kind": {"type": "string", "enum": ["human", "agent", "service", "system"]},
            "action": _string(),
            "subject_ids": _string_list(),
            "payload_hash": _sha256(),
            "prev_hash": _sha256(),
            "entry_hash": _sha256(),
            "payload": {"type": "object"},
            "signature": _signature(),
        },
        "Append-only hash-chained audit ledger entry.",
    )

    schemas["review_attestation"] = _base_object(
        "review_attestation",
        [
            "attestation_type",
            "attestation_id",
            "actor_id",
            "actor_kind",
            "verdict",
            "repo_name",
            "branch",
            "head_commit",
            "base_commit",
            "workorder_sha256",
            "review_report_sha256",
            "policy_version",
            "issued_at",
            "signature",
        ],
        {
            "attestation_type": {"type": "string", "const": "review"},
            "attestation_id": {"type": "string", "pattern": _ATTESTATION_ID_PATTERN},
            "actor_id": _identifier(),
            "actor_kind": {"type": "string", "enum": ["human", "agent", "service"]},
            "verdict": {"type": "string", "enum": ["APPROVE", "REQUEST_CHANGES"]},
            "repo_name": _string(),
            "branch": _string(),
            "head_commit": {"type": "string", "pattern": _COMMIT_PATTERN},
            "base_commit": {"type": "string", "pattern": _COMMIT_PATTERN},
            "workorder_sha256": _sha256(),
            "review_report_sha256": _sha256(),
            "policy_version": _string(),
            "issued_at": _timestamp(),
            "signature": _signature(),
        },
        "Reviewer-signed attestation binding a review report to commits and Work Order.",
    )

    schemas["approval_attestation"] = _base_object(
        "approval_attestation",
        [
            "attestation_type",
            "attestation_id",
            "actor_id",
            "actor_kind",
            "decision",
            "repo_name",
            "branch",
            "head_commit",
            "base_commit",
            "workorder_sha256",
            "review_report_sha256",
            "review_attestation_sha256",
            "policy_version",
            "issued_at",
            "signature",
        ],
        {
            "attestation_type": {"type": "string", "const": "approval"},
            "attestation_id": {"type": "string", "pattern": _ATTESTATION_ID_PATTERN},
            "actor_id": _identifier(),
            "actor_kind": {"type": "string", "const": "human"},
            "decision": {"type": "string", "const": "approve"},
            "repo_name": _string(),
            "branch": _string(),
            "head_commit": {"type": "string", "pattern": _COMMIT_PATTERN},
            "base_commit": {"type": "string", "pattern": _COMMIT_PATTERN},
            "workorder_sha256": _sha256(),
            "review_report_sha256": _sha256(),
            "review_attestation_sha256": _sha256(),
            "policy_version": _string(),
            "issued_at": _timestamp(),
            "expires_at": _timestamp(),
            "nonce": {"type": "string", "pattern": _NONCE_PATTERN},
            "signature": _signature(),
            "note": {"type": "string"},
        },
        "Human-signed approval attestation binding review, commits, Work Order and policy version.",
    )

    schemas["memory_record"] = _base_object(
        "memory_record",
        [
            "id",
            "record_type",
            "scope",
            "content",
            "status",
            "created_at",
            "updated_at",
            "provenance",
        ],
        {
            "id": _identifier(),
            "record_type": {"type": "string", "enum": ["episodic", "semantic", "procedural"]},
            "scope": _string(),
            "content": _string(),
            "status": {"type": "string", "enum": ["proposed", "verified", "disputed", "expired", "retracted"]},
            "created_at": _timestamp(),
            "updated_at": _timestamp(),
            "provenance": {
                "type": "object",
                "required": ["actor"],
                "properties": {
                    "actor": _string(),
                    "repo": {"type": "string"},
                    "commit": {"type": "string"},
                    "run_id": {"type": "string"},
                    "source_hashes": {"type": "array", "items": _sha256()},
                },
                "additionalProperties": True,
            },
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "evidence": {"type": "array", "items": _string()},
            "signature": _signature(),
        },
        "Verifiable collective memory record (Phase 3 model; v1 contract frozen here).",
    )

    schemas["benchmark_task"] = _base_object(
        "benchmark_task",
        ["id", "title", "benchmark", "task_version", "description", "metrics"],
        {
            "id": _identifier(),
            "title": _string(),
            "benchmark": _string(),
            "task_version": _string(),
            "description": _string(),
            "metrics": _string_list(),
            "repo": {"type": "string"},
            "created_at": _timestamp(),
            "metadata": {"type": "object"},
        },
        "Benchmark task definition (contract only in Phase 2; runner arrives later).",
    )

    schemas["benchmark_run"] = _base_object(
        "benchmark_run",
        ["id", "task_id", "actor_id", "status", "started_at"],
        {
            "id": _identifier(),
            "task_id": _identifier(),
            "actor_id": _string(),
            "status": {"type": "string", "enum": ["pending", "running", "completed", "failed", "cancelled"]},
            "started_at": _timestamp(),
            "finished_at": _timestamp(),
            "metrics": {"type": "object"},
            "results": {"type": "object"},
            "artifact_hashes": {"type": "array", "items": _sha256()},
        },
        "Benchmark run result record (contract only in Phase 2).",
    )

    schemas["plugin_manifest"] = _base_object(
        "plugin_manifest",
        ["name", "version", "api_version", "entry_points", "capabilities", "permissions"],
        {
            "name": _string(),
            "version": _string(),
            "api_version": _string(),
            "entry_points": {"type": "object", "additionalProperties": {"type": "string"}},
            "capabilities": _string_list(),
            "permissions": _string_list(),
            "description": {"type": "string"},
            "publisher": {"type": "string"},
            "checksum": {"type": "string"},
        },
        "Describes a third-party plugin before opt-in loading (lifecycle hardening in Phase 5).",
    )

    schemas["event"] = _base_object(
        "event",
        ["id", "type", "timestamp", "actor_id", "subject_ids"],
        {
            "id": {"type": "string", "minLength": 1},
            "type": _string(),
            "timestamp": _timestamp(),
            "actor_id": _string(),
            "subject_ids": _string_list(),
            "payload": {"type": "object"},
            "signature": _signature(),
        },
        "Generic versioned event record used for migration/import and extensibility.",
    )

    return schemas


_SCHEMAS: dict[str, dict[str, Any]] = _build_schemas()


def schema_for(name: str) -> dict[str, Any]:
    """Return a deep copy of the JSON Schema for contract *name*."""
    if name not in _SCHEMAS:
        raise ContractError(f"unknown contract: {name!r}", code="contract_unknown")
    return copy.deepcopy(_SCHEMAS[name])


def schema_filename(name: str) -> str:
    if name not in _SCHEMAS:
        raise ContractError(f"unknown contract: {name!r}", code="contract_unknown")
    return f"{name}.schema.json"


def all_schema_files() -> dict[str, dict[str, Any]]:
    """Return ``{filename: schema}`` for every shipped contract schema."""
    return {schema_filename(name): schema_for(name) for name in CONTRACT_NAMES}


def _check_json_value(value: Any, path: str, depth: int) -> None:
    if depth > MAX_VALUE_DEPTH:
        raise ContractError(
            f"{path}: JSON nesting exceeds maximum depth {MAX_VALUE_DEPTH}",
            code="contract_invalid",
        )
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ContractError(f"{path}: non-finite number is not valid JSON", code="contract_invalid")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ContractError(f"{path}: JSON object keys must be strings", code="contract_invalid")
            _check_json_value(item, f"{path}.{key}", depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check_json_value(item, f"{path}[{index}]", depth + 1)
        return
    raise ContractError(
        f"{path}: value of type {type(value).__name__} is not JSON serializable",
        code="contract_invalid",
    )


def canonical_json(value: Any, *, max_bytes: int | None = None) -> str:
    """Serialize *value* as deterministic, compact UTF-8 JSON.

    Keys are sorted, separators contain no whitespace, non-ASCII text is kept
    as UTF-8, and NaN/Infinity/non-JSON types are rejected.
    """
    _check_json_value(value, "$", 0)
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ContractError(f"cannot canonicalize JSON value: {exc}", code="contract_invalid") from exc
    if max_bytes is not None and len(text.encode("utf-8")) > max_bytes:
        raise ContractError(
            f"canonical JSON exceeds maximum size of {max_bytes} bytes",
            code="contract_too_large",
        )
    return text


def canonical_bytes(value: Any, *, max_bytes: int | None = None) -> bytes:
    return canonical_json(value, max_bytes=max_bytes).encode("utf-8")


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.sha256(raw).hexdigest()


def record_digest(value: Any, *, max_bytes: int | None = None) -> str:
    """Return the SHA-256 of the canonical JSON encoding of *value*."""
    return sha256_hex(canonical_bytes(value, max_bytes=max_bytes))


def _type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def _validate_value(value: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    if len(errors) >= MAX_VALIDATION_ERRORS:
        return
    expected = schema.get("type")
    if expected is not None:
        types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_type_matches(value, item) for item in types):
            errors.append(f"{path}: expected type {'/'.join(types)}, got {type(value).__name__}")
            return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: must be one of {schema['enum']!r}")
        return
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: string is shorter than {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: string is longer than {schema['maxLength']} characters")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, value) is None:
            errors.append(f"{path}: does not match required pattern")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: must be <= {schema['maximum']}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: must contain at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: must contain at most {schema['maxItems']} item(s)")
        if schema.get("uniqueItems"):
            seen: set[str] = set()
            for index, item in enumerate(value):
                try:
                    marker = canonical_json(item)
                except ContractError:
                    marker = repr(item)
                if marker in seen:
                    errors.append(f"{path}[{index}]: duplicate item")
                seen.add(marker)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                _validate_value(item, item_schema, f"{path}[{index}]", errors)
    if isinstance(value, dict):
        required = schema.get("required") or []
        for key in required:
            if key not in value:
                errors.append(f"{path}: missing required field '{key}'")
        properties = schema.get("properties") or {}
        for key, item in value.items():
            child = f"{path}.{key}"
            if key in properties and isinstance(properties[key], dict):
                _validate_value(item, properties[key], child, errors)
                continue
            additional = schema.get("additionalProperties", True)
            if additional is False:
                errors.append(f"{path}: unexpected field '{key}'")
            elif isinstance(additional, dict):
                _validate_value(item, additional, child, errors)
            if len(errors) >= MAX_VALIDATION_ERRORS:
                return


def validation_errors(
    name: str,
    record: Any,
    *,
    max_bytes: int = DEFAULT_MAX_RECORD_BYTES,
) -> list[str]:
    """Return a list of human-readable contract violations (empty if valid)."""
    if name not in _SCHEMAS:
        raise ContractError(f"unknown contract: {name!r}", code="contract_unknown")
    if not isinstance(record, dict):
        return [f"$: expected an object for contract '{name}', got {type(record).__name__}"]
    errors: list[str] = []
    try:
        encoded = canonical_bytes(record, max_bytes=max_bytes)
        del encoded
    except ContractError as exc:
        return [str(exc)]
    _validate_value(record, _SCHEMAS[name], "$", errors)
    return errors[:MAX_VALIDATION_ERRORS]


def validate_contract(
    name: str,
    record: Any,
    *,
    max_bytes: int = DEFAULT_MAX_RECORD_BYTES,
) -> dict[str, Any]:
    """Validate *record* against contract *name* and return it unchanged."""
    errors = validation_errors(name, record, max_bytes=max_bytes)
    if errors:
        raise ContractError(
            f"invalid {name} contract record: " + "; ".join(errors[:5]),
            errors=errors,
            code="contract_invalid",
        )
    assert isinstance(record, dict)
    return record


def check_schema_version(name: str, record: Any) -> str | None:
    """Return a compatibility error string, or None when the version is current."""
    if name not in _SCHEMAS:
        return f"unknown contract: {name!r}"
    if not isinstance(record, dict):
        return "record must be a JSON object"
    version = record.get("schema_version")
    if version == schema_version_for(name):
        return None
    return f"unsupported schema_version {version!r}; expected {schema_version_for(name)!r}"


def _migrate_audit_event_v0(record: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(record)
    out["schema_version"] = schema_version_for("audit_event")
    if "actor_id" not in out and "actor" in out:
        out["actor_id"] = out.pop("actor")
    if "prev_hash" not in out and "previous_entry_hash" in out:
        out["prev_hash"] = out.pop("previous_entry_hash")
    if "subject_ids" not in out and "subjects" in out:
        out["subject_ids"] = out.pop("subjects")
    if "timestamp" not in out and "at" in out:
        out["timestamp"] = out.pop("at")
    return out


# Explicit migrations keyed by (contract name, schema_version).  Nothing is
# migrated implicitly: unknown versions fail closed with a clear error.
MIGRATIONS: dict[tuple[str, str], Any] = {
    ("audit_event", "cloud-civilization/audit_event/v0"): _migrate_audit_event_v0,
}


def migrate_record(name: str, record: Any) -> dict[str, Any]:
    """Migrate an unversioned/older record to the current v1 contract.

    * Missing ``schema_version`` → assume legacy v1 shape and add the current
      version string (all required fields are still validated).
    * Known older versions → run the explicit migration function.
    * Unknown versions → fail closed with ``ContractError``.
    """
    if name not in _SCHEMAS:
        raise ContractError(f"unknown contract: {name!r}", code="contract_unknown")
    if not isinstance(record, dict):
        raise ContractError(f"cannot migrate {name}: record must be a JSON object", code="contract_invalid")
    current = schema_version_for(name)
    version = record.get("schema_version")
    if version is None:
        migrated = copy.deepcopy(record)
        migrated["schema_version"] = current
    elif version == current:
        migrated = copy.deepcopy(record)
    elif isinstance(version, str) and (name, version) in MIGRATIONS:
        migrated = MIGRATIONS[(name, version)](record)
    else:
        raise ContractError(
            f"cannot migrate {name} from schema_version {version!r} to {current!r}",
            code="contract_version_unsupported",
        )
    validate_contract(name, migrated)
    return migrated


def migrate_legacy_artifact(
    kind: str,
    data: Any,
    *,
    source: str | None = None,
    subject_ids: list[str] | None = None,
    imported_at: str | None = None,
) -> dict[str, Any]:
    """Wrap a legacy (pre-contract) artifact as a versioned ``event`` record.

    The original data is preserved verbatim inside ``payload.data`` and its
    canonical digest is recorded so later migrations can detect any drift.
    """
    if not isinstance(kind, str) or not kind.strip():
        raise ContractError("legacy artifact kind must be a non-empty string")
    payload_data = data if isinstance(data, dict) else {"value": data}
    digest = record_digest(payload_data)
    safe_kind = re.sub(r"[^a-z0-9_.-]+", "-", kind.strip().lower())
    event = {
        "schema_version": schema_version_for("event"),
        "id": f"legacy-{safe_kind}-{digest[:16]}",
        "type": f"legacy.import.{safe_kind}",
        "timestamp": imported_at or now(),
        "actor_id": "legacy:import",
        "subject_ids": list(subject_ids or []),
        "payload": {
            "kind": kind,
            "source": source,
            "source_sha256": digest,
            "legacy_format": "pre-contract",
            "data": payload_data,
        },
    }
    validate_contract("event", event)
    return event


def migrate_legacy_lesson(
    lesson: dict[str, Any],
    repo_name: str,
    *,
    imported_at: str | None = None,
) -> dict[str, Any]:
    """Convert a legacy collective-memory lesson to a v1 ``memory_record``."""
    if not isinstance(lesson, dict):
        raise ContractError("legacy lesson must be a JSON object")
    text = lesson.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ContractError("legacy lesson is missing non-empty text")
    stamp = imported_at or lesson.get("at") or now()
    if not isinstance(stamp, str) or re.search(_TIMESTAMP_PATTERN, stamp) is None:
        stamp = imported_at or now()
    digest = record_digest({"repo": repo_name, "lesson": lesson})
    record = {
        "schema_version": schema_version_for("memory_record"),
        "id": f"legacy-memory-{digest[:16]}",
        "record_type": "procedural",
        "scope": f"target:{repo_name}",
        "content": text,
        "status": "proposed",
        "created_at": stamp,
        "updated_at": imported_at or now(),
        "provenance": {
            "actor": "legacy:memory",
            "repo": repo_name,
            "source_hashes": [digest],
        },
        "confidence": 0.5,
        "evidence": [f"legacy:{lesson.get('category') or 'uncategorized'}"],
    }
    validate_contract("memory_record", record)
    return record


def write_schema_files(root: str | Path) -> list[str]:
    """Write all contract schemas to ``<root>/schema/<name>.schema.json``."""
    schema_dir = Path(root) / SCHEMA_DIR_NAME
    schema_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for filename, schema in all_schema_files().items():
        path = schema_dir / filename
        path.write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        written.append(filename)
    return written


__all__ = [
    "CONTRACT_NAMES",
    "ContractError",
    "DEFAULT_MAX_RECORD_BYTES",
    "MAX_JSON_NESTING_DEPTH",
    "MIGRATIONS",
    "SCHEMA_DIR_NAME",
    "all_schema_files",
    "canonical_bytes",
    "canonical_json",
    "check_schema_version",
    "migrate_legacy_artifact",
    "migrate_legacy_lesson",
    "migrate_record",
    "record_digest",
    "schema_filename",
    "schema_for",
    "schema_version_for",
    "sha256_hex",
    "validate_contract",
    "validation_errors",
    "write_schema_files",
]

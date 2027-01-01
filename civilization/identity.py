"""Local identity registry, deterministic authorization, quotas, and trust store.

Identity metadata (principals, agents, roles, permissions) is stored separately
from the trust-anchor store so a compromised or edited actor record cannot
silently assert its own trusted public key.  Private keys are never written to
the registry: actor records hold public ``key_refs`` metadata only, and the
hardened key loaders in :mod:`civilization.pqc_ops` handle key files.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import contracts, signing
from .common import CivilizationError, now
from .storage import (
    FileStorage,
    JsonRecordStore,
    StorageError,
    parse_json_bytes,
    resolve_state_dir,
)

TRUST_STORE_REL = "identity/trust/anchors.json"
TRUST_STORE_SCHEMA_VERSION = "cloud-civilization/trust_store/v1"
ACTOR_ID_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
FINGERPRINT_RE = re.compile(r"^(?:sha3-256:)?[0-9a-f]{64}$")
IDENTITY_STATUSES = ("active", "suspended", "retired")
ACTOR_KINDS = ("human", "agent", "service")
QUOTA_FIELDS = (
    "max_actions_per_day",
    "max_publishes_per_day",
    "max_reviews_per_day",
    "max_concurrent_runs",
)
APPROVAL_ROLES = ("builder", "reviewer")

PERMISSION_DEFINITIONS: dict[str, dict[str, Any]] = {
    "identity.manage": {
        "action": "manage",
        "resource": "identity",
        "description": "Create actors and change roles, quotas, status, or key metadata.",
    },
    "trust.manage": {
        "action": "manage",
        "resource": "trust_anchors",
        "description": "Add or revoke trusted public-key anchors for signature verification.",
    },
    "policy.manage": {
        "action": "manage",
        "resource": "governance_policy",
        "description": "Change governance policy settings and approval policy versions.",
    },
    "approval.sign": {
        "action": "sign",
        "resource": "approval_attestation",
        "description": "Sign a human approval attestation for a reviewed change.",
    },
    "publish.execute": {
        "action": "execute",
        "resource": "publish",
        "description": "Publish an approved branch as a pull request.",
    },
    "review.submit": {
        "action": "submit",
        "resource": "review_attestation",
        "description": "Produce a signed review report and attestation.",
    },
    "governance.vote": {
        "action": "vote",
        "resource": "proposal",
        "description": "Cast a governance vote on a proposal.",
    },
    "build.execute": {
        "action": "execute",
        "resource": "build",
        "description": "Apply a Work Order to a repository branch.",
    },
    "workorder.create": {
        "action": "create",
        "resource": "workorder",
        "description": "Create or edit Work Order definitions.",
    },
    "memory.write": {
        "action": "write",
        "resource": "memory",
        "description": "Write lessons or synchronized memory records.",
    },
    "ledger.read": {
        "action": "read",
        "resource": "audit_ledger",
        "description": "Read audit ledger entries.",
    },
    "ledger.verify": {
        "action": "verify",
        "resource": "audit_ledger",
        "description": "Verify audit ledger hashes, signatures, and checkpoints.",
    },
    "ledger.checkpoint": {
        "action": "checkpoint",
        "resource": "audit_ledger",
        "description": "Create signed audit ledger checkpoints.",
    },
}

ROLE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "builder": {
        "permissions": ["workorder.create", "build.execute", "memory.write"],
        "allowed_actor_kinds": ["agent", "service"],
        "description": "Builds changes from a Work Order; cannot approve or publish.",
    },
    "reviewer": {
        "permissions": ["review.submit", "memory.write"],
        "allowed_actor_kinds": ["agent", "service", "human"],
        "description": "Audits changes and signs review attestations; cannot approve or publish.",
    },
    "human_approver": {
        "permissions": [
            "approval.sign",
            "publish.execute",
            "governance.vote",
            "ledger.read",
            "ledger.verify",
            "ledger.checkpoint",
        ],
        "allowed_actor_kinds": ["human"],
        "description": "Human principal allowed to sign approvals and publish reviewed branches.",
    },
    "governance_voter": {
        "permissions": ["governance.vote", "ledger.read"],
        "allowed_actor_kinds": ["human"],
        "description": "Human voter eligible to vote on governance proposals.",
    },
    "administrator": {
        "permissions": [
            "identity.manage",
            "trust.manage",
            "policy.manage",
            "ledger.read",
            "ledger.verify",
            "ledger.checkpoint",
        ],
        "allowed_actor_kinds": ["human"],
        "description": "Human administrator for identity, trust anchors, and policy metadata.",
    },
    "auditor": {
        "permissions": ["ledger.read", "ledger.verify"],
        "allowed_actor_kinds": ["human", "agent", "service"],
        "description": "Read-only audit and ledger verification access.",
    },
}


class IdentityError(CivilizationError):
    """Raised when the registry, trust store, or authorization state is invalid."""

    def __init__(self, message: str, *, code: str | None = None, hint: str | None = None):
        super().__init__(message, hint=hint, code=code or "identity_error")


class AuthorizationError(IdentityError):
    """Raised when an actor is not authorized for a requested operation."""

    def __init__(self, message: str, *, decision: dict[str, Any] | None = None):
        super().__init__(message, code="authorization_denied")
        self.decision = decision or {}


def _storage(state_dir: str | Path | None = None) -> FileStorage:
    return FileStorage(resolve_state_dir(state_dir))


def _stores(
    state_dir: str | Path | None = None,
) -> dict[str, JsonRecordStore]:
    storage = _storage(state_dir)
    return {
        "principal": JsonRecordStore(storage, "identity/principals", contract="principal"),
        "agent": JsonRecordStore(storage, "identity/agents", contract="agent"),
        "role": JsonRecordStore(storage, "identity/roles", contract="role"),
        "permission": JsonRecordStore(storage, "identity/permissions", contract="permission"),
    }


def _validate_actor_id(actor_id: str) -> str:
    if not isinstance(actor_id, str) or not ACTOR_ID_RE.match(actor_id):
        raise IdentityError(
            f"invalid actor id {actor_id!r}: use a lowercase letter followed by up to 63 "
            "lowercase letters, digits, '.', '_', ':', or '-'",
            code="identity_invalid_id",
        )
    return actor_id


def _validate_status(status: str) -> str:
    if status not in IDENTITY_STATUSES:
        raise IdentityError(
            f"invalid status {status!r}; expected one of {', '.join(IDENTITY_STATUSES)}",
            code="identity_invalid_status",
        )
    return status


def _normalize_quotas(quotas: dict[str, Any] | None) -> dict[str, Any]:
    if quotas is None:
        return {}
    if not isinstance(quotas, dict):
        raise IdentityError("quotas must be an object", code="identity_invalid_quota")
    normalized: dict[str, Any] = {}
    for key, value in quotas.items():
        if key not in QUOTA_FIELDS:
            raise IdentityError(f"unknown quota field {key!r}", code="identity_invalid_quota")
        if value is None:
            normalized[key] = None
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise IdentityError(
                f"quota {key!r} must be a non-negative integer or null",
                code="identity_invalid_quota",
            )
        normalized[key] = value
    return normalized


def _normalize_string_list(values: Any, label: str) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise IdentityError(f"{label} must be a list of strings", code="identity_invalid")
    result: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise IdentityError(f"{label} entries must be non-empty strings", code="identity_invalid")
        result.append(item.strip())
    return result


def _validate_roles_exist(roles: list[str], stores: dict[str, JsonRecordStore]) -> None:
    for role in roles:
        if stores["role"].get(role) is None:
            raise IdentityError(f"unknown role {role!r}", code="identity_unknown_role")


def _validate_role_kinds(roles: list[str], actor_kind: str, stores: dict[str, JsonRecordStore]) -> None:
    _validate_roles_exist(roles, stores)
    for role_id in roles:
        role = stores["role"].require(role_id)
        if actor_kind not in role.get("allowed_actor_kinds", []):
            raise IdentityError(
                f"role {role_id!r} cannot be assigned to actor kind {actor_kind!r}",
                code="identity_role_kind_mismatch",
            )


def _ensure_builtins(state_dir: str | Path | None = None) -> dict[str, Any]:
    stores = _stores(state_dir)
    created_roles: list[str] = []
    created_permissions: list[str] = []
    for permission_id, definition in PERMISSION_DEFINITIONS.items():
        existing = stores["permission"].get(permission_id)
        if existing is None:
            record = {
                "schema_version": contracts.schema_version_for("permission"),
                "id": permission_id,
                "action": definition["action"],
                "resource": definition["resource"],
                "description": definition["description"],
            }
            contracts.validate_contract("permission", record)
            stores["permission"].put(permission_id, record)
            created_permissions.append(permission_id)
        else:
            if existing.get("action") != definition["action"] or existing.get(
                "resource"
            ) != definition["resource"]:
                raise IdentityError(
                    f"built-in permission {permission_id!r} was modified; refusing to continue",
                    code="identity_corrupt",
                )
    for role_id, definition in ROLE_DEFINITIONS.items():
        existing = stores["role"].get(role_id)
        if existing is None:
            record = {
                "schema_version": contracts.schema_version_for("role"),
                "id": role_id,
                "permissions": list(definition["permissions"]),
                "allowed_actor_kinds": list(definition["allowed_actor_kinds"]),
                "description": definition["description"],
            }
            contracts.validate_contract("role", record)
            stores["role"].put(role_id, record)
            created_roles.append(role_id)
        else:
            if sorted(existing.get("permissions") or []) != sorted(definition["permissions"]) or sorted(
                existing.get("allowed_actor_kinds") or []
            ) != sorted(definition["allowed_actor_kinds"]):
                raise IdentityError(
                    f"built-in role {role_id!r} was modified; refusing to continue",
                    code="identity_corrupt",
                )
    # Ensure the separate trust-anchor store exists and is valid.
    load_trust_store(state_dir)
    return {
        "created_roles": created_roles,
        "created_permissions": created_permissions,
    }


def _new_trust_store() -> dict[str, Any]:
    return {
        "schema_version": TRUST_STORE_SCHEMA_VERSION,
        "version": 0,
        "updated_at": now(),
        "anchors": [],
    }


def _storage_trust_store(state_dir: str | Path | None = None) -> FileStorage:
    storage = _storage(state_dir)
    if not storage.exists(TRUST_STORE_REL):
        payload = json.dumps(_new_trust_store(), indent=2, ensure_ascii=False) + "\n"
        with storage.lock(TRUST_STORE_REL):
            if not storage.exists(TRUST_STORE_REL):
                storage.write_bytes_atomic(TRUST_STORE_REL, payload.encode("utf-8"))
    return storage


def load_trust_store(state_dir: str | Path | None = None) -> dict[str, Any]:
    """Load and validate the separate trust-anchor store."""
    storage = _storage(state_dir)
    raw = storage.read_bytes(TRUST_STORE_REL, missing_ok=True)
    if raw is None:
        return _new_trust_store()
    try:
        store = parse_json_bytes(raw, label=TRUST_STORE_REL, max_depth=32)
    except StorageError as exc:
        raise IdentityError(f"trust store is unreadable: {exc}", code="identity_corrupt") from exc
    if not isinstance(store, dict):
        raise IdentityError("trust store must be a JSON object", code="identity_corrupt")
    if store.get("schema_version") != TRUST_STORE_SCHEMA_VERSION:
        raise IdentityError(
            f"unsupported trust store schema_version {store.get('schema_version')!r}",
            code="identity_corrupt",
        )
    anchors = store.get("anchors")
    if not isinstance(anchors, list):
        raise IdentityError("trust store anchors must be a list", code="identity_corrupt")
    seen: set[tuple[str, str, str]] = set()
    for index, anchor in enumerate(anchors):
        if not isinstance(anchor, dict):
            raise IdentityError(f"trust anchor {index} must be an object", code="identity_corrupt")
        actor_id = anchor.get("actor_id")
        fingerprint = anchor.get("fingerprint")
        scheme = anchor.get("scheme")
        public_key_b64 = anchor.get("public_key_b64")
        status = anchor.get("status")
        if not isinstance(actor_id, str) or not actor_id:
            raise IdentityError(f"trust anchor {index} is missing actor_id", code="identity_corrupt")
        if not isinstance(fingerprint, str) or not FINGERPRINT_RE.match(fingerprint):
            raise IdentityError(f"trust anchor {index} has invalid fingerprint", code="identity_corrupt")
        if not isinstance(scheme, str) or not scheme:
            raise IdentityError(f"trust anchor {index} is missing scheme", code="identity_corrupt")
        if status not in ("active", "revoked"):
            raise IdentityError(f"trust anchor {index} has invalid status", code="identity_corrupt")
        if not isinstance(public_key_b64, str) or not public_key_b64:
            raise IdentityError(f"trust anchor {index} is missing public_key_b64", code="identity_corrupt")
        try:
            raw_key = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
            raise IdentityError(
                f"trust anchor {index} has invalid public_key_b64: {exc}", code="identity_corrupt"
            ) from exc
        if not raw_key:
            raise IdentityError(f"trust anchor {index} has an empty public key", code="identity_corrupt")
        computed = signing.fingerprint_public(raw_key)
        if computed != fingerprint:
            raise IdentityError(
                f"trust anchor {index} fingerprint does not match its public key",
                code="identity_corrupt",
            )
        marker = (actor_id, fingerprint, scheme)
        if marker in seen:
            raise IdentityError(
                f"duplicate trust anchor for {actor_id} / {fingerprint}", code="identity_corrupt"
            )
        seen.add(marker)
    return store


def _save_trust_store(store: dict[str, Any], state_dir: str | Path | None = None) -> None:
    store["updated_at"] = now()
    store["version"] = int(store.get("version") or 0) + 1
    payload = json.dumps(store, indent=2, ensure_ascii=False) + "\n"
    storage = _storage(state_dir)
    with storage.lock(TRUST_STORE_REL):
        storage.write_bytes_atomic(TRUST_STORE_REL, payload.encode("utf-8"))


def _actor_records(
    state_dir: str | Path | None = None, *, include_inactive: bool = True
) -> list[dict[str, Any]]:
    stores = _stores(state_dir)
    records = [*stores["principal"].list(), *stores["agent"].list()]
    if not include_inactive:
        records = [record for record in records if record.get("status") == "active"]
    return records


def get_actor(actor_id: str, state_dir: str | Path | None = None) -> dict[str, Any] | None:
    stores = _stores(state_dir)
    principal = stores["principal"].get(actor_id)
    agent = stores["agent"].get(actor_id)
    if principal is not None and agent is not None:
        raise IdentityError(
            f"actor id {actor_id!r} exists as both a principal and an agent",
            code="identity_corrupt",
        )
    return principal if principal is not None else agent


def require_actor(actor_id: str, state_dir: str | Path | None = None) -> dict[str, Any]:
    record = get_actor(actor_id, state_dir)
    if record is None:
        raise IdentityError(f"unknown actor {actor_id!r}", code="identity_not_found")
    return record


def _save_actor(record: dict[str, Any], state_dir: str | Path | None = None) -> dict[str, Any]:
    stores = _stores(state_dir)
    kind = record.get("kind")
    if kind == "human":
        return stores["principal"].put(record["id"], record)
    if kind in ("agent", "service"):
        return stores["agent"].put(record["id"], record)
    raise IdentityError(f"invalid actor kind {kind!r}", code="identity_invalid")


def list_actors(
    state_dir: str | Path | None = None, *, kind: str | None = None
) -> list[dict[str, Any]]:
    records = _actor_records(state_dir)
    if kind is not None:
        records = [record for record in records if record.get("kind") == kind]
    records.sort(key=lambda item: str(item.get("id", "")))
    return records


def initialize(
    state_dir: str | Path | None = None,
    *,
    admin_id: str | None = None,
    admin_name: str | None = None,
) -> dict[str, Any]:
    """Create built-in roles/permissions, trust store, and optional first admin."""
    _storage_trust_store(state_dir)
    builtins = _ensure_builtins(state_dir)
    created_admin = None
    if admin_id is not None:
        _validate_actor_id(admin_id)
        existing = get_actor(admin_id, state_dir)
        if existing is not None:
            if existing.get("kind") != "human" or "administrator" not in existing.get("roles", []):
                raise IdentityError(
                    f"actor {admin_id!r} already exists but is not a human administrator",
                    code="identity_exists",
                )
        else:
            if _actor_records(state_dir):
                raise IdentityError(
                    "cannot bootstrap an administrator after actors already exist; "
                    "use 'identity create-principal' with an administrator actor",
                    code="identity_bootstrap_denied",
                )
            now_stamp = now()
            record = {
                "schema_version": contracts.schema_version_for("principal"),
                "id": admin_id,
                "kind": "human",
                "display_name": admin_name or admin_id,
                "status": "active",
                "roles": ["administrator"],
                "scopes": [],
                "key_refs": [],
                "quotas": {},
                "created_at": now_stamp,
                "updated_at": now_stamp,
            }
            contracts.validate_contract("principal", record)
            _save_actor(record, state_dir)
            created_admin = admin_id
    store = load_trust_store(state_dir)
    return {
        "status": "ok",
        "action": "identity-init",
        "state_dir": str(resolve_state_dir(state_dir)),
        "created_roles": builtins["created_roles"],
        "created_permissions": builtins["created_permissions"],
        "bootstrap_admin": created_admin,
        "actors": len(_actor_records(state_dir)),
        "trust_anchors": len(store.get("anchors", [])),
        "trust_store": str(_storage(state_dir).root / TRUST_STORE_REL),
    }


def _require_human_manager(
    caller_id: str | None,
    *,
    permission: str,
    state_dir: str | Path | None,
    operation: str,
    target_id: str | None = None,
    allow_self: bool = False,
) -> dict[str, Any]:
    if not caller_id:
        raise AuthorizationError(
            f"operation {operation!r} requires an authorized human caller (--actor)",
            decision={"allowed": False, "reason": "caller_required", "permission": permission},
        )
    decision = evaluate_authorization(
        caller_id,
        permission,
        state_dir=state_dir,
        context={"operation": operation, "target_id": target_id},
    )
    if not decision["allowed"]:
        raise AuthorizationError(
            f"actor {caller_id!r} is not authorized for {operation}: {decision['reason']}",
            decision=decision,
        )
    if decision.get("actor_kind") != "human":
        raise AuthorizationError(
            f"operation {operation!r} requires a human actor",
            decision={**decision, "allowed": False, "reason": "human_required"},
        )
    if not allow_self and target_id is not None and caller_id == target_id:
        raise AuthorizationError(
            f"actor {caller_id!r} cannot modify its own {operation}",
            decision={
                **decision,
                "allowed": False,
                "reason": "self_modification_denied",
            },
        )
    return decision


def create_principal(
    actor_id: str,
    *,
    caller_id: str | None = None,
    display_name: str | None = None,
    roles: list[str] | None = None,
    scopes: list[str] | None = None,
    key_refs: list[dict[str, Any]] | None = None,
    quotas: dict[str, Any] | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Create a human principal; the first principal must be an administrator."""
    _validate_actor_id(actor_id)
    _ensure_builtins(state_dir)
    stores = _stores(state_dir)
    if get_actor(actor_id, state_dir) is not None:
        raise IdentityError(f"actor {actor_id!r} already exists", code="identity_exists")
    role_list = _normalize_string_list(roles, "roles")
    actors = _actor_records(state_dir)
    if caller_id is None:
        if actors or "administrator" not in role_list:
            raise AuthorizationError(
                "creating a principal requires an authorized human administrator caller "
                "(the first bootstrapped principal must hold the administrator role)",
                decision={"allowed": False, "reason": "caller_required"},
            )
    else:
        _require_human_manager(
            caller_id,
            permission="identity.manage",
            state_dir=state_dir,
            operation="create_principal",
            target_id=actor_id,
        )
    _validate_role_kinds(role_list, "human", stores)
    stamp = now()
    record = {
        "schema_version": contracts.schema_version_for("principal"),
        "id": actor_id,
        "kind": "human",
        "display_name": display_name or actor_id,
        "status": "active",
        "roles": list(dict.fromkeys(role_list)),
        "scopes": list(dict.fromkeys(_normalize_string_list(scopes, "scopes"))),
        "key_refs": list(key_refs or []),
        "quotas": _normalize_quotas(quotas),
        "created_at": stamp,
        "updated_at": stamp,
    }
    contracts.validate_contract("principal", record)
    return _save_actor(record, state_dir)


def create_agent(
    actor_id: str,
    *,
    owner: str,
    caller_id: str,
    display_name: str | None = None,
    kind: str = "agent",
    roles: list[str] | None = None,
    scopes: list[str] | None = None,
    key_refs: list[dict[str, Any]] | None = None,
    quotas: dict[str, Any] | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Create an agent/service owned by an existing human principal."""
    _validate_actor_id(actor_id)
    if kind not in ("agent", "service"):
        raise IdentityError("agent kind must be 'agent' or 'service'", code="identity_invalid")
    _ensure_builtins(state_dir)
    _require_human_manager(
        caller_id,
        permission="identity.manage",
        state_dir=state_dir,
        operation="create_agent",
        target_id=actor_id,
    )
    stores = _stores(state_dir)
    if get_actor(actor_id, state_dir) is not None:
        raise IdentityError(f"actor {actor_id!r} already exists", code="identity_exists")
    _validate_actor_id(owner)
    owner_record = get_actor(owner, state_dir)
    if owner_record is None or owner_record.get("kind") != "human":
        raise IdentityError(f"agent owner {owner!r} must be an existing human principal", code="identity_owner_invalid")
    role_list = _normalize_string_list(roles, "roles")
    _validate_role_kinds(role_list, kind, stores)
    stamp = now()
    record = {
        "schema_version": contracts.schema_version_for("agent"),
        "id": actor_id,
        "kind": kind,
        "display_name": display_name or actor_id,
        "status": "active",
        "roles": list(dict.fromkeys(role_list)),
        "scopes": list(dict.fromkeys(_normalize_string_list(scopes, "scopes"))),
        "key_refs": list(key_refs or []),
        "quotas": _normalize_quotas(quotas),
        "owner": owner,
        "created_at": stamp,
        "updated_at": stamp,
    }
    contracts.validate_contract("agent", record)
    return _save_actor(record, state_dir)


def assign_role(
    caller_id: str,
    actor_id: str,
    role_id: str,
    *,
    remove: bool = False,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Grant or remove a role; callers cannot change their own roles."""
    _ensure_builtins(state_dir)
    record = require_actor(actor_id, state_dir)
    _require_human_manager(
        caller_id,
        permission="identity.manage",
        state_dir=state_dir,
        operation="role_change",
        target_id=actor_id,
    )
    stores = _stores(state_dir)
    role = stores["role"].get(role_id)
    if role is None:
        raise IdentityError(f"unknown role {role_id!r}", code="identity_unknown_role")
    roles = list(record.get("roles") or [])
    if remove:
        if role_id not in roles:
            raise IdentityError(f"actor {actor_id!r} does not hold role {role_id!r}", code="identity_invalid")
        roles = [item for item in roles if item != role_id]
    else:
        if record.get("kind") not in role.get("allowed_actor_kinds", []):
            raise IdentityError(
                f"role {role_id!r} cannot be held by actor kind {record.get('kind')!r}",
                code="identity_role_kind_mismatch",
            )
        if role_id not in roles:
            roles.append(role_id)
    if record.get("kind") == "human" and not roles:
        raise IdentityError("a human principal must keep at least one role", code="identity_invalid")
    updated = dict(record)
    updated["roles"] = roles
    updated["updated_at"] = now()
    contracts.validate_contract("principal" if updated["kind"] == "human" else "agent", updated)
    return _save_actor(updated, state_dir)


def set_status(
    caller_id: str,
    actor_id: str,
    status: str,
    *,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Change actor lifecycle status (active/suspended/retired)."""
    _ensure_builtins(state_dir)
    _validate_status(status)
    require_actor(actor_id, state_dir)
    _require_human_manager(
        caller_id,
        permission="identity.manage",
        state_dir=state_dir,
        operation="status_change",
        target_id=actor_id,
    )
    record = require_actor(actor_id, state_dir)
    updated = dict(record)
    updated["status"] = status
    updated["updated_at"] = now()
    contracts.validate_contract("principal" if updated["kind"] == "human" else "agent", updated)
    return _save_actor(updated, state_dir)


def set_quotas(
    caller_id: str,
    actor_id: str,
    quotas: dict[str, Any],
    *,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Replace actor quotas; callers cannot change their own quotas."""
    _ensure_builtins(state_dir)
    record = require_actor(actor_id, state_dir)
    _require_human_manager(
        caller_id,
        permission="identity.manage",
        state_dir=state_dir,
        operation="quota_change",
        target_id=actor_id,
    )
    updated = dict(record)
    updated["quotas"] = _normalize_quotas(quotas)
    updated["updated_at"] = now()
    contracts.validate_contract("principal" if updated["kind"] == "human" else "agent", updated)
    return _save_actor(updated, state_dir)


def _parse_key_metadata(key_info: dict[str, Any], key_file: str | Path) -> dict[str, Any]:
    raw_key = key_info.get("public_key")
    if not isinstance(raw_key, (bytes, bytearray)) or not raw_key:
        raise IdentityError("key file does not contain a public key", code="identity_key_invalid")
    if key_info.get("secret_key") is not None:
        raise IdentityError(
            "refusing to register a secret key file where a public key is required",
            code="identity_key_invalid",
        )
    fingerprint = signing.fingerprint_public(raw_key)
    declared = key_info.get("fingerprint")
    if isinstance(declared, str) and declared and declared != fingerprint:
        raise IdentityError(
            "key file fingerprint does not match its public key",
            code="identity_key_invalid",
        )
    scheme = key_info.get("scheme")
    if not isinstance(scheme, str) or not scheme:
        raise IdentityError("key file is missing scheme metadata", code="identity_key_invalid")
    backend = key_info.get("backend")
    return {
        "fingerprint": fingerprint,
        "scheme": scheme,
        "backend": backend if isinstance(backend, str) else None,
        "non_production": backend == "reference",
        "public_key_b64": base64.b64encode(bytes(raw_key)).decode("ascii"),
        "public_key_path": str(Path(key_file).expanduser().resolve()),
    }


def add_key_ref(
    caller_id: str,
    actor_id: str,
    key_file: str | Path,
    *,
    key_id: str | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Register public-key metadata on an actor (never grants trust by itself)."""
    _ensure_builtins(state_dir)
    record = require_actor(actor_id, state_dir)
    # Humans with identity.manage may register their own public key metadata;
    # agents/services can never modify their own key references.
    _require_human_manager(
        caller_id,
        permission="identity.manage",
        state_dir=state_dir,
        operation="key_ref_change",
        target_id=actor_id,
        allow_self=record.get("kind") == "human",
    )
    try:
        info = signing.load_public_key(key_file)
    except signing.SignatureError as exc:
        raise IdentityError(f"cannot load public key: {exc}", code="identity_key_invalid") from exc
    metadata = _parse_key_metadata(info, key_file)
    ref: dict[str, Any] = {
        "fingerprint": metadata["fingerprint"],
        "scheme": metadata["scheme"],
        "public_key_path": metadata["public_key_path"],
    }
    if key_id:
        ref["key_id"] = key_id
    if metadata["backend"]:
        ref["backend"] = metadata["backend"]
    ref["non_production"] = metadata["non_production"]
    key_refs = list(record.get("key_refs") or [])
    for existing in key_refs:
        if (
            isinstance(existing, dict)
            and existing.get("fingerprint") == ref["fingerprint"]
            and existing.get("scheme") == ref["scheme"]
        ):
            raise IdentityError("key reference already registered on this actor", code="identity_key_exists")
    key_refs.append(ref)
    updated = dict(record)
    updated["key_refs"] = key_refs
    updated["updated_at"] = now()
    contracts.validate_contract("principal" if updated["kind"] == "human" else "agent", updated)
    return _save_actor(updated, state_dir)


def add_trust_anchor(
    caller_id: str,
    actor_id: str,
    key_file: str | Path,
    *,
    key_id: str | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Add a trusted public-key anchor in the separate trust store."""
    _ensure_builtins(state_dir)
    require_actor(actor_id, state_dir)
    _require_human_manager(
        caller_id,
        permission="trust.manage",
        state_dir=state_dir,
        operation="trust_root_change",
    )
    try:
        info = signing.load_public_key(key_file)
    except signing.SignatureError as exc:
        raise IdentityError(f"cannot load public key: {exc}", code="identity_key_invalid") from exc
    metadata = _parse_key_metadata(info, key_file)
    storage = _storage_trust_store(state_dir)
    with storage.lock(TRUST_STORE_REL):
        store = load_trust_store(state_dir)
        for anchor in store["anchors"]:
            if (
                anchor.get("actor_id") == actor_id
                and anchor.get("fingerprint") == metadata["fingerprint"]
                and anchor.get("scheme") == metadata["scheme"]
            ):
                if anchor.get("status") == "active":
                    raise IdentityError(
                        "trust anchor already exists for this actor and key", code="identity_trust_exists"
                    )
                raise IdentityError(
                    "a revoked trust anchor already exists for this actor and key; "
                    "generate a new key instead of reusing a revoked one",
                    code="identity_trust_revoked",
                )
        anchor = {
            "actor_id": actor_id,
            "fingerprint": metadata["fingerprint"],
            "scheme": metadata["scheme"],
            "backend": metadata["backend"],
            "non_production": metadata["non_production"],
            "public_key_b64": metadata["public_key_b64"],
            "public_key_path": metadata["public_key_path"],
            "key_id": key_id,
            "status": "active",
            "added_at": now(),
            "added_by": caller_id,
        }
        store["anchors"].append(anchor)
        store["updated_at"] = now()
        store["version"] = int(store.get("version") or 0) + 1
        payload = json.dumps(store, indent=2, ensure_ascii=False) + "\n"
        storage.write_bytes_atomic(TRUST_STORE_REL, payload.encode("utf-8"))
    return anchor


def revoke_trust_anchor(
    caller_id: str,
    fingerprint: str,
    *,
    actor_id: str | None = None,
    reason: str | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Revoke an active trust anchor by fingerprint."""
    _ensure_builtins(state_dir)
    _require_human_manager(
        caller_id,
        permission="trust.manage",
        state_dir=state_dir,
        operation="trust_root_change",
    )
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.match(fingerprint):
        raise IdentityError("invalid key fingerprint", code="identity_key_invalid")
    storage = _storage_trust_store(state_dir)
    with storage.lock(TRUST_STORE_REL):
        store = load_trust_store(state_dir)
        matched: list[dict[str, Any]] = []
        for anchor in store["anchors"]:
            if (
                anchor.get("fingerprint") == fingerprint
                and anchor.get("status") == "active"
                and (actor_id is None or anchor.get("actor_id") == actor_id)
            ):
                anchor["status"] = "revoked"
                anchor["revoked_at"] = now()
                anchor["revoked_by"] = caller_id
                if reason:
                    anchor["revocation_reason"] = reason
                matched.append(anchor)
        if not matched:
            raise IdentityError("no active trust anchor found for that fingerprint", code="identity_trust_not_found")
        store["updated_at"] = now()
        store["version"] = int(store.get("version") or 0) + 1
        payload = json.dumps(store, indent=2, ensure_ascii=False) + "\n"
        storage.write_bytes_atomic(TRUST_STORE_REL, payload.encode("utf-8"))
    return {"revoked": matched, "count": len(matched)}


def trusted_keys(
    state_dir: str | Path | None = None,
    *,
    actor_id: str | None = None,
    include_revoked: bool = False,
) -> list[dict[str, Any]]:
    """Return normalized trusted public keys for signature verification."""
    store = load_trust_store(state_dir)
    keys: list[dict[str, Any]] = []
    for anchor in store.get("anchors", []):
        if not include_revoked and anchor.get("status") != "active":
            continue
        if actor_id is not None and anchor.get("actor_id") != actor_id:
            continue
        raw = base64.b64decode(anchor["public_key_b64"].encode("ascii"), validate=True)
        keys.append(
            {
                "actor_id": anchor["actor_id"],
                "public_key": raw,
                "scheme": anchor["scheme"],
                "fingerprint": anchor["fingerprint"],
                "backend": anchor.get("backend"),
                "non_production": bool(anchor.get("non_production"))
                or anchor.get("backend") == "reference",
                "status": anchor.get("status"),
            }
        )
    return keys


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _ledger_entries(
    *,
    state_dir: str | Path | None = None,
    ledger: Any = None,
) -> list[dict[str, Any]]:
    if isinstance(ledger, list):
        return ledger
    if ledger is not None and hasattr(ledger, "list_entries"):
        return ledger.list_entries()
    from .ledger import AuditLedger

    return AuditLedger(state_dir).list_entries()


def quota_usage(
    actor_id: str,
    *,
    state_dir: str | Path | None = None,
    ledger: Any = None,
    now_dt: datetime | None = None,
) -> dict[str, int]:
    """Count recent ledger actions attributed to *actor_id* (24h window)."""
    reference = now_dt or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    cutoff = reference - timedelta(days=1)
    entries = _ledger_entries(state_dir=state_dir, ledger=ledger)
    counts = {
        "max_actions_per_day": 0,
        "max_publishes_per_day": 0,
        "max_reviews_per_day": 0,
        "max_concurrent_runs": 0,
    }
    active_runs = 0
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("actor_id") != actor_id:
            continue
        action = str(entry.get("action") or "")
        stamp = _parse_timestamp(entry.get("timestamp"))
        in_window = stamp is not None and cutoff <= stamp <= reference + timedelta(minutes=5)
        if in_window:
            if not action.startswith("policy."):
                counts["max_actions_per_day"] += 1
            if action == "publish.completed":
                counts["max_publishes_per_day"] += 1
            if action in ("review.attested", "review.completed"):
                counts["max_reviews_per_day"] += 1
        if action == "run.started":
            active_runs += 1
        elif action == "run.completed":
            active_runs -= 1
    counts["max_concurrent_runs"] = max(0, active_runs)
    return counts


def _resolve_role_permissions(
    actor: dict[str, Any], stores: dict[str, JsonRecordStore]
) -> tuple[set[str], str | None]:
    permissions: set[str] = set()
    for role_id in actor.get("roles") or []:
        role = stores["role"].get(role_id)
        if role is None:
            return set(), f"unknown_role:{role_id}"
        if actor.get("kind") not in role.get("allowed_actor_kinds", []):
            return set(), f"role_not_allowed_for_kind:{role_id}"
        for permission_id in role.get("permissions") or []:
            if stores["permission"].get(permission_id) is None:
                return set(), f"unknown_permission:{permission_id}"
            permissions.add(permission_id)
    return permissions, None


def evaluate_authorization(
    actor_id: str,
    permission: str,
    *,
    state_dir: str | Path | None = None,
    ledger: Any = None,
    context: dict[str, Any] | None = None,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Deterministically decide whether *actor_id* may perform *permission*."""
    context = dict(context or {})
    decision: dict[str, Any] = {
        "allowed": False,
        "reason": "unknown",
        "actor_id": actor_id,
        "actor_kind": None,
        "roles": [],
        "permissions": [],
        "permission": permission,
        "quota_usage": {},
    }
    if not isinstance(permission, str) or not permission:
        decision["reason"] = "invalid_permission"
        return decision
    stores = _stores(state_dir)
    try:
        if stores["permission"].get(permission) is None:
            decision["reason"] = "unknown_permission"
            return decision
        record = get_actor(actor_id, state_dir)
    except (IdentityError, StorageError, contracts.ContractError) as exc:
        decision["reason"] = f"registry_error:{exc}"
        return decision
    if record is None:
        decision["reason"] = "actor_not_found"
        return decision
    decision["actor_kind"] = record.get("kind")
    decision["roles"] = list(record.get("roles") or [])
    status = record.get("status")
    if status != "active":
        decision["reason"] = f"actor_inactive:{status}"
        return decision
    # Hard separation-of-duties rules that apply even if role data was edited.
    if permission in ("approval.sign", "publish.execute"):
        if record.get("kind") != "human":
            decision["reason"] = "human_required"
            return decision
        if any(role in APPROVAL_ROLES for role in decision["roles"]):
            decision["reason"] = "separation_of_duties"
            return decision
        for key in ("builder_actor_id", "reviewer_actor_id", "workorder_actor_id"):
            if context.get(key) is not None and context[key] == actor_id:
                decision["reason"] = "self_approval_denied"
                return decision
    try:
        permissions, role_error = _resolve_role_permissions(record, stores)
    except (IdentityError, StorageError, contracts.ContractError) as exc:
        decision["reason"] = f"registry_error:{exc}"
        return decision
    decision["permissions"] = sorted(permissions)
    if role_error:
        decision["reason"] = role_error
        return decision
    if permission not in permissions:
        decision["reason"] = "missing_permission"
        return decision
    quotas = record.get("quotas") or {}
    if quotas:
        try:
            usage = quota_usage(
                actor_id, state_dir=state_dir, ledger=ledger, now_dt=now_dt
            )
        except (CivilizationError, StorageError, contracts.ContractError) as exc:
            decision["reason"] = f"quota_check_failed:{exc}"
            return decision
        if permission == "publish.execute" and isinstance(context.get("active_runs"), int):
            usage["max_concurrent_runs"] = max(0, int(context["active_runs"]))
        decision["quota_usage"] = usage
        for field in QUOTA_FIELDS:
            limit = quotas.get(field)
            if limit is None:
                continue
            if usage.get(field, 0) >= limit:
                decision["reason"] = f"quota_exceeded:{field}"
                decision["quota_field"] = field
                decision["quota_limit"] = limit
                return decision
    decision["allowed"] = True
    decision["reason"] = "ok"
    return decision


def require_authorization(
    actor_id: str,
    permission: str,
    *,
    state_dir: str | Path | None = None,
    ledger: Any = None,
    context: dict[str, Any] | None = None,
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    decision = evaluate_authorization(
        actor_id,
        permission,
        state_dir=state_dir,
        ledger=ledger,
        context=context,
        now_dt=now_dt,
    )
    if not decision["allowed"]:
        raise AuthorizationError(
            f"authorization denied for actor {actor_id!r} ({permission}): {decision['reason']}",
            decision=decision,
        )
    return decision


def validate_registry(state_dir: str | Path | None = None) -> dict[str, Any]:
    """Validate built-ins, actors, trust anchors, and cross-references."""
    errors: list[str] = []
    try:
        stores = _stores(state_dir)
        for permission_id in PERMISSION_DEFINITIONS:
            if stores["permission"].get(permission_id) is None:
                errors.append(f"missing built-in permission {permission_id}")
        for role_id in ROLE_DEFINITIONS:
            if stores["role"].get(role_id) is None:
                errors.append(f"missing built-in role {role_id}")
        records = _actor_records(state_dir)
        seen: set[str] = set()
        for record in records:
            actor_id = record.get("id")
            if actor_id in seen:
                errors.append(f"duplicate actor id {actor_id}")
            seen.add(actor_id)
            if record.get("kind") in ("agent", "service"):
                owner = get_actor(record.get("owner"), state_dir)
                if owner is None or owner.get("kind") != "human":
                    errors.append(f"agent {actor_id} has invalid owner {record.get('owner')!r}")
            try:
                _validate_role_kinds(list(record.get("roles") or []), record.get("kind"), stores)
            except IdentityError as exc:
                errors.append(f"actor {actor_id}: {exc}")
        store = load_trust_store(state_dir)
        for anchor in store.get("anchors", []):
            if get_actor(anchor.get("actor_id"), state_dir) is None:
                errors.append(f"trust anchor references unknown actor {anchor.get('actor_id')!r}")
        actors = len(records)
        anchors = len(store.get("anchors", []))
    except (IdentityError, StorageError, contracts.ContractError) as exc:
        errors.append(str(exc))
        actors = 0
        anchors = 0
    return {
        "ok": not errors,
        "status": "ok" if not errors else "failed",
        "state_dir": str(resolve_state_dir(state_dir)),
        "actors": actors,
        "trust_anchors": anchors,
        "errors": errors,
    }


__all__ = [
    "ACTOR_KINDS",
    "APPROVAL_ROLES",
    "AuthorizationError",
    "IDENTITY_STATUSES",
    "IdentityError",
    "PERMISSION_DEFINITIONS",
    "QUOTA_FIELDS",
    "ROLE_DEFINITIONS",
    "TRUST_STORE_REL",
    "TRUST_STORE_SCHEMA_VERSION",
    "add_key_ref",
    "add_trust_anchor",
    "assign_role",
    "create_agent",
    "create_principal",
    "evaluate_authorization",
    "get_actor",
    "initialize",
    "list_actors",
    "load_trust_store",
    "quota_usage",
    "require_actor",
    "require_authorization",
    "revoke_trust_anchor",
    "set_quotas",
    "set_status",
    "trusted_keys",
    "validate_registry",
]

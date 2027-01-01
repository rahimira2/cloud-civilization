"""Governance policy, approval policy records, and governance vote events.

The governance mode controls how publication is authorized:

* ``legacy`` — the historical ``--approved`` flag is accepted with a warning.
* ``governed`` — signed review and human approval attestations plus a verified
  audit ledger are required; ``--approved`` is rejected.
* ``governed-strict`` — additionally rejects reference (non-production)
  cryptography and requires a signed ledger checkpoint covering the approval.

Phase 2 implements policy records, signed policy decisions, proposals, and
signed votes as local artifacts; there is no distributed consensus or token
weighting mechanism.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any, Iterator

from . import contracts, identity, signing
from .common import CivilizationError, now
from .storage import FileStorage, resolve_state_dir

GOVERNANCE_MODES = ("legacy", "governed", "governed-strict")
DEFAULT_APPROVAL_POLICY_VERSION = "cloud-civilization/approval-policy/v1"
DEFAULT_CHECKPOINT_INTERVAL = 25
DEFAULT_APPROVAL_TTL_SECONDS = 86400
APPROVAL_POLICY_ID = "approval-policy"
_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
_GOVERNANCE_SECTION_RE = re.compile(r"^\s*\[governance\]\s*(?:#.*)?$")
_ANY_SECTION_RE = re.compile(r"^\s*\[[^\]]+\]\s*(?:#.*)?$")

DEFAULT_GOVERNANCE: dict[str, Any] = {
    "mode": "legacy",
    "approval_policy_version": DEFAULT_APPROVAL_POLICY_VERSION,
    "checkpoint_interval": DEFAULT_CHECKPOINT_INTERVAL,
    "allow_reference_signatures": False,
    "approval_ttl_seconds": DEFAULT_APPROVAL_TTL_SECONDS,
}

_GOVERNANCE_TYPES: dict[str, tuple[type, ...]] = {
    "mode": (str,),
    "approval_policy_version": (str,),
    "checkpoint_interval": (int,),
    "allow_reference_signatures": (bool,),
    "approval_ttl_seconds": (int,),
}

_POLICY_VAR: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "cloud_civilization_governance_policy", default=None
)


class GovernanceError(CivilizationError):
    """Raised for invalid governance configuration or governance operations."""

    def __init__(self, message: str, *, code: str | None = None, hint: str | None = None):
        super().__init__(message, code=code or "governance_error", hint=hint)


def validate_governance_section(section: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(section, dict):
        return ["'governance' must be a table"]
    for key, value in section.items():
        if key not in DEFAULT_GOVERNANCE:
            errors.append(f"unknown key 'governance.{key}'")
            continue
        allowed = _GOVERNANCE_TYPES[key]
        if isinstance(value, bool) and bool not in allowed:
            errors.append(f"'governance.{key}' must be {'/'.join(t.__name__ for t in allowed)}")
            continue
        if not isinstance(value, allowed):
            errors.append(f"'governance.{key}' must be {'/'.join(t.__name__ for t in allowed)}")
            continue
        if key == "mode" and value not in GOVERNANCE_MODES:
            errors.append(
                "'governance.mode' must be one of: " + ", ".join(GOVERNANCE_MODES)
            )
        if key == "approval_policy_version" and not value.strip():
            errors.append("'governance.approval_policy_version' must not be empty")
        if key == "checkpoint_interval" and value < 0:
            errors.append("'governance.checkpoint_interval' must be zero or a positive integer")
        if (
            key == "approval_ttl_seconds"
            and (isinstance(value, bool) or not isinstance(value, int) or value < 0)
        ):
            errors.append("'governance.approval_ttl_seconds' must be zero or a positive integer")
    mode = section.get("mode")
    if mode == "governed-strict" and section.get("allow_reference_signatures") is True:
        errors.append(
            "'governance.allow_reference_signatures' must be false in governed-strict mode"
        )
    return errors


def policy_from_config(
    section: Any = None,
    *,
    mode: str | None = None,
    approval_policy_version: str | None = None,
    checkpoint_interval: int | None = None,
    allow_reference_signatures: bool | None = None,
    approval_ttl_seconds: int | None = None,
) -> dict[str, Any]:
    policy = dict(DEFAULT_GOVERNANCE)
    if section is not None:
        if not isinstance(section, dict):
            raise GovernanceError("governance configuration must be a table", code="governance_invalid")
        errors = validate_governance_section(section)
        if errors:
            raise GovernanceError(
                "invalid governance configuration: " + "; ".join(errors),
                code="governance_invalid",
            )
        for key in DEFAULT_GOVERNANCE:
            if key in section:
                policy[key] = section[key]
    if mode is not None:
        policy["mode"] = mode
    if approval_policy_version is not None:
        policy["approval_policy_version"] = approval_policy_version
    if checkpoint_interval is not None:
        policy["checkpoint_interval"] = checkpoint_interval
    if allow_reference_signatures is not None:
        policy["allow_reference_signatures"] = allow_reference_signatures
    if approval_ttl_seconds is not None:
        policy["approval_ttl_seconds"] = approval_ttl_seconds
    if policy["mode"] not in GOVERNANCE_MODES:
        raise GovernanceError(
            f"invalid governance mode {policy['mode']!r}; expected one of {', '.join(GOVERNANCE_MODES)}",
            code="governance_invalid",
        )
    if not isinstance(policy["approval_policy_version"], str) or not policy[
        "approval_policy_version"
    ].strip():
        raise GovernanceError(
            "governance.approval_policy_version must be a non-empty string",
            code="governance_invalid",
        )
    if (
        isinstance(policy["checkpoint_interval"], bool)
        or not isinstance(policy["checkpoint_interval"], int)
        or policy["checkpoint_interval"] < 0
    ):
        raise GovernanceError(
            "governance.checkpoint_interval must be zero or a positive integer",
            code="governance_invalid",
        )
    if not isinstance(policy["allow_reference_signatures"], bool):
        raise GovernanceError(
            "governance.allow_reference_signatures must be a boolean",
            code="governance_invalid",
        )
    if (
        isinstance(policy["approval_ttl_seconds"], bool)
        or not isinstance(policy["approval_ttl_seconds"], int)
        or policy["approval_ttl_seconds"] < 0
    ):
        raise GovernanceError(
            "governance.approval_ttl_seconds must be zero or a positive integer",
            code="governance_invalid",
        )
    if policy["mode"] == "governed-strict":
        if policy["allow_reference_signatures"]:
            raise GovernanceError(
                "governance.allow_reference_signatures cannot be enabled in governed-strict mode",
                code="governance_invalid",
            )
    return policy


def _config_default_policy() -> dict[str, Any]:
    try:
        from . import config

        loaded = config.load_config()
        section = (loaded.get("effective") or {}).get("governance")
    except Exception:  # noqa: BLE001 - misconfigured project files fail closed in callers
        section = None
    return policy_from_config(section)


def current_policy() -> dict[str, Any]:
    """Return the active governance policy (CLI scope, else project config)."""
    active = _POLICY_VAR.get()
    if active is not None:
        return dict(active)
    return _config_default_policy()


@contextlib.contextmanager
def governance_scope(policy: dict[str, Any]) -> Iterator[dict[str, Any]]:
    effective = policy_from_config(policy)
    token = _POLICY_VAR.set(effective)
    try:
        yield effective
    finally:
        _POLICY_VAR.reset(token)


def governance_summary(policy: dict[str, Any] | None = None) -> dict[str, Any]:
    active = policy or current_policy()
    return {
        "mode": active["mode"],
        "approval_policy_version": active["approval_policy_version"],
        "checkpoint_interval": active["checkpoint_interval"],
        "allow_reference_signatures": active["allow_reference_signatures"],
        "approval_ttl_seconds": active["approval_ttl_seconds"],
        "governed": active["mode"] != "legacy",
        "strict": active["mode"] == "governed-strict",
    }


def requires_attestations(policy: dict[str, Any] | None = None) -> bool:
    return (policy or current_policy())["mode"] != "legacy"


def approval_policy_record(
    policy: dict[str, Any] | None = None,
    *,
    state_dir: str | Path | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Build (and optionally persist) the versioned approval policy record."""
    active = policy or current_policy()
    rules = [
        {"rule": "human_approval_required", "value": True},
        {"rule": "signed_attestations_required", "value": active["mode"] != "legacy"},
        {"rule": "reviewer_must_differ_from_approver", "value": True},
        {"rule": "builder_reviewer_cannot_approve", "value": True},
        {"rule": "reference_signatures_allowed", "value": bool(active["allow_reference_signatures"])},
        {"rule": "ledger_checkpoint_interval", "value": active["checkpoint_interval"]},
        {"rule": "approval_ttl_seconds", "value": active["approval_ttl_seconds"]},
        {"rule": "approval_nonce_one_time", "value": True},
    ]
    record = {
        "schema_version": contracts.schema_version_for("policy"),
        "id": APPROVAL_POLICY_ID,
        "version": active["approval_policy_version"],
        "title": "Approval and publication authorization policy",
        "status": "active",
        "created_at": now(),
        "description": "Local governance policy binding review, approval, and publication.",
        "rules": rules,
        "digest": contracts.record_digest(rules),
        "governance_mode": active["mode"],
    }
    contracts.validate_contract("policy", record)
    if persist:
        storage = FileStorage(resolve_state_dir(state_dir))
        rel = f"policies/{APPROVAL_POLICY_ID}.json"
        existing = None
        raw = storage.read_bytes(rel, missing_ok=True)
        if raw is not None:
            try:
                existing = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                existing = None
        if isinstance(existing, dict) and existing.get("version") == record["version"]:
            if existing.get("digest") == record["digest"] and existing.get("governance_mode") == record[
                "governance_mode"
            ]:
                return existing
            record["created_at"] = existing.get("created_at") or record["created_at"]
        with storage.lock(rel):
            storage.write_bytes_atomic(
                rel, (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            )
    return record


def _safe_identifier(actor_id: str) -> str:
    if isinstance(actor_id, str) and _IDENTIFIER_RE.match(actor_id):
        return actor_id
    return "system:anonymous"


def record_policy_decision(
    policy: dict[str, Any] | None,
    *,
    actor_id: str,
    subject_ids: list[str],
    decision: str,
    input_data: Any,
    rationale: str | None = None,
    state_dir: str | Path | None = None,
    ledger: Any = None,
    signing_key: str | Path | None = None,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    allow_reference: bool | None = None,
    ledger_action: str = "policy.decision",
    actor_kind: str = "system",
) -> dict[str, Any]:
    """Persist a deterministic policy decision record and append a ledger event."""
    active = policy or current_policy()
    if decision not in ("allow", "deny"):
        raise GovernanceError("policy decision must be 'allow' or 'deny'", code="governance_invalid")
    if not isinstance(subject_ids, list) or not subject_ids or not all(
        isinstance(item, str) and item for item in subject_ids
    ):
        raise GovernanceError("policy decision subject_ids must be a non-empty list", code="governance_invalid")
    record_actor = _safe_identifier(actor_id)
    decision_id = f"pd-{uuid.uuid4().hex[:20]}"
    record: dict[str, Any] = {
        "schema_version": contracts.schema_version_for("policy_decision"),
        "id": decision_id,
        "policy_id": APPROVAL_POLICY_ID,
        "policy_version": active["approval_policy_version"],
        "subject_ids": list(subject_ids),
        "decision": decision,
        "decided_at": now(),
        "actor_id": record_actor,
        "input_hash": contracts.record_digest(input_data if input_data is not None else {}),
    }
    if rationale:
        record["rationale"] = rationale
    allow_ref = (
        bool(active.get("allow_reference_signatures", False))
        if allow_reference is None
        else bool(allow_reference)
    )
    if signing_key is not None:
        try:
            message = contracts.canonical_bytes(
                {key: value for key, value in record.items() if key != "signature"}
            )
            record["signature"] = signing.sign_bytes(
                message,
                signing_key,
                scheme=scheme,
                passphrase=passphrase,
                allow_reference=allow_ref,
            )
        except signing.SignatureError as exc:
            raise GovernanceError(
                f"cannot sign policy decision: {exc}", code="governance_sign_failed"
            ) from exc
    contracts.validate_contract("policy_decision", record)
    storage = FileStorage(resolve_state_dir(state_dir))
    rel = f"policies/decisions/{decision_id}.json"
    payload = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
    with storage.lock(rel):
        storage.write_bytes_atomic(rel, payload.encode("utf-8"))
    from . import ledger as ledger_module

    audit = ledger or ledger_module.AuditLedger(state_dir)
    entry = audit.append(
        record_actor,
        ledger_action,
        actor_kind=actor_kind,
        subject_ids=list(subject_ids),
        payload={
            "decision_id": decision_id,
            "decision": decision,
            "policy_id": APPROVAL_POLICY_ID,
            "policy_version": active["approval_policy_version"],
            "actor_id": record_actor,
            "requested_actor_id": actor_id if actor_id != record_actor else None,
            "input_hash": record["input_hash"],
            "record_sha256": contracts.record_digest(record),
            "rationale": rationale,
        },
        signing_key=signing_key,
        scheme=scheme,
        passphrase=passphrase,
        allow_reference=allow_ref,
    )
    return {"record": record, "ledger_entry": entry}


def create_proposal(
    proposer_id: str,
    title: str,
    *,
    description: str = "",
    subject_ids: list[str] | None = None,
    policy_id: str | None = None,
    state_dir: str | Path | None = None,
    ledger: Any = None,
) -> dict[str, Any]:
    """Create a governance proposal after deterministic authorization."""
    if not isinstance(title, str) or not title.strip():
        raise GovernanceError("proposal title must be non-empty", code="governance_invalid")
    identity.require_authorization(
        proposer_id, "governance.vote", state_dir=state_dir, ledger=ledger
    )
    proposal_id = f"prop-{uuid.uuid4().hex[:20]}"
    record: dict[str, Any] = {
        "schema_version": contracts.schema_version_for("proposal"),
        "id": proposal_id,
        "title": title.strip(),
        "proposer": proposer_id,
        "status": "open",
        "created_at": now(),
        "description": description,
        "subject_ids": list(subject_ids or []),
    }
    if policy_id:
        record["policy_id"] = policy_id
    contracts.validate_contract("proposal", record)
    storage = FileStorage(resolve_state_dir(state_dir))
    rel = f"governance/proposals/{proposal_id}.json"
    with storage.lock(rel):
        storage.write_bytes_atomic(
            rel, (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        )
    from . import ledger as ledger_module

    audit = ledger or ledger_module.AuditLedger(state_dir)
    audit.append(
        proposer_id,
        "governance.proposal",
        actor_kind="human",
        subject_ids=[proposal_id],
        payload={"proposal_id": proposal_id, "proposal_sha256": contracts.record_digest(record)},
    )
    return record


def get_proposal(proposal_id: str, state_dir: str | Path | None = None) -> dict[str, Any] | None:
    storage = FileStorage(resolve_state_dir(state_dir))
    rel = f"governance/proposals/{proposal_id}.json"
    raw = storage.read_bytes(rel, missing_ok=True)
    if raw is None:
        return None
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GovernanceError(f"proposal {proposal_id!r} is corrupt: {exc}", code="governance_corrupt") from exc
    contracts.validate_contract("proposal", record)
    return record


def cast_vote(
    voter_id: str,
    proposal_id: str,
    choice: str,
    *,
    rationale: str | None = None,
    weight: int = 1,
    state_dir: str | Path | None = None,
    ledger: Any = None,
    signing_key: str | Path | None = None,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    allow_reference: bool | None = None,
) -> dict[str, Any]:
    """Cast a governance vote and record a signed ledger event."""
    if choice not in ("yes", "no", "abstain"):
        raise GovernanceError("vote choice must be yes, no, or abstain", code="governance_invalid")
    if isinstance(weight, bool) or not isinstance(weight, int) or weight < 0:
        raise GovernanceError("vote weight must be a non-negative integer", code="governance_invalid")
    proposal = get_proposal(proposal_id, state_dir)
    if proposal is None:
        raise GovernanceError(f"unknown proposal {proposal_id!r}", code="governance_not_found")
    if proposal.get("status") != "open":
        raise GovernanceError(
            f"proposal {proposal_id!r} is not open (status={proposal.get('status')!r})",
            code="governance_closed",
        )
    policy = current_policy()
    allow_ref = (
        bool(policy.get("allow_reference_signatures", False))
        if allow_reference is None
        else bool(allow_reference)
    )
    decision = identity.require_authorization(
        voter_id, "governance.vote", state_dir=state_dir, ledger=ledger
    )
    vote_id = f"vote-{uuid.uuid4().hex[:20]}"
    record: dict[str, Any] = {
        "schema_version": contracts.schema_version_for("vote"),
        "id": vote_id,
        "proposal_id": proposal_id,
        "voter": voter_id,
        "choice": choice,
        "cast_at": now(),
        "weight": weight,
    }
    if rationale:
        record["rationale"] = rationale
    if signing_key is not None:
        try:
            message = contracts.canonical_bytes(
                {key: value for key, value in record.items() if key != "signature"}
            )
            record["signature"] = signing.sign_bytes(
                message,
                signing_key,
                scheme=scheme,
                passphrase=passphrase,
                allow_reference=allow_ref,
            )
        except signing.SignatureError as exc:
            raise GovernanceError(f"cannot sign vote: {exc}", code="governance_sign_failed") from exc
    contracts.validate_contract("vote", record)
    storage = FileStorage(resolve_state_dir(state_dir))
    rel = f"governance/votes/{vote_id}.json"
    with storage.lock(rel):
        storage.write_bytes_atomic(
            rel, (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        )
    from . import ledger as ledger_module

    audit = ledger or ledger_module.AuditLedger(state_dir)
    entry = audit.append(
        voter_id,
        "governance.vote",
        actor_kind=decision.get("actor_kind") or "human",
        subject_ids=[proposal_id, vote_id],
        payload={
            "proposal_id": proposal_id,
            "vote_id": vote_id,
            "choice": choice,
            "weight": weight,
            "vote_sha256": contracts.record_digest(record),
            "proposal_sha256": contracts.record_digest(proposal),
        },
        signing_key=signing_key,
        scheme=scheme,
        passphrase=passphrase,
        allow_reference=allow_ref,
    )
    return {"vote": record, "ledger_entry": entry, "proposal_id": proposal_id}


def tally_votes(proposal_id: str, state_dir: str | Path | None = None) -> dict[str, int]:
    """Tally recorded votes for a proposal (latest vote per voter counted)."""
    storage = FileStorage(resolve_state_dir(state_dir))
    latest: dict[str, dict[str, Any]] = {}
    try:
        files = storage.list_files("governance/votes", ".json")
    except Exception:  # noqa: BLE001
        files = []
    for rel in files:
        raw = storage.read_bytes(rel)
        if raw is None:
            continue
        try:
            record = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if not isinstance(record, dict) or record.get("proposal_id") != proposal_id:
            continue
        contracts.validate_contract("vote", record)
        voter = record.get("voter")
        cast_at = str(record.get("cast_at") or "")
        if voter not in latest or cast_at >= str(latest[voter].get("cast_at") or ""):
            latest[voter] = record
    tally = {"yes": 0, "no": 0, "abstain": 0}
    for record in latest.values():
        choice = record.get("choice")
        if choice in tally:
            tally[choice] += int(record.get("weight", 1))
    tally["voters"] = len(latest)
    return tally


def _render_toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return json.dumps(value, ensure_ascii=False)


def _update_governance_toml_text(text: str, target_mode: str, policy: dict[str, Any]) -> str:
    """Set key governance values in a TOML string without destroying other content.

    Only the ``[governance]`` section's known keys are touched; inline trailing
    comments on those lines are dropped, but all other sections, comments, and
    keys are preserved. Returns the updated text (never raises; validation is
    done by the caller).
    """
    keys = (
        "mode",
        "approval_policy_version",
        "checkpoint_interval",
        "allow_reference_signatures",
        "approval_ttl_seconds",
    )
    lines = text.splitlines()
    has_governance = False
    govern_index = -1
    for index, line in enumerate(lines):
        if _GOVERNANCE_SECTION_RE.match(line):
            has_governance = True
            govern_index = index
            break
    if not has_governance:
        block = [f"    mode = {_render_toml_value(target_mode)}"]
        for key in keys[1:]:
            block.append(f"    {key} = {_render_toml_value(policy[key])}")
        section = ["", "[governance]", *block]
        body = text.rstrip("\n")
        tail = "\n" if text.endswith("\n") else ""
        return body + "\n" + "\n".join(section) + tail
    end = len(lines)
    for index in range(govern_index + 1, len(lines)):
        if lines[index].strip() and _ANY_SECTION_RE.match(lines[index]):
            end = index
            break
    section_lines: list[str] = []
    for key in keys:
        if key == "mode":
            value = target_mode
        else:
            value = policy[key]
        if key == "allow_reference_signatures" and target_mode == "governed-strict":
            value = False
        section_lines.append(f"{key} = {_render_toml_value(value)}")
    new_lines = lines[:govern_index] + [lines[govern_index]] + section_lines + lines[end:]
    return "\n".join(new_lines)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def migrate_governance(
    *,
    target_mode: str = "governed",
    apply: bool = False,
    config_path: str | Path | None = None,
    state_dir: str | Path | None = None,
    admin_id: str | None = None,
    admin_name: str | None = None,
) -> dict[str, Any]:
    """Safely migrate a legacy publication setup toward a governed mode.

    ``apply=False`` (the safe default) only computes a non-destructive plan and
    writes nothing. ``apply=True`` boots identity built-ins (and an optional
    first admin), writes the versioned approval policy record, updates (or
    creates) the ``[governance]`` section of ``.civilization.toml`` without
    erasing unrelated content, and records a ``governance.migrated`` ledger
    event. Existing config files, attestations, and ledger entries are never
    deleted or rewritten except for the targeted governance keys.
    """
    from . import config
    from . import ledger as ledger_module

    if target_mode not in ("governed", "governed-strict"):
        raise GovernanceError(
            "migration target mode must be 'governed' or 'governed-strict'",
            code="governance_invalid",
        )
    state = resolve_state_dir(state_dir)

    if config_path is not None:
        cfg_path = Path(config_path).expanduser().resolve()
    else:
        try:
            cfg_path = config.find_config_path()
        except Exception:  # noqa: BLE001 - configuration discovery failure fails closed
            raise GovernanceError(
                "cannot locate the project configuration file",
                code="governance_invalid",
            ) from None
    cfg_path = cfg_path.resolve()
    cfg_exists = cfg_path.is_file()
    if cfg_exists:
        try:
            loaded = config.load_config(path=cfg_path)
        except config.ConfigError as exc:
            raise GovernanceError(
                f"existing configuration is invalid; refusing to migrate: {exc}",
                code="governance_invalid",
            ) from exc
        current = loaded["effective"].get("governance") or {}
    else:
        current = {}

    from_mode = current.get("mode", "legacy")
    policy_section = dict(current)
    policy_section["mode"] = target_mode
    if target_mode == "governed-strict":
        policy_section["allow_reference_signatures"] = False
    policy = policy_from_config(policy_section)

    config_changed = (
        not cfg_exists
        or from_mode != target_mode
        or current.get("approval_policy_version") != policy["approval_policy_version"]
        or current.get("checkpoint_interval") != policy["checkpoint_interval"]
        or current.get("allow_reference_signatures") != policy["allow_reference_signatures"]
        or current.get("approval_ttl_seconds") != policy["approval_ttl_seconds"]
    )

    def _step(step: str, status: str, detail: str) -> dict[str, Any]:
        return {"step": step, "status": status, "detail": detail}

    steps: list[dict[str, Any]] = []
    # 1. config switch
    if config_changed:
        steps.append(
            _step(
                "switch_governance_mode",
                "pending" if apply else "proposed",
                f"set [governance] mode to '{target_mode}' in {cfg_path}",
            )
        )
    else:
        steps.append(_step("switch_governance_mode", "skip", "governance mode already matches target"))
    # 2. identity bootstrap
    state_exists = (state / "identity").exists()
    admin_exists = False
    if admin_id is not None and state_exists:
        try:
            actor = identity.get_actor(admin_id, state)
            admin_exists = actor is not None
        except identity.IdentityError:
            admin_exists = False
    bootstrap_needed = not state_exists or (admin_id is not None and not admin_exists)
    if bootstrap_needed:
        steps.append(
            _step(
                "bootstrap_identity",
                "pending" if apply else "proposed",
                "create identity built-ins/roles"
                + (f" and bootstrap admin '{admin_id}'" if admin_id else ""),
            )
        )
    else:
        steps.append(_step("bootstrap_identity", "skip", "identity built-ins already present"))
    # 3. approval policy record
    policy_path = state / "policies" / f"{APPROVAL_POLICY_ID}.json"
    policy_record_needed = not policy_path.is_file()
    if policy_record_needed:
        steps.append(
            _step(
                "policy_record",
                "pending" if apply else "proposed",
                "write versioned approval policy record",
            )
        )
    else:
        steps.append(_step("policy_record", "skip", "approval policy record already present"))

    if not apply:
        return {
            "status": "dry_run",
            "dry_run": True,
            "applied": False,
            "target_mode": target_mode,
            "from_mode": from_mode,
            "config_path": str(cfg_path),
            "config_found": cfg_exists,
            "config_changed": config_changed,
            "state_dir": str(state),
            "policy": policy_from_config(policy),
            "steps": steps,
            "next_steps": [
                "Re-run with --apply to make these changes",
                "Create reviewer/human-approver principals (identity create-principal)",
                "Generate keys (identity keygen) and anchor public keys (identity trust-add)",
                "Run a governed review + 'civilization approve' before publishing",
            ],
        }

    # -- apply ---------------------------------------------------------------
    # Validate the ledger first so a tampered ledger aborts before any mutation.
    audit = ledger_module.AuditLedger(state)
    ledger_report = audit.verify(
        allow_reference=bool(policy["allow_reference_signatures"])
    )
    if not ledger_report["ok"]:
        raise GovernanceError(
            "cannot migrate: the audit ledger does not verify: "
            + (ledger_report["errors"][0]["message"] if ledger_report.get("errors") else "unknown"),
            code="governance_invalid",
        )

    any_change = config_changed or bootstrap_needed or policy_record_needed
    if not any_change:
        for step in steps:
            if step["status"] == "pending":
                step["status"] = "skip"
        return {
            "status": "up_to_date",
            "applied": False,
            "dry_run": False,
            "changed": False,
            "target_mode": target_mode,
            "from_mode": from_mode,
            "config_path": str(cfg_path),
            "config_found": cfg_exists,
            "config_changed": False,
            "state_dir": str(state),
            "bootstrap_admin": None,
            "policy": governance_summary(policy),
            "policy_record_version": approval_policy_record(
                policy, state_dir=state, persist=False
            )["version"],
            "steps": steps,
            "ledger_entry": None,
            "next_steps": [
                "Create reviewer/human-approver principals (identity create-principal)",
                "Generate keys (identity keygen) and anchor public keys (identity trust-add)",
                "Run a governed review + 'civilization approve' before publishing",
            ],
        }

    identity_result = identity.initialize(state, admin_id=admin_id, admin_name=admin_name)
    policy_record = approval_policy_record(policy, state_dir=state, persist=True)
    final_changed = config_changed
    if not cfg_exists:
        new_text = _update_governance_toml_text("", target_mode, policy)
        new_text = new_text.lstrip("\n")
    else:
        original_text = cfg_path.read_text(encoding="utf-8")
        new_text = _update_governance_toml_text(original_text, target_mode, policy)
    # Validate the proposed text before writing.
    try:
        from_config_parse = config._parse_toml(new_text)
        errors = [*config._scan_secrets(from_config_parse), *config._validate_shape(from_config_parse)]
        if errors:
            raise GovernanceError(
                "internal error: generated governance config failed validation: " + "; ".join(errors),
                code="governance_invalid",
            )
    except GovernanceError:
        raise
    except config.ConfigError as exc:
        raise GovernanceError(
            f"generated config would be invalid; refusing to write: {exc}",
            code="governance_invalid",
        ) from exc
    if final_changed or not cfg_exists:
        desired = _update_governance_toml_text("", target_mode, policy).lstrip("\n")
        new_content = desired if not cfg_exists else new_text
        _atomic_write_text(cfg_path, new_content)

    for step in steps:
        if step["status"] == "pending":
            step["status"] = "done"

    entry = audit.append(
        "system:cli",
        "governance.migrated",
        actor_kind="system",
        subject_ids=["governance", target_mode],
        payload={
            "from_mode": from_mode,
            "to_mode": target_mode,
            "config_path": str(cfg_path),
            "config_found": cfg_exists,
            "config_changed": config_changed,
            "approval_policy_version": policy["approval_policy_version"],
            "approval_ttl_seconds": policy["approval_ttl_seconds"],
            "state_dir": str(state),
        },
        allow_reference=bool(policy["allow_reference_signatures"]),
    )
    return {
        "status": "migrated",
        "applied": True,
        "dry_run": False,
        "target_mode": target_mode,
        "from_mode": from_mode,
        "config_path": str(cfg_path),
        "config_found": cfg_exists,
        "config_changed": config_changed,
        "state_dir": str(state),
        "bootstrap_admin": identity_result.get("bootstrap_admin"),
        "policy": governance_summary(policy),
        "policy_record_version": policy_record["version"],
        "steps": steps,
        "ledger_entry": entry,
        "next_steps": [
            "Create reviewer/human-approver principals (identity create-principal)",
            "Generate keys (identity keygen) and anchor public keys (identity trust-add)",
            "Run a governed review + 'civilization approve' before publishing",
        ],
    }


__all__ = [
    "APPROVAL_POLICY_ID",
    "DEFAULT_APPROVAL_POLICY_VERSION",
    "DEFAULT_APPROVAL_TTL_SECONDS",
    "DEFAULT_CHECKPOINT_INTERVAL",
    "DEFAULT_GOVERNANCE",
    "GOVERNANCE_MODES",
    "GovernanceError",
    "approval_policy_record",
    "cast_vote",
    "create_proposal",
    "current_policy",
    "get_proposal",
    "governance_scope",
    "governance_summary",
    "migrate_governance",
    "policy_from_config",
    "record_policy_decision",
    "requires_attestations",
    "tally_votes",
    "validate_governance_section",
]

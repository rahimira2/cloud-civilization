"""Signed review and human-approval attestations bound to ledger events.

Attestations are the cryptographic bridge between an artifact (review report,
commits, Work Order, approval policy version) and a registered actor:

* A reviewer signs a ``review_attestation`` over the canonical review report
  digest and the reviewed commit/base/Work Order/actor/policy bindings.
* A human approver signs an ``approval_attestation`` referencing the signed
  review attestation digest, the review report digest, the same commit/base/
  Work Order bindings, and the active approval policy version.

Both creation and verification fail closed.  Verification requires:

1. The actor exists in the local identity registry, is active, and is
   authorized for the operation (reviewers submit reviews; approvers must be
   human principals with approval/publish permission and not be the reviewer
   or a builder actor for this change).
2. The signing key is an active trust anchor in the separate trust store.
3. The detached signature verifies under the governance policy (reference
   cryptography is rejected unless explicitly allowed).
4. A matching signed ``review.attested`` / ``approval.attested`` ledger event
   exists, the whole ledger hash chain verifies, and a signed checkpoint
   covers the approval.

Private keys are loaded only through :mod:`civilization.signing` and are never
stored in attestations, registries, or the ledger.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import contracts, governance, identity, signing
from . import ledger as ledger_module
from .common import (
    ROOT,
    CivilizationError,
    Logger,
    now,
    read_json_strict,
    resolve_base_branch,
    resolve_workspace,
    run_command,
)
from .sandbox import current_security_policy
from .storage import FileStorage, StorageError, resolve_state_dir
from .workorder import WorkOrderError, workorder_digest

REVIEW_CONTEXT = b"cloud-civilization/review-attestation/v1\n"
APPROVAL_CONTEXT = b"cloud-civilization/approval-attestation/v1\n"
REVIEW_DIR = "attestations/reviews"
APPROVAL_DIR = "attestations/approvals"
REQUIRED_LEDGER_ACTIONS = ("review.attested", "approval.attested")
MAX_ATTESTATION_BYTES = 2 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")


class AttestationError(CivilizationError):
    """Raised when an attestation is missing, malformed, untrusted, or stale."""

    def __init__(self, message: str, *, code: str | None = None, hint: str | None = None):
        super().__init__(message, code=code or "attestation_error", hint=hint)


class ApprovalRequiredError(AttestationError):
    """Raised when governed publication lacks a valid approval attestation."""

    def __init__(self, message: str, *, hint: str | None = None):
        super().__init__(message, code="approval_invalid", hint=hint)


def review_signing_bytes(attestation: dict[str, Any]) -> bytes:
    body = {key: value for key, value in attestation.items() if key != "signature"}
    return REVIEW_CONTEXT + contracts.canonical_bytes(body)


def approval_signing_bytes(attestation: dict[str, Any]) -> bytes:
    body = {key: value for key, value in attestation.items() if key != "signature"}
    return APPROVAL_CONTEXT + contracts.canonical_bytes(body)


def _storage(state_dir: str | Path | None = None) -> FileStorage:
    return FileStorage(resolve_state_dir(state_dir))


def _normalize_policy(policy: dict[str, Any] | None) -> dict[str, Any]:
    if policy is None:
        return governance.current_policy()
    return governance.policy_from_config(policy)


def _parse_timestamp(value: Any, *, field: str) -> datetime:
    """Parse an ISO-8601 timestamp (UTC-normalized); fail closed on bad input."""
    if not isinstance(value, str) or not value.strip():
        raise AttestationError(
            f"{field} must be a non-empty ISO-8601 timestamp",
            code="attestation_invalid",
        )
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AttestationError(
            f"{field} is not a valid ISO-8601 timestamp: {value!r}",
            code="attestation_invalid",
        ) from exc
    if parsed.tzinfo is None:
        raise AttestationError(
            f"{field} must include a timezone offset (e.g. Z or +00:00)",
            code="attestation_invalid",
        )
    return parsed.astimezone(timezone.utc)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _resolve_expiry(
    *,
    issued_at: str,
    expires_at: str | None,
    ttl_seconds: int | None,
    policy: dict[str, Any],
) -> str:
    """Resolve and validate an approval expiry timestamp."""
    issued = _parse_timestamp(issued_at, field="issued_at")
    if ttl_seconds is not None and (
        isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 0
    ):
        raise AttestationError(
            "ttl_seconds must be zero or a positive integer",
            code="attestation_invalid",
        )
    if expires_at is not None:
        expiry = _parse_timestamp(expires_at, field="expires_at")
        if expiry <= issued:
            raise AttestationError(
                "expires_at must be later than issued_at",
                code="attestation_invalid",
            )
        return expiry.isoformat()
    effective_ttl = ttl_seconds if ttl_seconds is not None else policy.get("approval_ttl_seconds")
    if (
        isinstance(effective_ttl, bool)
        or not isinstance(effective_ttl, int)
        or effective_ttl <= 0
    ):
        raise AttestationError(
            "an approval expiry is required: set governance.approval_ttl_seconds > 0 "
            "or pass an explicit ttl_seconds / expires_at",
            code="attestation_expiry_required",
        )
    return (issued + timedelta(seconds=effective_ttl)).isoformat()


def _validate_nonce(nonce: Any) -> str:
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise AttestationError(
            "approval nonce must be 8-128 characters from [A-Za-z0-9._:-]",
            code="attestation_invalid",
        )
    return nonce


def _ledger_nonce_owner(
    entries: list[dict[str, Any]] | None,
    ledger: ledger_module.AuditLedger | None,
    state_dir: str | Path | None,
    nonce: str,
    *,
    exclude_attestation_id: str | None = None,
) -> str | None:
    """Return the attestation id of another approval.attested event using *nonce*."""
    rows = entries if entries is not None else _ledger_entries(ledger, state_dir)
    for entry in rows:
        if not isinstance(entry, dict) or entry.get("action") != "approval.attested":
            continue
        payload = entry.get("payload")
        if not isinstance(payload, dict) or payload.get("nonce") != nonce:
            continue
        owner = payload.get("attestation_id")
        if exclude_attestation_id is not None and owner == exclude_attestation_id:
            continue
        return str(owner or "<unknown>")
    return None


def _check_single_use(
    entries: list[dict[str, Any]],
    record: dict[str, Any],
) -> None:
    """Reject an approval attestation that was already consumed by a publish."""
    attestation_id = record.get("attestation_id")
    digest = contracts.record_digest(record)
    nonce = record.get("nonce")
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("action") != "publish.completed":
            continue
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            continue
        summary = payload.get("attestations")
        if isinstance(summary, dict):
            if summary.get("approval_attestation_id") == attestation_id or summary.get(
                "approval_attestation_sha256"
            ) == digest:
                raise AttestationError(
                    f"approval attestation {attestation_id!r} was already used for a completed publication "
                    f"(ledger seq {entry.get('seq')})",
                    code="attestation_replayed",
                )
            if nonce is not None and summary.get("approval_nonce") == nonce:
                raise AttestationError(
                    f"approval nonce {nonce!r} was already used for a completed publication "
                    f"(ledger seq {entry.get('seq')})",
                    code="attestation_replayed",
                )


def _attestation_dir(kind: str) -> str:
    if kind == "review":
        return REVIEW_DIR
    if kind == "approval":
        return APPROVAL_DIR
    raise AttestationError(f"unknown attestation kind {kind!r}")


def _attestation_path(kind: str, attestation_id: str) -> str:
    if not isinstance(attestation_id, str) or not re.match(r"^[A-Za-z0-9._-]{8,128}$", attestation_id):
        raise AttestationError("invalid attestation id")
    return f"{_attestation_dir(kind)}/{attestation_id}.json"


def _validate_attestation(kind: str, record: Any) -> dict[str, Any]:
    contract = "review_attestation" if kind == "review" else "approval_attestation"
    try:
        contracts.validate_contract(contract, record)
    except contracts.ContractError as exc:
        raise AttestationError(f"invalid {contract}: {exc}", code="attestation_invalid") from exc
    if not isinstance(record, dict):
        raise AttestationError(f"invalid {contract}: not an object", code="attestation_invalid")
    return record


def _require_actor_key_match(
    state_dir: str | Path | None,
    actor: dict[str, Any],
    key_info: dict[str, Any],
    policy: dict[str, Any],
) -> None:
    fingerprint = key_info.get("fingerprint")
    scheme = key_info.get("scheme")
    anchors = [
        anchor
        for anchor in identity.load_trust_store(state_dir).get("anchors", [])
        if anchor.get("actor_id") == actor["id"]
        and anchor.get("status") == "active"
        and anchor.get("fingerprint") == fingerprint
        and anchor.get("scheme") == scheme
    ]
    if not anchors:
        raise AttestationError(
            f"signing key {fingerprint} ({scheme}) is not an active trust anchor for actor {actor['id']!r}",
            code="attestation_key_untrusted",
        )
    if (anchors[0].get("non_production") or anchors[0].get("backend") == "reference") and not policy[
        "allow_reference_signatures"
    ]:
        raise AttestationError(
            "signing key is a non-production reference key and governance.allow_reference_signatures is false",
            code="attestation_reference_disallowed",
        )


def _write_attestation(kind: str, record: dict[str, Any], state_dir: str | Path | None) -> Path:
    storage = _storage(state_dir)
    rel = _attestation_path(kind, record["attestation_id"])
    payload = contracts.canonical_json(record).encode("utf-8") + b"\n"
    with storage.lock(rel):
        storage.write_bytes_atomic(rel, payload)
    return storage.root / rel


def create_review_attestation(
    report: dict[str, Any],
    *,
    actor_id: str,
    signing_key: str | Path,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    policy: dict[str, Any] | None = None,
    state_dir: str | Path | None = None,
    ledger: ledger_module.AuditLedger | None = None,
) -> dict[str, Any]:
    """Sign and persist a review attestation for *report* and append its ledger event."""
    active = _normalize_policy(policy)
    if not isinstance(report, dict):
        raise AttestationError("review report must be an object")
    try:
        actor = identity.require_actor(actor_id, state_dir)
    except identity.IdentityError as exc:
        raise AttestationError(f"reviewer is not registered: {exc}", code="attestation_actor_unknown") from exc
    if actor.get("status") != "active":
        raise AttestationError(
            f"reviewer actor {actor_id!r} is not active (status={actor.get('status')!r})",
            code="attestation_actor_inactive",
        )
    try:
        identity.require_authorization(
            actor_id,
            "review.submit",
            state_dir=state_dir,
            ledger=ledger,
            context={"operation": "submit_review"},
        )
    except identity.AuthorizationError as exc:
        raise AttestationError(
            f"reviewer actor {actor_id!r} is not authorized to submit reviews: {exc}",
            code="attestation_unauthorized",
        ) from exc
    try:
        key_info = signing.load_secret_key(signing_key, scheme=scheme, passphrase=passphrase)
    except signing.SignatureError as exc:
        raise AttestationError(f"cannot load reviewer signing key: {exc}", code="attestation_key_invalid") from exc
    _require_actor_key_match(state_dir, actor, key_info, active)
    verdict = report.get("verdict")
    if verdict not in ("APPROVE", "REQUEST_CHANGES"):
        raise AttestationError(f"review report has invalid verdict {verdict!r}")
    if verdict == "APPROVE" and report.get("blocking_count", 0) != 0:
        raise AttestationError("review report verdict APPROVE with blocking findings cannot be attested")
    repo_name = report.get("target_repo")
    branch = report.get("branch")
    head_commit = report.get("head_commit")
    base_commit = report.get("base_commit")
    workorder_sha256 = report.get("workorder_sha256")
    missing = [
        name
        for name, value in (
            ("target_repo", repo_name),
            ("branch", branch),
            ("head_commit", head_commit),
            ("base_commit", base_commit),
            ("workorder_sha256", workorder_sha256),
        )
        if not isinstance(value, str) or not value
    ]
    if missing:
        raise AttestationError(
            "review report is missing approval bindings: " + ", ".join(missing),
            code="attestation_binding_missing",
        )
    record: dict[str, Any] = {
        "schema_version": contracts.schema_version_for("review_attestation"),
        "attestation_type": "review",
        "attestation_id": f"rev-{uuid.uuid4().hex[:24]}",
        "actor_id": actor_id,
        "actor_kind": actor["kind"],
        "verdict": verdict,
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": contracts.record_digest(report),
        "policy_version": active["approval_policy_version"],
        "issued_at": now(),
    }
    try:
        signature = signing.sign_bytes(
            review_signing_bytes(record),
            signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except signing.SignatureError as exc:
        raise AttestationError(f"cannot sign review attestation: {exc}", code="attestation_sign_failed") from exc
    record["signature"] = signature
    _validate_attestation("review", record)
    try:
        _write_attestation("review", record, state_dir)
    except StorageError as exc:
        raise AttestationError(f"cannot persist review attestation: {exc}", code="attestation_storage_failed") from exc
    audit = ledger or ledger_module.AuditLedger(state_dir)
    try:
        audit.append(
            actor_id,
            "review.attested",
            actor_kind=actor["kind"],
            subject_ids=[record["attestation_id"], repo_name],
            payload={
                "attestation_id": record["attestation_id"],
                "attestation_sha256": contracts.record_digest(record),
                "review_report_sha256": record["review_report_sha256"],
                "repo_name": repo_name,
                "branch": branch,
                "head_commit": head_commit,
                "base_commit": base_commit,
                "workorder_sha256": workorder_sha256,
                "verdict": verdict,
                "policy_version": active["approval_policy_version"],
            },
            signing_key=signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except (ledger_module.LedgerError, StorageError) as exc:
        raise AttestationError(
            f"cannot record review attestation in the audit ledger: {exc}",
            code="attestation_ledger_failed",
        ) from exc
    return record


def _load_attestation_path(path: str | Path, kind: str) -> dict[str, Any]:
    target = Path(path).expanduser()
    if not target.exists() or not target.is_file():
        raise AttestationError(f"attestation file not found: {path}", code="attestation_missing")
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise AttestationError(f"cannot read attestation file {path}: {exc}", code="attestation_unreadable") from exc
    if len(raw) > MAX_ATTESTATION_BYTES:
        raise AttestationError(f"attestation file is too large: {path}", code="attestation_invalid")
    try:
        record = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AttestationError(f"attestation file is not valid JSON: {path}: {exc}", code="attestation_invalid") from exc
    return _validate_attestation(kind, record)


def load_attestation(source: str | Path | dict[str, Any], kind: str) -> dict[str, Any]:
    """Load an attestation from a JSON object or a bounded local file."""
    if isinstance(source, dict):
        return _validate_attestation(kind, source)
    if isinstance(source, (str, Path)):
        return _load_attestation_path(source, kind)
    raise AttestationError("attestation must be a path or JSON object", code="attestation_invalid")


def list_attestations(
    kind: str, state_dir: str | Path | None = None
) -> list[dict[str, Any]]:
    """List persisted valid attestations of *kind* (sorted by issued_at then id)."""
    directory = _attestation_dir(kind)
    storage = _storage(state_dir)
    records: list[dict[str, Any]] = []
    try:
        paths = storage.list_files(directory, ".json")
    except StorageError as exc:
        raise AttestationError(f"cannot list attestations: {exc}", code="attestation_storage_failed") from exc
    for rel in paths:
        try:
            raw = storage.read_bytes(rel, max_bytes=MAX_ATTESTATION_BYTES)
        except StorageError:
            continue
        if raw is None:
            continue
        try:
            parsed = json.loads(raw.decode("utf-8"))
            records.append(_validate_attestation(kind, parsed))
        except (UnicodeDecodeError, ValueError, AttestationError):
            continue
    records.sort(key=lambda item: (str(item.get("issued_at") or ""), str(item.get("attestation_id") or "")))
    return records


def _trusted_keys_for(
    trusted_keys: Any,
    state_dir: str | Path | None,
    actor_id: str | None = None,
) -> list[dict[str, Any]]:
    if trusted_keys is None:
        keys = identity.trusted_keys(state_dir, actor_id=actor_id)
    elif isinstance(trusted_keys, (list, tuple, set)):
        keys = [item for item in trusted_keys if isinstance(item, dict)]
    else:
        keys = [trusted_keys] if isinstance(trusted_keys, dict) else []
    if actor_id is not None:
        keys = [key for key in keys if key.get("actor_id") == actor_id]
    return keys


def _verify_signature(
    message: bytes,
    record: dict[str, Any],
    *,
    actor_id: str,
    trusted_keys: Any,
    state_dir: str | Path | None,
    policy: dict[str, Any],
) -> dict[str, Any]:
    keys = _trusted_keys_for(trusted_keys, state_dir, actor_id=actor_id)
    if not keys:
        raise AttestationError(
            f"no active trust anchor for actor {actor_id!r}",
            code="attestation_unknown_key",
        )
    result = signing.verify_bytes(
        message,
        record.get("signature"),
        keys,
        allow_reference=bool(policy["allow_reference_signatures"]),
    )
    if not result["valid"]:
        code = {
            "unknown_key": "attestation_unknown_key",
            "reference_crypto_disallowed": "attestation_reference_disallowed",
        }.get(result["reason"], "attestation_signature_invalid")
        raise AttestationError(
            f"attestation signature verification failed for actor {actor_id!r}: {result['reason']}",
            code=code,
        )
    if result.get("actor_id") != actor_id:
        raise AttestationError(
            f"attestation signature key does not belong to actor {actor_id!r}",
            code="attestation_actor_mismatch",
        )
    return result


def _ledger_entries(
    ledger: ledger_module.AuditLedger | None,
    state_dir: str | Path | None,
) -> list[dict[str, Any]]:
    audit = ledger or ledger_module.AuditLedger(state_dir)
    return audit.list_entries()


def _ledger_trusted_keys(
    trusted_keys: Any,
    state_dir: str | Path | None,
) -> Any:
    """Resolve ``None`` to the active trust store anchors for ledger checks."""
    if trusted_keys is None:
        return identity.trusted_keys(state_dir)
    return trusted_keys


def _verify_ledger_basic(
    ledger: ledger_module.AuditLedger | None,
    state_dir: str | Path | None,
    *,
    trusted_keys: Any,
    policy: dict[str, Any],
) -> dict[str, Any]:
    audit = ledger or ledger_module.AuditLedger(state_dir)
    report = audit.verify(
        _ledger_trusted_keys(trusted_keys, state_dir),
        allow_reference=bool(policy["allow_reference_signatures"]),
        require_signed_actions=REQUIRED_LEDGER_ACTIONS,
    )
    if not report["ok"]:
        first = report["errors"][0]["message"] if report.get("errors") else "unknown error"
        raise AttestationError(
            f"audit ledger verification failed: {first}",
            code="attestation_ledger_invalid",
        )
    return report


def _verify_ledger_event(
    entries: list[dict[str, Any]],
    action: str,
    record: dict[str, Any],
    *,
    actor_id: str,
    trusted_keys: Any,
    state_dir: str | Path | None,
    policy: dict[str, Any],
) -> dict[str, Any]:
    digest = contracts.record_digest(record)
    matches = [
        entry
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("action") == action
        and isinstance(entry.get("payload"), dict)
        and entry["payload"].get("attestation_id") == record.get("attestation_id")
        and entry["payload"].get("attestation_sha256") == digest
    ]
    if not matches:
        raise AttestationError(
            f"audit ledger has no {action} event matching attestation {record.get('attestation_id')!r}",
            code="attestation_not_in_ledger",
        )
    last_reason = "missing signature"
    for entry in matches:
        if entry.get("actor_id") != actor_id:
            last_reason = f"ledger event actor is {entry.get('actor_id')!r}, expected {actor_id!r}"
            continue
        signature = entry.get("signature")
        if not isinstance(signature, dict):
            last_reason = "ledger event is unsigned"
            continue
        entry_hash = entry.get("entry_hash")
        if not isinstance(entry_hash, str) or not _SHA256_RE.match(entry_hash):
            last_reason = "ledger event has invalid entry_hash"
            continue
        keys = _trusted_keys_for(trusted_keys, state_dir, actor_id=actor_id)
        result = signing.verify_bytes(
            ledger_module.entry_signing_bytes(entry_hash),
            signature,
            keys,
            allow_reference=bool(policy["allow_reference_signatures"]),
        )
        if not result["valid"]:
            last_reason = result["reason"]
            continue
        if result.get("actor_id") != actor_id:
            last_reason = "signature key actor mismatch"
            continue
        return entry
    raise AttestationError(
        f"audit ledger event for attestation {record.get('attestation_id')!r} failed verification: {last_reason}",
        code="attestation_ledger_event_invalid",
    )


def _expected_matches(record: dict[str, Any], expected: dict[str, Any] | None) -> None:
    if not expected:
        return
    for key, value in expected.items():
        if value is None:
            continue
        if record.get(key) != value:
            raise AttestationError(
                f"attestation binding mismatch for {key}: expected {value!r}, got {record.get(key)!r}",
                code="attestation_binding_mismatch",
            )


def verify_review_attestation(
    attestation: dict[str, Any] | str | Path,
    *,
    state_dir: str | Path | None = None,
    policy: dict[str, Any] | None = None,
    trusted_keys: Any = None,
    expected: dict[str, Any] | None = None,
    ledger: ledger_module.AuditLedger | None = None,
    entries: list[dict[str, Any]] | None = None,
    ledger_verified: bool = False,
) -> dict[str, Any]:
    """Verify a review attestation and return its verified details."""
    active = _normalize_policy(policy)
    record = load_attestation(attestation, "review")
    if record.get("policy_version") != active["approval_policy_version"]:
        raise AttestationError(
            f"review attestation policy version {record.get('policy_version')!r} does not match active "
            f"policy {active['approval_policy_version']!r}",
            code="attestation_policy_mismatch",
        )
    _expected_matches(record, expected)
    actor_id = record["actor_id"]
    try:
        actor = identity.require_actor(actor_id, state_dir)
    except identity.IdentityError as exc:
        raise AttestationError(f"reviewer actor {actor_id!r} is not registered", code="attestation_actor_unknown") from exc
    if actor.get("status") != "active":
        raise AttestationError(
            f"reviewer actor {actor_id!r} is not active (status={actor.get('status')!r})",
            code="attestation_actor_inactive",
        )
    if actor.get("kind") != record.get("actor_kind"):
        raise AttestationError(
            f"review attestation actor_kind {record.get('actor_kind')!r} does not match registry "
            f"kind {actor.get('kind')!r}",
            code="attestation_actor_mismatch",
        )
    decision = identity.evaluate_authorization(
        actor_id, "review.submit", state_dir=state_dir, ledger=ledger
    )
    if not decision["allowed"]:
        raise AttestationError(
            f"reviewer actor {actor_id!r} is not authorized: {decision['reason']}",
            code="attestation_unauthorized",
        )
    signature_result = _verify_signature(
        review_signing_bytes(record),
        record,
        actor_id=actor_id,
        trusted_keys=trusted_keys,
        state_dir=state_dir,
        policy=active,
    )
    audit = ledger or ledger_module.AuditLedger(state_dir)
    if not ledger_verified:
        _verify_ledger_basic(audit, state_dir, trusted_keys=trusted_keys, policy=active)
    ledger_entries = entries if entries is not None else _ledger_entries(audit, state_dir)
    event = _verify_ledger_event(
        ledger_entries,
        "review.attested",
        record,
        actor_id=actor_id,
        trusted_keys=trusted_keys,
        state_dir=state_dir,
        policy=active,
    )
    return {
        "attestation": record,
        "attestation_sha256": contracts.record_digest(record),
        "actor": actor,
        "signature": signature_result,
        "ledger_entry": event,
        "ledger_seq": event.get("seq"),
    }


def verify_approval_attestation(
    attestation: dict[str, Any] | str | Path,
    *,
    review_attestation: dict[str, Any] | str | Path | None = None,
    review_verified: dict[str, Any] | None = None,
    state_dir: str | Path | None = None,
    policy: dict[str, Any] | None = None,
    trusted_keys: Any = None,
    expected: dict[str, Any] | None = None,
    ledger: ledger_module.AuditLedger | None = None,
    entries: list[dict[str, Any]] | None = None,
    ledger_verified: bool = False,
    builder_actor_ids: list[str] | tuple[str, ...] | set[str] | None = None,
    require_signed_checkpoint: bool = True,
) -> dict[str, Any]:
    """Verify a human approval attestation (signature, roles, ledger, checkpoint)."""
    active = _normalize_policy(policy)
    record = load_attestation(attestation, "approval")
    if record.get("policy_version") != active["approval_policy_version"]:
        raise AttestationError(
            f"approval attestation policy version {record.get('policy_version')!r} does not match active "
            f"policy {active['approval_policy_version']!r}",
            code="attestation_policy_mismatch",
        )
    _expected_matches(record, expected)
    # Expiry: fail closed if the approval is past its expires_at.
    if record.get("expires_at") is not None:
        expiry = _parse_timestamp(record["expires_at"], field="expires_at")
        if _now_utc() > expiry:
            raise AttestationError(
                f"approval attestation expired at {record['expires_at']}",
                code="attestation_expired",
            )
    # One-time use: a completed publication consuming this approval must reject reuse.
    replay_rows = entries if entries is not None else _ledger_entries(ledger, state_dir)
    _check_single_use(replay_rows, record)
    actor_id = record["actor_id"]
    try:
        actor = identity.require_actor(actor_id, state_dir)
    except identity.IdentityError as exc:
        raise AttestationError(f"approver actor {actor_id!r} is not registered", code="attestation_actor_unknown") from exc
    if actor.get("status") != "active":
        raise AttestationError(
            f"approver actor {actor_id!r} is not active (status={actor.get('status')!r})",
            code="attestation_actor_inactive",
        )
    if actor.get("kind") != "human":
        raise AttestationError(
            f"approver actor {actor_id!r} must be a human principal",
            code="attestation_human_required",
        )
    reviewer_id: str | None = None
    review_details = review_verified
    if review_details is None and review_attestation is not None:
        review_details = verify_review_attestation(
            review_attestation,
            state_dir=state_dir,
            policy=active,
            trusted_keys=trusted_keys,
            ledger=ledger,
            entries=entries,
            ledger_verified=ledger_verified,
        )
    if review_details is not None:
        review_record = review_details["attestation"]
        reviewer_id = review_record.get("actor_id")
        if record.get("review_attestation_sha256") != review_details.get("attestation_sha256"):
            raise AttestationError(
                "approval attestation references a different review attestation digest",
                code="attestation_review_mismatch",
            )
        for field in (
            "review_report_sha256",
            "repo_name",
            "branch",
            "head_commit",
            "base_commit",
            "workorder_sha256",
            "policy_version",
        ):
            if record.get(field) != review_record.get(field):
                raise AttestationError(
                    f"approval attestation binding {field} does not match the signed review attestation",
                    code="attestation_review_mismatch",
                )
        if actor_id == reviewer_id:
            raise AttestationError(
                "reviewer cannot approve their own review",
                code="attestation_self_approval",
            )
    builders = [str(item) for item in (builder_actor_ids or []) if item]
    if actor_id in builders:
        raise AttestationError(
            "builder cannot approve a change they built",
            code="attestation_self_approval",
        )
    contexts = [
        {
            "reviewer_actor_id": reviewer_id,
            "builder_actor_id": builder_id,
            "operation": "approval",
        }
        for builder_id in (builders or [None])
    ]
    for permission in ("approval.sign", "publish.execute"):
        for context in contexts:
            decision = identity.evaluate_authorization(
                actor_id, permission, state_dir=state_dir, ledger=ledger, context=context
            )
            if not decision["allowed"]:
                raise AttestationError(
                    f"approver actor {actor_id!r} is not authorized for {permission}: {decision['reason']}",
                    code="attestation_unauthorized",
                )
    signature_result = _verify_signature(
        approval_signing_bytes(record),
        record,
        actor_id=actor_id,
        trusted_keys=trusted_keys,
        state_dir=state_dir,
        policy=active,
    )
    audit = ledger or ledger_module.AuditLedger(state_dir)
    if not ledger_verified:
        _verify_ledger_basic(audit, state_dir, trusted_keys=trusted_keys, policy=active)
    ledger_entries = entries if entries is not None else _ledger_entries(audit, state_dir)
    event = _verify_ledger_event(
        ledger_entries,
        "approval.attested",
        record,
        actor_id=actor_id,
        trusted_keys=trusted_keys,
        state_dir=state_dir,
        policy=active,
    )
    seq = event.get("seq")
    if not isinstance(seq, int) or seq < 1:
        raise AttestationError("approval ledger event has invalid sequence", code="attestation_ledger_event_invalid")
    if review_details is not None:
        review_seq = review_details.get("ledger_seq")
        if isinstance(review_seq, int) and review_seq >= seq:
            raise AttestationError(
                "review ledger event must precede the approval ledger event",
                code="attestation_order_invalid",
            )
    checkpoint_report = None
    if require_signed_checkpoint:
        checkpoint_report = audit.verify(
            _ledger_trusted_keys(trusted_keys, state_dir),
            allow_reference=bool(active["allow_reference_signatures"]),
            require_signed_actions=REQUIRED_LEDGER_ACTIONS,
            require_signed_checkpoint_since=seq,
        )
        if not checkpoint_report["ok"]:
            first = checkpoint_report["errors"][0]["message"] if checkpoint_report.get("errors") else "missing"
            raise AttestationError(
                f"signed ledger checkpoint covering approval seq {seq} is missing or invalid: {first}",
                code="attestation_checkpoint_invalid",
            )
    return {
        "attestation": record,
        "attestation_sha256": contracts.record_digest(record),
        "actor": actor,
        "signature": signature_result,
        "ledger_entry": event,
        "ledger_seq": seq,
        "review": review_details,
        "checkpoint_verified": bool(require_signed_checkpoint),
        "checkpoint_report": checkpoint_report,
    }


def _binding_filter(record: dict[str, Any], expected: dict[str, Any]) -> bool:
    for key, value in expected.items():
        if value is not None and record.get(key) != value:
            return False
    return True


def verify_publish_authorization(
    *,
    repo_name: str,
    branch: str,
    head_commit: str,
    base_commit: str,
    workorder_sha256: str,
    review_report: dict[str, Any],
    state_dir: str | Path | None = None,
    policy: dict[str, Any] | None = None,
    approval_attestation: str | Path | dict[str, Any] | None = None,
    review_attestation: str | Path | dict[str, Any] | None = None,
    builder_actor_ids: list[str] | tuple[str, ...] | set[str] | None = None,
) -> dict[str, Any]:
    """Fail-closed verification used by the Publisher in governed modes."""
    active = _normalize_policy(policy)
    if active["mode"] == "legacy":
        raise AttestationError(
            "governed publication authorization requested in legacy mode",
            code="attestation_not_governed",
        )
    trusted_keys = identity.trusted_keys(state_dir)
    if not trusted_keys:
        raise ApprovalRequiredError(
            "no active trust anchors are configured; governed publication requires trusted actor keys",
            hint=(
                "Create actors/keys with 'civilization identity' and anchor public keys with "
                "'civilization identity trust-add'"
            ),
        )
    audit = ledger_module.AuditLedger(state_dir)
    basic = _verify_ledger_basic(None, state_dir, trusted_keys=trusted_keys, policy=active)
    del basic
    entries = audit.list_entries()
    report_digest = contracts.record_digest(review_report)
    review_expected = {
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": report_digest,
        "policy_version": active["approval_policy_version"],
    }
    approval_expected = dict(review_expected)
    if review_attestation is not None:
        review_candidates = [load_attestation(review_attestation, "review")]
        explicit_review = True
    else:
        review_candidates = [
            item
            for item in list_attestations("review", state_dir)
            if _binding_filter(item, review_expected)
        ]
        explicit_review = False
    if not review_candidates:
        raise ApprovalRequiredError(
            "no signed review attestation matches the review report, commits, Work Order, and policy version",
            hint="Run 'civilization review' as a registered reviewer with --actor and --signing-key",
        )
    valid_reviews: list[dict[str, Any]] = []
    review_errors: list[str] = []
    for candidate in review_candidates:
        try:
            verified = verify_review_attestation(
                candidate,
                state_dir=state_dir,
                policy=active,
                trusted_keys=trusted_keys,
                expected=review_expected,
                ledger=audit,
                entries=entries,
                ledger_verified=True,
            )
            if verified["attestation"].get("verdict") != "APPROVE":
                raise AttestationError(
                    f"review attestation verdict is {verified['attestation'].get('verdict')!r}, expected 'APPROVE'",
                    code="attestation_verdict_rejected",
                )
            valid_reviews.append(verified)
        except AttestationError as exc:
            review_errors.append(str(exc))
            if explicit_review:
                raise
    if not valid_reviews:
        raise ApprovalRequiredError(
            "no valid signed review attestation could be verified: "
            + (review_errors[0] if review_errors else "unknown error")
        )
    reviews_by_digest = {item["attestation_sha256"]: item for item in valid_reviews}

    if approval_attestation is not None:
        approval_candidates = [load_attestation(approval_attestation, "approval")]
        explicit_approval = True
    else:
        approval_candidates = [
            item
            for item in list_attestations("approval", state_dir)
            if _binding_filter(item, approval_expected)
            and item.get("review_attestation_sha256") in reviews_by_digest
        ]
        explicit_approval = False
    if not approval_candidates:
        raise ApprovalRequiredError(
            "no signed human approval attestation matches this review, commit, Work Order, and policy version",
            hint=(
                "A human principal with approval permission must run 'civilization approve "
                "<repo> --actor <human> --key <secret-key>'"
            ),
        )
    builders = sorted({str(item) for item in (builder_actor_ids or []) if item})
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        action = entry.get("action")
        payload = entry.get("payload")
        if action not in ("build.applied", "build.completed") or not isinstance(payload, dict):
            continue
        if payload.get("repo_name") not in (None, repo_name):
            continue
        recorded_head = payload.get("head_commit")
        if isinstance(recorded_head, str) and recorded_head:
            if not (head_commit.startswith(recorded_head) or recorded_head.startswith(head_commit)):
                continue
        actor = entry.get("actor_id")
        if isinstance(actor, str) and actor and not actor.startswith("system:") and actor not in builders:
            builders.append(actor)
    approval_errors: list[str] = []
    for candidate in approval_candidates:
        review_verified = reviews_by_digest.get(candidate.get("review_attestation_sha256"))
        if review_verified is None:
            approval_errors.append("approval references a review attestation that did not verify")
            if explicit_approval:
                raise ApprovalRequiredError(approval_errors[-1])
            continue
        try:
            verified = verify_approval_attestation(
                candidate,
                review_verified=review_verified,
                state_dir=state_dir,
                policy=active,
                trusted_keys=trusted_keys,
                expected=approval_expected,
                ledger=audit,
                entries=entries,
                ledger_verified=True,
                builder_actor_ids=builders,
                require_signed_checkpoint=active["mode"] == "governed-strict",
            )
        except AttestationError as exc:
            approval_errors.append(str(exc))
            if explicit_approval:
                raise
            continue
        checkpoint_required = active["mode"] == "governed-strict"
        final_report = audit.verify(
            trusted_keys,
            allow_reference=bool(active["allow_reference_signatures"]),
            require_signed_actions=REQUIRED_LEDGER_ACTIONS,
            require_signed_checkpoint_since=verified["ledger_seq"] if checkpoint_required else None,
        )
        if not final_report["ok"]:
            raise AttestationError(
                "audit ledger verification failed after approval check: "
                + (final_report["errors"][0]["message"] if final_report.get("errors") else "unknown"),
                code="attestation_ledger_invalid",
            )
        return {
            "ok": True,
            "mode": active["mode"],
            "policy_version": active["approval_policy_version"],
            "allow_reference_signatures": bool(active["allow_reference_signatures"]),
            "review": review_verified,
            "approval": verified,
            "review_attestation_id": review_verified["attestation"]["attestation_id"],
            "review_attestation_sha256": review_verified["attestation_sha256"],
            "reviewer_actor_id": review_verified["attestation"]["actor_id"],
            "approval_attestation_id": verified["attestation"]["attestation_id"],
            "approval_attestation_sha256": verified["attestation_sha256"],
            "approval_nonce": verified["attestation"].get("nonce"),
            "approval_expires_at": verified["attestation"].get("expires_at"),
            "approver_actor_id": verified["attestation"]["actor_id"],
            "review_ledger_seq": review_verified["ledger_seq"],
            "approval_ledger_seq": verified["ledger_seq"],
            "checkpoint_verified": bool(
                verified.get("checkpoint_verified") if checkpoint_required else False
            ),
            "checkpoint_required": checkpoint_required,
            "builder_actor_ids": builders,
            "ledger": {
                "entries": final_report["entries"],
                "last_seq": final_report["last_seq"],
                "last_hash": final_report["last_hash"],
                "checkpoints": final_report["checkpoints"],
                "signed_checkpoints": final_report["signed_checkpoints"],
                "last_checkpoint_seq": final_report["last_checkpoint_seq"],
            },
        }
    raise ApprovalRequiredError(
        "no valid signed human approval attestation could be verified: "
        + (approval_errors[0] if approval_errors else "unknown error")
    )


def create_approval_attestation(
    *,
    repo_name: str,
    branch: str,
    head_commit: str,
    base_commit: str,
    workorder_sha256: str,
    review_report: dict[str, Any] | None = None,
    review_report_sha256: str | None = None,
    review_attestation: dict[str, Any] | str | Path,
    review_verified: dict[str, Any] | None = None,
    actor_id: str,
    signing_key: str | Path,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    note: str | None = None,
    ttl_seconds: int | None = None,
    expires_at: str | None = None,
    nonce: str | None = None,
    policy: dict[str, Any] | None = None,
    state_dir: str | Path | None = None,
    ledger: ledger_module.AuditLedger | None = None,
    builder_actor_ids: list[str] | tuple[str, ...] | set[str] | None = None,
) -> dict[str, Any]:
    """Create a signed human approval attestation, ledger events, and checkpoint.

    Approvals carry a nonce (auto-generated when omitted) and an ``expires_at``
    timestamp derived from ``governance.approval_ttl_seconds`` unless
    ``ttl_seconds``/``expires_at`` explicitly override it. Both fields are
    signed and bound to the ledger event; reuse of a nonce is rejected.
    """
    active = _normalize_policy(policy)
    if active["mode"] == "legacy":
        raise AttestationError(
            "signed approval creation requires governance.mode governed or governed-strict",
            code="attestation_not_governed",
            hint="Set [governance] mode = 'governed' in .civilization.toml",
        )
    if review_report is not None:
        computed_report_digest = contracts.record_digest(review_report)
        if review_report_sha256 is not None and review_report_sha256 != computed_report_digest:
            raise AttestationError("review_report_sha256 does not match the supplied review report")
        review_report_sha256 = computed_report_digest
    if not isinstance(review_report_sha256, str) or not _SHA256_RE.match(review_report_sha256):
        raise AttestationError("review_report_sha256 must be a 64-character SHA-256 digest")
    try:
        actor = identity.require_actor(actor_id, state_dir)
    except identity.IdentityError as exc:
        raise AttestationError(f"approver actor {actor_id!r} is not registered", code="attestation_actor_unknown") from exc
    if actor.get("status") != "active":
        raise AttestationError(
            f"approver actor {actor_id!r} is not active (status={actor.get('status')!r})",
            code="attestation_actor_inactive",
        )
    if actor.get("kind") != "human":
        raise AttestationError(
            f"approver actor {actor_id!r} must be a human principal",
            code="attestation_human_required",
        )
    try:
        key_info = signing.load_secret_key(signing_key, scheme=scheme, passphrase=passphrase)
    except signing.SignatureError as exc:
        raise AttestationError(f"cannot load approver signing key: {exc}", code="attestation_key_invalid") from exc
    _require_actor_key_match(state_dir, actor, key_info, active)
    review_record = load_attestation(review_attestation, "review")
    expected_review = {
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": review_report_sha256,
        "policy_version": active["approval_policy_version"],
    }
    if review_verified is None:
        review_verified = verify_review_attestation(
            review_record,
            state_dir=state_dir,
            policy=active,
            expected=expected_review,
            ledger=ledger,
        )
    else:
        review_record = review_verified["attestation"]
        _expected_matches(review_record, expected_review)
        if review_verified.get("attestation_sha256") != contracts.record_digest(review_record):
            raise AttestationError("pre-verified review attestation digest mismatch")
    if review_record.get("verdict") != "APPROVE":
        raise AttestationError(
            f"review attestation verdict is {review_record.get('verdict')!r}; cannot approve",
            code="attestation_verdict_rejected",
        )
    reviewer_id = review_record.get("actor_id")
    if actor_id == reviewer_id:
        raise AttestationError(
            "reviewer cannot approve their own review",
            code="attestation_self_approval",
        )
    builders = sorted({str(item) for item in (builder_actor_ids or []) if item})
    if actor_id in builders:
        raise AttestationError(
            "builder cannot approve a change they built",
            code="attestation_self_approval",
        )
    for permission in ("approval.sign", "publish.execute"):
        for builder_id in (builders or [None]):
            decision = identity.evaluate_authorization(
                actor_id,
                permission,
                state_dir=state_dir,
                ledger=ledger,
                context={
                    "reviewer_actor_id": reviewer_id,
                    "builder_actor_id": builder_id,
                    "operation": "approval",
                },
            )
            if not decision["allowed"]:
                raise AttestationError(
                    f"approver actor {actor_id!r} is not authorized for {permission}: {decision['reason']}",
                    code="attestation_unauthorized",
                )
    issued_at = now()
    nonce_value = _validate_nonce(nonce) if nonce is not None else uuid.uuid4().hex
    expiry_value = _resolve_expiry(
        issued_at=issued_at,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
        policy=active,
    )
    # Reject nonce reuse against persisted attestations and the ledger.
    for existing in list_attestations("approval", state_dir):
        if existing.get("nonce") == nonce_value:
            raise AttestationError(
                f"approval nonce {nonce_value!r} is already in use",
                code="attestation_nonce_reused",
            )
    audit_candidates = ledger or ledger_module.AuditLedger(state_dir)
    owner = _ledger_nonce_owner(None, audit_candidates, state_dir, nonce_value)
    if owner is not None:
        raise AttestationError(
            f"approval nonce {nonce_value!r} is already recorded in the ledger for attestation {owner!r}",
            code="attestation_nonce_reused",
        )
    record: dict[str, Any] = {
        "schema_version": contracts.schema_version_for("approval_attestation"),
        "attestation_type": "approval",
        "attestation_id": f"apr-{uuid.uuid4().hex[:24]}",
        "actor_id": actor_id,
        "actor_kind": "human",
        "decision": "approve",
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": review_report_sha256,
        "review_attestation_sha256": review_verified["attestation_sha256"],
        "policy_version": active["approval_policy_version"],
        "issued_at": issued_at,
        "expires_at": expiry_value,
        "nonce": nonce_value,
    }
    if note:
        record["note"] = note
    try:
        record["signature"] = signing.sign_bytes(
            approval_signing_bytes(record),
            signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except signing.SignatureError as exc:
        raise AttestationError(f"cannot sign approval attestation: {exc}", code="attestation_sign_failed") from exc
    _validate_attestation("approval", record)
    try:
        _write_attestation("approval", record, state_dir)
    except StorageError as exc:
        raise AttestationError(f"cannot persist approval attestation: {exc}", code="attestation_storage_failed") from exc
    audit = ledger or ledger_module.AuditLedger(state_dir)
    try:
        audit.append(
            actor_id,
            "approval.attested",
            actor_kind="human",
            subject_ids=[record["attestation_id"], repo_name],
            payload={
                "attestation_id": record["attestation_id"],
                "attestation_sha256": contracts.record_digest(record),
                "review_attestation_sha256": record["review_attestation_sha256"],
                "review_report_sha256": record["review_report_sha256"],
                "repo_name": repo_name,
                "branch": branch,
                "head_commit": head_commit,
                "base_commit": base_commit,
                "workorder_sha256": workorder_sha256,
                "decision": "approve",
                "policy_version": active["approval_policy_version"],
                "nonce": record["nonce"],
                "expires_at": record["expires_at"],
            },
            signing_key=signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except (ledger_module.LedgerError, StorageError) as exc:
        raise AttestationError(
            f"cannot record approval attestation in the audit ledger: {exc}",
            code="attestation_ledger_failed",
        ) from exc
    try:
        governance.record_policy_decision(
            active,
            actor_id=actor_id,
            actor_kind="human",
            subject_ids=[repo_name, record["attestation_id"]],
            decision="allow",
            input_data={
                "repo_name": repo_name,
                "branch": branch,
                "head_commit": head_commit,
                "base_commit": base_commit,
                "workorder_sha256": workorder_sha256,
                "review_attestation_sha256": record["review_attestation_sha256"],
                "nonce": record["nonce"],
                "expires_at": record["expires_at"],
            },
            rationale="signed human approval attestation",
            state_dir=state_dir,
            ledger=audit,
            signing_key=signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except (governance.GovernanceError, ledger_module.LedgerError, StorageError) as exc:
        raise AttestationError(
            f"cannot record approval policy decision: {exc}",
            code="attestation_ledger_failed",
        ) from exc
    try:
        audit.append_checkpoint(
            actor_id,
            signing_key=signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=bool(active["allow_reference_signatures"]),
        )
    except (ledger_module.LedgerError, StorageError) as exc:
        raise AttestationError(
            f"cannot record signed ledger checkpoint for approval: {exc}",
            code="attestation_checkpoint_failed",
        ) from exc
    return record


def _git(repo_dir: Path, *args: str) -> str:
    result = run_command(["git", *args], cwd=repo_dir, timeout=60)
    if result["exit_code"] != 0:
        raise AttestationError(
            f"git {' '.join(args)} failed: {result['stderr'].strip() or result['stdout'].strip()}",
            code="approval_workspace_invalid",
        )
    return result["stdout"].strip()


def _workspace_builders(state_dir: str | Path | None, repo_name: str, head_commit: str) -> list[str]:
    audit = ledger_module.AuditLedger(state_dir)
    builders: list[str] = []
    for entry in audit.list_entries():
        if entry.get("action") not in ("build.applied", "build.completed"):
            continue
        payload = entry.get("payload")
        if not isinstance(payload, dict) or payload.get("repo_name") not in (None, repo_name):
            continue
        recorded = payload.get("head_commit")
        if isinstance(recorded, str) and recorded and not (
            head_commit.startswith(recorded) or recorded.startswith(head_commit)
        ):
            continue
        actor = entry.get("actor_id")
        if isinstance(actor, str) and actor and not actor.startswith("system:") and actor not in builders:
            builders.append(actor)
    return builders


def approve_repo(
    repo_name: str,
    *,
    actor_id: str,
    signing_key: str | Path,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    base: str = "auto",
    workorder: str | Path | None = None,
    workspace: str | Path | None = None,
    state_dir: str | Path | None = None,
    review_attestation: str | Path | dict[str, Any] | None = None,
    note: str | None = None,
    ttl_seconds: int | None = None,
    expires_at: str | None = None,
    nonce: str | None = None,
    policy: dict[str, Any] | None = None,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Approve the reviewed workspace state and persist a signed approval attestation."""
    active = _normalize_policy(policy)
    if active["mode"] == "legacy":
        raise AttestationError(
            "signed approval requires governance.mode governed or governed-strict",
            code="attestation_not_governed",
            hint="Set [governance] mode = 'governed' in .civilization.toml",
        )
    ws = resolve_workspace(workspace)
    repo_dir = ws / repo_name
    if not (repo_dir / ".git").exists():
        raise AttestationError(f"{repo_name} is not a git repository in the workspace", code="approval_workspace_invalid")
    report_path = ws / f"{repo_name}-review-report.json"
    try:
        report = read_json_strict(report_path)
    except CivilizationError as exc:
        raise AttestationError(f"review report is missing or unreadable: {exc}", code="approval_report_missing") from exc
    if not isinstance(report, dict):
        raise AttestationError("review report must be a JSON object", code="approval_report_missing")
    branch = _git(repo_dir, "branch", "--show-current")
    if not branch:
        raise AttestationError("workspace repository has a detached HEAD; check out the reviewed branch", code="approval_workspace_invalid")
    head_commit = _git(repo_dir, "rev-parse", "--verify", "HEAD")
    try:
        resolved_base = resolve_base_branch(repo_dir, base)
    except CivilizationError as exc:
        raise AttestationError(str(exc), code="approval_workspace_invalid") from exc
    base_commit = _git(repo_dir, "rev-parse", "--verify", resolved_base)
    workorder_path = (
        Path(workorder).expanduser()
        if workorder is not None
        else ROOT / "workorders" / repo_name / "workorder.json"
    )
    if not workorder_path.is_file():
        raise AttestationError(f"Work Order not found: {workorder_path}", code="approval_workorder_missing")
    security_policy = current_security_policy()
    try:
        workorder_sha256 = workorder_digest(
            workorder_path,
            allow_external_templates=bool(security_policy["allow_external_templates"]),
        )
    except WorkOrderError as exc:
        raise AttestationError(f"cannot hash Work Order: {exc}", code="approval_workorder_invalid") from exc
    if report.get("target_repo") not in (None, repo_name):
        raise AttestationError(
            f"review report target_repo {report.get('target_repo')!r} does not match {repo_name!r}",
            code="approval_report_mismatch",
        )
    if report.get("branch") != branch:
        raise AttestationError("review report branch does not match the checked out branch; re-run review", code="approval_report_mismatch")
    if report.get("head_commit") != head_commit:
        raise AttestationError("review report head_commit does not match HEAD; re-run review", code="approval_report_mismatch")
    if report.get("base_commit") != base_commit:
        raise AttestationError("review report base_commit does not match the base branch; re-run review", code="approval_report_mismatch")
    if report.get("workorder_sha256") != workorder_sha256:
        raise AttestationError("Work Order changed since review; re-run review", code="approval_report_mismatch")
    if report.get("verdict") != "APPROVE" or report.get("blocking_count", 0) != 0:
        raise AttestationError(
            "review report must have verdict APPROVE with zero blocking findings",
            code="attestation_verdict_rejected",
        )
    report_digest = contracts.record_digest(report)
    trusted_keys = identity.trusted_keys(state_dir)
    audit = ledger_module.AuditLedger(state_dir)
    _verify_ledger_basic(audit, state_dir, trusted_keys=trusted_keys, policy=active)
    entries = audit.list_entries()
    expected_review = {
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": report_digest,
        "policy_version": active["approval_policy_version"],
    }
    if review_attestation is not None:
        candidates = [load_attestation(review_attestation, "review")]
    else:
        candidates = [
            item
            for item in list_attestations("review", state_dir)
            if _binding_filter(item, expected_review)
        ]
    verified_review = None
    errors: list[str] = []
    for candidate in candidates:
        try:
            verified_review = verify_review_attestation(
                candidate,
                state_dir=state_dir,
                policy=active,
                trusted_keys=trusted_keys,
                expected=expected_review,
                ledger=audit,
                entries=entries,
                ledger_verified=True,
            )
            if verified_review["attestation"].get("verdict") != "APPROVE":
                raise AttestationError("review attestation verdict is not APPROVE", code="attestation_verdict_rejected")
            break
        except AttestationError as exc:
            errors.append(str(exc))
            verified_review = None
    if verified_review is None:
        raise ApprovalRequiredError(
            "no valid signed review attestation matches the current review report: "
            + (errors[0] if errors else "no matching attestation found"),
            hint="Run 'civilization review --actor <reviewer> --signing-key <key>' first",
        )
    builders = _workspace_builders(state_dir, repo_name, head_commit)
    record = create_approval_attestation(
        repo_name=repo_name,
        branch=branch,
        head_commit=head_commit,
        base_commit=base_commit,
        workorder_sha256=workorder_sha256,
        review_report=report,
        review_attestation=verified_review["attestation"],
        review_verified=verified_review,
        actor_id=actor_id,
        signing_key=signing_key,
        scheme=scheme,
        passphrase=passphrase,
        note=note,
        ttl_seconds=ttl_seconds,
        expires_at=expires_at,
        nonce=nonce,
        policy=active,
        state_dir=state_dir,
        ledger=audit,
        builder_actor_ids=builders,
    )
    if logger is not None:
        logger.info(
            f"Approval attestation {record['attestation_id']} recorded for {repo_name} "
            f"({record['head_commit'][:12]}) by {actor_id}"
        )
    return {
        "status": "approved",
        "action": "approve",
        "repo_name": repo_name,
        "branch": branch,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "review_report_sha256": report_digest,
        "review_attestation_id": verified_review["attestation"]["attestation_id"],
        "review_attestation_sha256": verified_review["attestation_sha256"],
        "attestation": record,
        "expires_at": record.get("expires_at"),
        "nonce": record.get("nonce"),
        "attestation_path": str(_storage(state_dir).root / _attestation_path("approval", record["attestation_id"])),
        "policy": governance.governance_summary(active),
    }


__all__ = [
    "APPROVAL_CONTEXT",
    "APPROVAL_DIR",
    "ApprovalRequiredError",
    "AttestationError",
    "REQUIRED_LEDGER_ACTIONS",
    "REVIEW_CONTEXT",
    "REVIEW_DIR",
    "approval_signing_bytes",
    "approve_repo",
    "create_approval_attestation",
    "create_review_attestation",
    "list_attestations",
    "load_attestation",
    "review_signing_bytes",
    "verify_approval_attestation",
    "verify_publish_authorization",
    "verify_review_attestation",
]

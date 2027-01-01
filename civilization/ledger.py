"""Append-only hash-chained audit ledger with signed checkpoints.

The ledger is a local JSON Lines file.  Every entry contains a sequence
number, UTC timestamp, actor metadata, action, subject ids, payload hash,
previous entry hash, entry hash, and an optional detached signature.  There is
no blockchain or distributed consensus: this is local tamper-evident provenance.
Checkpoints (optionally signed) allow verification to detect truncation and
history rewrites when the checkpoint file or an external anchor is trusted.
"""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Iterator

from . import contracts, signing
from .common import CivilizationError, Logger, now
from .storage import (
    FileStorage,
    JsonlLog,
    StorageError,
    file_lock,
    parse_json_bytes,
    resolve_state_dir,
)

GENESIS_HASH = "0" * 64
LEDGER_REL = "ledger/ledger.jsonl"
CHECKPOINTS_REL = "ledger/checkpoints.jsonl"
CHECKPOINT_SCHEMA_VERSION = "cloud-civilization/ledger_checkpoint/v1"
ANCHOR_SCHEMA_VERSION = "cloud-civilization/ledger_anchor/v1"
MAX_ANCHOR_BYTES = 256 * 1024
ENTRY_SIGN_CONTEXT = b"cloud-civilization/audit-ledger-entry/v1\n"
CHECKPOINT_SIGN_CONTEXT = b"cloud-civilization/audit-ledger-checkpoint/v1\n"
ANCHOR_SIGN_CONTEXT = b"cloud-civilization/audit-ledger-anchor/v1\n"
ACTOR_KINDS = ("human", "agent", "service", "system")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ENTRY_ACTIONS_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
MAX_VERIFY_ERRORS = 100


class LedgerError(CivilizationError):
    """Raised when the audit ledger cannot be read, appended, or verified."""

    def __init__(self, message: str, *, code: str | None = None, report: dict[str, Any] | None = None):
        super().__init__(message, code=code or "ledger_error")
        self.report = report


def _signing_bytes_entry(entry_hash: str) -> bytes:
    return ENTRY_SIGN_CONTEXT + entry_hash.encode("ascii")


def entry_signing_bytes(entry_hash: str) -> bytes:
    """Return the domain-separated bytes signed for an entry hash."""
    if not isinstance(entry_hash, str) or not _SHA256_RE.match(entry_hash):
        raise LedgerError("entry hash must be 64 lowercase hex characters", code="ledger_invalid")
    return _signing_bytes_entry(entry_hash)


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute the canonical entry hash excluding ``entry_hash`` and ``signature``."""
    body = {
        key: value
        for key, value in entry.items()
        if key not in ("entry_hash", "signature")
    }
    return contracts.record_digest(body)


def payload_hash(payload: Any) -> str:
    if not isinstance(payload, dict):
        raise LedgerError("ledger payload must be a JSON object", code="ledger_invalid")
    return contracts.record_digest(payload)


def checkpoint_signing_bytes(checkpoint: dict[str, Any]) -> bytes:
    body = {key: value for key, value in checkpoint.items() if key != "signature"}
    return CHECKPOINT_SIGN_CONTEXT + contracts.canonical_bytes(body)


def anchor_signing_bytes(anchor: dict[str, Any]) -> bytes:
    """Return the domain-separated bytes signed for an external anchor document."""
    body = {key: value for key, value in anchor.items() if key != "signature"}
    return ANCHOR_SIGN_CONTEXT + contracts.canonical_bytes(body)


def _normalize_subject_ids(subject_ids: Any) -> list[str]:
    if subject_ids is None:
        return []
    if isinstance(subject_ids, str):
        subject_ids = [subject_ids]
    if not isinstance(subject_ids, (list, tuple)):
        raise LedgerError("subject_ids must be a list of strings", code="ledger_invalid")
    seen: set[str] = set()
    result: list[str] = []
    for item in subject_ids:
        if not isinstance(item, str) or not item.strip():
            raise LedgerError("subject_ids entries must be non-empty strings", code="ledger_invalid")
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _allow_reference_default() -> bool:
    try:
        from . import governance

        return bool(governance.current_policy()["allow_reference_signatures"])
    except Exception:  # noqa: BLE001 - configuration failure fails closed
        return False


def _checkpoint_interval_default() -> int:
    try:
        from . import governance

        return int(governance.current_policy()["checkpoint_interval"])
    except Exception:  # noqa: BLE001
        return 0


class AuditLedger:
    """Append-only hash-chained audit ledger backed by JSON Lines storage."""

    def __init__(
        self,
        state_dir: str | Path | None = None,
        *,
        storage: FileStorage | None = None,
        checkpoint_interval: int | None = None,
    ):
        if storage is not None:
            self.storage = storage
        else:
            self.storage = FileStorage(resolve_state_dir(state_dir))
        self.ledger_rel = LEDGER_REL
        self.checkpoints_rel = CHECKPOINTS_REL
        self.log = JsonlLog(self.storage, self.ledger_rel, contract="audit_event")
        self.checkpoints = JsonlLog(self.storage, self.checkpoints_rel)
        self.checkpoint_interval = checkpoint_interval

    @property
    def ledger_path(self) -> Path:
        return self.storage.root / self.ledger_rel

    @property
    def checkpoints_path(self) -> Path:
        return self.storage.root / self.checkpoints_rel

    def _lock_path(self) -> Path:
        return self.storage._lock_path(self.ledger_rel)

    @contextlib.contextmanager
    def _lock(self, timeout: float = 30.0) -> Iterator[str]:
        with file_lock(self._lock_path(), timeout=timeout) as token:
            yield token

    def _read_entries_raw(self) -> list[tuple[int, bytes]] | None:
        return self.log.read_raw_lines(missing_ok=True)

    def _parse_last_entry_locked(self) -> dict[str, Any] | None:
        raw_lines = self._read_entries_raw()
        if not raw_lines:
            return None
        line_no, line = raw_lines[-1]
        if not line.strip():
            raise LedgerError(
                f"audit ledger has an empty final line at {line_no}", code="ledger_corrupt"
            )
        try:
            entry = parse_json_bytes(
                line,
                label=f"{self.ledger_rel}:{line_no}",
                max_depth=contracts.MAX_VALUE_DEPTH,
            )
        except StorageError as exc:
            raise LedgerError(f"audit ledger tail is corrupt: {exc}", code="ledger_corrupt") from exc
        if not isinstance(entry, dict):
            raise LedgerError("audit ledger tail must be a JSON object", code="ledger_corrupt")
        try:
            contracts.validate_contract("audit_event", entry)
        except contracts.ContractError as exc:
            raise LedgerError(
                f"audit ledger tail violates the audit_event contract: {exc}",
                code="ledger_corrupt",
            ) from exc
        if not isinstance(entry.get("seq"), int) or entry["seq"] < 1:
            raise LedgerError("audit ledger tail has an invalid sequence number", code="ledger_corrupt")
        if entry.get("entry_hash") != compute_entry_hash(entry):
            raise LedgerError(
                "audit ledger tail hash does not match its contents; refusing to extend a tampered ledger",
                code="ledger_corrupt",
            )
        if entry.get("payload_hash") != payload_hash(entry.get("payload", {})):
            raise LedgerError(
                "audit ledger tail payload hash does not match its payload; refusing to extend",
                code="ledger_corrupt",
            )
        return entry

    def last_entry(self) -> dict[str, Any] | None:
        return self._parse_last_entry_locked()

    def head(self) -> dict[str, Any]:
        with self._lock():
            last = self._parse_last_entry_locked()
        if last is None:
            return {"seq": 0, "entry_hash": GENESIS_HASH, "entries": 0}
        return {"seq": last["seq"], "entry_hash": last["entry_hash"], "entries": last["seq"]}

    def _build_entry(
        self,
        *,
        seq: int,
        prev_hash: str,
        actor_id: str,
        actor_kind: str,
        action: str,
        subject_ids: list[str],
        payload: dict[str, Any],
        timestamp: str | None,
        signing_key: str | Path | None,
        scheme: str | None,
        passphrase: str | bytes | None,
        allow_reference: bool,
    ) -> dict[str, Any]:
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise LedgerError("actor_id must be a non-empty string", code="ledger_invalid")
        if actor_kind not in ACTOR_KINDS:
            raise LedgerError(
                f"actor_kind must be one of {', '.join(ACTOR_KINDS)}", code="ledger_invalid"
            )
        if not isinstance(action, str) or not _ENTRY_ACTIONS_RE.match(action):
            raise LedgerError(
                "action must start with a letter and contain only letters, digits, '.', '_', ':', '-'",
                code="ledger_invalid",
            )
        entry: dict[str, Any] = {
            "schema_version": contracts.schema_version_for("audit_event"),
            "seq": seq,
            "timestamp": timestamp or now(),
            "actor_id": actor_id,
            "actor_kind": actor_kind,
            "action": action,
            "subject_ids": subject_ids,
            "payload": payload,
            "payload_hash": payload_hash(payload),
            "prev_hash": prev_hash,
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        if signing_key is not None:
            try:
                entry["signature"] = signing.sign_bytes(
                    entry_signing_bytes(entry["entry_hash"]),
                    signing_key,
                    scheme=scheme,
                    passphrase=passphrase,
                    allow_reference=allow_reference,
                )
            except signing.SignatureError as exc:
                raise LedgerError(
                    f"cannot sign audit ledger entry: {exc}", code="ledger_sign_failed"
                ) from exc
        try:
            contracts.validate_contract("audit_event", entry)
        except contracts.ContractError as exc:
            raise LedgerError(f"invalid audit ledger entry: {exc}", code="ledger_invalid") from exc
        return entry

    def _append_checkpoint_locked(
        self,
        *,
        actor_id: str,
        signing_key: str | Path | None = None,
        scheme: str | None = None,
        passphrase: str | bytes | None = None,
        allow_reference: bool = True,
        signer_actor_id: str | None = None,
    ) -> dict[str, Any]:
        last = self._parse_last_entry_locked()
        if last is None:
            raise LedgerError("cannot checkpoint an empty audit ledger", code="ledger_checkpoint_empty")
        existing_raw = self.checkpoints.read_raw_lines(missing_ok=True) or []
        last_checkpoint: dict[str, Any] | None = None
        for line_no, line in existing_raw:
            try:
                parsed = parse_json_bytes(
                    line,
                    label=f"{self.checkpoints_rel}:{line_no}",
                    max_depth=contracts.MAX_VALUE_DEPTH,
                )
            except StorageError as exc:
                raise LedgerError(
                    f"existing checkpoint log is corrupt: {exc}", code="ledger_corrupt"
                ) from exc
            if not isinstance(parsed, dict):
                raise LedgerError("checkpoint entries must be JSON objects", code="ledger_corrupt")
            last_checkpoint = parsed
        if last_checkpoint is not None:
            prev_seq = last_checkpoint.get("seq")
            if isinstance(prev_seq, int) and prev_seq > last["seq"]:
                raise LedgerError(
                    f"audit ledger appears truncated: checkpoint seq {prev_seq} > ledger seq {last['seq']}",
                    code="ledger_truncated",
                )
            if (
                prev_seq == last["seq"]
                and last_checkpoint.get("entry_hash") == last["entry_hash"]
            ):
                return last_checkpoint
        checkpoint: dict[str, Any] = {
            "schema_version": CHECKPOINT_SCHEMA_VERSION,
            "seq": last["seq"],
            "entry_hash": last["entry_hash"],
            "timestamp": now(),
            "signer_actor_id": signer_actor_id or (actor_id if signing_key is not None else None),
        }
        if checkpoint["signer_actor_id"] is None:
            checkpoint.pop("signer_actor_id")
        if signing_key is not None:
            try:
                checkpoint["signature"] = signing.sign_bytes(
                    checkpoint_signing_bytes(checkpoint),
                    signing_key,
                    scheme=scheme,
                    passphrase=passphrase,
                    allow_reference=allow_reference,
                )
            except signing.SignatureError as exc:
                raise LedgerError(
                    f"cannot sign ledger checkpoint: {exc}", code="ledger_sign_failed"
                ) from exc
        line = contracts.canonical_json(checkpoint).encode("utf-8") + b"\n"
        self.storage.append_bytes(self.checkpoints_rel, line)
        return checkpoint

    def append(
        self,
        actor_id: str,
        action: str,
        *,
        actor_kind: str = "system",
        subject_ids: Any = None,
        payload: Any = None,
        timestamp: str | None = None,
        signing_key: str | Path | None = None,
        scheme: str | None = None,
        passphrase: str | bytes | None = None,
        allow_reference: bool | None = None,
        checkpoint_interval: int | None = None,
        checkpoint: bool | None = None,
    ) -> dict[str, Any]:
        """Append one entry atomically under the cross-process ledger lock."""
        subjects = _normalize_subject_ids(subject_ids)
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise LedgerError("ledger payload must be a JSON object", code="ledger_invalid")
        allow_ref = _allow_reference_default() if allow_reference is None else bool(allow_reference)
        interval = (
            self.checkpoint_interval
            if checkpoint_interval is None
            else checkpoint_interval
        )
        if interval is None:
            interval = _checkpoint_interval_default()
        with self._lock():
            last = self._parse_last_entry_locked()
            seq = 1 if last is None else int(last["seq"]) + 1
            prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
            entry = self._build_entry(
                seq=seq,
                prev_hash=prev_hash,
                actor_id=actor_id,
                actor_kind=actor_kind,
                action=action,
                subject_ids=subjects,
                payload=payload,
                timestamp=timestamp,
                signing_key=signing_key,
                scheme=scheme,
                passphrase=passphrase,
                allow_reference=allow_ref,
            )
            self.log.append_locked(entry)
            should_checkpoint = checkpoint is True or (
                checkpoint is None and interval > 0 and seq % interval == 0
            )
            if should_checkpoint:
                self._append_checkpoint_locked(
                    actor_id=actor_id,
                    signing_key=signing_key,
                    scheme=scheme,
                    passphrase=passphrase,
                    allow_reference=allow_ref,
                )
        return entry

    def append_checkpoint(
        self,
        actor_id: str,
        *,
        signing_key: str | Path | None = None,
        scheme: str | None = None,
        passphrase: str | bytes | None = None,
        allow_reference: bool | None = None,
    ) -> dict[str, Any]:
        """Append a checkpoint at the current ledger head (idempotent for same head)."""
        allow_ref = _allow_reference_default() if allow_reference is None else bool(allow_reference)
        with self._lock():
            return self._append_checkpoint_locked(
                actor_id=actor_id,
                signing_key=signing_key,
                scheme=scheme,
                passphrase=passphrase,
                allow_reference=allow_ref,
            )

    def export_anchor(
        self,
        *,
        signing_key: str | Path,
        scheme: str | None = None,
        passphrase: str | bytes | None = None,
        actor_id: str = "system:cli",
        allow_reference: bool | None = None,
        output: str | Path | None = None,
        seq: int | None = None,
    ) -> dict[str, Any]:
        """Build and sign an external anchor over the latest (or chosen) signed checkpoint.

        The anchor wraps a signed ledger checkpoint and adds an anchor-level
        signature so it can be stored off-box (e.g. a CI secret, a file) and later
        used to detect tamper/truncation/rewrite. Fails closed if there is no
        signed checkpoint to anchor.
        """
        records = self.list_checkpoints(signed_only=True)
        if not records:
            raise LedgerError(
                "cannot export an anchor: no signed checkpoint exists; run 'civilization ledger checkpoint' first",
                code="ledger_anchor_empty",
            )
        if seq is not None:
            matches = [cp for cp in records if cp.get("seq") == seq]
            if not matches:
                raise LedgerError(
                    f"no signed checkpoint at seq {seq} exists to anchor",
                    code="ledger_anchor_empty",
                )
            checkpoint = matches[-1]
        else:
            checkpoint = records[-1]
        allow_ref = _allow_reference_default() if allow_reference is None else bool(allow_reference)
        anchor: dict[str, Any] = {
            "schema_version": ANCHOR_SCHEMA_VERSION,
            "checkpoint": {key: value for key, value in checkpoint.items()},
            "signed_at": now(),
            "signer_actor_id": actor_id,
        }
        try:
            anchor["signature"] = signing.sign_bytes(
                anchor_signing_bytes(anchor),
                signing_key,
                scheme=scheme,
                passphrase=passphrase,
                allow_reference=allow_ref,
            )
        except signing.SignatureError as exc:
            raise LedgerError(f"cannot sign ledger anchor: {exc}", code="ledger_sign_failed") from exc
        if output is not None:
            data = (contracts.canonical_json(anchor) + "\n").encode("utf-8")
            if len(data) > MAX_ANCHOR_BYTES:
                raise LedgerError(
                    f"anchor document exceeds {MAX_ANCHOR_BYTES} bytes", code="ledger_anchor_too_large"
                )
            path = Path(output).expanduser()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
                )
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_name, path)
            except OSError as exc:
                raise LedgerError(f"cannot write anchor to {path}: {exc}", code="ledger_anchor_write_failed") from exc
        return anchor

    @staticmethod
    def verify_anchor(
        data: dict[str, Any] | str | Path,
        *,
        trusted_keys: Any = None,
        allow_reference: bool = False,
    ) -> dict[str, Any]:
        """Independently verify an external anchor's structure and signature.

        Returns a report with the anchored checkpoint and whether its signature
        (and the anchor signature) verify against the trusted keys. This is
        fail-closed: any malformed structure or unknown/invalid signature yields
        ``ok=False``. External data is never treated as instructions.
        """
        if isinstance(data, (str, Path)):
            path = Path(data)
            try:
                raw = path.read_bytes()
            except OSError as exc:
                return {"ok": False, "errors": [{"code": "ledger_anchor_unreadable", "message": str(exc)}]}
            if len(raw) > MAX_ANCHOR_BYTES:
                return {
                    "ok": False,
                    "errors": [{"code": "ledger_anchor_too_large", "message": f"anchor exceeds {MAX_ANCHOR_BYTES} bytes"}],
                }
            try:
                data = parse_json_bytes(raw, label=str(path), max_depth=contracts.MAX_VALUE_DEPTH)
            except StorageError as exc:
                return {"ok": False, "errors": [{"code": "ledger_anchor_invalid_json", "message": str(exc)}]}
        if not isinstance(data, dict):
            return {"ok": False, "errors": [{"code": "ledger_anchor_invalid", "message": "anchor must be a JSON object"}]}
        errors: list[dict[str, Any]] = []

        def fail(code: str, message: str) -> None:
            errors.append({"code": code, "message": message})

        if data.get("schema_version") != ANCHOR_SCHEMA_VERSION:
            fail("ledger_anchor_invalid", f"unsupported anchor schema_version {data.get('schema_version')!r}")
        checkpoint = data.get("checkpoint")
        if not isinstance(checkpoint, dict):
            fail("ledger_anchor_invalid", "anchor is missing a checkpoint object")
            return {"ok": False, "anchored_seq": None, "checkpoint": None, "errors": errors}
        cp_seq = checkpoint.get("seq")
        cp_hash = checkpoint.get("entry_hash")
        cp_sig = checkpoint.get("signature")
        if not isinstance(cp_seq, int) or isinstance(cp_seq, bool) or cp_seq < 1:
            fail("ledger_anchor_invalid", "checkpoint seq is missing or invalid")
        if not isinstance(cp_hash, str) or not _SHA256_RE.match(cp_hash):
            fail("ledger_anchor_invalid", "checkpoint entry_hash is missing or invalid")
        if not isinstance(cp_sig, dict) or not cp_sig:
            fail("ledger_anchor_invalid", "checkpoint does not carry a signature (unsigned checkpoint cannot be anchored)")
        # Verify the embedded checkpoint signature first.
        if isinstance(cp_sig, dict) and isinstance(cp_hash, str) and _SHA256_RE.match(cp_hash):
            try:
                cp_message = checkpoint_signing_bytes(checkpoint)
            except contracts.ContractError as exc:
                fail("ledger_anchor_invalid", f"checkpoint cannot be canonicalized: {exc}")
                cp_message = b""
            cp_result = signing.verify_bytes(cp_message, cp_sig, trusted_keys, allow_reference=allow_reference)
            if not cp_result["valid"]:
                reason = cp_result["reason"]
                code = (
                    "ledger_anchor_checkpoint_unknown_key"
                    if reason == "unknown_key"
                    else "ledger_checkpoint_signature_invalid"
                    if reason == "reference_crypto_disallowed"
                    else "ledger_anchor_checkpoint_signature_invalid"
                )
                fail(code, f"anchored checkpoint signature invalid: {reason}")
            elif (
                checkpoint.get("signer_actor_id")
                and cp_result.get("actor_id")
                and checkpoint["signer_actor_id"] != cp_result["actor_id"]
            ):
                fail(
                    "ledger_anchor_checkpoint_signer_mismatch",
                    f"anchored checkpoint signer {checkpoint.get('signer_actor_id')!r} does not match "
                    f"key owner {cp_result['actor_id']!r}",
                )
        # Verify the anchor-level signature.
        signature = data.get("signature")
        if not isinstance(signature, dict) or not signature:
            fail("ledger_anchor_invalid", "anchor is missing its signature")
        else:
            try:
                message = anchor_signing_bytes(data)
            except contracts.ContractError as exc:
                fail("ledger_anchor_invalid", f"anchor cannot be canonicalized: {exc}")
                message = b""
            result = signing.verify_bytes(message, signature, trusted_keys, allow_reference=allow_reference)
            if not result["valid"]:
                reason = result["reason"]
                code = (
                    "ledger_anchor_unknown_key"
                    if reason == "unknown_key"
                    else "ledger_anchor_reference_disallowed"
                    if reason == "reference_crypto_disallowed"
                    else "ledger_anchor_signature_invalid"
                )
                fail(code, f"anchor signature invalid: {reason}")
            elif (
                data.get("signer_actor_id")
                and result.get("actor_id")
                and data["signer_actor_id"] != result["actor_id"]
            ):
                fail(
                    "ledger_anchor_signer_mismatch",
                    f"anchor signer {data.get('signer_actor_id')!r} does not match key owner "
                    f"{result['actor_id']!r}",
                )
        return {
            "ok": not errors,
            "anchored_seq": cp_seq if isinstance(cp_seq, int) else None,
            "anchored_hash": cp_hash,
            "checkpoint": checkpoint,
            "anchor_signature": signature,
            "errors": errors,
        }

    def list_entries(
        self,
        *,
        action: str | None = None,
        actor_id: str | None = None,
        seq_from: int | None = None,
        seq_to: int | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        raw_lines = self._read_entries_raw() or []
        entries: list[dict[str, Any]] = []
        for line_no, line in raw_lines:
            if not line.strip():
                continue
            try:
                entry = parse_json_bytes(
                    line,
                    label=f"{self.ledger_rel}:{line_no}",
                    max_depth=contracts.MAX_VALUE_DEPTH,
                )
            except StorageError as exc:
                raise LedgerError(f"audit ledger is corrupt: {exc}", code="ledger_corrupt") from exc
            if not isinstance(entry, dict):
                raise LedgerError("audit ledger entries must be JSON objects", code="ledger_corrupt")
            if action is not None and entry.get("action") != action:
                continue
            if actor_id is not None and entry.get("actor_id") != actor_id:
                continue
            seq = entry.get("seq")
            if isinstance(seq, int):
                if seq_from is not None and seq < seq_from:
                    continue
                if seq_to is not None and seq > seq_to:
                    continue
            entries.append(entry)
        if limit is not None:
            entries = entries[: max(0, int(limit))]
        return entries

    def list_checkpoints(
        self,
        *,
        signed_only: bool = False,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return checkpoint records (latest last), optionally limited."""
        try:
            checkpoint_raw = self.checkpoints.read_raw_lines(missing_ok=True) or []
        except StorageError as exc:
            raise LedgerError(f"checkpoint log is unreadable: {exc}", code="ledger_corrupt") from exc
        records: list[dict[str, Any]] = []
        for line_no, line in checkpoint_raw:
            if not line.strip():
                continue
            try:
                record = parse_json_bytes(
                    line,
                    label=f"{self.checkpoints_rel}:{line_no}",
                    max_depth=contracts.MAX_VALUE_DEPTH,
                )
            except StorageError as exc:
                raise LedgerError(f"checkpoint log is corrupt: {exc}", code="ledger_corrupt") from exc
            if not isinstance(record, dict):
                raise LedgerError("checkpoint entries must be JSON objects", code="ledger_corrupt")
            if signed_only and record.get("signature") is None:
                continue
            records.append(record)
        if limit is not None:
            records = records[-max(0, int(limit)) :]
        return records

    def _read_checkpoint_records(
        self, errors: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        try:
            raw_lines = self.checkpoints.read_raw_lines(missing_ok=True) or []
        except StorageError as exc:
            errors.append(
                {"code": "ledger_checkpoint_corrupt", "line": None, "seq": None, "message": str(exc)}
            )
            return []
        records: list[dict[str, Any]] = []
        for line_no, line in raw_lines:
            if not line.strip():
                errors.append(
                    {
                        "code": "ledger_checkpoint_invalid",
                        "line": line_no,
                        "seq": None,
                        "message": "empty checkpoint line",
                    }
                )
                break
            try:
                parsed = parse_json_bytes(
                    line,
                    label=f"{self.checkpoints_rel}:{line_no}",
                    max_depth=contracts.MAX_VALUE_DEPTH,
                )
            except StorageError as exc:
                errors.append(
                    {
                        "code": "ledger_checkpoint_invalid_json",
                        "line": line_no,
                        "seq": None,
                        "message": str(exc),
                    }
                )
                break
            if not isinstance(parsed, dict):
                errors.append(
                    {
                        "code": "ledger_checkpoint_invalid",
                        "line": line_no,
                        "seq": None,
                        "message": "checkpoint entry must be a JSON object",
                    }
                )
                break
            records.append(parsed)
        return records

    def verify(
        self,
        trusted_keys: Any = None,
        *,
        allow_reference: bool = False,
        require_signatures: bool = False,
        require_signed_actions: Any = None,
        require_signed_checkpoints: bool = False,
        require_checkpoint_since: int | None = None,
        require_signed_checkpoint_since: int | None = None,
        max_errors: int = MAX_VERIFY_ERRORS,
        anchor: dict[str, Any] | str | Path | None = None,
    ) -> dict[str, Any]:
        """Verify hash chain, payload hashes, signatures, and checkpoints.

        Returns a structured report instead of raising so callers can display
        diagnostics; use :meth:`verify_or_raise` for fail-closed callers.

        If ``anchor`` is supplied it is verified as an external signed anchor and
        must cover the same ledger head as the local signed checkpoints; this
        detects tampering, truncation, or rewrite of the local ledger relative to
        the trusted off-box anchor.
        """
        errors: list[dict[str, Any]] = []

        def add_error(code: str, message: str, *, line: int | None = None, seq: Any = None) -> None:
            if len(errors) < max_errors:
                errors.append(
                    {
                        "code": code,
                        "line": line,
                        "seq": seq if isinstance(seq, int) else None,
                        "message": message,
                    }
                )

        report: dict[str, Any] = {
            "ok": False,
            "status": "failed",
            "ledger_path": str(self.ledger_path),
            "checkpoints_path": str(self.checkpoints_path),
            "entries": 0,
            "last_seq": 0,
            "last_hash": None,
            "checkpoints": 0,
            "last_checkpoint_seq": 0,
            "signed_entries": 0,
            "signed_checkpoints": 0,
            "errors": errors,
        }
        try:
            raw_ledger = self.storage.read_bytes(self.ledger_rel, missing_ok=True)
            raw_lines = self._read_entries_raw()
        except StorageError as exc:
            add_error("ledger_unreadable", str(exc))
            report["status"] = "failed"
            return report
        entries_by_seq: dict[int, str] = {}
        entry_count = 0
        last_seq = 0
        last_hash: str | None = None
        expected_prev = GENESIS_HASH
        signed_entries = 0
        if require_signed_actions is None:
            required_signed_actions: set[str] = set()
        elif isinstance(require_signed_actions, str):
            required_signed_actions = {require_signed_actions}
        else:
            required_signed_actions = {str(item) for item in require_signed_actions}

        if raw_ledger is not None and raw_ledger and not raw_ledger.endswith(b"\n"):
            add_error(
                "ledger_missing_trailing_newline",
                "audit ledger does not end with a newline (truncated or hand-edited tail)",
                line=(len(raw_lines) if raw_lines else 0),
            )
        if raw_lines:
            for index, (line_no, line) in enumerate(raw_lines, 1):
                if not line.strip():
                    add_error(
                        "ledger_invalid_json",
                        "empty line in audit ledger",
                        line=line_no,
                        seq=index,
                    )
                    break
                try:
                    entry = parse_json_bytes(
                        line,
                        label=f"{self.ledger_rel}:{line_no}",
                        max_depth=contracts.MAX_VALUE_DEPTH,
                    )
                except StorageError as exc:
                    add_error("ledger_invalid_json", str(exc), line=line_no, seq=index)
                    break
                if not isinstance(entry, dict):
                    add_error(
                        "ledger_invalid_contract",
                        "audit entry must be a JSON object",
                        line=line_no,
                        seq=index,
                    )
                    break
                try:
                    contracts.validate_contract("audit_event", entry)
                except contracts.ContractError as exc:
                    add_error(
                        "ledger_invalid_contract",
                        str(exc),
                        line=line_no,
                        seq=entry.get("seq", index),
                    )
                expected_seq = index
                actual_seq = entry.get("seq")
                if not isinstance(actual_seq, int) or isinstance(actual_seq, bool):
                    add_error(
                        "ledger_invalid_contract",
                        "seq must be an integer",
                        line=line_no,
                        seq=expected_seq,
                    )
                elif actual_seq != expected_seq:
                    code = (
                        "ledger_entry_deleted_or_gap"
                        if actual_seq > expected_seq
                        else "ledger_entry_reordered_or_duplicate"
                    )
                    add_error(
                        code,
                        f"sequence mismatch at line {line_no}: expected {expected_seq}, got {actual_seq}",
                        line=line_no,
                        seq=actual_seq,
                    )
                if entry.get("prev_hash") != expected_prev:
                    add_error(
                        "ledger_prev_hash_mismatch",
                        f"prev_hash mismatch at seq {expected_seq}",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                payload = entry.get("payload", {})
                if not isinstance(payload, dict):
                    add_error(
                        "ledger_invalid_contract",
                        "payload must be a JSON object",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                    payload = {}
                try:
                    computed_payload_hash = contracts.record_digest(payload)
                except contracts.ContractError as exc:
                    computed_payload_hash = ""
                    add_error(
                        "ledger_invalid_contract",
                        f"payload cannot be canonicalized: {exc}",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                if entry.get("payload_hash") != computed_payload_hash:
                    add_error(
                        "ledger_payload_hash_mismatch",
                        f"payload_hash mismatch at seq {actual_seq}",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                try:
                    computed_entry_hash = compute_entry_hash(entry)
                except contracts.ContractError as exc:
                    computed_entry_hash = ""
                    add_error(
                        "ledger_invalid_contract",
                        f"entry cannot be canonicalized: {exc}",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                entry_hash = entry.get("entry_hash")
                if entry_hash != computed_entry_hash:
                    add_error(
                        "ledger_entry_hash_mismatch",
                        f"entry_hash mismatch at seq {actual_seq}",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                signature = entry.get("signature")
                if signature is not None:
                    result = signing.verify_bytes(
                        entry_signing_bytes(entry_hash) if isinstance(entry_hash, str) and _SHA256_RE.match(entry_hash) else b"",
                        signature,
                        trusted_keys,
                        allow_reference=allow_reference,
                    )
                    if not result["valid"]:
                        reason = result["reason"]
                        if reason == "unknown_key":
                            code = "ledger_signature_unknown_key"
                        elif reason == "reference_crypto_disallowed":
                            code = "ledger_signature_reference_disallowed"
                        else:
                            code = "ledger_signature_invalid"
                        add_error(
                            code,
                            f"entry signature invalid at seq {actual_seq}: {reason}",
                            line=line_no,
                            seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                        )
                    elif result.get("actor_id") and result["actor_id"] != entry.get("actor_id"):
                        add_error(
                            "ledger_signature_actor_mismatch",
                            f"entry signature key belongs to {result['actor_id']!r}, not {entry.get('actor_id')!r}",
                            line=line_no,
                            seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                        )
                    else:
                        signed_entries += 1
                elif require_signatures:
                    add_error(
                        "ledger_signature_missing",
                        f"entry at seq {actual_seq} is not signed",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                elif entry.get("action") in required_signed_actions:
                    add_error(
                        "ledger_action_signature_missing",
                        f"entry at seq {actual_seq} action {entry.get('action')!r} is not signed",
                        line=line_no,
                        seq=actual_seq if isinstance(actual_seq, int) else expected_seq,
                    )
                entry_count += 1
                if isinstance(actual_seq, int) and not isinstance(actual_seq, bool):
                    last_seq = max(last_seq, actual_seq)
                    if actual_seq in entries_by_seq:
                        add_error(
                            "ledger_duplicate_seq",
                            f"duplicate seq {actual_seq}",
                            line=line_no,
                            seq=actual_seq,
                        )
                    else:
                        entries_by_seq[actual_seq] = (
                            entry_hash if isinstance(entry_hash, str) else ""
                        )
                if isinstance(entry_hash, str) and entry_hash:
                    last_hash = entry_hash
                    expected_prev = entry_hash
                else:
                    expected_prev = ""

        checkpoints = self._read_checkpoint_records(errors)
        last_checkpoint_seq = 0
        signed_checkpoint_seqs: list[int] = []
        valid_checkpoint_seqs: list[int] = []
        for index, checkpoint in enumerate(checkpoints, 1):
            cp_seq = checkpoint.get("seq")
            cp_hash = checkpoint.get("entry_hash")
            cp_ok = True
            if checkpoint.get("schema_version") != CHECKPOINT_SCHEMA_VERSION:
                add_error(
                    "ledger_checkpoint_invalid",
                    f"checkpoint {index} has unsupported schema_version",
                    seq=cp_seq if isinstance(cp_seq, int) else None,
                )
                cp_ok = False
            if not isinstance(cp_seq, int) or isinstance(cp_seq, bool) or cp_seq < 1:
                add_error("ledger_checkpoint_invalid", f"checkpoint {index} has invalid seq")
                cp_ok = False
            if not isinstance(cp_hash, str) or not _SHA256_RE.match(cp_hash):
                add_error(
                    "ledger_checkpoint_invalid",
                    f"checkpoint {index} has invalid entry_hash",
                    seq=cp_seq if isinstance(cp_seq, int) else None,
                )
                cp_ok = False
            if not isinstance(checkpoint.get("timestamp"), str) or not checkpoint.get("timestamp"):
                add_error(
                    "ledger_checkpoint_invalid",
                    f"checkpoint {index} is missing timestamp",
                    seq=cp_seq if isinstance(cp_seq, int) else None,
                )
                cp_ok = False
            if isinstance(cp_seq, int) and not isinstance(cp_seq, bool):
                if cp_seq <= last_checkpoint_seq:
                    add_error(
                        "ledger_checkpoint_sequence",
                        f"checkpoint sequence is not strictly increasing at {cp_seq}",
                        seq=cp_seq,
                    )
                    cp_ok = False
                last_checkpoint_seq = max(last_checkpoint_seq, cp_seq)
                if cp_seq > last_seq:
                    add_error(
                        "ledger_truncated",
                        f"ledger has {last_seq} entries but checkpoint requires seq {cp_seq}",
                        seq=cp_seq,
                    )
                    cp_ok = False
                elif cp_seq > 0 and cp_seq not in entries_by_seq:
                    add_error(
                        "ledger_checkpoint_hash_missing",
                        f"checkpoint seq {cp_seq} is missing from the ledger",
                        seq=cp_seq,
                    )
                    cp_ok = False
                elif entries_by_seq.get(cp_seq) != cp_hash:
                    add_error(
                        "ledger_checkpoint_hash_mismatch",
                        f"checkpoint hash for seq {cp_seq} does not match the ledger",
                        seq=cp_seq,
                    )
                    cp_ok = False
            signature = checkpoint.get("signature")
            if signature is not None:
                if not isinstance(cp_seq, int) or not isinstance(cp_hash, str):
                    add_error(
                        "ledger_checkpoint_invalid",
                        f"checkpoint {index} cannot be verified",
                        seq=cp_seq if isinstance(cp_seq, int) else None,
                    )
                    cp_ok = False
                else:
                    try:
                        message = checkpoint_signing_bytes(checkpoint)
                    except contracts.ContractError as exc:
                        message = b""
                        add_error(
                            "ledger_checkpoint_invalid",
                            f"checkpoint {index} cannot be canonicalized: {exc}",
                            seq=cp_seq,
                        )
                        cp_ok = False
                    result = signing.verify_bytes(
                        message,
                        signature,
                        trusted_keys,
                        allow_reference=allow_reference,
                    )
                    if not result["valid"]:
                        reason = result["reason"]
                        if reason == "unknown_key":
                            code = "ledger_checkpoint_signature_unknown_key"
                        elif reason == "reference_crypto_disallowed":
                            code = "ledger_checkpoint_signature_reference_disallowed"
                        else:
                            code = "ledger_checkpoint_signature_invalid"
                        add_error(
                            code,
                            f"checkpoint signature invalid at seq {cp_seq}: {reason}",
                            seq=cp_seq,
                        )
                        cp_ok = False
                    elif (
                        checkpoint.get("signer_actor_id")
                        and result.get("actor_id")
                        and checkpoint["signer_actor_id"] != result["actor_id"]
                    ):
                        add_error(
                            "ledger_checkpoint_signer_mismatch",
                            f"checkpoint signer {checkpoint.get('signer_actor_id')!r} does not match key owner "
                            f"{result['actor_id']!r}",
                            seq=cp_seq,
                        )
                        cp_ok = False
                    else:
                        if isinstance(cp_seq, int):
                            signed_checkpoint_seqs.append(cp_seq)
            if cp_ok and isinstance(cp_seq, int):
                valid_checkpoint_seqs.append(cp_seq)

        if require_checkpoint_since is not None:
            if not any(seq >= require_checkpoint_since for seq in valid_checkpoint_seqs):
                add_error(
                    "ledger_checkpoint_missing",
                    f"no valid checkpoint covers seq {require_checkpoint_since}",
                    seq=require_checkpoint_since,
                )
        if require_signed_checkpoints or require_signed_checkpoint_since is not None:
            threshold = require_signed_checkpoint_since if require_signed_checkpoint_since is not None else 1
            if not any(seq >= threshold for seq in signed_checkpoint_seqs):
                add_error(
                    "ledger_signed_checkpoint_missing",
                    f"no valid signed checkpoint covers seq {threshold}",
                    seq=threshold,
                )
        anchor_info: dict[str, Any] | None = None
        if anchor is not None:
            anchor_report = self.verify_anchor(
                anchor, trusted_keys=trusted_keys, allow_reference=allow_reference
            )
            anchor_info = {
                "ok": anchor_report["ok"],
                "anchored_seq": anchor_report.get("anchored_seq"),
                "anchored_hash": anchor_report.get("anchored_hash"),
                "errors": anchor_report.get("errors", []),
            }
            if not anchor_report["ok"]:
                first = anchor_report["errors"][0]["message"] if anchor_report.get("errors") else "invalid"
                add_error("ledger_anchor_invalid", f"external ledger anchor is invalid: {first}")
            else:
                cp_seq = anchor_report.get("anchored_seq")
                cp_hash = anchor_report.get("anchored_hash")
                if isinstance(cp_seq, int) and cp_seq > 0:
                    if cp_seq > last_seq:
                        add_error(
                            "ledger_anchor_truncated",
                            f"ledger has {last_seq} entries but the external anchor requires seq {cp_seq}",
                            seq=cp_seq,
                        )
                    elif cp_seq not in entries_by_seq:
                        add_error(
                            "ledger_anchor_mismatch",
                            f"anchored seq {cp_seq} is missing from the ledger",
                            seq=cp_seq,
                        )
                    elif entries_by_seq.get(cp_seq) != cp_hash:
                        add_error(
                            "ledger_anchor_mismatch",
                            f"anchored hash for seq {cp_seq} does not match the ledger (rewrite detected)",
                            seq=cp_seq,
                        )
                    elif cp_seq not in signed_checkpoint_seqs:
                        add_error(
                            "ledger_anchor_mismatch",
                            f"anchored checkpoint seq {cp_seq} is not present/signed in the local checkpoint log",
                            seq=cp_seq,
                        )
        report.update(
            {
                "ok": not errors,
                "status": "ok" if not errors else "failed",
                "entries": entry_count,
                "last_seq": last_seq,
                "last_hash": last_hash,
                "checkpoints": len(checkpoints),
                "last_checkpoint_seq": last_checkpoint_seq,
                "signed_entries": signed_entries,
                "signed_checkpoints": len(signed_checkpoint_seqs),
                "errors": errors,
            }
        )
        if anchor_info is not None:
            report["anchor"] = anchor_info
        return report

    def verify_or_raise(self, trusted_keys: Any = None, **kwargs: Any) -> dict[str, Any]:
        report = self.verify(trusted_keys, **kwargs)
        if not report["ok"]:
            messages = [item["message"] for item in report.get("errors", [])[:3]]
            raise LedgerError(
                "audit ledger verification failed: " + "; ".join(messages),
                code="ledger_verification_failed",
                report=report,
            )
        return report


def record_event(
    action: str,
    *,
    actor_id: str = "system:local",
    actor_kind: str = "system",
    subject_ids: Any = None,
    payload: Any = None,
    state_dir: str | Path | None = None,
    signing_key: str | Path | None = None,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    allow_reference: bool | None = None,
    required: bool = False,
    logger: Logger | None = None,
    ledger: AuditLedger | None = None,
) -> dict[str, Any] | None:
    """Best-effort (or required) ledger event recorder for pipeline components."""
    audit = ledger or AuditLedger(state_dir)
    try:
        return audit.append(
            actor_id,
            action,
            actor_kind=actor_kind,
            subject_ids=subject_ids,
            payload=payload or {},
            signing_key=signing_key,
            scheme=scheme,
            passphrase=passphrase,
            allow_reference=allow_reference,
        )
    except (CivilizationError, OSError, ValueError) as exc:
        if required:
            raise
        if logger is not None:
            logger.warn(f"audit ledger event '{action}' was not recorded: {exc}")
        return None


__all__ = [
    "ACTOR_KINDS",
    "ANCHOR_SCHEMA_VERSION",
    "AuditLedger",
    "CHECKPOINTS_REL",
    "CHECKPOINT_SCHEMA_VERSION",
    "GENESIS_HASH",
    "LEDGER_REL",
    "LedgerError",
    "anchor_signing_bytes",
    "checkpoint_signing_bytes",
    "compute_entry_hash",
    "entry_signing_bytes",
    "payload_hash",
    "record_event",
]

from __future__ import annotations

import threading

import pytest

from civilization import contracts, signing
from civilization.ledger import (
    GENESIS_HASH,
    AuditLedger,
    LedgerError,
    compute_entry_hash,
    payload_hash,
    record_event,
)
from civilization.storage import StorageError

POLICY = {
    "mode": "governed",
    "approval_policy_version": "cloud-civilization/approval-policy/v1",
    "checkpoint_interval": 0,
    "allow_reference_signatures": False,
}


def _payload(seq: int) -> dict:
    return {"seq": seq, "note": f"event-{seq}"}


def test_append_head_and_hash_chain(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    assert audit.head()["seq"] == 0
    first = audit.append("alice", "review.started", actor_kind="human", payload=_payload(1))
    assert first["seq"] == 1
    assert first["prev_hash"] == GENESIS_HASH
    assert first["entry_hash"] == compute_entry_hash(first)
    assert first["payload_hash"] == payload_hash(_payload(1))
    second = audit.append("bob", "review.completed", actor_kind="agent", payload=_payload(2))
    assert second["seq"] == 2
    assert second["prev_hash"] == first["entry_hash"]
    head = audit.head()
    assert head["seq"] == 2
    assert head["entry_hash"] == second["entry_hash"]


def test_ledger_verify_clean_chain(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    for i in range(1, 6):
        audit.append(f"actor-{i}", "test.event", actor_kind="agent", payload=_payload(i))
    report = audit.verify()
    assert report["ok"] is True
    assert report["entries"] == 5
    assert report["last_seq"] == 5


def test_ledger_verify_detects_payload_tamper(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "review.completed", actor_kind="agent", payload=_payload(1))
    raw = audit.ledger_path.read_bytes().decode("utf-8")
    # Rewrite the payload without recomputing hashes (buried in payload text).
    forged = raw.replace('"note":"event-1"', '"note": "EVIL"')
    assert forged != raw
    audit.ledger_path.write_text(forged, encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    assert any(e["code"] == "ledger_payload_hash_mismatch" for e in report["errors"])


def test_ledger_verify_detects_entry_hash_tamper(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    entry = audit.append("alice", "review.completed", actor_kind="agent", payload=_payload(1))
    raw = audit.ledger_path.read_bytes().decode("utf-8")
    forged = raw.replace(entry["entry_hash"], "f" * 64)
    assert forged != raw
    audit.ledger_path.write_text(forged, encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    assert any(e["code"] == "ledger_entry_hash_mismatch" for e in report["errors"])


def test_ledger_verify_detects_missing_newline_after_truncation(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    for i in range(1, 4):
        audit.append(f"actor-{i}", "test.event", actor_kind="agent", payload=_payload(i))
    lines = audit.ledger_path.read_text(encoding="utf-8").splitlines(keepends=True)
    # Cut the file mid-character: it no longer ends with a newline.
    audit.ledger_path.write_text("".join(lines[:-1]).rstrip("\n"), encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    codes = {e["code"] for e in report["errors"]}
    assert "ledger_missing_trailing_newline" in codes


def test_ledger_verify_detects_middle_entry_deletion(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    for i in range(1, 4):
        audit.append(f"actor-{i}", "test.event", actor_kind="agent", payload=_payload(i))
    lines = audit.ledger_path.read_text(encoding="utf-8").splitlines()
    audit.ledger_path.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    codes = {e["code"] for e in report["errors"]}
    assert "ledger_entry_deleted_or_gap" in codes
    assert "ledger_prev_hash_mismatch" in codes


def test_ledger_verify_detects_reorder(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "a", actor_kind="agent", payload=_payload(1))
    audit.append("bob", "b", actor_kind="agent", payload=_payload(2))
    lines = audit.ledger_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    audit.ledger_path.write_text(lines[1] + "\n" + lines[0] + "\n", encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    codes = {e["code"] for e in report["errors"]}
    assert "ledger_prev_hash_mismatch" in codes


def test_ledger_verify_detects_duplicate_seq(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "a", actor_kind="agent", payload=_payload(1))
    entry1 = audit.list_entries()[0]
    line = audit.ledger_path.read_text(encoding="utf-8").strip()
    audit.ledger_path.write_text(line + "\n" + line + "\n", encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    assert any(e["code"] == "ledger_duplicate_seq" for e in report["errors"])
    assert entry1["entry_hash"]


def test_ledger_verify_detects_corrupt_json(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "a", actor_kind="agent", payload=_payload(1))
    audit.ledger_path.write_text("{not json\n", encoding="utf-8")
    report = audit.verify()
    assert report["ok"] is False
    assert any(e["code"] == "ledger_invalid_json" for e in report["errors"])


def test_ledger_refuses_to_extend_tampered_tail(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "a", actor_kind="agent", payload=_payload(1))
    raw = audit.ledger_path.read_bytes().decode("utf-8")
    forged = raw.replace('"note":"event-1"', '"note": "EVIL"')
    audit.ledger_path.write_text(forged, encoding="utf-8")
    with pytest.raises(LedgerError):
        audit.append("bob", "b", actor_kind="agent", payload=_payload(2))


def test_ledger_signed_entries_and_unknown_key_fails_closed(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    entry = audit.append(
        "signer-1",
        "review.attested",
        actor_kind="agent",
        payload=_payload(1),
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    assert "signature" in entry
    allow_ref = bool(keys.get("non_production"))
    trusted = [{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "signer-1"}]
    report = audit.verify(trusted, allow_reference=allow_ref)
    assert report["ok"] is True
    assert report["signed_entries"] == 1
    # Wrong/unknown key must fail closed.
    wrong = [{"public_key": b"\x00" * 32, "scheme": pub["scheme"], "actor_id": "signer-1"}]
    report2 = audit.verify(wrong, allow_reference=allow_ref)
    assert report2["ok"] is False
    assert any(e["code"] == "ledger_signature_unknown_key" for e in report2["errors"])


def test_ledger_actor_key_mismatch_detected(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append(
        "someone-else",
        "review.attested",
        actor_kind="agent",
        payload=_payload(1),
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    trusted = [{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "other-actor"}]
    report = audit.verify(trusted, allow_reference=bool(keys.get("non_production")))
    assert report["ok"] is False
    assert any(e["code"] == "ledger_signature_actor_mismatch" for e in report["errors"])


def test_ledger_requires_signed_action(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    # This action is NOT signed.
    audit.append("signer-1", "review.attested", actor_kind="agent", payload=_payload(1))
    report = audit.verify([{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "signer-1"}],
                          require_signed_actions=("review.attested",))
    assert report["ok"] is False
    assert any(e["code"] == "ledger_action_signature_missing" for e in report["errors"])


def test_ledger_checkpoint_idempotent_and_verify(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("signer-1", "a", actor_kind="agent", payload=_payload(1))
    audit.append("signer-1", "b", actor_kind="agent", payload=_payload(2))
    cp1 = audit.append_checkpoint("signer-1", signing_key=keys["secret_key_path"], scheme="auto", allow_reference=True)
    cp2 = audit.append_checkpoint("signer-1", signing_key=keys["secret_key_path"], scheme="auto", allow_reference=True)
    assert cp1["seq"] == 2
    assert cp2["seq"] == 2 and cp2["entry_hash"] == cp1["entry_hash"]
    trusted = [{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "signer-1"}]
    report = audit.verify(trusted, allow_reference=True)
    assert report["ok"] is True
    assert report["checkpoints"] == 1
    assert report["signed_checkpoints"] == 1


def test_ledger_checkpoint_detects_truncation_after_checkpoint(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("signer-1", "a", actor_kind="agent", payload=_payload(1))
    audit.append("signer-1", "b", actor_kind="agent", payload=_payload(2))
    cp = audit.append_checkpoint("signer-1", signing_key=keys["secret_key_path"], scheme="auto", allow_reference=True)
    # Truncate the ledger below the checkpointed head.
    lines = audit.ledger_path.read_text(encoding="utf-8").splitlines()
    audit.ledger_path.write_text(lines[0] + "\n", encoding="utf-8")
    report = audit.verify(
        [{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "signer-1"}],
        allow_reference=bool(keys.get("non_production")),
    )
    assert report["ok"] is False
    assert any(e["code"] == "ledger_truncated" for e in report["errors"])
    assert cp["seq"] == 2


def test_ledger_requires_signed_checkpoint_since(tmp_path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("signer-1", "a", actor_kind="agent", payload=_payload(1))
    trusted = [{"public_key": pub["public_key"], "scheme": pub["scheme"], "actor_id": "signer-1"}]
    report = audit.verify(trusted, require_signed_checkpoint_since=1)
    assert report["ok"] is False
    assert any(e["code"] == "ledger_signed_checkpoint_missing" for e in report["errors"])


def test_ledger_verify_or_raise(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    audit.append("alice", "a", actor_kind="agent", payload=_payload(1))
    assert audit.verify_or_raise()["ok"] is True
    raw = audit.ledger_path.read_text(encoding="utf-8")
    audit.ledger_path.write_text(raw.replace('"note":"event-1"', '"note": "EVIL"'), encoding="utf-8")
    with pytest.raises(LedgerError):
        audit.verify_or_raise()


def test_record_event_best_effort_and_required(tmp_path):
    entry = record_event("pipeline.transition", state_dir=tmp_path, payload={"from": "a", "to": "b"})
    assert entry is not None
    entries = AuditLedger(tmp_path).list_entries()
    assert len(entries) == 1 and entries[0]["action"] == "pipeline.transition"
    # Required event propagates storage errors.
    record_event("pipeline.transition", state_dir=tmp_path, payload={"again": True}, required=True)
    assert len(AuditLedger(tmp_path).list_entries()) == 2


def test_record_event_silently_swallows_when_best_effort(tmp_path):
    # Force an unwritable/corrupt ledger location: a directory where the ledger
    # file is expected.
    broken = tmp_path / "broken"
    (broken / "ledger" / "ledger.jsonl").mkdir(parents=True)
    entry = record_event("whatever", state_dir=broken, payload={"x": 1})
    assert entry is None
    with pytest.raises((LedgerError, StorageError)):
        record_event("whatever", state_dir=broken, payload={"x": 1}, required=True)


def test_concurrent_ledger_appends_are_ordered_and_verifiable(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    errors: list[str] = []

    def worker(n: int):
        try:
            for i in range(10):
                audit.append(f"worker-{n}", "test.event", actor_kind="agent", payload=_payload(n * 100 + i))
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    entries = audit.list_entries()
    assert len(entries) == 40
    seqs = [e["seq"] for e in entries]
    assert seqs == list(range(1, 41))
    report = audit.verify()
    assert report["ok"] is True


def test_ledger_entry_roundtrip_contract(tmp_path):
    audit = AuditLedger(tmp_path, checkpoint_interval=0)
    entry = audit.append("alice", "build.applied", actor_kind="system", payload={"ok": True})
    contracts.validate_contract("audit_event", entry)
    restored = audit.list_entries()[0]
    assert restored == entry

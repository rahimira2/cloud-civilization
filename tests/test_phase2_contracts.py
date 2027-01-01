from __future__ import annotations

import json

import pytest

from civilization import contracts

ALL_NAMES = set(contracts.CONTRACT_NAMES)


def test_every_contract_has_known_schema():
    for name in ALL_NAMES:
        schema = contracts.schema_for(name)
        assert isinstance(schema, dict)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["title"]
        assert "$id" in schema
        assert schema["x-schema-version"] == contracts.schema_version_for(name)


def test_all_schema_files_and_filename():
    for name in ALL_NAMES:
        assert contracts.schema_filename(name) == f"{name}.schema.json"
    files = contracts.all_schema_files()
    assert set(files) == {contracts.schema_filename(n) for n in ALL_NAMES}


def test_write_schema_files_matches_all_schema_files(tmp_path):
    generated = contracts.write_schema_files(tmp_path)
    assert set(generated) == set(contracts.all_schema_files())
    for filename in generated:
        path = tmp_path / "schema" / filename
        assert path.exists()
        on_disk = json.loads(path.read_text(encoding="utf-8"))
        name = filename.removesuffix(".schema.json")
        assert on_disk == contracts.schema_for(name)


def test_shipped_schema_directory_is_in_sync():
    from pathlib import Path

    schema_dir = Path(contracts.__file__).resolve().parent.parent / "schema"
    for filename, schema in contracts.all_schema_files().items():
        path = schema_dir / filename
        assert path.exists(), f"missing shipped schema {filename}; run contracts.write_schema_files"
        assert json.loads(path.read_text(encoding="utf-8")) == schema


def test_canonical_json_deterministic_and_sorted():
    a = {"b": 1, "a": [3, 1, 2], "nested": {"z": "x", "y": "w"}}
    b = {"a": [3, 1, 2], "b": 1, "nested": {"y": "w", "z": "x"}}
    assert contracts.canonical_json(a) == contracts.canonical_json(b)
    parsed = json.loads(contracts.canonical_json(a))
    assert list(parsed) == ["a", "b", "nested"]


def test_canonical_bytes_sha256_and_record_digest():
    obj = {"k": "v", "n": 1, "list": [1, 2, 3]}
    one = contracts.canonical_bytes(obj)
    assert isinstance(one, bytes)
    assert one == contracts.canonical_json(obj).encode("utf-8")
    assert one == b'{"k":"v","list":[1,2,3],"n":1}'
    assert contracts.sha256_hex(one) == contracts.record_digest(obj)
    assert len(contracts.record_digest(obj)) == 64


def test_sha256_hex_multiple_calls_consistent():
    data = b"hello world"
    first = contracts.sha256_hex(data)
    assert isinstance(first, str) and len(first) == 64
    assert contracts.sha256_hex(data) == first
    assert contracts.sha256_hex(data.decode("utf-8")) == contracts.sha256_hex(data)


def test_validate_contract_rejects_invalid_missing_required():
    bad = {
        "schema_version": contracts.schema_version_for("principal"),
        "id": "alice",
    }
    errors = contracts.validation_errors("principal", bad)
    assert errors, "expected validation errors for incomplete principal record"
    with pytest.raises(contracts.ContractError):
        contracts.validate_contract("principal", bad)


def test_validate_contract_unknown_name_rejected():
    with pytest.raises(contracts.ContractError):
        contracts.validate_contract("not-a-real-contract", {})


def test_targeted_fuzz_of_invalid_records():
    names = ["agent", "role", "permission", "proposal", "vote", "policy", "audit_event"]
    junk = [
        None,
        123,
        "string",
        [],
        {"id": 7},
        {"id": "ok", "extra_unknown_int": "not a real value type for required fields"},
        {"schema_version": "nope"},
    ]
    for name in names:
        for case in junk:
            errors = contracts.validation_errors(name, case)
            assert isinstance(errors, list)


def test_schema_depth_limit():
    deep = {"id": "x"}
    for _ in range(contracts.MAX_VALUE_DEPTH + 2):
        deep = {"id": "x", "next": deep}
    errors = contracts.validation_errors("event", deep)
    assert errors


def test_migrate_audit_event_v0_fields():
    v0 = {
        "schema_version": "cloud-civilization/audit_event/v0",
        "actor": "builder-1",
        "action": "build.applied",
        "subjects": ["repo"],
        "at": "2026-01-01T00:00:00Z",
        "previous_entry_hash": "0" * 64,
        "payload": {"ok": True},
        "seq": 1,
        "payload_hash": contracts.record_digest({"ok": True}),
        "entry_hash": "a" * 64,
    }
    migrated = contracts.migrate_record("audit_event", v0)
    assert migrated["schema_version"] == contracts.schema_version_for("audit_event")
    assert migrated["actor_id"] == "builder-1"
    assert migrated["subject_ids"] == ["repo"]
    assert migrated["timestamp"] == "2026-01-01T00:00:00Z"
    assert migrated["prev_hash"] == "0" * 64
    assert "actor" not in migrated


def test_migrate_record_missing_version_assumes_current():
    record = {
        "schema_version": contracts.schema_version_for("permission"),
        "id": "perm-1",
        "action": "execute",
        "resource": "publish",
    }
    migrated = contracts.migrate_record("permission", record)
    assert migrated["schema_version"] == contracts.schema_version_for("permission")

    unversioned = {"id": "perm-1", "action": "execute", "resource": "publish"}
    migrated2 = contracts.migrate_record("permission", unversioned)
    assert migrated2["schema_version"] == contracts.schema_version_for("permission")


def test_migrate_record_unknown_version_fails_closed():
    record = {"schema_version": "cloud-civilization/agent/v99", "id": "x"}
    with pytest.raises(contracts.ContractError):
        contracts.migrate_record("agent", record)


def test_migrate_legacy_artifact_preserves_data():
    artifact = {"verdict": "APPROVE", "files": ["a.py"]}
    event = contracts.migrate_legacy_artifact(
        "review_report",
        artifact,
        source="target-review-report.json",
        subject_ids=["target"],
    )
    contracts.validate_contract("event", event)
    assert event["payload"]["kind"] == "review_report"
    assert event["payload"]["data"] == artifact
    assert event["payload"]["source"] == "target-review-report.json"


def test_migrate_legacy_lesson_preserves_text():
    lesson = {"text": "always pin versions", "tags": ["python"]}
    rec = contracts.migrate_legacy_lesson(lesson, "target")
    contracts.validate_contract("memory_record", rec)
    assert rec["scope"] == "target:target"
    assert rec["content"] == "always pin versions"
    assert rec["record_type"] == "procedural"
    assert rec["provenance"]["repo"] == "target"


def test_contract_v1_examples_validate():
    perm = {
        "schema_version": contracts.schema_version_for("permission"),
        "id": "publish.execute",
        "action": "execute",
        "resource": "publish",
        "description": "Allow publication",
    }
    contracts.validate_contract("permission", perm)
    assert contracts.record_digest(perm) == contracts.sha256_hex(contracts.canonical_json(perm))


def test_role_and_policy_examples_validate():
    role = {
        "schema_version": contracts.schema_version_for("role"),
        "id": "reviewer",
        "permissions": ["review.submit"],
        "allowed_actor_kinds": ["agent", "human"],
    }
    contracts.validate_contract("role", role)

    policy = {
        "schema_version": contracts.schema_version_for("policy"),
        "id": "approval-policy",
        "version": "v1",
        "title": "Approval policy",
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
    }
    contracts.validate_contract("policy", policy)

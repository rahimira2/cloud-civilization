from __future__ import annotations

import json
import threading

import pytest

from civilization import contracts
from civilization.storage import (
    FileStorage,
    JsonlLog,
    JsonRecordStore,
    LockTimeoutError,
    StorageError,
    WorkspaceStore,
    file_lock,
    parse_json_bytes,
    resolve_state_dir,
)


def test_resolve_state_dir_env_and_explicit(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUD_CIVILIZATION_STATE_DIR", str(tmp_path / "state"))
    assert resolve_state_dir() == (tmp_path / "state").resolve()
    assert resolve_state_dir(str(tmp_path / "custom")) == (tmp_path / "custom").resolve()
    monkeypatch.delenv("CLOUD_CIVILIZATION_STATE_DIR", raising=False)
    default = resolve_state_dir()
    assert default.name == ".civilization"


def test_storage_atomic_write_and_read_roundtrip(tmp_path):
    store = FileStorage(tmp_path / "state")
    rel = "records/data.json"
    store.write_bytes_atomic(rel, b'{"a": 1}\n')
    assert store.read_bytes(rel) == b'{"a": 1}\n'
    assert store.exists(rel)
    assert store.read_bytes("missing.json", missing_ok=True) is None
    with pytest.raises(StorageError):
        store.read_bytes("missing.json")


def test_storage_path_confinement_rejects_traversal(tmp_path):
    store = FileStorage(tmp_path / "state")
    with pytest.raises(StorageError):
        store.write_bytes_atomic("../escape.json", b"x")
    with pytest.raises(StorageError):
        store.read_bytes("../../etc/passwd")
    with pytest.raises(StorageError):
        store.write_bytes_atomic("/absolute.json", b"x")


def test_storage_rejects_symlink_in_path(tmp_path):
    store = FileStorage(tmp_path / "state")
    target = tmp_path / "outside"
    target.mkdir()
    link = tmp_path / "state" / "linked"
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    with pytest.raises(StorageError):
        store.write_bytes_atomic("linked/payload.json", b"x")


def test_storage_rejects_oversized_reads(tmp_path):
    store = FileStorage(tmp_path / "state")
    store.write_bytes_atomic("big.bin", b"x" * 100)
    with pytest.raises(StorageError):
        store.read_bytes("big.bin", max_bytes=10)


def test_storage_atomic_write_leaves_no_temp_files(tmp_path):
    store = FileStorage(tmp_path / "state")
    store.write_bytes_atomic("records/data.json", b"v1")
    store.write_bytes_atomic("records/data.json", b"v2")
    runtime_parent = tmp_path / "state" / "records"
    assert store.read_bytes("records/data.json") == b"v2"
    leftovers = [p.name for p in runtime_parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_file_lock_reentrant_same_process_times_out(tmp_path):
    lock_path = tmp_path / "locks" / "one.lock"
    with file_lock(lock_path, timeout=1.0):
        assert lock_path.exists()
        with pytest.raises(LockTimeoutError):
            with file_lock(lock_path, timeout=0.05, poll_interval=0.01):
                pass
    assert not lock_path.exists()


def test_file_lock_released_after_exception(tmp_path):
    lock_path = tmp_path / "locks" / "one.lock"
    with pytest.raises(RuntimeError):
        with file_lock(lock_path):
            raise RuntimeError("boom")
    assert not lock_path.exists()


def test_file_lock_breaks_stale_dead_pid(tmp_path):
    lock_path = tmp_path / "stale.lock"
    lock_path.write_text(
        json.dumps({"token": "dead", "pid": 999999999, "created_at": "2020-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    with file_lock(lock_path, timeout=0.5):
        # Acquired by replacing the stale lock.
        assert lock_path.exists()


def test_json_record_store_put_get_and_validate(tmp_path):
    store = JsonRecordStore(FileStorage(tmp_path), "records", contract="permission")
    rec = {
        "schema_version": contracts.schema_version_for("permission"),
        "id": "one",
        "action": "execute",
        "resource": "publish",
    }
    store.put("one", rec)
    assert store.get("on") is None
    got = store.require("one")
    assert got["id"] == "one"
    assert store.exists("one")
    assert [r["id"] for r in store.list()] == ["one"]


def test_json_record_store_rejects_invalid_and_id_mismatch(tmp_path):
    store = JsonRecordStore(FileStorage(tmp_path), "records", contract="permission")
    with pytest.raises(contracts.ContractError):
        store.put("bad", {"id": "bad"})
    good = {
        "schema_version": contracts.schema_version_for("permission"),
        "id": "other",
        "action": "execute",
        "resource": "publish",
    }
    with pytest.raises(StorageError):
        store.put("one", good)


def test_json_record_store_update_is_locked(tmp_path):
    store = JsonRecordStore(FileStorage(tmp_path), "records", contract="permission")
    base = {
        "schema_version": contracts.schema_version_for("permission"),
        "id": "one",
        "action": "execute",
        "resource": "publish",
    }
    store.put("one", base)
    updated = store.update("one", lambda rec: {**rec, "description": "changed"})
    assert updated["description"] == "changed"
    assert store.require("one")["description"] == "changed"


def test_json_record_store_corrupt_record_file_fails_closed(tmp_path):
    store = JsonRecordStore(FileStorage(tmp_path), "records", contract="permission")
    rel = "records/one.json"
    (tmp_path / "records").mkdir(parents=True, exist_ok=True)
    (tmp_path / rel).write_text("{not json", encoding="utf-8")
    with pytest.raises(StorageError):
        store.get("one")


def test_jsonl_log_append_and_bounded_read(tmp_path):
    log = JsonlLog(FileStorage(tmp_path), "events.log.jsonl", contract="audit_event")
    entry = _event_entry(1)
    log.append(entry)
    entries = log.read_all()
    assert entries and entries[0]["seq"] == 1
    raw = log.read_raw_lines()
    assert len(raw) == 1


def test_jsonl_log_rejects_invalid_contract_entry(tmp_path):
    log = JsonlLog(FileStorage(tmp_path), "events.log.jsonl", contract="audit_event")
    with pytest.raises(contracts.ContractError):
        log.append({"seq": 1})


def test_jsonl_log_rejects_empty_line(tmp_path):
    log = JsonlLog(FileStorage(tmp_path), "events.log.jsonl", contract="audit_event")
    log.append(_event_entry(1))
    with open(tmp_path / "events.log.jsonl", "ab") as handle:
        handle.write(b"\n")
    with pytest.raises(StorageError):
        log.read_all()


def _event_entry(seq: int) -> dict:
    payload = {"seq": seq}
    return {
        "schema_version": contracts.schema_version_for("audit_event"),
        "seq": seq,
        "timestamp": "2026-01-01T00:00:00Z",
        "actor_id": f"actor-{seq}",
        "actor_kind": "agent",
        "action": "test.event",
        "subject_ids": [],
        "payload": payload,
        "payload_hash": contracts.record_digest(payload),
        "prev_hash": "0" * 64,
        "entry_hash": contracts.record_digest({"seq": seq}),
    }


def test_workspace_store_legacy_import_preserves_originals(tmp_path, monkeypatch):
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir()
    (ws_dir / "target-pipeline.json").write_text('{"status": "ok"}', encoding="utf-8")
    config = tmp_path / ".civilization.toml"
    config.write_text("[governance]\nmode = 'legacy'\n", encoding="utf-8")
    memory_dir = tmp_path / "memory"
    memory_dir.mkdir()
    (memory_dir / "civilization-memory.json").write_text(
        json.dumps(
            {
                "targets": {
                    "target": {
                        "lessons": [
                            {"text": "run tests first", "at": "2026-01-02T03:04:05Z"}
                        ]
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    state_dir = tmp_path / "state"
    store = WorkspaceStore(ws_dir, state_dir=state_dir)
    report = store.import_legacy(config_path=config, memory_dir=memory_dir)
    assert report["status"] == "ok"
    assert report["originals_modified"] is False
    assert report["sources"] >= 3
    assert report["memory_records"] == 1
    # Originals untouched
    assert (ws_dir / "target-pipeline.json").read_text(encoding="utf-8") == '{"status": "ok"}'
    assert config.exists()
    assert (memory_dir / "civilization-memory.json").exists()
    manifest = json.loads((state_dir / "legacy-import" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["originals_modified"] is False
    assert any(item["kind"] == "pipeline" for item in manifest["items"])
    assert len(manifest["events"]) >= 3
    # Imported event is a valid contract record
    event_rel = manifest["events"][0]["stored"]
    event = json.loads((state_dir / event_rel).read_text(encoding="utf-8"))
    contracts.validate_contract("event", event)


def test_workspace_store_artifact_roundtrip(tmp_path):
    ws = WorkspaceStore(tmp_path)
    ws.write_artifact("artifacts/one.json", {"x": 1})
    assert ws.read_artifact("artifacts/one.json") == {"x": 1}
    assert ws.read_artifact("missing.json", missing_ok=True) is None
    with pytest.raises(StorageError):
        ws.read_artifact("missing.json")


def test_parse_json_bytes_bounded():
    assert parse_json_bytes(b"{}") == {}
    with pytest.raises(StorageError):
        parse_json_bytes(b"invalid")
    deep = "{" * 200 + "}" * 200
    with pytest.raises(StorageError):
        parse_json_bytes(deep.encode("utf-8"))


def test_concurrent_jsonl_append_no_teardown(tmp_path):
    log = JsonlLog(FileStorage(tmp_path), "log.jsonl", contract="audit_event")
    errors: list[str] = []

    def worker(n: int):
        try:
            for i in range(25):
                log.append(_event_entry(n * 1000 + i + 1))
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    entries = log.read_all()
    assert len(entries) == 100
    # Every line is intact JSON.
    assert len(log.read_raw_lines()) == 100

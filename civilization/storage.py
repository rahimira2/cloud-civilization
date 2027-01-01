"""Storage abstraction, atomic file-backed stores, locks, and legacy import.

Phase 2 adds a small storage layer with no mandatory database dependency:

* :class:`Storage` defines the byte-oriented contract.
* :class:`FileStorage` implements it on the local filesystem with path
  confinement, bounded reads, atomic writes (temp file + fsync + rename), and
  advisory per-file locks.
* :class:`JsonRecordStore` and :class:`JsonlLog` provide validated JSON record
  and append-only JSONL storage with schema validation hooks.
* :class:`WorkspaceStore` exposes legacy workspace artifacts unchanged and can
  import existing ``workspace/``, ``.civilization.toml``, and ``memory/``
  artifacts into versioned contract records without modifying the originals.

State directory layout (``CLOUD_CIVILIZATION_STATE_DIR`` or
``<repo>/.civilization``)::

    state/
      identity/roles/<id>.json
      identity/permissions/<id>.json
      identity/principals/<id>.json
      identity/agents/<id>.json
      identity/trust/anchors.json
      ledger/ledger.jsonl
      ledger/checkpoints.jsonl
      legacy-import/...
      .locks/<sha256>.lock
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator
from urllib.parse import quote

from . import contracts
from .common import (
    MAX_JSON_BYTES,
    ROOT,
    CivilizationError,
    check_json_nesting_depth,
    load_json_bounded,
    now,
    resolve_workspace,
)
from .lock import _pid_alive

STATE_DIR_ENV = "CLOUD_CIVILIZATION_STATE_DIR"
DEFAULT_STATE_DIR_NAME = ".civilization"
DEFAULT_LOCK_TIMEOUT = 30.0
DEFAULT_STALE_SECONDS = 300.0
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_LOG_ENTRIES = 200_000
MAX_LOG_LINE_BYTES = 2 * 1024 * 1024
_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class StorageError(CivilizationError):
    """Raised when storage cannot be safely read or written."""

    def __init__(self, message: str, *, hint: str | None = None, code: str | None = None):
        super().__init__(message, hint=hint, code=code or "storage_error")


class LockTimeoutError(StorageError):
    """Raised when an exclusive file lock cannot be acquired in time."""

    def __init__(self, message: str):
        super().__init__(message, code="lock_timeout")


def resolve_state_dir(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the local state directory (identity, ledger, imported records)."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_value = os.environ.get(STATE_DIR_ENV)
    if env_value:
        return Path(env_value).expanduser().resolve()
    return (Path(ROOT) / DEFAULT_STATE_DIR_NAME).resolve()


def _safe_relative_parts(rel: str | os.PathLike[str]) -> tuple[str, ...]:
    text = str(rel).replace("\\", "/")
    if not text or text.startswith("/"):
        raise StorageError(f"storage path must be relative: {rel!r}", code="storage_path_invalid")
    path = PurePosixPath(text)
    parts = path.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise StorageError(f"storage path escapes root: {rel!r}", code="storage_path_invalid")
    if ":" in parts[0]:
        raise StorageError(f"storage path must not contain a drive prefix: {rel!r}", code="storage_path_invalid")
    return parts


def _encode_id(record_id: str) -> str:
    if not isinstance(record_id, str) or not _RECORD_ID_RE.match(record_id):
        raise StorageError(
            f"invalid record id {record_id!r}: use 1-128 letters, digits, '.', '_', ':', or '-'",
            code="storage_id_invalid",
        )
    if record_id in (".", ".."):
        raise StorageError("record id must not be '.' or '..'", code="storage_id_invalid")
    return quote(record_id, safe="")


def parse_json_bytes(raw: bytes, *, label: str = "JSON", max_depth: int | None = None) -> Any:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise StorageError(f"{label} is not valid UTF-8: {exc}", code="storage_corrupt") from exc
    if max_depth is not None:
        try:
            check_json_nesting_depth(text, max_depth=max_depth)
        except ValueError as exc:
            raise StorageError(f"{label}: {exc}", code="storage_corrupt") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise StorageError(f"{label} is not valid JSON: {exc}", code="storage_corrupt") from exc


def _fsync_directory(directory: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _lock_is_stale(path: Path, stale_seconds: float) -> bool:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    age = time.time() - stat.st_mtime
    if age >= stale_seconds:
        return True
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        info = json.loads(raw) if raw.strip() else {}
    except (OSError, ValueError):
        return False
    pid = info.get("pid") if isinstance(info, dict) else None
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 and pid != os.getpid():
        return not _pid_alive(pid)
    return False


@contextlib.contextmanager
def file_lock(
    lock_path: str | os.PathLike[str],
    *,
    timeout: float = DEFAULT_LOCK_TIMEOUT,
    poll_interval: float = 0.05,
    stale_seconds: float = DEFAULT_STALE_SECONDS,
) -> Iterator[str]:
    """Acquire an exclusive cross-process advisory lock file.

    Uses ``O_CREAT|O_EXCL`` and records a random token plus PID/timestamp.
    Stale locks (dead PID or older than *stale_seconds*) are broken. Release
    only removes the file if it still carries this acquisition's token.
    """
    path = Path(lock_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StorageError(f"cannot create lock directory {path.parent}: {exc}") from exc
    token = uuid.uuid4().hex
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _lock_is_stale(path, stale_seconds):
                try:
                    os.unlink(path)
                except OSError:
                    pass
                continue
            if time.monotonic() >= deadline:
                raise LockTimeoutError(f"timed out waiting for lock {path}") from None
            time.sleep(poll_interval)
            continue
        except OSError as exc:
            raise StorageError(f"cannot create lock {path}: {exc}") from exc
        try:
            payload = json.dumps({"token": token, "pid": os.getpid(), "created_at": now()})
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        break
    try:
        yield token
    finally:
        # On Windows, a concurrent stale-check reader can briefly hold the lock
        # file open, making unlink fail with a sharing violation.  Retry a few
        # times so a lock is never leaked by another thread's read.  Do not
        # ``return`` here: that would swallow exceptions from the locked block.
        release_deadline = time.monotonic() + 1.0
        while True:
            try:
                current = path.read_text(encoding="utf-8", errors="replace")
                info = json.loads(current) if current.strip() else {}
                if isinstance(info, dict) and info.get("token") == token:
                    os.unlink(path)
                break
            except ValueError:
                break
            except OSError:
                if time.monotonic() >= release_deadline:
                    break
                time.sleep(0.01)


class Storage:
    """Abstract byte-oriented storage interface used by records and logs."""

    def __init__(self, root: str | os.PathLike[str] = "."):
        self.root = Path(root).expanduser().resolve()

    # -- interface ---------------------------------------------------------
    def exists(self, rel: str | os.PathLike[str]) -> bool:
        raise NotImplementedError

    def read_bytes(
        self,
        rel: str | os.PathLike[str],
        *,
        max_bytes: int = MAX_JSON_BYTES,
        missing_ok: bool = False,
    ) -> bytes | None:
        raise NotImplementedError

    def write_bytes_atomic(
        self,
        rel: str | os.PathLike[str],
        data: bytes,
        *,
        private: bool = False,
    ) -> Path:
        raise NotImplementedError

    def append_bytes(self, rel: str | os.PathLike[str], data: bytes) -> Path:
        raise NotImplementedError

    def list_files(self, prefix: str = "", suffix: str = ".json") -> list[str]:
        raise NotImplementedError

    @contextlib.contextmanager
    def lock(
        self,
        rel: str | os.PathLike[str],
        *,
        timeout: float = DEFAULT_LOCK_TIMEOUT,
        stale_seconds: float = DEFAULT_STALE_SECONDS,
    ) -> Iterator[str]:
        raise NotImplementedError


class FileStorage(Storage):
    """Filesystem-backed storage with path confinement and atomic writes."""

    def _path(self, rel: str | os.PathLike[str]) -> Path:
        parts = _safe_relative_parts(rel)
        current = self.root
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise StorageError(
                    f"refusing to follow symlink in storage path: {rel!r}",
                    code="storage_path_invalid",
                )
            if current.exists():
                try:
                    resolved = current.resolve(strict=False)
                except OSError as exc:
                    raise StorageError(f"cannot resolve storage path {rel!r}: {exc}") from exc
                try:
                    resolved.relative_to(self.root)
                except ValueError as exc:
                    raise StorageError(
                        f"storage path escapes root: {rel!r}", code="storage_path_invalid"
                    ) from exc
            else:
                # Once a component does not exist, no later component can exist
                # either; any existing prefix has already been validated above.
                break
        return self.root.joinpath(*parts)

    def _lock_path(self, rel: str | os.PathLike[str]) -> Path:
        parts = _safe_relative_parts(rel)
        key = hashlib.sha256("/".join(parts).encode("utf-8")).hexdigest()
        return self._path(f".locks/{key}.lock")

    def exists(self, rel: str | os.PathLike[str]) -> bool:
        return self._path(rel).is_file()

    def read_bytes(
        self,
        rel: str | os.PathLike[str],
        *,
        max_bytes: int = MAX_JSON_BYTES,
        missing_ok: bool = False,
    ) -> bytes | None:
        path = self._path(rel)
        try:
            if not path.exists():
                if missing_ok:
                    return None
                raise StorageError(f"file not found: {rel}", code="storage_missing")
            if not path.is_file():
                raise StorageError(f"not a regular file: {rel}", code="storage_invalid")
            size = path.stat().st_size
            if size > max_bytes:
                raise StorageError(
                    f"file {rel} exceeds size limit ({size} > {max_bytes} bytes)",
                    code="storage_too_large",
                )
            raw = path.read_bytes()
        except StorageError:
            raise
        except OSError as exc:
            raise StorageError(f"cannot read {rel}: {exc}") from exc
        if len(raw) > max_bytes:
            raise StorageError(
                f"file {rel} exceeds size limit ({len(raw)} > {max_bytes} bytes)",
                code="storage_too_large",
            )
        return raw

    def write_bytes_atomic(
        self,
        rel: str | os.PathLike[str],
        data: bytes,
        *,
        private: bool = False,
    ) -> Path:
        path = self._path(rel)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StorageError(f"cannot create directory for {rel}: {exc}") from exc
        if not isinstance(data, (bytes, bytearray)):
            raise StorageError("atomic write data must be bytes")
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp"
            )
        except OSError as exc:
            raise StorageError(f"cannot create temporary file for {rel}: {exc}") from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(bytes(data))
                handle.flush()
                os.fsync(handle.fileno())
            if private and os.name != "nt":
                try:
                    os.chmod(tmp_name, 0o600)
                except OSError:
                    pass
            os.replace(tmp_name, path)
            _fsync_directory(path.parent)
        except Exception as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            if isinstance(exc, StorageError):
                raise
            if isinstance(exc, OSError):
                raise StorageError(f"cannot write {rel}: {exc}") from exc
            raise
        return path

    def append_bytes(self, rel: str | os.PathLike[str], data: bytes) -> Path:
        path = self._path(rel)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("ab") as handle:
                handle.write(bytes(data))
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise StorageError(f"cannot append to {rel}: {exc}") from exc
        return path

    def list_files(self, prefix: str = "", suffix: str = ".json") -> list[str]:
        base = self._path(prefix) if prefix else self.root
        if not base.exists():
            return []
        if not base.is_dir():
            raise StorageError(f"not a directory: {prefix}", code="storage_invalid")
        results: list[str] = []
        for path in sorted(base.rglob(f"*{suffix}")):
            if not path.is_file() or path.is_symlink():
                continue
            name_parts = path.relative_to(base).parts
            if any(part.startswith(".") for part in name_parts):
                continue
            try:
                path.resolve().relative_to(self.root)
            except ValueError:
                continue
            results.append(path.relative_to(self.root).as_posix())
        return results

    @contextlib.contextmanager
    def lock(
        self,
        rel: str | os.PathLike[str],
        *,
        timeout: float = DEFAULT_LOCK_TIMEOUT,
        stale_seconds: float = DEFAULT_STALE_SECONDS,
    ) -> Iterator[str]:
        with file_lock(
            self._lock_path(rel),
            timeout=timeout,
            stale_seconds=stale_seconds,
        ) as token:
            yield token


def _json_bytes(record: Any, *, pretty: bool = True) -> bytes:
    # Validate JSON representability and canonical digest constraints first.
    contracts.canonical_json(record)
    if pretty:
        text = json.dumps(record, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    else:
        text = contracts.canonical_json(record) + "\n"
    return text.encode("utf-8")


class JsonRecordStore:
    """One-JSON-object-per-record store with optional contract validation."""

    def __init__(
        self,
        storage: Storage,
        prefix: str,
        *,
        contract: str | None = None,
        max_bytes: int = contracts.DEFAULT_MAX_RECORD_BYTES,
    ):
        self.storage = storage
        self.prefix = str(prefix).strip("/")
        self.contract = contract
        self.max_bytes = max_bytes

    def _rel(self, record_id: str) -> str:
        name = f"{_encode_id(record_id)}.json"
        return f"{self.prefix}/{name}" if self.prefix else name

    def _validate(self, record: Any, *, migrate: bool = False) -> dict[str, Any]:
        if self.contract:
            if migrate:
                record = contracts.migrate_record(self.contract, record)
            else:
                contracts.validate_contract(self.contract, record, max_bytes=self.max_bytes)
        if not isinstance(record, dict):
            raise StorageError("record store entries must be JSON objects", code="storage_invalid")
        return record

    def put(self, record_id: str, record: dict[str, Any], *, migrate: bool = False) -> dict[str, Any]:
        rel = self._rel(record_id)
        stored = self._validate(record, migrate=migrate)
        if "id" in stored and stored["id"] != record_id:
            raise StorageError(
                f"record id mismatch: store id {record_id!r} != record.id {stored['id']!r}",
                code="storage_invalid",
            )
        payload = _json_bytes(stored)
        if len(payload) > self.max_bytes:
            raise StorageError(
                f"record {record_id!r} exceeds size limit ({len(payload)} > {self.max_bytes} bytes)",
                code="storage_too_large",
            )
        with self.storage.lock(rel):
            self.storage.write_bytes_atomic(rel, payload)
        return stored

    def get(
        self,
        record_id: str,
        *,
        validate: bool = True,
        migrate: bool = False,
    ) -> dict[str, Any] | None:
        rel = self._rel(record_id)
        raw = self.storage.read_bytes(rel, max_bytes=self.max_bytes, missing_ok=True)
        if raw is None:
            return None
        record = parse_json_bytes(raw, label=rel, max_depth=contracts.MAX_VALUE_DEPTH)
        if not isinstance(record, dict):
            raise StorageError(f"record {record_id!r} must be a JSON object", code="storage_corrupt")
        if self.contract and validate:
            if migrate:
                record = contracts.migrate_record(self.contract, record)
            else:
                contracts.validate_contract(self.contract, record, max_bytes=self.max_bytes)
        return record

    def require(self, record_id: str, *, validate: bool = True, migrate: bool = False) -> dict[str, Any]:
        record = self.get(record_id, validate=validate, migrate=migrate)
        if record is None:
            raise StorageError(
                f"record not found: {record_id}",
                code="storage_missing",
            )
        return record

    def update(
        self,
        record_id: str,
        mutator: Callable[[dict[str, Any] | None], dict[str, Any]],
        *,
        create: bool = False,
    ) -> dict[str, Any]:
        rel = self._rel(record_id)
        with self.storage.lock(rel):
            raw = self.storage.read_bytes(rel, max_bytes=self.max_bytes, missing_ok=True)
            if raw is None:
                if not create:
                    raise StorageError(f"record not found: {record_id}", code="storage_missing")
                current = None
            else:
                current = parse_json_bytes(raw, label=rel, max_depth=contracts.MAX_VALUE_DEPTH)
                if not isinstance(current, dict):
                    raise StorageError(
                        f"record {record_id!r} must be a JSON object", code="storage_corrupt"
                    )
                if self.contract:
                    contracts.validate_contract(self.contract, current, max_bytes=self.max_bytes)
            updated = mutator(json.loads(json.dumps(current)) if current is not None else None)
            stored = self._validate(updated)
            if "id" in stored and stored["id"] != record_id:
                raise StorageError(
                    f"record id mismatch: store id {record_id!r} != record.id {stored['id']!r}",
                    code="storage_invalid",
                )
            payload = _json_bytes(stored)
            self.storage.write_bytes_atomic(rel, payload)
            return stored

    def list(self, *, validate: bool = True) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for rel in self.storage.list_files(self.prefix, ".json"):
            raw = self.storage.read_bytes(rel, max_bytes=self.max_bytes)
            assert raw is not None
            record = parse_json_bytes(raw, label=rel, max_depth=contracts.MAX_VALUE_DEPTH)
            if not isinstance(record, dict):
                raise StorageError(f"record file {rel} must contain an object", code="storage_corrupt")
            if self.contract and validate:
                contracts.validate_contract(self.contract, record, max_bytes=self.max_bytes)
            records.append(record)
        records.sort(key=lambda item: str(item.get("id", "")))
        return records

    def exists(self, record_id: str) -> bool:
        return self.storage.exists(self._rel(record_id))


class JsonlLog:
    """Append-only JSON Lines log with per-entry validation and bounded reads."""

    def __init__(
        self,
        storage: Storage,
        rel_path: str,
        *,
        contract: str | None = None,
        max_line_bytes: int = MAX_LOG_LINE_BYTES,
        max_lines: int = MAX_LOG_ENTRIES,
    ):
        self.storage = storage
        self.rel_path = rel_path
        self.contract = contract
        self.max_line_bytes = max_line_bytes
        self.max_lines = max_lines

    def encode(self, record: dict[str, Any], *, validate: bool = True) -> bytes:
        if validate and self.contract:
            contracts.validate_contract(self.contract, record)
        line = contracts.canonical_json(record).encode("utf-8") + b"\n"
        if len(line) > self.max_line_bytes:
            raise StorageError(
                f"log entry exceeds line limit ({len(line) - 1} > {self.max_line_bytes} bytes)",
                code="storage_too_large",
            )
        return line

    def append_locked(self, record: dict[str, Any], *, validate: bool = True) -> dict[str, Any]:
        line = self.encode(record, validate=validate)
        self.storage.append_bytes(self.rel_path, line)
        return record

    def append(self, record: dict[str, Any], *, validate: bool = True) -> dict[str, Any]:
        line = self.encode(record, validate=validate)
        with self.storage.lock(self.rel_path):
            self.storage.append_bytes(self.rel_path, line)
        return record

    def read_raw_lines(self, *, missing_ok: bool = True) -> list[tuple[int, bytes]] | None:
        raw = self.storage.read_bytes(self.rel_path, max_bytes=MAX_LOG_BYTES, missing_ok=missing_ok)
        if raw is None:
            return None
        lines: list[tuple[int, bytes]] = []
        text_parts = raw.split(b"\n")
        if text_parts and text_parts[-1] == b"":
            text_parts = text_parts[:-1]
        if len(text_parts) > self.max_lines:
            raise StorageError(
                f"log {self.rel_path} exceeds entry limit ({len(text_parts)} > {self.max_lines})",
                code="storage_too_large",
            )
        for index, line in enumerate(text_parts, 1):
            if len(line) > self.max_line_bytes:
                raise StorageError(
                    f"log {self.rel_path} line {index} exceeds line size limit",
                    code="storage_too_large",
                )
            lines.append((index, line))
        return lines

    def read_all(self, *, validate: bool = True, missing_ok: bool = True) -> list[dict[str, Any]] | None:
        raw_lines = self.read_raw_lines(missing_ok=missing_ok)
        if raw_lines is None:
            return None
        records: list[dict[str, Any]] = []
        for line_no, line in raw_lines:
            record = parse_json_bytes(
                line, label=f"{self.rel_path}:{line_no}", max_depth=contracts.MAX_VALUE_DEPTH
            )
            if not isinstance(record, dict):
                raise StorageError(
                    f"{self.rel_path}:{line_no}: log entry must be a JSON object",
                    code="storage_corrupt",
                )
            if validate and self.contract:
                contracts.validate_contract(self.contract, record)
            records.append(record)
        return records


class WorkspaceStore:
    """Workspace artifacts plus local identity/ledger state.

    Legacy workspace files keep their exact names and layout.  New structured
    state lives under :func:`resolve_state_dir` so existing tooling continues
    to read legacy JSON reports unchanged.
    """

    def __init__(
        self,
        workspace: str | os.PathLike[str] | None = None,
        *,
        state_dir: str | os.PathLike[str] | None = None,
    ):
        self.workspace = resolve_workspace(workspace)
        self.state_dir = resolve_state_dir(state_dir)
        self.workspace_storage = FileStorage(self.workspace)
        self.state_storage = FileStorage(self.state_dir)

    def record_store(self, contract: str, namespace: str = "records") -> JsonRecordStore:
        return JsonRecordStore(
            self.state_storage,
            f"{namespace}/{contract}",
            contract=contract if contract in contracts.CONTRACT_NAMES else None,
        )

    def lock(
        self,
        rel: str | os.PathLike[str],
        *,
        timeout: float = DEFAULT_LOCK_TIMEOUT,
    ) -> contextlib.AbstractContextManager[str]:
        return self.workspace_storage.lock(rel, timeout=timeout)

    def read_artifact(
        self,
        name: str,
        *,
        max_bytes: int = MAX_JSON_BYTES,
        missing_ok: bool = False,
    ) -> Any:
        raw = self.workspace_storage.read_bytes(
            name, max_bytes=max_bytes, missing_ok=missing_ok
        )
        if raw is None:
            return None
        return parse_json_bytes(
            raw, label=f"workspace/{name}", max_depth=contracts.MAX_VALUE_DEPTH
        )

    def write_artifact(
        self,
        name: str,
        data: Any,
        *,
        contract: str | None = None,
    ) -> Path:
        if contract:
            contracts.validate_contract(contract, data)
        payload = _json_bytes(data)
        with self.workspace_storage.lock(name):
            return self.workspace_storage.write_bytes_atomic(name, payload)

    def import_legacy(
        self,
        *,
        config_path: str | os.PathLike[str] | None = None,
        memory_dir: str | os.PathLike[str] | None = None,
        imported_at: str | None = None,
    ) -> dict[str, Any]:
        """Import legacy workspace/config/memory artifacts into versioned state.

        Originals are never modified or deleted.  Wrapped legacy records and a
        manifest (source SHA-256 + stored record paths) are written under
        ``<state_dir>/legacy-import``.
        """
        from . import config as config_module
        from . import memory as memory_module

        stamp = imported_at or now()
        manifest_items: list[dict[str, Any]] = []
        event_records: list[dict[str, Any]] = []
        memory_records: list[dict[str, Any]] = []

        def store_event(kind: str, data: Any, source: str, subjects: list[str] | None = None) -> dict[str, Any]:
            event = contracts.migrate_legacy_artifact(
                kind, data, source=source, subject_ids=subjects, imported_at=stamp
            )
            rel = f"legacy-import/events/{event['id']}.json"
            self.state_storage.write_bytes_atomic(rel, _json_bytes(event))
            event_records.append({"id": event["id"], "type": event["type"], "stored": rel})
            return {"id": event["id"], "stored": rel, "schema_version": event["schema_version"]}

        # 1) Legacy workspace artifacts (top-level JSON reports only).
        workspace_json_names = {
            "-pipeline.json": "pipeline",
            "-review-report.json": "review_report",
            "-build-report.json": "build_report",
            "-publish-report.json": "publish_report",
            "-blueprint.json": "blueprint",
            "-pqc-report.json": "pqc_report",
            "-pqc-plan.json": "pqc_plan",
        }
        if self.workspace.is_dir():
            for path in sorted(self.workspace.iterdir()):
                if not path.is_file() or path.is_symlink():
                    continue
                matched_kind = None
                for suffix, kind in workspace_json_names.items():
                    if path.name.endswith(suffix):
                        matched_kind = kind
                        break
                if matched_kind is None:
                    continue
                try:
                    raw = path.read_bytes()
                    data = load_json_bounded(path)
                except (OSError, ValueError, RecursionError) as exc:
                    raise StorageError(f"cannot import legacy artifact {path.name}: {exc}") from exc
                if not isinstance(data, dict):
                    data = {"value": data}
                source_rel = f"workspace/{path.name}"
                stored = store_event(matched_kind, data, source_rel)
                manifest_items.append(
                    {
                        "kind": matched_kind,
                        "source": source_rel,
                        "source_sha256": hashlib.sha256(raw).hexdigest(),
                        "record": stored,
                    }
                )

        # 2) Legacy .civilization.toml (validated and redacted by config loader).
        resolved_config = (
            Path(config_path).expanduser().resolve()
            if config_path is not None
            else config_module.find_config_path()
        )
        if resolved_config.is_file():
            try:
                raw_config = resolved_config.read_bytes()
                loaded = config_module.load_config(path=resolved_config)
            except (OSError, CivilizationError) as exc:
                raise StorageError(f"cannot import legacy config {resolved_config}: {exc}") from exc
            data = {
                "values": loaded.get("values", {}),
                "effective": loaded.get("effective", {}),
                "found": loaded.get("found", False),
            }
            stored = store_event("config", data, str(resolved_config))
            manifest_items.append(
                {
                    "kind": "config",
                    "source": str(resolved_config),
                    "source_sha256": hashlib.sha256(raw_config).hexdigest(),
                    "record": stored,
                }
            )

        # 3) Legacy collective memory file and lesson records.
        resolved_memory_dir = Path(
            memory_module.resolve_memory_dir(memory_dir)
        ).expanduser().resolve()
        memory_file = memory_module.memory_file(resolved_memory_dir)
        if memory_file.is_file():
            try:
                raw_memory = memory_file.read_bytes()
                memory_data = load_json_bounded(memory_file)
            except (OSError, ValueError, RecursionError) as exc:
                raise StorageError(f"cannot import legacy memory {memory_file}: {exc}") from exc
            if not isinstance(memory_data, dict):
                raise StorageError("legacy memory file must contain a JSON object", code="storage_corrupt")
            stored = store_event("memory", memory_data, str(memory_file))
            manifest_items.append(
                {
                    "kind": "memory",
                    "source": str(memory_file),
                    "source_sha256": hashlib.sha256(raw_memory).hexdigest(),
                    "record": stored,
                }
            )
            targets = memory_data.get("targets")
            if isinstance(targets, dict):
                for repo_name, entry in sorted(targets.items()):
                    lessons = entry.get("lessons") if isinstance(entry, dict) else None
                    if not isinstance(lessons, list):
                        continue
                    for index, lesson in enumerate(lessons):
                        if not isinstance(lesson, dict):
                            continue
                        try:
                            record = contracts.migrate_legacy_lesson(lesson, str(repo_name), imported_at=stamp)
                        except contracts.ContractError as exc:
                            raise StorageError(
                                f"cannot migrate lesson {repo_name}[{index}]: {exc}"
                            ) from exc
                        rel = f"legacy-import/memory_records/{record['id']}.json"
                        self.state_storage.write_bytes_atomic(rel, _json_bytes(record))
                        memory_records.append(
                            {"id": record["id"], "repo": str(repo_name), "stored": rel}
                        )

        manifest = {
            "schema_version": "cloud-civilization/legacy_import/v1",
            "imported_at": stamp,
            "workspace": str(self.workspace),
            "items": manifest_items,
            "events": event_records,
            "memory_records": memory_records,
            "originals_modified": False,
        }
        manifest_rel = "legacy-import/manifest.json"
        with self.state_storage.lock(manifest_rel):
            self.state_storage.write_bytes_atomic(manifest_rel, _json_bytes(manifest))
        return {
            "status": "ok",
            "action": "import-legacy",
            "imported_at": stamp,
            "state_dir": str(self.state_dir),
            "workspace": str(self.workspace),
            "manifest_path": str(self.state_dir / manifest_rel),
            "sources": len(manifest_items),
            "events": len(event_records),
            "memory_records": len(memory_records),
            "originals_modified": False,
            "items": manifest_items,
        }


__all__ = [
    "DEFAULT_STALE_SECONDS",
    "FileStorage",
    "JsonRecordStore",
    "JsonlLog",
    "LockTimeoutError",
    "MAX_LOG_BYTES",
    "STATE_DIR_ENV",
    "Storage",
    "StorageError",
    "WorkspaceStore",
    "file_lock",
    "parse_json_bytes",
    "resolve_state_dir",
]

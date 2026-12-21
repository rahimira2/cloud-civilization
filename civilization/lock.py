"""Per-target workspace locks to prevent concurrent pipeline runs."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

from .common import CivilizationError, now, read_json, resolve_workspace

LOCKS_DIR_NAME = ".locks"
DEFAULT_STALE_SECONDS = 6 * 60 * 60


class WorkspaceLockedError(CivilizationError):
    """Raised when another run already holds the lock for a target."""


def locks_dir(workspace=None) -> Path:
    return resolve_workspace(workspace) / LOCKS_DIR_NAME


def lock_path(repo_name: str, workspace=None) -> Path:
    return locks_dir(workspace) / f"{repo_name}.lock"


def _pid_alive(pid) -> bool:
    """Return True when *pid* refers to a running process (best effort)."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            process_query_limited_information = 0x1000
            still_active = 259
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return True
                return exit_code.value == still_active
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def read_lock(path) -> dict | None:
    """Return the lock payload for *path* (or None when missing/invalid)."""
    data = read_json(path)
    return data if isinstance(data, dict) else None


def lock_is_stale(path, stale_seconds: int = DEFAULT_STALE_SECONDS, current_pid: int | None = None) -> bool:
    """Return True when an existing lock file appears abandoned."""
    path = Path(path)
    if not path.exists():
        return False
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return False
    if stale_seconds and age > stale_seconds:
        return True
    data = read_lock(path)
    if not data:
        # Corrupt lock files are considered stale once they are not brand new.
        return age > 30
    pid = data.get("pid")
    if pid == (current_pid if current_pid is not None else os.getpid()):
        return False
    if isinstance(pid, int) and not isinstance(pid, bool) and not _pid_alive(pid):
        return True
    return False


class WorkspaceLock:
    """Handle for an acquired workspace lock; call release() in a finally block."""

    def __init__(self, path: Path, repo_name: str, token: str, data: dict):
        self.path = path
        self.repo_name = repo_name
        self.token = token
        self.data = data
        self.released = False

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        current = read_lock(self.path)
        if current is not None and current.get("token") not in (None, self.token):
            return
        try:
            self.path.unlink()
        except OSError:
            pass

    def __enter__(self) -> "WorkspaceLock":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


def acquire_lock(
    repo_name: str,
    workspace=None,
    command: str = "",
    stale_seconds: int = DEFAULT_STALE_SECONDS,
    force: bool = False,
) -> WorkspaceLock:
    """Acquire the workspace lock for *repo_name* or raise WorkspaceLockedError."""
    workspace = resolve_workspace(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    directory = locks_dir(workspace)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{repo_name}.lock"
    token = uuid.uuid4().hex
    payload = {
        "repo_name": repo_name,
        "pid": os.getpid(),
        "token": token,
        "command": command,
        "acquired_at": now(),
    }

    for attempt in range(2):
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            existing = read_lock(path) or {}
            can_break = force or lock_is_stale(path, stale_seconds=stale_seconds)
            if not can_break or attempt > 0:
                holder = existing
                detail = (
                    f"pid={holder.get('pid')}, since={holder.get('acquired_at')}, "
                    f"command={holder.get('command') or 'unknown'}"
                )
                raise WorkspaceLockedError(
                    f"workspace for '{repo_name}' is locked by another run ({detail}); "
                    f"remove {path} only if that run is dead, or use --force-unlock"
                ) from None
            try:
                path.unlink()
            except OSError as exc:
                raise WorkspaceLockedError(
                    f"workspace for '{repo_name}' is locked and the stale lock could not be removed: {exc}"
                ) from exc
            continue
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return WorkspaceLock(path, repo_name, token, payload)

    raise WorkspaceLockedError(f"could not acquire workspace lock for '{repo_name}'")


def release_lock(repo_name: str, workspace=None) -> bool:
    """Remove a lock file for *repo_name* regardless of holder; return True if removed."""
    path = lock_path(repo_name, workspace)
    try:
        path.unlink()
        return True
    except OSError:
        return False

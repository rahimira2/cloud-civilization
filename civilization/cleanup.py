"""Workspace housekeeping: isolated sandboxes, stale locks, and temp files."""

from __future__ import annotations

import shutil
from pathlib import Path

from .common import CivilizationError, Logger, relpath, resolve_workspace
from .lock import DEFAULT_STALE_SECONDS, LOCKS_DIR_NAME, lock_is_stale

SANDBOX_DIR_NAME = ".sandbox"


def _dir_size(path: Path) -> int:
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for item in path.rglob("*"):
        if item.is_file():
            try:
                total += item.stat().st_size
            except OSError:
                pass
    return total


def _remove(path: Path, removed: list[str], workspace: Path) -> int:
    if not path.exists():
        return 0
    size = _dir_size(path)
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    except OSError:
        return 0
    removed.append(relpath(path, base=workspace))
    return size


def cleanup_workspace(
    workspace=None,
    repo_name: str | None = None,
    stale_seconds: int = DEFAULT_STALE_SECONDS,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Remove isolated sandboxes, abandoned locks, and stray temp files."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="CLEANUP")
    workspace.mkdir(parents=True, exist_ok=True)
    removed: list[str] = []
    freed = 0

    if repo_name is not None and ("/" in repo_name or "\\" in repo_name or repo_name in ("", ".", "..")):
        raise CivilizationError("repo_name must be a plain directory name")

    sandbox_root = workspace / SANDBOX_DIR_NAME
    if sandbox_root.is_dir():
        if repo_name:
            freed += _remove(sandbox_root / repo_name, removed, workspace)
        else:
            for child in sorted(sandbox_root.iterdir()):
                freed += _remove(child, removed, workspace)
        try:
            if sandbox_root.is_dir() and not any(sandbox_root.iterdir()):
                sandbox_root.rmdir()
                removed.append(relpath(sandbox_root, base=workspace))
        except OSError:
            pass

    locks_root = workspace / LOCKS_DIR_NAME
    if locks_root.is_dir():
        lock_files = [locks_root / f"{repo_name}.lock"] if repo_name else sorted(locks_root.glob("*.lock"))
        for lock_file in lock_files:
            if not lock_file.exists():
                continue
            if lock_is_stale(lock_file, stale_seconds=stale_seconds):
                freed += _remove(lock_file, removed, workspace)
        try:
            if locks_root.is_dir() and not any(locks_root.iterdir()):
                locks_root.rmdir()
        except OSError:
            pass

    patterns = ["*.tmp"]
    if repo_name:
        patterns = [f"{repo_name}*.tmp"]
    for pattern in patterns:
        for temp_file in sorted(workspace.glob(pattern)):
            if temp_file.is_file():
                freed += _remove(temp_file, removed, workspace)

    report = {
        "workspace": relpath(workspace),
        "repo_name": repo_name,
        "removed": removed,
        "removed_count": len(removed),
        "freed_bytes": freed,
    }
    if removed:
        logger.info(f"Removed {len(removed)} artifact(s), freed {freed} bytes.")
        for item in removed:
            logger.info(f"  - {item}")
    else:
        logger.info("Nothing to clean up.")
    return 0, report

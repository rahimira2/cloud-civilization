from __future__ import annotations

import io
import json
import os
import time
from pathlib import Path

import pytest

from civilization import cleanup, lock
from civilization.common import Logger


def _old_mtime(path: Path, seconds_ago: int = 7200) -> None:
    stamp = time.time() - seconds_ago
    os.utime(path, (stamp, stamp))


def _write_fake_lock(path: Path, pid: int, token: str = "other") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "repo_name": path.stem,
                "pid": pid,
                "token": token,
                "command": "orchestrate",
                "acquired_at": "2026-01-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )


def test_acquire_and_release_lock(tmp_path):
    workspace = tmp_path / "ws"
    handle = lock.acquire_lock("target", workspace=workspace, command="orchestrate")
    path = lock.lock_path("target", workspace)
    assert path.exists()
    assert handle.data["pid"] == os.getpid()
    assert handle.data["command"] == "orchestrate"
    assert json.loads(path.read_text(encoding="utf-8"))["token"] == handle.token

    with pytest.raises(lock.WorkspaceLockedError) as excinfo:
        lock.acquire_lock("target", workspace=workspace, stale_seconds=0)
    assert "locked by another run" in str(excinfo.value)

    handle.release()
    assert not path.exists()
    # Second release is a no-op, and the lock can be acquired again.
    handle.release()
    with lock.acquire_lock("target", workspace=workspace) as again:
        assert lock.lock_path("target", workspace).exists()
        assert again.released is False
    assert not path.exists()


def test_force_unlock_breaks_live_lock(tmp_path):
    workspace = tmp_path / "ws"
    first = lock.acquire_lock("target", workspace=workspace)
    second = lock.acquire_lock("target", workspace=workspace, force=True)
    assert second.token != first.token
    # Releasing the stale handle must not remove the new holder's lock.
    first.release()
    assert lock.lock_path("target", workspace).exists()
    second.release()
    assert not lock.lock_path("target", workspace).exists()


def test_stale_lock_is_taken_over(tmp_path):
    workspace = tmp_path / "ws"
    path = lock.lock_path("target", workspace)
    _write_fake_lock(path, pid=999_999_999)
    _old_mtime(path)

    assert lock.lock_is_stale(path, stale_seconds=60)
    handle = lock.acquire_lock("target", workspace=workspace, stale_seconds=60)
    assert lock.read_lock(path)["token"] == handle.token
    handle.release()


def test_dead_pid_lock_is_taken_over_even_when_fresh(tmp_path):
    workspace = tmp_path / "ws"
    path = lock.lock_path("target", workspace)
    _write_fake_lock(path, pid=999_999_999)
    assert lock.lock_is_stale(path)

    handle = lock.acquire_lock("target", workspace=workspace)
    assert handle.data["pid"] == os.getpid()
    handle.release()


def test_corrupt_or_fresh_lock_behaviour(tmp_path):
    workspace = tmp_path / "ws"
    path = lock.lock_path("target", workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not json", encoding="utf-8")

    # A corrupt lock is protected until it is old enough to be considered stale.
    with pytest.raises(lock.WorkspaceLockedError):
        lock.acquire_lock("target", workspace=workspace)
    _old_mtime(path, 120)
    assert lock.lock_is_stale(path)
    handle = lock.acquire_lock("target", workspace=workspace)
    handle.release()


def test_release_lock_helper_ignores_missing(tmp_path):
    workspace = tmp_path / "ws"
    assert lock.release_lock("target", workspace=workspace) is False
    lock.acquire_lock("target", workspace=workspace)
    assert lock.release_lock("target", workspace=workspace) is True
    assert not lock.lock_path("target", workspace).exists()


def test_cleanup_single_target_keeps_other_artifacts(tmp_path):
    workspace = tmp_path / "ws"
    sandbox = workspace / ".sandbox"
    (sandbox / "target" / "home").mkdir(parents=True)
    (sandbox / "target" / "home" / "cache.txt").write_text("12345", encoding="utf-8")
    (sandbox / "other").mkdir(parents=True)
    (sandbox / "other" / "keep.txt").write_text("keep", encoding="utf-8")
    (workspace / "target-build.tmp").write_text("tmp", encoding="utf-8")
    (workspace / "other-build.tmp").write_text("tmp", encoding="utf-8")
    stale_lock = lock.lock_path("target", workspace)
    _write_fake_lock(stale_lock, pid=999_999_999)
    _old_mtime(stale_lock)
    other_lock = lock.lock_path("other", workspace)
    _write_fake_lock(other_lock, pid=999_999_999)

    stream = io.StringIO()
    code, report = cleanup.cleanup_workspace(
        workspace=workspace,
        repo_name="target",
        logger=Logger(prefix="CLEANUP", stream=stream),
    )
    assert code == 0
    assert report["repo_name"] == "target"
    assert not (sandbox / "target").exists()
    assert (sandbox / "other" / "keep.txt").exists()
    assert not stale_lock.exists()
    assert other_lock.exists()
    assert not (workspace / "target-build.tmp").exists()
    assert (workspace / "other-build.tmp").exists()
    assert report["removed_count"] == 3
    assert report["freed_bytes"] >= 5
    assert all(not Path(item).is_absolute() for item in report["removed"])
    assert "Removed 3 artifact(s)" in stream.getvalue()


def test_cleanup_everything_removes_sandboxes_and_stale_locks(tmp_path):
    workspace = tmp_path / "ws"
    (workspace / ".sandbox" / "a").mkdir(parents=True)
    (workspace / ".sandbox" / "a" / "f.txt").write_text("a" * 10, encoding="utf-8")
    (workspace / ".sandbox" / "b").mkdir(parents=True)
    old_lock = lock.lock_path("dead", workspace)
    _write_fake_lock(old_lock, pid=999_999_999)
    _old_mtime(old_lock)
    live_lock = lock.lock_path("alive", workspace)
    _write_fake_lock(live_lock, pid=os.getpid())
    (workspace / "a.tmp").write_text("t", encoding="utf-8")
    (workspace / "b.tmp").write_text("t", encoding="utf-8")

    code, report = cleanup.cleanup_workspace(workspace=workspace)
    assert code == 0
    assert not (workspace / ".sandbox").exists()
    assert not old_lock.exists()
    assert live_lock.exists()
    assert not (workspace / "a.tmp").exists()
    assert not (workspace / "b.tmp").exists()
    assert report["removed_count"] == 6
    assert report["freed_bytes"] >= 12

    # Nothing left to clean on a second pass.
    code, report = cleanup.cleanup_workspace(workspace=workspace)
    assert code == 0
    assert report["removed_count"] == 0
    assert report["freed_bytes"] == 0
    assert live_lock.exists()


def test_cleanup_rejects_escaping_repo_name(tmp_path):
    with pytest.raises(Exception) as excinfo:
        cleanup.cleanup_workspace(workspace=tmp_path / "ws", repo_name="../evil")
    assert "plain directory name" in str(excinfo.value)

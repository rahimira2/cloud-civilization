"""Cross-platform coverage for Windows-sensitive behavior.

Focused on paths with spaces and non-ASCII (Persian) characters, UTF-8/BOM
handling, shell quoting, timeouts, and stale-lock recovery.
"""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

from civilization import builder, common, lock
from civilization.common import Logger


def _make_target(workspace: Path, make_repo, name: str) -> Path:
    repo = make_repo(name=f"tmp-{name}")
    target = workspace / name
    target.parent.mkdir(parents=True, exist_ok=True)
    repo.rename(target)
    return target


def test_paths_with_spaces_and_persian_characters(tmp_path, make_repo):
    workspace = tmp_path / "فضای کار" / "with spaces"
    target = _make_target(workspace, make_repo, "target")
    assert " " in str(target) and "فضای کار" in str(target)

    order_dir = tmp_path / "workorders" / "unicode repo"
    templates = order_dir / "قالب ها"
    templates.mkdir(parents=True)
    (templates / "متن.txt").write_text("VALUE = 'سلام دنیا'\n", encoding="utf-8")
    order = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/unicode-paths",
        "commit_message": "Add unicode content",
        "files": [{"path": "src/پیام ها/متن.txt", "from": "قالب ها/متن.txt"}],
        "commands": [f'"{sys.executable}" -c "print(\'ok\')"'],
    }
    order_path = order_dir / "workorder.json"
    order_path.write_text(json.dumps(order, ensure_ascii=False), encoding="utf-8")

    logger = Logger(prefix="BUILDER", stream=io.StringIO())
    code, report = builder.build(order_path, workspace=workspace, logger=logger)
    assert code == 0, report
    assert report["status"] == "committed"
    written = target / "src" / "پیام ها" / "متن.txt"
    assert written.read_text(encoding="utf-8") == "VALUE = 'سلام دنیا'\n"

    # Patch artifact and report live under the spaced/Persian workspace.
    patch = next(workspace.glob("target-*.patch"))
    assert "سلام دنیا" in patch.read_text(encoding="utf-8")
    saved = common.read_json(workspace / "target-build-report.json")
    assert saved["status"] == "committed"


def test_json_utf8_bom_and_unicode_roundtrip(tmp_path):
    path = tmp_path / "پوشه" / "report.json"
    payload = {"message": "سلام", "path": "فضای کار"}
    common.write_json(path, payload)
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert json.loads(raw.decode("utf-8")) == payload
    assert common.read_json(path) == payload

    bom_path = tmp_path / "bom.json"
    bom_path.write_bytes(b"\xef\xbb\xbf" + json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    assert common.read_json(bom_path) == payload


def test_shell_quoting_with_spaces_in_arguments(tmp_path):
    cwd = tmp_path / "dir with spaces"
    cwd.mkdir()
    command = f'"{sys.executable}" -c "import sys; print(sys.argv[1])" "hello world"'
    result = common.run_command(command, cwd=cwd, timeout=30)
    assert result["exit_code"] == 0, result
    assert result["stdout"].strip() == "hello world"

    # List-form commands preserve spaces and non-ASCII paths without a shell.
    script = cwd / "فضای کار.py"
    script.write_text("OPENED = True\n", encoding="utf-8")
    check = common.run_command(
        [sys.executable, "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).read_text(encoding='utf-8')", str(script)],
        cwd=cwd,
        timeout=30,
    )
    assert check["exit_code"] == 0, check


def test_builder_command_timeout_rolls_back(tmp_path, make_repo):
    workspace = tmp_path / "ws"
    target = _make_target(workspace, make_repo, "target")
    order = {
        "repo_name": "target",
        "branch": "civilization/timeout",
        "commit_message": "Should time out",
        "files": [{"path": "src/new_file.py", "content": "NEW = True\n"}],
        "commands": [f'"{sys.executable}" -c "import time; time.sleep(3)"'],
        "command_timeout": 1,
    }
    order_path = tmp_path / "workorder.json"
    order_path.write_text(json.dumps(order), encoding="utf-8")

    code, report = builder.build(
        order_path, workspace=workspace, logger=Logger(prefix="BUILDER", stream=io.StringIO())
    )
    assert code == 1
    assert report["status"] == "failed_verification"
    assert report["rolled_back"] is True
    run_steps = [step for step in report["steps"] if step["name"].startswith("run:")]
    assert len(run_steps) == 1
    assert run_steps[0]["timed_out"] is True
    assert "Timed out" in run_steps[0]["stderr"]
    assert not (target / "src" / "new_file.py").exists()


def test_lock_recovery_in_workspace_with_spaces_and_unicode(tmp_path):
    workspace = tmp_path / "فضای کار" / "locks with spaces"
    path = lock.lock_path("target", workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "repo_name": "target",
                "pid": 999_999_999,
                "token": "dead",
                "command": "orchestrate",
                "acquired_at": "2026-01-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    handle = lock.acquire_lock("target", workspace=workspace, stale_seconds=60)
    try:
        assert lock.read_lock(path)["token"] == handle.token
        assert handle.data["pid"] == os.getpid()
    finally:
        handle.release()
    assert not path.exists()


def test_relpath_fallback_stays_relative_across_drives(tmp_path, monkeypatch):
    def fake_relpath(path, start):
        raise ValueError("path is on mount 'D:', start on mount 'C:'")

    monkeypatch.setattr(common.os.path, "relpath", fake_relpath)
    result = common.relpath(Path("D:/a/cloud-civilization/workspace/target"), base=tmp_path)
    assert result.startswith("./")
    assert not Path(result).is_absolute()

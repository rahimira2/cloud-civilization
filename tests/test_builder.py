from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from conftest import run_git

from civilization import builder
from civilization.common import CivilizationError, Logger
from civilization.workorder import WorkOrderError


def make_workorder(tmp_path, **overrides):
    order = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Update app greeting",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
        "commands": [f'"{sys.executable}" -c "print(1)"'],
    }
    order.update(overrides)
    path = tmp_path / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")
    return path


def make_target(workspace, make_repo, name="target"):
    repo = make_repo(name=f"tmp-{name}")
    target = workspace / name
    repo.rename(target)
    return target


def test_build_commits_and_writes_full_patch(tmp_path, make_repo, workspace):
    make_target(workspace, make_repo)
    tail_marker = "TAIL-MARKER-" + "x" * 6000
    workorder = make_workorder(
        tmp_path,
        files=[
            {"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"},
            {"path": "src/big.txt", "content": tail_marker + "\n"},
        ],
    )
    logger = Logger(prefix="BUILDER", stream=io.StringIO())
    code, report = builder.build(workorder, workspace=workspace, logger=logger)

    assert code == 0
    assert report["status"] == "committed"
    assert report["commit"]
    assert report["files_written"] == ["src/app.py", "src/big.txt"]
    assert not Path(report["repo_dir"]).is_absolute()
    assert not Path(report["patch"]).is_absolute()
    patch_file = next(workspace.glob("target-*.patch"))
    patch_text = patch_file.read_text(encoding="utf-8")
    assert tail_marker in patch_text
    assert "Update app greeting" in patch_text

    branch = run_git(workspace / "target", "branch", "--show-current").stdout.strip()
    assert branch == "civilization/test"
    assert run_git(workspace / "target", "status", "--porcelain").stdout.strip() == ""


def test_build_dry_run_makes_no_changes(tmp_path, make_repo, workspace):
    target = make_target(workspace, make_repo)
    workorder = make_workorder(tmp_path)
    logger = Logger(prefix="BUILDER", stream=io.StringIO())

    code, plan = builder.build(workorder, workspace=workspace, dry_run=True, logger=logger)
    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["files"] == ["src/app.py"]
    assert run_git(target, "branch", "--show-current").stdout.strip() == "main"
    assert "hello" in (target / "src" / "app.py").read_text(encoding="utf-8")
    assert not (workspace / "target-build-report.json").exists()


def test_build_failed_verification_rolls_back(tmp_path, make_repo, workspace):
    target = make_target(workspace, make_repo)
    workorder = make_workorder(
        tmp_path,
        files=[
            {"path": "src/app.py", "content": "def greet():\n    return 'broken'\n"},
            {"path": "src/new_file.py", "content": "NEW = True\n"},
        ],
        commands=[f'"{sys.executable}" -c "import sys; sys.exit(1)"'],
    )
    logger = Logger(prefix="BUILDER", stream=io.StringIO())
    code, report = builder.build(workorder, workspace=workspace, logger=logger)

    assert code == 1
    assert report["status"] == "failed_verification"
    assert report["rolled_back"] is True
    assert "hello" in (target / "src" / "app.py").read_text(encoding="utf-8")
    assert not (target / "src" / "new_file.py").exists()
    assert run_git(target, "status", "--porcelain").stdout.strip() == ""
    assert run_git(target, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "civilization/test"


def test_build_delete_only_workorder(tmp_path, make_repo, workspace):
    target = make_target(workspace, make_repo, name="delete-target")
    (target / "obsolete.txt").write_text("old\n", encoding="utf-8")
    run_git(target, "add", "obsolete.txt")
    run_git(target, "commit", "-m", "add obsolete")
    workorder = make_workorder(
        tmp_path,
        repo_name="delete-target",
        files=[],
        delete=["obsolete.txt"],
        commands=[],
    )
    logger = Logger(prefix="BUILDER", stream=io.StringIO())
    code, report = builder.build(workorder, workspace=workspace, logger=logger)

    assert code == 0
    assert report["status"] == "committed"
    assert report["files_removed"] == ["obsolete.txt"]
    assert not (target / "obsolete.txt").exists()


def test_build_from_template_file(tmp_path, make_repo, workspace):
    target = make_target(workspace, make_repo, name="from-target")
    workorders_dir = tmp_path / "workorders" / "from-target"
    workorders_dir.mkdir(parents=True)
    (workorders_dir / "template.py").write_text("VALUE = 42\n", encoding="utf-8")
    order = {
        "repo_name": "from-target",
        "branch": "civilization/from",
        "commit_message": "Add template value",
        "files": [{"path": "src/value.py", "from": "template.py"}],
        "commands": [],
    }
    workorder = workorders_dir / "workorder.json"
    workorder.write_text(json.dumps(order), encoding="utf-8")
    logger = Logger(prefix="BUILDER", stream=io.StringIO())

    code, report = builder.build(workorder, workspace=workspace, logger=logger)
    assert code == 0
    assert report["status"] == "committed"
    assert (target / "src" / "value.py").read_text(encoding="utf-8") == "VALUE = 42\n"


def test_build_rejects_invalid_workorder_and_missing_repo(tmp_path, workspace):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"repo_name": "target"}), encoding="utf-8")
    with pytest.raises(WorkOrderError):
        builder.build(bad, workspace=workspace, logger=Logger(stream=io.StringIO()))

    workorder = make_workorder(tmp_path, repo_name="missing")
    with pytest.raises(CivilizationError):
        builder.build(workorder, workspace=workspace, logger=Logger(stream=io.StringIO()))

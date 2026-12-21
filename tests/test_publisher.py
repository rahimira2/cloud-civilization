from __future__ import annotations

import io
import json

import pytest
from conftest import run_git

from civilization import publisher
from civilization.common import Logger


def test_build_pr_body_explicit_and_generated():
    workorder = {"commit_message": "Fix bug\n\n- bullet one\n- bullet two", "pr_body": "Custom body"}
    assert publisher.build_pr_body(workorder, {}, "demo") == "Custom body\n"

    body = publisher.build_pr_body(
        {"commit_message": "Fix bug\n\n- bullet one"},
        {
            "verdict": "APPROVE",
            "blocking_count": 0,
            "stats": {"files_changed": 2, "lines_added": 5},
            "test_result": {"command": "pytest -q", "ran": True, "exit_code": 0},
        },
        "demo",
    )
    assert "## Summary" in body
    assert "- bullet one" in body
    assert "pytest -q` passed" in body
    assert "APPROVE" in body
    assert "2 files changed" in body

    skipped = publisher.build_pr_body(
        {"commit_message": "Fix bug"},
        {"verdict": "APPROVE", "blocking_count": 0, "test_result": {"command": None, "ran": False}},
        "demo",
    )
    assert "not run" in skipped


def make_publish_setup(tmp_path, make_repo, monkeypatch, *, pipeline_status="awaiting_human_approval", verdict="APPROVE"):
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    source = make_repo(name="tmp-source")
    bare = tmp_path / "origin.git"
    run_git(tmp_path, "clone", "--bare", str(source), str(bare))
    target = workspace / "target"
    run_git(tmp_path, "clone", str(bare), str(target))
    run_git(target, "config", "user.email", "test@example.com")
    run_git(target, "config", "user.name", "Test User")
    run_git(target, "checkout", "-b", "civilization/test")
    (target / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    run_git(target, "add", "-A")
    run_git(target, "commit", "-m", "Update greeting")

    workorders = tmp_path / "workorders"
    (workorders / "target").mkdir(parents=True)
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/upstream/target",
        "fork_name": "target-fork",
        "branch": "civilization/test",
        "commit_message": "Update greeting",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
    }
    (workorders / "target" / "workorder.json").write_text(json.dumps(workorder), encoding="utf-8")
    monkeypatch.setattr(publisher, "WORKORDERS", workorders)

    (workspace / "target-pipeline.json").write_text(
        json.dumps(
            {
                "repo_name": "target",
                "repo_url": "https://github.com/upstream/target",
                "base": "auto",
                "status": pipeline_status,
                "stages": [],
            }
        ),
        encoding="utf-8",
    )
    (workspace / "target-review-report.json").write_text(
        json.dumps(
            {
                "verdict": verdict,
                "blocking_count": 0,
                "findings": [],
                "stats": {"files_changed": 1, "lines_added": 1},
                "test_result": {"command": "pytest", "ran": True, "exit_code": 0},
            }
        ),
        encoding="utf-8",
    )
    return workspace


def test_publish_requires_approval(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    with pytest.raises(publisher.PublisherError):
        publisher.publish("target", approved=False, workspace=workspace, logger=Logger(stream=io.StringIO()))


def test_publish_gates(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch, pipeline_status="running")
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish("target", approved=True, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "awaiting_human_approval" in str(excinfo.value)

    workspace = make_publish_setup(
        tmp_path / "second", make_repo, monkeypatch, verdict="REQUEST_CHANGES"
    )
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish("target", approved=True, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "review verdict" in str(excinfo.value)


def test_publish_already_published(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch, pipeline_status="published")
    (workspace / "target-publish-report.json").write_text(
        json.dumps({"pr_url": "https://github.com/upstream/target/pull/9"}),
        encoding="utf-8",
    )
    code, report = publisher.publish(
        "target",
        approved=True,
        workspace=workspace,
        logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
    )
    assert code == 0
    assert report["status"] == "already_published"
    assert report["pr_url"] == "https://github.com/upstream/target/pull/9"


def test_publish_dry_run_resolves_base_and_fork(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    real_run = publisher._run

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command in dry run: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    try:
        code, plan = publisher.publish(
            "target",
            approved=True,
            base="auto",
            dry_run=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["upstream"] == "upstream/target"
    assert plan["fork"] == "tester/target-fork"
    assert plan["base"] == "main"
    assert plan["branch"] == "civilization/test"
    assert not (workspace / "target-publish-report.json").exists()

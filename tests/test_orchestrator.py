from __future__ import annotations

import io
import json
import os
import sys

import pytest
from conftest import run_git

from civilization import memory, orchestrator
from civilization.common import CivilizationError, Logger


def test_orchestrate_analyze_failed_without_repo_url(tmp_path):
    workspace = tmp_path / "workspace"
    logger = Logger(prefix="ORCHESTRATOR", stream=io.StringIO())
    code, state = orchestrator.orchestrate("ghost", workspace=workspace, logger=logger)

    assert code == 1
    assert state["status"] == "analyze_failed"
    saved = json.loads((workspace / "ghost-pipeline.json").read_text(encoding="utf-8"))
    assert saved["status"] == "analyze_failed"
    assert saved["stages"][0]["name"] == "analyze"
    assert saved["stages"][0]["status"] == "failed"


def test_orchestrate_stops_at_builder_workorder_gate(tmp_path, make_repo):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    (workspace / "target-blueprint.json").write_text(
        json.dumps(
            {
                "target_repo": "https://github.com/owner/target",
                "statistics": {"code_files": 1, "has_tests": False, "has_ci": False},
                "identified_gaps": [],
                "proposed_steps": [],
            }
        ),
        encoding="utf-8",
    )

    code, state = orchestrator.orchestrate(
        "target",
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert state["status"] == "awaiting_builder_work_order"
    assert state["base"] == "main"
    assert state["stages"][0]["status"] == "reused"
    entry = memory.load()["targets"]["target"]
    assert entry["status"] == "awaiting_builder_work_order"


def test_orchestrate_full_pipeline_to_human_gate(tmp_path, make_repo):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    (workspace / "target-blueprint.json").write_text(
        json.dumps(
            {
                "target_repo": "https://github.com/owner/target",
                "statistics": {"code_files": 2, "has_tests": False, "has_ci": True},
                "identified_gaps": [],
                "proposed_steps": [],
            }
        ),
        encoding="utf-8",
    )

    test_file = (
        "import unittest\n"
        "from src.app import greet\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_g(self):\n"
        "        self.assertEqual(greet(), 'hi')\n"
    )
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Update app greeting",
        "files": [
            {"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"},
            {"path": "tests/test_app.py", "content": test_file},
        ],
        "commands": [f'"{sys.executable}" -m unittest discover -s tests -q'],
    }
    workorder_path = tmp_path / "workorder.json"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")

    code, state = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    assert state["status"] == "awaiting_human_approval"
    assert [stage["status"] for stage in state["stages"]] == [
        "reused",
        "ok",
        "approved",
        "awaiting_human_approval",
    ]
    assert state["base"] == "main"

    review = json.loads((workspace / "target-review-report.json").read_text(encoding="utf-8"))
    assert review["verdict"] == "APPROVE"
    assert review["test_result"]["exit_code"] == 0
    assert len(review["test_results"]) == 1

    build_report = json.loads((workspace / "target-build-report.json").read_text(encoding="utf-8"))
    assert build_report["status"] == "committed"
    assert run_git(workspace / "target", "branch", "--show-current").stdout.strip() == "civilization/test"

    entry = memory.load()["targets"]["target"]
    assert entry["status"] == "awaiting_human_approval"
    assert entry["pipeline_runs"] == 1
    assert entry["review"]["tests_passed"] is True

    # Re-running from awaiting_human_approval is an allowed transition (retry).
    code, state = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    assert state["status"] == "awaiting_human_approval"
    assert memory.load()["targets"]["target"]["pipeline_runs"] == 2


def test_orchestrate_rejects_mismatched_workorder(tmp_path, make_repo):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    (workspace / "target-blueprint.json").write_text(
        json.dumps({"target_repo": "https://github.com/owner/target"}),
        encoding="utf-8",
    )
    workorder = {
        "repo_name": "other",
        "branch": "civilization/test",
        "commit_message": "Mismatch",
        "files": [{"path": "a.txt", "content": "x"}],
    }
    workorder_path = tmp_path / "workorder.json"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")

    code, state = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert state["status"] == "build_failed"


def full_pipeline_setup(tmp_path, make_repo, workspace):
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    (workspace / "target-blueprint.json").write_text(
        json.dumps(
            {
                "target_repo": "https://github.com/owner/target",
                "statistics": {"code_files": 2, "has_tests": False, "has_ci": True},
                "identified_gaps": [],
                "proposed_steps": [],
            }
        ),
        encoding="utf-8",
    )
    test_file = (
        "import unittest\n"
        "from src.app import greet\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_g(self):\n"
        "        self.assertEqual(greet(), 'hi')\n"
    )
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Update app greeting",
        "files": [
            {"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"},
            {"path": "tests/test_app.py", "content": test_file},
        ],
        "commands": [f'"{sys.executable}" -m unittest discover -s tests -q'],
    }
    workorder_path = tmp_path / "workorder.json"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")
    return workorder_path


def test_orchestrate_lock_blocks_concurrent_run_and_is_released(tmp_path, make_repo):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    lock_path = workspace / ".locks" / "target.lock"
    lock_path.parent.mkdir(parents=True)
    lock_path.write_text(
        json.dumps(
            {
                "repo_name": "target",
                "pid": os.getpid(),
                "token": "other",
                "command": "orchestrate",
                "acquired_at": "2026-01-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(CivilizationError) as excinfo:
        orchestrator.orchestrate(
            "target",
            workspace=workspace,
            logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
        )
    assert "locked by another run" in str(excinfo.value)
    assert not (workspace / "target-pipeline.json").exists()
    assert lock_path.exists()

    code, state = orchestrator.orchestrate(
        "ghost",
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert state["status"] == "analyze_failed"
    assert not (workspace / ".locks" / "ghost.lock").exists()
    assert lock_path.exists()


def test_orchestrate_releases_lock_when_stage_raises(tmp_path, make_repo, workspace, monkeypatch):
    workorder_path = full_pipeline_setup(tmp_path, make_repo, workspace)

    def boom(cmd, timeout=1800):
        raise RuntimeError("boom")

    monkeypatch.setattr(orchestrator, "_run_stage", boom)
    with pytest.raises(RuntimeError, match="boom"):
        orchestrator.orchestrate(
            "target",
            workorder=str(workorder_path),
            workspace=workspace,
            logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
        )
    assert not (workspace / ".locks" / "target.lock").exists()


def test_orchestrate_non_resume_ignores_stale_lock_with_force_unlock(tmp_path, make_repo, workspace):
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    lock_path = workspace / ".locks" / "target.lock"
    lock_path.parent.mkdir(parents=True)
    lock_path.write_text(
        json.dumps({"pid": os.getpid(), "token": "x"}),
        encoding="utf-8",
    )
    code, state = orchestrator.orchestrate(
        "target",
        force_unlock=True,
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code in (0, 1)
    assert state["status"] == "analyze_failed"
    assert not lock_path.exists()


def test_orchestrate_writes_html_reports_and_notifies_at_human_gate(
    tmp_path, make_repo, workspace, monkeypatch
):
    workorder_path = full_pipeline_setup(tmp_path, make_repo, workspace)
    calls = []

    def fake_notify(repo_name, status_value, workspace=None, logger=None, extra=None):
        calls.append((repo_name, status_value, extra))
        return [{"channel": "webhook", "ok": True, "status": 200, "detail": "ok"}]

    monkeypatch.setattr(orchestrator.notify, "send_notifications", fake_notify)
    code, state = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    assert state["status"] == "awaiting_human_approval"
    assert len(calls) == 1
    assert calls[0][:2] == ("target", "awaiting_human_approval")
    assert calls[0][2]["patch"].endswith(".patch")
    assert not (workspace / ".locks" / "target.lock").exists()

    report_html = (workspace / "target-report.html").read_text(encoding="utf-8")
    assert "awaiting_human_approval" in report_html
    assert "APPROVE" in report_html
    assert (workspace / "dashboard.html").exists()


def test_resume_reuses_build_and_review_after_human_gate(tmp_path, make_repo, workspace):
    workorder_path = full_pipeline_setup(tmp_path, make_repo, workspace)
    code, first = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    build_before = (workspace / "target-build-report.json").read_text(encoding="utf-8")

    code, state = orchestrator.resume(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    assert state["status"] == "awaiting_human_approval"
    assert state["resumed_from"] == "awaiting_human_approval"
    assert [stage["status"] for stage in state["stages"]] == [
        "reused",
        "resumed",
        "resumed",
        "awaiting_human_approval",
    ]
    assert (workspace / "target-build-report.json").read_text(encoding="utf-8") == build_before
    assert memory.load()["targets"]["target"]["pipeline_runs"] == 2


def test_resume_after_build_failure_skips_analysis(tmp_path, make_repo, workspace):
    workorder_path = full_pipeline_setup(tmp_path, make_repo, workspace)
    bad_order = {
        "repo_name": "other",
        "branch": "civilization/test",
        "commit_message": "Mismatch",
        "files": [{"path": "a.txt", "content": "x"}],
    }
    bad_path = tmp_path / "bad-workorder.json"
    bad_path.write_text(json.dumps(bad_order), encoding="utf-8")

    code, failed = orchestrator.orchestrate(
        "target",
        workorder=str(bad_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert failed["status"] == "build_failed"

    code, state = orchestrator.resume(
        "target",
        workorder=str(workorder_path),
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 0
    assert state["status"] == "awaiting_human_approval"
    assert state["resumed_from"] == "build_failed"
    assert [stage["name"] for stage in state["stages"]] == [
        "analyze",
        "build",
        "review",
        "publish",
    ]
    assert state["stages"][0]["status"] == "reused"
    assert state["stages"][1]["status"] == "ok"
    assert state["stages"][2]["status"] == "approved"


def test_resume_without_previous_state_raises(tmp_path):
    with pytest.raises(CivilizationError) as excinfo:
        orchestrator.resume(
            "missing",
            workspace=tmp_path / "workspace",
            logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
        )
    assert "no previous pipeline state" in str(excinfo.value)


def test_orchestrate_forwards_container_flags_to_build(tmp_path, make_repo, workspace, monkeypatch):
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    (workspace / "target-blueprint.json").write_text(
        json.dumps({"target_repo": "https://github.com/owner/target"}),
        encoding="utf-8",
    )
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Container build",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
        "commands": ["python -c \"print(1)\""],
    }
    workorder_path = tmp_path / "workorder.json"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")
    captured = []

    def fake_stage(cmd, timeout=1800):
        captured.append(cmd)
        return {"exit_code": 1, "stdout": "", "stderr": "simulated failure", "seconds": 0.1}

    monkeypatch.setattr(orchestrator, "_run_stage", fake_stage)
    code, state = orchestrator.orchestrate(
        "target",
        workorder=str(workorder_path),
        container_sandbox=True,
        container_image="python:3.11-slim",
        container_engine="podman",
        allowed_commands=["custom-tool"],
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert state["status"] == "build_failed"
    assert len(captured) == 1
    cmd = captured[0]
    assert cmd[1:6] == ["-m", "civilization", "--workspace", str(workspace), "build"]
    assert "--container-sandbox" in cmd
    assert cmd[cmd.index("--container-image") + 1] == "python:3.11-slim"
    assert cmd[cmd.index("--container-engine") + 1] == "podman"
    assert cmd.count("--allow-command") == 1
    assert cmd[cmd.index("--allow-command") + 1] == "custom-tool"


def test_resume_forwards_sandbox_flags_to_review(tmp_path, make_repo, workspace, monkeypatch):
    repo = make_repo(name="tmp-target")
    target = workspace / "target"
    repo.rename(target)
    run_git(target, "checkout", "-b", "civilization/test")
    (workspace / "target-blueprint.json").write_text(
        json.dumps({"target_repo": "https://github.com/owner/target"}), encoding="utf-8"
    )
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Container review",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
        "commands": ["python -m pytest -q", "python -m unittest -q"],
    }
    workorder_path = tmp_path / "workorder.json"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")
    head = run_git(target, "rev-parse", "--short", "HEAD").stdout.strip()
    (workspace / "target-build-report.json").write_text(
        json.dumps({"status": "committed", "commit": head}), encoding="utf-8"
    )
    (workspace / "target-pipeline.json").write_text(
        json.dumps(
            {
                "repo_name": "target",
                "repo_url": "https://github.com/owner/target",
                "base": "main",
                "status": "review_failed",
                "stages": [{"name": "build", "status": "ok"}],
            }
        ),
        encoding="utf-8",
    )
    captured = []

    def fake_stage(cmd, timeout=1800):
        captured.append(cmd)
        return {"exit_code": 1, "stdout": "", "stderr": "simulated", "seconds": 0.1}

    monkeypatch.setattr(orchestrator, "_run_stage", fake_stage)
    code, state = orchestrator.resume(
        "target",
        workorder=str(workorder_path),
        sandbox=True,
        allowed_commands=["custom-tool"],
        container_sandbox=True,
        container_image="python:3.12-slim",
        container_engine="docker",
        workspace=workspace,
        logger=Logger(prefix="ORCHESTRATOR", stream=io.StringIO()),
    )
    assert code == 1
    assert state["status"] == "review_failed"
    assert len(captured) == 1
    cmd = captured[0]
    assert "review" in cmd and "target" in cmd
    assert "--container-sandbox" in cmd
    assert cmd[cmd.index("--container-image") + 1] == "python:3.12-slim"
    assert cmd[cmd.index("--container-engine") + 1] == "docker"
    assert "--sandbox" in cmd
    assert cmd[cmd.index("--allow-command") + 1] == "custom-tool"
    test_commands = [cmd[index + 1] for index, value in enumerate(cmd) if value == "--test-command"]
    assert test_commands == ["python -m pytest -q", "python -m unittest -q"]

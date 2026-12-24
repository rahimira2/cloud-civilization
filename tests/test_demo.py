"""Tests for the safe local demo command."""

from __future__ import annotations

import io
import json

import pytest
from conftest import run_git

from civilization import cli, demo
from civilization.common import Logger


def test_demo_end_to_end_is_local_and_leaves_no_remote(tmp_path):
    workspace = tmp_path / "demo-ws"
    code, summary = demo.run_demo(workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert code == 0
    assert summary["status"] == "ok"
    assert summary["demo"] is True
    assert summary["pushed"] is False
    assert summary["review_verdict"] == "APPROVE"
    assert summary["build_status"] == "committed"
    assert summary["pipeline_status"] == "awaiting_human_approval"
    assert summary["commit"] == summary["reviewed_commit"]

    repo_dir = workspace / demo.DEMO_REPO_NAME
    remotes = run_git(repo_dir, "remote").stdout.strip()
    assert remotes == ""
    assert run_git(repo_dir, "branch", "--show-current").stdout.strip() == "civilization/demo-fix"
    assert "def add" in (repo_dir / "src" / "calc.py").read_text(encoding="utf-8")
    assert "a - b" not in (repo_dir / "src" / "calc.py").read_text(encoding="utf-8")

    # Artifacts: workorder, build/review reports, HTML report and dashboard.
    assert (workspace / "workorders" / demo.DEMO_REPO_NAME / "workorder.json").is_file()
    build_report = json.loads(
        (workspace / f"{demo.DEMO_REPO_NAME}-build-report.json").read_text(encoding="utf-8")
    )
    assert build_report["status"] == "committed"
    review = json.loads(
        (workspace / f"{demo.DEMO_REPO_NAME}-review-report.json").read_text(encoding="utf-8")
    )
    assert review["verdict"] == "APPROVE"
    assert review["head_commit"] == summary["commit"]
    assert review["workorder_sha256"]
    assert (workspace / f"{demo.DEMO_REPO_NAME}-report.html").is_file()
    assert (workspace / "dashboard.html").is_file()
    assert (workspace / "demo-report.json").is_file()

    # Nothing in the pipeline state claims a PR was published.
    pipeline = json.loads(
        (workspace / f"{demo.DEMO_REPO_NAME}-pipeline.json").read_text(encoding="utf-8")
    )
    assert pipeline["demo"] is True
    publish_stage = [stage for stage in pipeline["stages"] if stage["name"] == "publish"][0]
    assert publish_stage["status"] == "awaiting_human_approval"
    assert "pr_url" not in publish_stage


def test_demo_rerun_same_workspace_succeeds_and_refuses_foreign_dirs(tmp_path):
    workspace = tmp_path / "demo-ws"
    first_code, _ = demo.run_demo(workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert first_code == 0
    second_code, summary = demo.run_demo(
        workspace=workspace, logger=Logger(stream=io.StringIO())
    )
    assert second_code == 0
    assert summary["review_verdict"] == "APPROVE"

    foreign = tmp_path / "foreign"
    (foreign / demo.DEMO_REPO_NAME).mkdir(parents=True)
    (foreign / demo.DEMO_REPO_NAME / "keep.txt").write_text("user data", encoding="utf-8")
    with pytest.raises(Exception) as excinfo:
        demo.run_demo(workspace=foreign, logger=Logger(stream=io.StringIO()))
    assert "refusing to overwrite" in str(excinfo.value)
    assert (foreign / demo.DEMO_REPO_NAME / "keep.txt").read_text(encoding="utf-8") == "user data"


def test_cli_demo_json_output(tmp_path, capsys):
    workspace = tmp_path / "cli-demo"
    code = cli.main(["demo", "--workspace", str(workspace), "--json"])
    assert code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] == "ok"
    assert payload["pushed"] is False
    assert payload["html_report"].endswith("demo-target-report.html")

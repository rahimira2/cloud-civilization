from __future__ import annotations

import io
import json
import sys

from conftest import run_git

from civilization import memory, orchestrator
from civilization.common import Logger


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

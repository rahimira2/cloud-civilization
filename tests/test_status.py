from __future__ import annotations

import io
import json

import pytest

from civilization import memory, status
from civilization.common import CivilizationError, Logger


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def test_collect_status_reads_workspace_artifacts(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    write_json(
        workspace / "target-pipeline.json",
        {
            "repo_name": "target",
            "base": "main",
            "status": "awaiting_human_approval",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:10:00Z",
        },
    )
    write_json(workspace / "target-build-report.json", {"status": "committed", "commit": "abc1234"})
    write_json(workspace / "target-review-report.json", {"verdict": "APPROVE", "blocking_count": 0})
    write_json(
        workspace / "target-publish-report.json",
        {"pr_url": "https://github.com/upstream/target/pull/1"},
    )
    write_json(workspace / "other-blueprint.json", {"target_repo": "https://github.com/owner/other"})

    report = status.collect_status(workspace=workspace)
    assert report["count"] == 2
    targets = {target["name"]: target for target in report["targets"]}
    assert targets["target"]["status"] == "awaiting_human_approval"
    assert targets["target"]["build_status"] == "committed"
    assert targets["target"]["review_verdict"] == "APPROVE"
    assert targets["target"]["pr_url"].endswith("/pull/1")
    assert "civilization publish target --approved" in targets["target"]["next_action"]
    assert targets["target"]["artifacts"]["pipeline"] is True
    assert targets["other"]["status"] == "analyzed"
    assert targets["other"]["next_action"] == "write a Work Order and run orchestrate"


def test_collect_status_includes_memory_targets_and_filter(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    memory.add_lesson("remembered", "Use the lockfile.")
    report = status.collect_status(workspace=workspace)
    names = {target["name"] for target in report["targets"]}
    assert "remembered" in names

    filtered = status.collect_status(workspace=workspace, repo_name="remembered")
    assert filtered["count"] == 1
    assert filtered["targets"][0]["name"] == "remembered"

    with pytest.raises(CivilizationError):
        status.collect_status(workspace=workspace, repo_name="missing")


def test_run_status_prints_table(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    write_json(
        workspace / "target-pipeline.json",
        {"status": "changes_requested", "base": "main"},
    )
    stream = io.StringIO()
    code, report = status.run_status(
        workspace=workspace,
        logger=Logger(prefix="STATUS", stream=stream),
    )
    assert code == 0
    assert report["count"] == 1
    output = stream.getvalue()
    assert "Cloud Civilization - Status" in output
    assert "changes_requested" in output
    assert "update the Work Order" in output

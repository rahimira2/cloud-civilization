from __future__ import annotations

import pytest

from civilization import memory
from civilization.common import CivilizationError, write_json


def write_artifacts(workspace, name, *, started_at="2026-01-01T00:00:00+00:00", tests_ran=True, exit_code=0):
    write_json(
        workspace / f"{name}-blueprint.json",
        {
            "target_repo": f"https://github.com/owner/{name}",
            "statistics": {"code_files": 4, "has_tests": True, "has_ci": False},
            "identified_gaps": [{"type": "infrastructure"}, {"type": "test"}],
            "proposed_steps": ["a", "b"],
        },
    )
    write_json(
        workspace / f"{name}-build-report.json",
        {"status": "committed", "commit": "abc1234", "patch": f"workspace/{name}-branch.patch"},
    )
    write_json(
        workspace / f"{name}-review-report.json",
        {
            "verdict": "APPROVE",
            "findings": [{"severity": "low"}],
            "blocking_count": 0,
            "test_result": {"command": "pytest", "ran": tests_ran, "exit_code": exit_code},
        },
    )
    write_json(
        workspace / f"{name}-pipeline.json",
        {"status": "awaiting_human_approval", "started_at": started_at, "repo_url": f"https://github.com/owner/{name}"},
    )
    write_json(
        workspace / f"{name}-publish-report.json",
        {
            "upstream": f"owner/{name}",
            "fork": f"user/{name}",
            "branch": "civilization/fix",
            "base": "main",
            "pr_url": f"https://github.com/owner/{name}/pull/1",
            "pr_number": 1,
            "published_at": "2026-01-02T00:00:00+00:00",
        },
    )


def test_sync_target_records_artifacts_and_publish(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    write_artifacts(workspace, "demo")

    entry = memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert entry["status"] == "awaiting_human_approval"
    assert entry["repo_url"] == "https://github.com/owner/demo"
    assert entry["blueprint"]["gaps"] == 2
    assert entry["blueprint"]["gap_types"] == ["infrastructure", "test"]
    assert entry["build"]["commit"] == "abc1234"
    assert entry["review"]["tests_ran"] is True
    assert entry["review"]["tests_passed"] is True
    assert entry["publish"]["pr_url"] == "https://github.com/owner/demo/pull/1"
    assert entry["pipeline_runs"] == 1
    assert entry["last_pipeline_started_at"] == "2026-01-01T00:00:00+00:00"
    assert entry["graph_synced"] is False

    saved = memory.load(mem_dir)
    assert "demo" in saved["targets"]
    assert saved["events"][-1]["type"] == "sync"


def test_pipeline_runs_only_increments_for_new_pipeline_run(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    write_artifacts(workspace, "demo")

    memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert memory.load(mem_dir)["targets"]["demo"]["pipeline_runs"] == 1

    write_artifacts(workspace, "demo", started_at="2026-01-03T00:00:00+00:00")
    memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert memory.load(mem_dir)["targets"]["demo"]["pipeline_runs"] == 2


def test_legacy_record_adopts_pipeline_marker_without_bump(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    memory.save(
        {
            "version": 1,
            "targets": {
                "demo": {
                    "repo_name": "demo",
                    "first_seen": "2026-01-01T00:00:00+00:00",
                    "pipeline_runs": 3,
                    "lessons": [],
                }
            },
            "events": [],
        },
        mem_dir,
    )
    write_artifacts(workspace, "demo")

    entry = memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert entry["pipeline_runs"] == 3
    assert entry["last_pipeline_started_at"] == "2026-01-01T00:00:00+00:00"


def test_skipped_tests_are_not_recorded_as_failed(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    write_artifacts(workspace, "demo", tests_ran=False, exit_code=None)

    entry = memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert entry["review"]["tests_ran"] is False
    assert entry["review"]["tests_passed"] is None


def test_sync_all_add_lesson_show_and_summary(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    write_artifacts(workspace, "demo")

    synced = memory.sync_all(workspace=workspace, memory_dir=mem_dir)
    assert synced == ["demo"]

    entry = memory.add_lesson("demo", "Always check the lockfile.", memory_dir=mem_dir)
    assert entry["lessons"][-1]["text"] == "Always check the lockfile."
    assert (mem_dir / "LESSONS.md").read_text(encoding="utf-8").count("Always check the lockfile.") == 1
    assert memory.add_lesson("new", "Second lesson.", memory_dir=mem_dir)["lessons"][0]["text"] == "Second lesson."

    shown = memory.show("demo", memory_dir=mem_dir)
    assert shown["repo_name"] == "demo"

    with pytest.raises(CivilizationError):
        memory.show("missing", memory_dir=mem_dir)

    summary = memory.summary(memory_dir=mem_dir)
    assert summary["targets_count"] == 2
    names = [target["name"] for target in summary["targets"]]
    assert names == ["demo", "new"]
    assert summary["targets"][0]["pr_url"] == "https://github.com/owner/demo/pull/1"


def test_memory_dir_env_override(tmp_path, monkeypatch):
    custom = tmp_path / "custom-memory"
    monkeypatch.setenv(memory.MEMORY_DIR_ENV, str(custom))
    memory.add_lesson("demo", "env lesson")
    assert (custom / "civilization-memory.json").exists()
    assert (custom / "LESSONS.md").exists()

"""Collective memory for the Cloud Civilization."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from .common import (
    ROOT,
    CivilizationError,
    Logger,
    now,
    read_json,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)

DEFAULT_MEMORY_DIR = ROOT / "memory"
MEMORY_DIR_ENV = "CLOUD_CIVILIZATION_MEMORY_DIR"
MEMORY_FILE_NAME = "civilization-memory.json"
LESSONS_FILE_NAME = "LESSONS.md"


def resolve_memory_dir(explicit=None) -> Path:
    """Resolve the collective memory directory from explicit value, env var, or default."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_value = os.environ.get(MEMORY_DIR_ENV)
    if env_value:
        return Path(env_value).expanduser().resolve()
    return DEFAULT_MEMORY_DIR


def memory_file(memory_dir=None) -> Path:
    return resolve_memory_dir(memory_dir) / MEMORY_FILE_NAME


def lessons_file(memory_dir=None) -> Path:
    return resolve_memory_dir(memory_dir) / LESSONS_FILE_NAME


def load(memory_dir=None) -> dict:
    """Load the collective memory, returning an empty ledger when absent/corrupt."""
    data = read_json(memory_file(memory_dir))
    if not isinstance(data, dict):
        data = {"version": 1, "targets": {}, "events": []}
    data.setdefault("version", 1)
    data.setdefault("targets", {})
    data.setdefault("events", [])
    return data


def save(data: dict, memory_dir=None) -> None:
    """Atomically persist the collective memory."""
    write_json(memory_file(memory_dir), data)


def sync_global_graph(repo_name: str, workspace=None, logger=None) -> bool:
    """Mirror the target's graph into graphify's global graph."""
    workspace = resolve_workspace(workspace)
    graph = workspace / repo_name / "graphify-out" / "graph.json"
    if not graph.exists():
        return False
    result = run_command(
        ["graphify", "global", "add", str(graph), "--as", repo_name],
        timeout=120,
    )
    if result["exit_code"] != 0 and logger is not None:
        logger.debug(f"graphify global sync failed for {repo_name}: {result['stderr'].strip()}")
    return result["exit_code"] == 0


def sync_target(
    repo_name: str,
    data: dict | None = None,
    workspace=None,
    memory_dir=None,
    logger: Logger | None = None,
) -> dict:
    """Update one target's record from workspace artifacts and persist when owned."""
    workspace = resolve_workspace(workspace)
    own = data is None
    if own:
        data = load(memory_dir)

    blueprint = read_json(workspace / f"{repo_name}-blueprint.json")
    build = read_json(workspace / f"{repo_name}-build-report.json")
    review = read_json(workspace / f"{repo_name}-review-report.json")
    pipeline = read_json(workspace / f"{repo_name}-pipeline.json")
    publish = read_json(workspace / f"{repo_name}-publish-report.json")

    existing_entry = repo_name in data["targets"]
    entry = data["targets"].get(
        repo_name,
        {
            "repo_name": repo_name,
            "first_seen": now(),
            "pipeline_runs": 0,
            "lessons": [],
        },
    )

    repo_url = None
    if isinstance(blueprint, dict) and blueprint.get("target_repo"):
        repo_url = blueprint["target_repo"]
    elif isinstance(pipeline, dict) and pipeline.get("repo_url"):
        repo_url = pipeline["repo_url"]
    elif isinstance(publish, dict) and publish.get("upstream"):
        repo_url = f"https://github.com/{publish['upstream']}"
    if repo_url:
        entry["repo_url"] = repo_url

    entry["last_run"] = now()
    entry.setdefault("pipeline_runs", 0)
    pipeline_started = pipeline.get("started_at") if isinstance(pipeline, dict) else None
    if pipeline_started:
        if "last_pipeline_started_at" not in entry and existing_entry:
            # Legacy records counted runs before this marker existed; adopt it without bumping.
            entry["last_pipeline_started_at"] = pipeline_started
        elif pipeline_started != entry.get("last_pipeline_started_at"):
            entry["pipeline_runs"] = entry.get("pipeline_runs", 0) + 1
            entry["last_pipeline_started_at"] = pipeline_started

    if isinstance(blueprint, dict):
        stats = blueprint.get("statistics", {})
        gaps = blueprint.get("identified_gaps", [])
        entry["blueprint"] = {
            "gaps": len(gaps),
            "gap_types": sorted({gap.get("type", "unknown") for gap in gaps}),
            "steps": len(blueprint.get("proposed_steps", [])),
            "code_files": stats.get("code_files"),
            "has_tests": stats.get("has_tests"),
            "has_ci": stats.get("has_ci"),
        }
    if isinstance(build, dict):
        entry["build"] = {
            "status": build.get("status"),
            "commit": build.get("commit"),
            "patch": build.get("patch"),
        }
    if isinstance(review, dict):
        test_result = review.get("test_result") or {}
        tests_ran = bool(test_result.get("ran"))
        entry["review"] = {
            "verdict": review.get("verdict"),
            "findings": len(review.get("findings", [])),
            "blocking": review.get("blocking_count", 0),
            "tests_ran": tests_ran,
            "tests_passed": (test_result.get("exit_code") == 0) if tests_ran else None,
        }
    if isinstance(publish, dict):
        entry["publish"] = {
            "upstream": publish.get("upstream"),
            "fork": publish.get("fork"),
            "branch": publish.get("branch"),
            "base": publish.get("base"),
            "pr_url": publish.get("pr_url"),
            "pr_number": publish.get("pr_number"),
            "published_at": publish.get("published_at"),
        }

    if isinstance(pipeline, dict) and pipeline.get("status"):
        entry["status"] = pipeline["status"]
    elif isinstance(publish, dict):
        entry["status"] = "published"
    elif isinstance(review, dict) and review.get("verdict"):
        entry["status"] = "reviewed_" + str(review["verdict"]).lower()
    elif isinstance(build, dict) and build.get("status"):
        entry["status"] = "built_" + str(build["status"])
    elif isinstance(blueprint, dict):
        entry["status"] = "analyzed"
    else:
        entry["status"] = entry.get("status", "discovered")

    entry["graph_synced"] = sync_global_graph(repo_name, workspace=workspace, logger=logger)

    data["targets"][repo_name] = entry
    data["events"].append(
        {
            "at": now(),
            "type": "sync",
            "repo": repo_name,
            "status": entry["status"],
        }
    )
    data["events"] = data["events"][-200:]

    if own:
        save(data, memory_dir)
    return entry


def sync_all(workspace=None, memory_dir=None, logger=None) -> list[str]:
    """Sync every target found in memory or workspace and return the synced names."""
    workspace = resolve_workspace(workspace)
    data = load(memory_dir)
    names = set(data["targets"].keys())
    for path in workspace.glob("*-pipeline.json"):
        names.add(path.name[: -len("-pipeline.json")])
    for path in workspace.glob("*-blueprint.json"):
        names.add(path.name[: -len("-blueprint.json")])

    synced: list[str] = []
    for name in sorted(names):
        if (workspace / f"{name}-blueprint.json").exists() or (workspace / name).exists():
            sync_target(name, data, workspace=workspace, memory_dir=memory_dir, logger=logger)
            synced.append(name)
    save(data, memory_dir)
    return synced


def add_lesson(repo_name: str, text: str, memory_dir=None) -> dict:
    """Record a lesson in the target record, event log, and LESSONS.md."""
    data = load(memory_dir)
    entry = data["targets"].setdefault(
        repo_name,
        {
            "repo_name": repo_name,
            "first_seen": now(),
            "pipeline_runs": 0,
            "lessons": [],
        },
    )
    entry.setdefault("lessons", []).append({"at": now(), "text": text})
    data["events"].append({"at": now(), "type": "lesson", "repo": repo_name, "detail": text})
    data["events"] = data["events"][-200:]
    save(data, memory_dir)

    lessons_path = lessons_file(memory_dir)
    lessons_path.parent.mkdir(parents=True, exist_ok=True)
    line = f"- [{datetime.now(timezone.utc).date().isoformat()}] ({repo_name}) {text}\n"
    if lessons_path.exists():
        with lessons_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
    else:
        lessons_path.write_text("# Collective Lessons\n\n" + line, encoding="utf-8", newline="\n")
    return entry


def show(repo_name: str, memory_dir=None) -> dict:
    """Return one target's record or raise when absent."""
    entry = load(memory_dir)["targets"].get(repo_name)
    if not entry:
        raise CivilizationError(f"No memory record for {repo_name}")
    return entry


def summary(memory_dir=None) -> dict:
    """Build a compact summary of the civilization ledger."""
    data = load(memory_dir)
    targets = []
    for name, entry in sorted(data["targets"].items()):
        review = entry.get("review") or {}
        publish = entry.get("publish") or {}
        targets.append(
            {
                "name": name,
                "status": entry.get("status", "-"),
                "gaps": (entry.get("blueprint") or {}).get("gaps"),
                "review": review.get("verdict"),
                "pipeline_runs": entry.get("pipeline_runs", 0),
                "pr_url": publish.get("pr_url"),
            }
        )
    return {
        "memory_file": relpath(memory_file(memory_dir)),
        "targets_count": len(data["targets"]),
        "events_count": len(data["events"]),
        "targets": targets,
    }

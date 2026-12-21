"""Autonomous loop: one Scout -> Architect -> optional pipeline sweep."""

from __future__ import annotations

import os
import sys

from . import focus as focus_module
from . import memory, scout
from .common import (
    ROOT,
    Logger,
    now,
    read_json,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)

WORKORDERS = ROOT / "workorders"


def run_loop(
    limit: int = 10,
    max_targets: int = 1,
    max_size_kb: int = 15000,
    query: str = scout.DEFAULT_QUERY,
    only: str | None = None,
    use_focus: bool = True,
    workspace=None,
    memory_dir=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Run one sweep and write workspace/last-sweep.json; return (exit_code, sweep)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="LOOP")
    workspace.mkdir(parents=True, exist_ok=True)

    active_focus = None
    if only:
        active_focus = focus_module.build_focus(only, workspace=workspace)
        logger.info(f"Focus override: {focus_module.describe(active_focus)}")
    elif use_focus:
        active_focus = focus_module.get_focus(workspace=workspace)
        if active_focus:
            logger.info(
                f"Focus mode: {focus_module.describe(active_focus)} "
                "(use --no-focus to scan GitHub normally)"
            )

    data = memory.load(memory_dir)
    known_urls = {
        entry.get("repo_url", "").rstrip("/").lower()
        for entry in data["targets"].values()
        if entry.get("repo_url")
    }
    known_names = set(data["targets"].keys())

    started_at = now()
    logger.info(f"Sweep started at {started_at}")
    if active_focus:
        full_name = active_focus.get("full_name") or active_focus["repo_name"]
        logger.info(f"Scout skipped; focused on {full_name} ({active_focus['repo_name']})")
        candidates = [
            {
                "fullName": full_name,
                "url": active_focus["repo_url"],
                "isArchived": False,
                "size": 0,
                "language": None,
                "stargazersCount": None,
                "_focus_name": active_focus["repo_name"],
            }
        ]
        fresh = list(candidates)
    else:
        logger.info(f"Scout query: {query} (limit {limit})")
        candidates = scout.scout_search(query, limit, logger=logger)
        logger.info(f"Scout returned {len(candidates)} repositories")

        fresh = []
        for repo in candidates:
            url = (repo.get("url") or "").rstrip("/")
            full_name = repo.get("fullName") or ""
            name = full_name.replace("/", "-")
            if not url or not full_name:
                continue
            if repo.get("isArchived"):
                continue
            if url.lower() in known_urls or name in known_names:
                continue
            if (repo.get("size") or 0) > max_size_kb:
                continue
            fresh.append(repo)

        # Prefer small, manageable repositories first
        fresh.sort(key=lambda repo: repo.get("size") or 0)

    sweep = {
        "started_at": started_at,
        "query": query if not active_focus else None,
        "focus": focus_module.view(active_focus),
        "candidates_seen": len(candidates),
        "fresh_candidates": [
            {
                "name": repo.get("fullName"),
                "url": repo.get("url"),
                "language": repo.get("language"),
                "size_kb": repo.get("size"),
                "stars": repo.get("stargazersCount"),
            }
            for repo in fresh
        ],
        "selected": [],
    }

    if not fresh:
        logger.info("No fresh candidates. The void is quiet.")
        sweep["finished_at"] = now()
        write_json(workspace / "last-sweep.json", sweep)
        return 0, sweep

    logger.info(f"Fresh candidates: {len(fresh)}")
    for repo in fresh[:10]:
        logger.info(
            f"  - {repo.get('fullName')} ({repo.get('language') or '?'}, {repo.get('size')} KB, "
            f"{repo.get('stargazersCount')} stars)"
        )

    env = None
    if memory_dir is not None:
        env = os.environ.copy()
        env[memory.MEMORY_DIR_ENV] = str(memory.resolve_memory_dir(memory_dir))

    analyzed = 0
    for repo in fresh:
        if analyzed >= max_targets:
            break
        full_name = repo.get("fullName")
        url = repo.get("url")
        name = repo.get("_focus_name") or full_name.replace("/", "-")
        logger.info(f"Architect -> {full_name} ({name})")

        result = run_command(
            [
                sys.executable,
                "-m",
                "civilization",
                "--workspace",
                str(workspace),
                "analyze",
                url,
                "--name",
                name,
            ],
            cwd=ROOT,
            timeout=1800,
            env=env,
        )
        blueprint_path = workspace / f"{name}-blueprint.json"
        if result["exit_code"] != 0 or not blueprint_path.exists():
            logger.warn(f"Architect failed for {full_name}: {result['stderr'].strip()[-500:]}")
            data = memory.load(memory_dir)
            data["events"].append(
                {"at": now(), "type": "architect_failed", "repo": name, "detail": full_name}
            )
            data["events"] = data["events"][-200:]
            memory.save(data, memory_dir)
            continue

        blueprint = read_json(blueprint_path) or {}
        if not (blueprint.get("statistics") or {}).get("code_files"):
            logger.info(f"{full_name} has no code files; skipping.")
            data = memory.load(memory_dir)
            data["events"].append(
                {"at": now(), "type": "skipped_not_code", "repo": name, "detail": full_name}
            )
            data["events"] = data["events"][-200:]
            memory.save(data, memory_dir)
            continue

        analyzed += 1
        workorder = WORKORDERS / name / "workorder.json"
        selection = {"name": name, "repo_url": url, "action": None, "status": None}

        if workorder.exists():
            logger.info(f"Work Order found -> running full pipeline for {name}")
            run_command(
                [
                    sys.executable,
                    "-m",
                    "civilization",
                    "--workspace",
                    str(workspace),
                    "orchestrate",
                    "--repo-name",
                    name,
                    "--repo-url",
                    url,
                ],
                cwd=ROOT,
                timeout=3600,
                env=env,
            )
            pipeline = read_json(workspace / f"{name}-pipeline.json") or {}
            selection["action"] = "pipeline"
            selection["status"] = pipeline.get("status", "pipeline_error")
            logger.info(f"Pipeline finished: {selection['status']}")
        else:
            data = memory.load(memory_dir)
            entry = memory.sync_target(
                name,
                data,
                workspace=workspace,
                memory_dir=memory_dir,
                logger=logger,
            )
            data["events"].append(
                {
                    "at": now(),
                    "type": "awaiting_builder_work_order",
                    "repo": name,
                    "detail": full_name,
                }
            )
            data["events"] = data["events"][-200:]
            memory.save(data, memory_dir)
            selection["action"] = "analyze_only"
            selection["status"] = entry.get("status", "analyzed")
            logger.info(f"{name} analyzed. No Work Order yet -> awaiting_builder_work_order")

        sweep["selected"].append(selection)

    sweep["finished_at"] = now()
    write_json(workspace / "last-sweep.json", sweep)
    logger.info(f"Sweep finished. Selected {len(sweep['selected'])} target(s).")
    logger.info(f"Sweep log: {relpath(workspace / 'last-sweep.json')}")
    return 0, sweep

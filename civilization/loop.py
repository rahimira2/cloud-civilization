"""Autonomous loop: one Scout -> Architect -> optional pipeline sweep."""

from __future__ import annotations

import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from . import focus as focus_module
from . import memory, scout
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

WORKORDERS = ROOT / "workorders"
MAX_PARALLEL = 16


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
    parallel: int = 1,
) -> tuple[int, dict]:
    """Run one sweep and write workspace/last-sweep.json; return (exit_code, sweep).

    ``parallel`` (1..16) processes up to that many fresh candidates concurrently.
    Shared collective-memory writes are serialized and each target keeps its own
    workspace lock (acquired by the Orchestrator subprocess), so concurrent
    targets cannot corrupt each other's workspace state.
    """
    if (
        not isinstance(parallel, int)
        or isinstance(parallel, bool)
        or parallel < 1
        or parallel > MAX_PARALLEL
    ):
        raise CivilizationError(
            f"parallel must be an integer between 1 and {MAX_PARALLEL}",
            hint="Use --parallel N with N between 1 and 16.",
            code="invalid_parallel",
        )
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
        "parallel": parallel,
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

    state_lock = threading.Lock()
    analyzed_state = {"count": 0}

    def record_event(event_type: str, name: str, detail: str) -> None:
        with state_lock:
            data = memory.load(memory_dir)
            data["events"].append(
                {"at": now(), "type": event_type, "repo": name, "detail": detail}
            )
            data["events"] = data["events"][-200:]
            memory.save(data, memory_dir)

    def process_candidate(repo: dict) -> dict | None:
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
            record_event("architect_failed", name, full_name)
            return None

        blueprint = read_json(blueprint_path) or {}
        if not (blueprint.get("statistics") or {}).get("code_files"):
            logger.info(f"{full_name} has no code files; skipping.")
            record_event("skipped_not_code", name, full_name)
            return None

        with state_lock:
            if analyzed_state["count"] >= max_targets:
                return None
            analyzed_state["count"] += 1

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
            with state_lock:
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

        return selection

    max_workers = max(1, min(parallel, max_targets if max_targets > 0 else 1))
    index = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        while index < len(fresh):
            remaining = max_targets - analyzed_state["count"]
            if remaining <= 0:
                break
            batch_size = min(parallel, remaining, len(fresh) - index)
            batch = fresh[index : index + batch_size]
            index += batch_size
            if parallel == 1 or batch_size == 1:
                results = [process_candidate(repo) for repo in batch]
            else:
                futures = [executor.submit(process_candidate, repo) for repo in batch]
                results = [future.result() for future in futures]
            for selection in results:
                if selection is not None:
                    sweep["selected"].append(selection)

    sweep["finished_at"] = now()
    write_json(workspace / "last-sweep.json", sweep)
    logger.info(f"Sweep finished. Selected {len(sweep['selected'])} target(s).")
    logger.info(f"Sweep log: {relpath(workspace / 'last-sweep.json')}")
    return 0, sweep

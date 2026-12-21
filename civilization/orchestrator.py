"""Orchestrator: drive a target through analyze -> build -> review -> human gate."""

from __future__ import annotations

import sys
from pathlib import Path

from . import memory
from .common import (
    ROOT,
    Logger,
    now,
    read_json,
    relpath,
    resolve_base_branch,
    resolve_workspace,
    run_command,
    write_json,
)
from .state import PipelineStatus, transition
from .workorder import WorkOrderError, load_work_order

WORKORDERS = ROOT / "workorders"


def resolve_repo_url(repo_name: str, explicit_url: str | None, workspace) -> str | None:
    """Resolve the upstream URL from the argument, blueprint, or git remote."""
    if explicit_url:
        return explicit_url
    blueprint = read_json(Path(workspace) / f"{repo_name}-blueprint.json")
    if isinstance(blueprint, dict) and blueprint.get("target_repo"):
        return blueprint["target_repo"]
    repo_dir = Path(workspace) / repo_name
    if (repo_dir / ".git").exists():
        result = run_command(["git", "remote", "get-url", "origin"], cwd=repo_dir, timeout=30)
        if result["exit_code"] == 0 and result["stdout"].strip():
            return result["stdout"].strip()
    return None


def _run_stage(cmd: list[str], timeout: int = 1800) -> dict:
    result = run_command(cmd, cwd=ROOT, timeout=timeout)
    return {
        "exit_code": result["exit_code"],
        "stdout": result["stdout"][-6000:],
        "stderr": result["stderr"][-4000:],
        "seconds": result["seconds"],
    }


def orchestrate(
    repo_name: str,
    repo_url: str | None = None,
    base: str = "auto",
    workorder: str | None = None,
    force_analyze: bool = False,
    sandbox: bool = False,
    allowed_commands: list[str] | None = None,
    workspace=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Run the pipeline and stop at the human gate; return (exit_code, state)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="ORCHESTRATOR")
    workspace.mkdir(parents=True, exist_ok=True)
    repo_url = resolve_repo_url(repo_name, repo_url, workspace)
    state_path = workspace / f"{repo_name}-pipeline.json"

    previous = read_json(state_path)
    if isinstance(previous, dict) and previous.get("status"):
        # Validate that a new run is an allowed transition from the previous status.
        transition({"status": previous["status"]}, PipelineStatus.RUNNING)

    state = {
        "repo_name": repo_name,
        "repo_url": repo_url,
        "base": base,
        "status": PipelineStatus.RUNNING.value,
        "started_at": now(),
        "stages": [],
    }

    def save_state() -> None:
        write_json(state_path, state)

    save_state()

    def add_stage(name: str, status: str, **extra) -> None:
        stage = {"name": name, "status": status, "at": now(), **extra}
        state["stages"].append(stage)
        save_state()
        logger.info(f"stage '{name}' -> {status}")

    def finish(status: PipelineStatus) -> tuple[int, dict]:
        transition(state, status)
        state["finished_at"] = now()
        save_state()
        try:
            memory.sync_target(repo_name, workspace=workspace, logger=logger)
        except Exception as exc:  # noqa: BLE001
            logger.warn(f"memory sync failed: {exc}")
        logger.info(f"PIPELINE STATUS: {state['status']}")
        logger.info(f"State file: {relpath(state_path)}")
        exit_code = 0 if state["status"] == PipelineStatus.AWAITING_HUMAN_APPROVAL.value else 1
        return exit_code, state

    # ---------- Stage 1: ANALYZE ----------
    blueprint_path = workspace / f"{repo_name}-blueprint.json"
    if blueprint_path.exists() and not force_analyze:
        add_stage("analyze", "reused", artifact=relpath(blueprint_path))
    else:
        if not repo_url:
            add_stage("analyze", "failed", reason="No repository URL available")
            return finish(PipelineStatus.ANALYZE_FAILED)
        logger.info(f"Running Architect on {repo_url} ...")
        result = _run_stage(
            [
                sys.executable,
                "-m",
                "civilization",
                "--workspace",
                str(workspace),
                "analyze",
                repo_url,
                "--name",
                repo_name,
            ]
        )
        if result["exit_code"] != 0 or not blueprint_path.exists():
            add_stage(
                "analyze",
                "failed",
                exit_code=result["exit_code"],
                stderr=result["stderr"],
                stdout=result["stdout"],
            )
            return finish(PipelineStatus.ANALYZE_FAILED)
        add_stage("analyze", "ok", artifact=relpath(blueprint_path), seconds=result["seconds"])

    repo_dir = workspace / repo_name
    resolved_base = (
        resolve_base_branch(repo_dir, base)
        if (repo_dir / ".git").exists()
        else (base if base != "auto" else "main")
    )
    state["base"] = resolved_base
    save_state()

    # ---------- Stage 2: BUILD ----------
    workorder_path = (
        Path(workorder).expanduser().resolve()
        if workorder
        else WORKORDERS / repo_name / "workorder.json"
    )
    if not workorder_path.exists():
        add_stage(
            "build",
            "skipped_no_workorder",
            reason=(
                f"No Work Order found at {relpath(workorder_path)}. "
                "A Builder agent must derive one from the Blueprint."
            ),
        )
        return finish(PipelineStatus.AWAITING_BUILDER_WORK_ORDER)

    try:
        order = load_work_order(workorder_path)
    except WorkOrderError as exc:
        add_stage("build", "failed", reason=str(exc))
        return finish(PipelineStatus.BUILD_FAILED)
    if order["repo_name"] != repo_name:
        add_stage(
            "build",
            "failed",
            reason=f"Work Order repo_name '{order['repo_name']}' does not match '{repo_name}'",
        )
        return finish(PipelineStatus.BUILD_FAILED)

    effective_sandbox = bool(sandbox or order.get("sandbox", False))
    allowed_extra = list(order.get("allowed_commands") or []) + list(allowed_commands or [])

    logger.info(f"Running Builder with {relpath(workorder_path)} ...")
    build_cmd = [
        sys.executable,
        "-m",
        "civilization",
        "--workspace",
        str(workspace),
        "build",
        str(workorder_path),
    ]
    if effective_sandbox:
        build_cmd.append("--sandbox")
    for name in allowed_extra:
        build_cmd += ["--allow-command", name]
    result = _run_stage(build_cmd)
    build_report = read_json(workspace / f"{repo_name}-build-report.json") or {}
    build_status = build_report.get("status") if isinstance(build_report, dict) else None
    if result["exit_code"] != 0 or build_status not in ("committed", "no_changes"):
        add_stage(
            "build",
            "failed",
            exit_code=result["exit_code"],
            build_status=build_status,
            stderr=result["stderr"],
            stdout=result["stdout"],
        )
        return finish(PipelineStatus.BUILD_FAILED)
    add_stage("build", "ok", build_status=build_status, seconds=result["seconds"], sandbox=effective_sandbox)

    # ---------- Stage 3: REVIEW ----------
    logger.info("Running Reviewer ...")
    review_cmd = [
        sys.executable,
        "-m",
        "civilization",
        "--workspace",
        str(workspace),
        "review",
        repo_name,
        "--base",
        resolved_base,
        "--test-timeout",
        str(order.get("command_timeout", 600)),
    ]
    if effective_sandbox:
        review_cmd.append("--sandbox")
    for name in allowed_extra:
        review_cmd += ["--allow-command", name]
    for command in order.get("commands", []):
        review_cmd += ["--test-command", command]
    result = _run_stage(review_cmd)
    review_report = read_json(workspace / f"{repo_name}-review-report.json") or {}
    verdict = review_report.get("verdict") if isinstance(review_report, dict) else None
    if result["exit_code"] == 0 and verdict == "APPROVE":
        add_stage("review", "approved", verdict=verdict, seconds=result["seconds"])
    elif result["exit_code"] == 2 or verdict == "REQUEST_CHANGES":
        add_stage(
            "review",
            "changes_requested",
            verdict=verdict,
            stdout=result["stdout"],
            seconds=result["seconds"],
        )
        return finish(PipelineStatus.CHANGES_REQUESTED)
    else:
        add_stage(
            "review",
            "failed",
            exit_code=result["exit_code"],
            verdict=verdict,
            stderr=result["stderr"],
            stdout=result["stdout"],
        )
        return finish(PipelineStatus.REVIEW_FAILED)

    # ---------- Stage 4: HUMAN GATE ----------
    patch = build_report.get("patch") if isinstance(build_report, dict) else None
    add_stage(
        "publish",
        "awaiting_human_approval",
        reason="The civilization never pushes on its own.",
        patch=patch,
    )
    return finish(PipelineStatus.AWAITING_HUMAN_APPROVAL)

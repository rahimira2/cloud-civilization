"""Orchestrator: drive a target through analyze -> build -> review -> human gate."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from . import governance, identity, ledger, memory, notify, pqc_ops, pqc_policy, report
from .common import (
    ROOT,
    CivilizationError,
    Logger,
    hooks_disabled_args,
    now,
    read_json,
    relpath,
    resolve_base_branch,
    resolve_workspace,
    run_command,
    write_json,
)
from .lock import DEFAULT_STALE_SECONDS, acquire_lock
from .sandbox import (
    current_security_policy,
    effective_execution_policy,
    resolve_execution_isolation,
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


def _pqc_policy_flags() -> list[str]:
    """Propagate effective PQC policy overrides to child CLI processes."""
    policy = pqc_policy.current_policy()
    flags: list[str] = []
    if policy["require_native_backend"]:
        flags.append("--require-native")
    elif pqc_policy.reference_allowed(policy):
        flags.append("--allow-reference")
    if policy["require_signed_workorders"]:
        flags.append("--require-signed-workorders")
    if policy["require_verified_signatures"]:
        flags.append("--require-verified-signatures")
    if policy["allow_unverified_signatures"]:
        flags.append("--allow-unverified-signatures")
    return flags


def _security_policy_flags() -> list[str]:
    """Propagate effective execution/plugin/template security policy to child CLI processes."""
    policy = current_security_policy()
    flags: list[str] = []
    policy_name = effective_execution_policy(policy)
    if policy_name != "default":
        flags += ["--security-policy", policy_name]
    if policy["allow_external_templates"]:
        flags.append("--allow-external-templates")
    if policy["plugins_enabled"]:
        flags.append("--enable-plugins")
        for item in policy.get("plugin_allowlist") or []:
            flags += ["--plugin-allowlist", str(item)]
    if policy["legacy_host_acknowledged"]:
        flags.append("--acknowledge-legacy-host")
    if policy["allow_unverified_signatures"]:
        flags.append("--allow-unverified-signatures")
    return flags


def _governance_policy_flags() -> list[str]:
    """Propagate effective governance policy overrides to child CLI processes."""
    policy = governance.current_policy()
    flags = [
        "--governance-mode",
        str(policy["mode"]),
        "--approval-policy-version",
        str(policy["approval_policy_version"]),
        "--checkpoint-interval",
        str(policy["checkpoint_interval"]),
    ]
    if policy.get("allow_reference_signatures"):
        flags.append("--allow-reference-signatures")
    return flags


def _actor_kind(actor_id: str | None, default: str = "agent") -> str:
    if not actor_id:
        return "system"
    try:
        return str(identity.require_actor(actor_id)["kind"])
    except Exception:  # noqa: BLE001 - attribution falls back conservatively
        return default


def _last_stage(previous: dict | None, name: str) -> dict | None:
    if not isinstance(previous, dict):
        return None
    for stage in reversed(previous.get("stages") or []):
        if isinstance(stage, dict) and stage.get("name") == name:
            return stage
    return None


def _head_matches(repo_dir: Path, commit: str | None) -> bool:
    if not commit:
        return False
    result = run_command(
        ["git", *hooks_disabled_args(repo_dir), "rev-parse", "HEAD"],
        cwd=repo_dir,
        timeout=30,
    )
    return result["exit_code"] == 0 and result["stdout"].strip().startswith(str(commit))


def orchestrate(
    repo_name: str,
    repo_url: str | None = None,
    base: str = "auto",
    workorder: str | None = None,
    force_analyze: bool = False,
    sandbox: bool = False,
    allowed_commands: list[str] | None = None,
    container_sandbox: bool = False,
    container_image: str | None = None,
    container_engine: str | None = None,
    resume: bool = False,
    force_unlock: bool = False,
    lock_stale_seconds: int = DEFAULT_STALE_SECONDS,
    workorder_pubkey: Any = None,
    workorder_ed25519_pubkey: Any = None,
    actor_id: str | None = None,
    signing_key: str | Path | None = None,
    workspace=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Run the pipeline under a per-target workspace lock; return (exit_code, state)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="ORCHESTRATOR")
    workspace.mkdir(parents=True, exist_ok=True)
    command = "orchestrate resume" if resume else "orchestrate"
    lock = acquire_lock(
        repo_name,
        workspace=workspace,
        command=command,
        stale_seconds=lock_stale_seconds,
        force=force_unlock,
    )
    try:
        return _orchestrate_locked(
            repo_name,
            repo_url=repo_url,
            base=base,
            workorder=workorder,
            force_analyze=force_analyze,
            sandbox=sandbox,
            allowed_commands=allowed_commands,
            container_sandbox=container_sandbox,
            container_image=container_image,
            container_engine=container_engine,
            resume=resume,
            workorder_pubkey=workorder_pubkey,
            workorder_ed25519_pubkey=workorder_ed25519_pubkey,
            actor_id=actor_id,
            signing_key=signing_key,
            workspace=workspace,
            logger=logger,
        )
    finally:
        lock.release()


def resume(
    repo_name: str,
    repo_url: str | None = None,
    base: str = "auto",
    workorder: str | None = None,
    sandbox: bool = False,
    allowed_commands: list[str] | None = None,
    container_sandbox: bool = False,
    container_image: str | None = None,
    container_engine: str | None = None,
    force_unlock: bool = False,
    lock_stale_seconds: int = DEFAULT_STALE_SECONDS,
    workorder_pubkey: Any = None,
    workorder_ed25519_pubkey: Any = None,
    actor_id: str | None = None,
    signing_key: str | Path | None = None,
    workspace=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Resume an interrupted or failed pipeline from its last good stage."""
    return orchestrate(
        repo_name,
        repo_url=repo_url,
        base=base,
        workorder=workorder,
        sandbox=sandbox,
        allowed_commands=allowed_commands,
        container_sandbox=container_sandbox,
        container_image=container_image,
        container_engine=container_engine,
        resume=True,
        force_unlock=force_unlock,
        lock_stale_seconds=lock_stale_seconds,
        workorder_pubkey=workorder_pubkey,
        workorder_ed25519_pubkey=workorder_ed25519_pubkey,
        actor_id=actor_id,
        signing_key=signing_key,
        workspace=workspace,
        logger=logger,
    )


def _orchestrate_locked(
    repo_name: str,
    *,
    repo_url: str | None,
    base: str,
    workorder: str | None,
    force_analyze: bool,
    sandbox: bool,
    allowed_commands: list[str] | None,
    container_sandbox: bool,
    container_image: str | None,
    container_engine: str | None,
    resume: bool,
    workorder_pubkey: Any,
    workorder_ed25519_pubkey: Any,
    actor_id: str | None,
    signing_key: str | Path | None,
    workspace: Path,
    logger: Logger,
) -> tuple[int, dict]:
    workspace = resolve_workspace(workspace)
    workspace.mkdir(parents=True, exist_ok=True)
    repo_url = resolve_repo_url(repo_name, repo_url, workspace)
    state_path = workspace / f"{repo_name}-pipeline.json"

    previous = read_json(state_path)
    previous_status = previous.get("status") if isinstance(previous, dict) else None
    if resume and not previous_status:
        raise CivilizationError(
            f"no previous pipeline state at {relpath(state_path)}; run orchestrate instead"
        )
    if previous_status:
        # Validate that a new run is an allowed transition from the previous status.
        transition({"status": previous_status}, PipelineStatus.RUNNING)

    state = {
        "repo_name": repo_name,
        "repo_url": repo_url,
        "base": base,
        "status": PipelineStatus.RUNNING.value,
        "started_at": now(),
        "run_id": getattr(logger, "run_id", None),
        "stages": [],
    }
    if resume:
        state["resumed_from"] = previous_status

    def save_state() -> None:
        write_json(state_path, state)

    def record_transition(from_status: str | None, to_status: str) -> None:
        ledger.record_event(
            "pipeline.transition",
            actor_id=actor_id or "system:orchestrator",
            actor_kind=_actor_kind(actor_id),
            subject_ids=[repo_name],
            payload={
                "repo_name": repo_name,
                "from_status": from_status,
                "to_status": to_status,
                "run_id": getattr(logger, "run_id", None),
            },
            signing_key=signing_key if actor_id and signing_key else None,
            logger=logger,
        )

    save_state()
    record_transition(previous_status, state["status"])

    def add_stage(name: str, status: str, **extra) -> None:
        stage = {"name": name, "status": status, "at": now(), **extra}
        state["stages"].append(stage)
        save_state()
        logger.info(f"stage '{name}' -> {status}")

    def stage_extra() -> dict:
        build_report_snapshot = read_json(workspace / f"{repo_name}-build-report.json")
        if isinstance(build_report_snapshot, dict) and build_report_snapshot.get("patch"):
            return {"patch": build_report_snapshot["patch"]}
        return {}

    def finish(status: PipelineStatus) -> tuple[int, dict]:
        previous_run_status = state.get("status")
        transition(state, status)
        state["finished_at"] = now()
        save_state()
        record_transition(previous_run_status, state["status"])
        try:
            memory.sync_target(repo_name, workspace=workspace, logger=logger)
        except Exception as exc:  # noqa: BLE001
            logger.warn(f"memory sync failed: {exc}")
        try:
            report.write_target_report(repo_name, workspace=workspace, logger=logger)
            report.write_dashboard(workspace=workspace, logger=logger)
        except Exception as exc:  # noqa: BLE001
            logger.warn(f"HTML report generation failed: {exc}")
        try:
            notify.send_notifications(
                repo_name,
                state["status"],
                workspace=workspace,
                logger=logger,
                extra=stage_extra(),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warn(f"notification failed: {exc}")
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

    security_policy = current_security_policy()
    try:
        order = (
            load_work_order(workorder_path, allow_external_templates=True)
            if security_policy["allow_external_templates"]
            else load_work_order(workorder_path)
        )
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
    effective_container = bool(container_sandbox or order.get("container_sandbox", False))
    # Fail fast when the execution policy requires isolation that was not requested.
    resolve_execution_isolation(
        sandbox=effective_sandbox,
        container_sandbox=effective_container,
        has_commands=bool(order.get("commands")),
        policy=security_policy,
        logger=logger,
    )
    effective_image = container_image or order.get("container_image")
    effective_engine = container_engine or order.get("container_engine")
    allowed_extra = list(order.get("allowed_commands") or []) + list(allowed_commands or [])

    existing_build_report = read_json(workspace / f"{repo_name}-build-report.json")
    previous_build = _last_stage(previous if isinstance(previous, dict) else None, "build")
    skip_build = bool(
        resume
        and previous_build
        and previous_build.get("status") == "ok"
        and isinstance(existing_build_report, dict)
        and existing_build_report.get("status") in ("committed", "no_changes")
    )
    if skip_build and existing_build_report.get("status") == "committed":
        skip_build = _head_matches(repo_dir, existing_build_report.get("commit"))

    if skip_build:
        build_report = existing_build_report
        logger.info(f"Resume: reusing build result ({build_report.get('status')})")
        add_stage(
            "build",
            "resumed",
            build_status=build_report.get("status"),
            commit=build_report.get("commit"),
            sandbox=effective_sandbox,
            container_sandbox=effective_container,
        )
    else:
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
        if effective_container:
            build_cmd.append("--container-sandbox")
            if effective_image:
                build_cmd += ["--container-image", str(effective_image)]
            if effective_engine:
                build_cmd += ["--container-engine", str(effective_engine)]
        for name in allowed_extra:
            build_cmd += ["--allow-command", name]
        for key_path in pqc_ops.resolve_trusted_pubkeys(workorder_pubkey):
            build_cmd += ["--workorder-pubkey", str(key_path)]
        for key_path in pqc_ops.resolve_trusted_ed25519_pubkeys(workorder_ed25519_pubkey):
            build_cmd += ["--workorder-ed25519-pubkey", str(key_path)]
        build_cmd += _pqc_policy_flags()
        build_cmd += _security_policy_flags()
        build_cmd += _governance_policy_flags()
        if actor_id:
            build_cmd += ["--actor", str(actor_id)]
        if signing_key:
            build_cmd += ["--signing-key", str(signing_key)]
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
        add_stage(
            "build",
            "ok",
            build_status=build_status,
            seconds=result["seconds"],
            sandbox=effective_sandbox,
            container_sandbox=effective_container,
        )

    # ---------- Stage 3: REVIEW ----------
    existing_review_report = read_json(workspace / f"{repo_name}-review-report.json")
    previous_review = _last_stage(previous if isinstance(previous, dict) else None, "review")
    skip_review = bool(
        resume
        and previous_status == PipelineStatus.AWAITING_HUMAN_APPROVAL.value
        and previous_review
        and previous_review.get("status") in ("approved", "resumed")
        and isinstance(existing_review_report, dict)
        and existing_review_report.get("verdict") == "APPROVE"
        and existing_review_report.get("blocking_count", 0) == 0
    )

    if skip_review:
        review_report = existing_review_report
        logger.info("Resume: reusing APPROVE review result")
        add_stage(
            "review",
            "resumed",
            verdict=review_report.get("verdict"),
            sandbox=effective_sandbox,
            container_sandbox=effective_container,
        )
    else:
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
            "--workorder",
            str(workorder_path),
            "--test-timeout",
            str(order.get("command_timeout", 600)),
        ]
        if effective_sandbox:
            review_cmd.append("--sandbox")
        if effective_container:
            review_cmd.append("--container-sandbox")
            if effective_image:
                review_cmd += ["--container-image", str(effective_image)]
            if effective_engine:
                review_cmd += ["--container-engine", str(effective_engine)]
        for name in allowed_extra:
            review_cmd += ["--allow-command", name]
        for command in order.get("commands", []):
            review_cmd += ["--test-command", command]
        review_cmd += _pqc_policy_flags()
        review_cmd += _security_policy_flags()
        review_cmd += _governance_policy_flags()
        if actor_id:
            review_cmd += ["--actor", str(actor_id)]
        if signing_key:
            review_cmd += ["--signing-key", str(signing_key)]
        result = _run_stage(review_cmd)
        review_report = read_json(workspace / f"{repo_name}-review-report.json") or {}
        verdict = review_report.get("verdict") if isinstance(review_report, dict) else None
        if result["exit_code"] == 0 and verdict == "APPROVE":
            add_stage(
                "review",
                "approved",
                verdict=verdict,
                seconds=result["seconds"],
                sandbox=effective_sandbox,
                container_sandbox=effective_container,
            )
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

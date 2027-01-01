"""Builder: execute a Work Order against a cloned repository."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from . import ledger, pqc_ops, pqc_policy
from .common import (
    CivilizationError,
    Logger,
    hooks_disabled_args,
    now,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)
from .pqcrypto import PQCryptoError
from .sandbox import (
    CONTAINER_ENGINES,
    DEFAULT_CONTAINER_IMAGE,
    SandboxError,
    allowed_command_names,
    current_security_policy,
    resolve_container_engine,
    resolve_execution_isolation,
    run_container_command,
    sanitize_env,
    validate_commands,
)
from .workorder import (
    DEFAULT_MAX_FILE_SIZE_KB,
    load_work_order,
    read_template_source,
    resolve_template_source,
    safe_target,
)

STEP_OUTPUT_LIMIT = 4000


def git(repo_dir, *args: str, timeout: int = 120, env: dict | None = None) -> dict:
    """Run a git command in *repo_dir* with repository hooks disabled."""
    return run_command(
        ["git", *hooks_disabled_args(repo_dir), *args],
        cwd=repo_dir,
        timeout=timeout,
        env=env,
    )


def _compact(result: dict, limit: int = STEP_OUTPUT_LIMIT) -> dict:
    compact = dict(result)
    compact["stdout"] = result["stdout"][-limit:] if limit else result["stdout"]
    compact["stderr"] = result["stderr"][-limit:] if limit else result["stderr"]
    return compact


def untracked_files(repo_dir, env: dict | None = None) -> list[str]:
    """Return repository-relative paths of untracked files (not ignored)."""
    result = git(repo_dir, "status", "--porcelain", "--untracked-files=all", env=env)
    if result.get("exit_code") != 0:
        return []
    paths: list[str] = []
    for line in result.get("stdout", "").splitlines():
        if line.startswith("?? "):
            paths.append(line[3:].strip())
    return paths


def rollback(repo_dir, written, logger: Logger | None = None, env: dict | None = None) -> bool:
    """Restore tracked files to HEAD and remove newly created untracked declared files.

    SEC-11: rollback removes tracked modifications and files declared in the Work Order's
    ``files`` list, but it deliberately does **not** delete arbitrary untracked files that
    repository commands may have created (that could destroy unrelated operator files).
    Callers can inspect :func:`untracked_files` after rollback to surface leftovers.
    """
    repo_dir = Path(repo_dir)
    reset = git(repo_dir, "reset", "--hard", "HEAD", env=env)
    ok = reset["exit_code"] == 0
    root = repo_dir.resolve()
    for rel_path in written:
        check = git(repo_dir, "ls-files", "--error-unmatch", "--", rel_path, env=env)
        if check["exit_code"] == 0:
            continue
        try:
            target = safe_target(repo_dir, rel_path)
        except ValueError:
            continue
        if target.exists():
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()
            parent = target.parent
            while parent != root and parent.exists() and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
    if logger is not None:
        if ok:
            logger.info("Rolled back uncommitted changes after failure.")
        else:
            logger.warn(f"Rollback reset failed: {reset['stderr'].strip()}")
    return ok


def _container_settings(order: dict, container_sandbox: bool, container_image: str | None, container_engine: str | None):
    effective = bool(container_sandbox or order.get("container_sandbox", False))
    image = (container_image or order.get("container_image") or DEFAULT_CONTAINER_IMAGE).strip()
    preference = (container_engine or order.get("container_engine") or "auto").strip().lower()
    if preference not in ("", "auto", *CONTAINER_ENGINES):
        raise SandboxError(
            f"container_engine must be one of: auto, {', '.join(CONTAINER_ENGINES)} (got {preference!r})"
        )
    return effective, image, preference or "auto"


def build(
    work_order_path,
    workspace=None,
    dry_run: bool = False,
    sandbox: bool = False,
    allowed_commands: list[str] | None = None,
    container_sandbox: bool = False,
    container_image: str | None = None,
    container_engine: str | None = None,
    logger: Logger | None = None,
    workorder_pubkey: Any = None,
    workorder_ed25519_pubkey: Any = None,
    allow_external_templates: bool | None = None,
    actor_id: str | None = None,
    signing_key: str | Path | None = None,
    state_dir: str | Path | None = None,
) -> tuple[int, dict]:
    """Execute (or validate, with *dry_run*) a Work Order; return (exit_code, report)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="BUILDER")

    def record_event(action: str, payload: dict[str, Any]) -> None:
        ledger.record_event(
            action,
            actor_id=actor_id or "system:builder",
            actor_kind="agent" if actor_id else "system",
            subject_ids=[order["repo_name"], payload.get("branch") or order["branch"]],
            payload={"repo_name": order["repo_name"], **payload},
            state_dir=state_dir,
            signing_key=signing_key if actor_id and signing_key else None,
            logger=logger,
        )
    work_order_path = Path(work_order_path).expanduser()
    if not work_order_path.is_absolute():
        work_order_path = work_order_path.resolve()

    security_policy = current_security_policy()
    effective_allow_external = bool(
        security_policy["allow_external_templates"]
        if allow_external_templates is None
        else allow_external_templates
    )
    order = (
        load_work_order(work_order_path, allow_external_templates=True)
        if effective_allow_external
        else load_work_order(work_order_path)
    )
    policy = pqc_policy.current_policy()
    trust_keys = pqc_ops.resolve_trusted_pubkeys(workorder_pubkey)
    ed25519_trust_keys = pqc_ops.resolve_trusted_ed25519_pubkeys(workorder_ed25519_pubkey)
    has_trust = bool(trust_keys or ed25519_trust_keys)
    signed = isinstance(order.get("signature"), dict)
    workorder_signature = None
    if has_trust:
        try:
            workorder_signature = pqc_ops.verify_workorder_file(
                work_order_path,
                trust_keys,
                ed25519_key_path=ed25519_trust_keys,
            )
        except PQCryptoError as exc:
            raise CivilizationError(f"Work Order signature verification failed: {exc}") from exc
        logger.info(
            f"Work Order signature verified: scheme={workorder_signature['scheme']}, "
            f"backend={workorder_signature['backend']}, "
            f"fingerprint={workorder_signature['public_key_fingerprint']}"
            + (
                f", hybrid=true, ed25519_fingerprint={workorder_signature.get('ed25519_public_key_fingerprint')}"
                if workorder_signature.get("hybrid")
                else ""
            )
        )
    elif signed:
        workorder_signature = {
            "status": "unverified",
            "reason": "no trusted public key configured",
        }
    try:
        pqc_policy.enforce_signature_policy(
            workorder_signature,
            signed=signed,
            has_trust=has_trust,
            policy=policy,
        )
    except PQCryptoError as exc:
        raise CivilizationError(str(exc)) from exc
    if pqc_policy.signature_status(workorder_signature) == "unverified" and policy[
        "allow_unverified_signatures"
    ]:
        logger.warn(
            "Work Order signature is unverified and was explicitly acknowledged by policy "
            "(allow_unverified_signatures=true)"
        )
    repo_name = order["repo_name"]
    repo_dir = workspace / repo_name
    branch = order["branch"]
    files = order.get("files", [])
    deletes = order.get("delete", [])
    commands = order.get("commands", [])
    order_dir = work_order_path.resolve().parent
    max_size_bytes = order.get("max_file_size_kb", DEFAULT_MAX_FILE_SIZE_KB) * 1024
    allowed_extra = list(order.get("allowed_commands") or []) + list(allowed_commands or [])
    effective_sandbox, effective_container, isolation = resolve_execution_isolation(
        sandbox=sandbox,
        container_sandbox=container_sandbox,
        order=order,
        has_commands=bool(commands),
        policy=security_policy,
        logger=logger,
    )
    _, image, engine_pref = _container_settings(
        order, effective_container, container_image, container_engine
    )
    resolved_engine = None

    external_templates: list[str] = []
    if effective_allow_external:
        base_dir = order_dir.resolve()
        for entry in files:
            ref = entry.get("from")
            if not isinstance(ref, str):
                continue
            try:
                source_path = resolve_template_source(order_dir, ref, allow_external=True)
            except Exception:  # noqa: BLE001 - validation above already reported unsafe refs
                continue
            if base_dir not in source_path.parents:
                external_templates.append(ref)
        if external_templates:
            logger.warn(
                "allow_external_templates is enabled; templates resolved outside the Work "
                f"Order directory: {', '.join(external_templates)}"
            )

    if not (repo_dir / ".git").exists():
        raise CivilizationError(f"{relpath(repo_dir)} is not a git repository")

    if effective_container:
        resolved_engine = resolve_container_engine(engine_pref)
    if effective_container or effective_sandbox:
        # SEC-05 decision: the command allowlist is enforced in container mode as well as
        # host-sandbox mode (defense in depth; container isolation remains the primary
        # boundary). Legacy unsandboxed host execution is policy-gated with warnings.
        validate_commands(commands, allowed=allowed_extra)

    policy_summary = pqc_policy.policy_summary(policy)
    signature_summary = pqc_policy.signature_summary(workorder_signature)
    isolation_fields = {
        "security_policy": security_policy,
        "execution_policy": isolation["execution_policy"],
        "isolation": isolation["isolation"],
        "legacy_host_execution": isolation["legacy_host_execution"],
        "legacy_host_acknowledged": isolation["legacy_host_acknowledged"],
        "isolation_warnings": isolation["warnings"],
        "allow_external_templates": effective_allow_external,
        "external_templates": external_templates,
        "pqc_policy": policy_summary,
        "workorder_signature_status": signature_summary["status"],
        "workorder_signature_summary": signature_summary,
    }

    if dry_run:
        plan = {
            "status": "dry_run",
            "work_order": relpath(work_order_path),
            "target_repo": order.get("target_repo"),
            "repo_dir": relpath(repo_dir),
            "branch": branch,
            "files": [entry["path"] for entry in files],
            "delete": list(deletes),
            "commands": list(commands),
            "commit_message": order["commit_message"],
            "sandbox": effective_sandbox,
            "env_scrubbed": True,
            "container_sandbox": effective_container,
            "container_image": image if effective_container else None,
            "container_engine": resolved_engine if effective_container else None,
            "workorder_signature": workorder_signature,
            **isolation_fields,
        }
        if effective_sandbox and not effective_container:
            plan["allowed_commands"] = sorted(allowed_command_names(allowed_extra))
        elif effective_container:
            plan["allowed_commands"] = sorted(allowed_command_names(allowed_extra))
        logger.info("DRY RUN: Work Order is valid; no changes were made.")
        logger.info(
            f"Branch: {branch} | files: {len(files)} | deletions: {len(deletes)} | commands: {len(commands)}"
        )
        if effective_container:
            logger.info(
                f"Container sandbox: enabled (engine={resolved_engine}, image={image}, network=disabled)"
            )
        elif effective_sandbox:
            logger.info("Sandbox: enabled (allowlist + environment scrubbing + isolated home/tmp)")
        return 0, plan

    sandbox_home = (workspace / ".sandbox" / repo_name) if (effective_sandbox or effective_container) else None
    command_env = sanitize_env(isolate_home=sandbox_home)
    git_env = sanitize_env(isolate_home=sandbox_home)

    def run_git(*args: str, timeout: int = 120) -> dict:
        return git(repo_dir, *args, timeout=timeout, env=git_env)

    report = {
        "work_order": relpath(work_order_path),
        "target_repo": order.get("target_repo"),
        "repo_dir": relpath(repo_dir),
        "branch": branch,
        "started_at": now(),
        "status": "failed",
        "sandbox": effective_sandbox,
        "container_sandbox": effective_container,
        "container_image": image if effective_container else None,
        "container_engine": resolved_engine if effective_container else None,
        "workorder_signature": workorder_signature,
        **isolation_fields,
        "env_scrubbed": True,
        "steps": [],
        "files_written": [],
        "files_removed": [],
    }

    def do_rollback() -> bool:
        ok = rollback(repo_dir, written, logger, env=git_env)
        leftovers = untracked_files(repo_dir, env=git_env)
        report["untracked_after_rollback"] = leftovers
        if leftovers:
            logger.warn(
                "Rollback left untracked files created by commands (SEC-11): "
                + ", ".join(leftovers[:20])
            )
        record_event(
            "build.rolled_back",
            {
                "branch": branch,
                "status": report.get("status"),
                "rollback_ok": bool(ok),
                "files_written": list(written),
                "untracked_count": len(leftovers),
            },
        )
        return ok

    def save_report() -> None:
        report["finished_at"] = now()
        out = workspace / f"{repo_name}-build-report.json"
        write_json(out, report)
        logger.info(f"Report: {relpath(out)}")

    def step(name: str, result: dict, limit: int = STEP_OUTPUT_LIMIT) -> bool:
        report["steps"].append({"name": name, **_compact(result, limit)})
        ok = result.get("exit_code", 1) == 0
        logger.info(f"{name}: {'OK' if ok else 'FAILED'}")
        if not ok:
            tail = (result.get("stderr") or result.get("stdout") or "")[-1500:]
            if tail:
                logger.error(tail)
        return ok

    # 1) Branch
    current = run_git("branch", "--show-current")
    if current["stdout"].strip() == branch:
        logger.info(f"Already on branch {branch}")
    else:
        exists = run_git("rev-parse", "--verify", f"refs/heads/{branch}")
        checkout_args = ("checkout", branch) if exists["exit_code"] == 0 else ("checkout", "-b", branch)
        checkout = run_git(*checkout_args)
        if not step("checkout branch", checkout):
            report["status"] = "failed"
            save_report()
            return 1, report

    # 2) Write files (inline "content" or "from" a template next to the work order)
    written: list[str] = []
    try:
        for entry in files:
            target = safe_target(repo_dir, entry["path"])
            if "from" in entry:
                source = resolve_template_source(
                    order_dir, entry["from"], allow_external=effective_allow_external
                )
                raw = read_template_source(source, max_size_bytes)
            else:
                raw = entry["content"].encode("utf-8")
            if b"\x00" in raw[:8192]:
                raise CivilizationError(f"refusing to write binary file (NUL bytes): {entry['path']}")
            if len(raw) > max_size_bytes:
                raise CivilizationError(
                    f"refusing to write oversized file ({len(raw)} bytes > {max_size_bytes}): {entry['path']}"
                )
            content = raw.decode("utf-8")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")
            written.append(entry["path"])
            logger.info(f"wrote {entry['path']}")
    except (OSError, UnicodeDecodeError, CivilizationError) as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
        report["files_written"] = written
        report["rolled_back"] = do_rollback()
        save_report()
        return 1, report

    report["files_written"] = written

    # 2b) Delete paths (staged removals)
    removed: list[str] = []
    for rel_path in deletes:
        target = safe_target(repo_dir, rel_path)
        if not target.exists():
            continue
        rm = run_git("rm", "-r", "--quiet", "--", rel_path)
        if not step(f"git rm {rel_path}", rm):
            report["status"] = "failed"
            report["rolled_back"] = do_rollback()
            save_report()
            return 1, report
        removed.append(rel_path)
        logger.info(f"removed {rel_path}")
    report["files_removed"] = removed
    record_event(
        "build.files_applied",
        {
            "branch": branch,
            "files_written": list(written),
            "files_removed": list(removed),
            "work_order": relpath(work_order_path),
        },
    )

    # 3) Verify
    all_passed = True
    timeout = order.get("command_timeout", 600)
    for cmd in commands:
        if effective_container:
            result = run_container_command(
                resolved_engine,
                image,
                repo_dir,
                cmd,
                timeout=timeout,
            )
        else:
            result = run_command(cmd, cwd=repo_dir, timeout=timeout, env=command_env)
        if not step(f"run: {cmd}", result):
            all_passed = False
            break

    if not all_passed:
        report["status"] = "failed_verification"
        report["rolled_back"] = do_rollback()
        save_report()
        logger.info("Verification failed. No commit was made.")
        return 1, report

    # 4) Commit only the declared files
    if written:
        add = run_git("add", "--", *written)
        if not step("git add", add):
            report["status"] = "failed"
            report["rolled_back"] = do_rollback()
            save_report()
            return 1, report

    diff_check = run_git("diff", "--cached", "--quiet")
    patch_path = workspace / f"{repo_name}-{branch.replace('/', '-')}.patch"
    if diff_check["exit_code"] == 0:
        report["status"] = "no_changes"
        if patch_path.exists():
            report["patch"] = relpath(patch_path)
        save_report()
        head_now = run_git("rev-parse", "HEAD")["stdout"].strip()
        record_event(
            "build.completed",
            {
                "branch": branch,
                "status": "no_changes",
                "head_commit": head_now or None,
            },
        )
        logger.info("Nothing changed. Nothing to commit.")
        return 0, report

    commit = run_git(
        "-c",
        "user.name=Cloud Civilization",
        "-c",
        "user.email=civilization@localhost",
        "commit",
        "-m",
        order["commit_message"],
    )
    if not step("git commit", commit):
        report["status"] = "failed"
        report["rolled_back"] = do_rollback()
        save_report()
        return 1, report

    # 5) Emit the full patch (never truncate patch output)
    patch = run_git("format-patch", "-1", "--stdout")
    if patch["exit_code"] == 0:
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(patch["stdout"], encoding="utf-8", newline="\n")
        report["patch"] = relpath(patch_path)

    report["status"] = "committed"
    report["commit"] = run_git("rev-parse", "--short", "HEAD")["stdout"].strip()
    head_commit = run_git("rev-parse", "HEAD")["stdout"].strip()
    report["head_commit"] = head_commit or report["commit"]
    save_report()
    record_event(
        "build.applied",
        {
            "branch": branch,
            "status": "committed",
            "head_commit": report["head_commit"],
            "work_order": relpath(work_order_path),
            "files_written": list(written),
            "files_removed": list(removed),
        },
    )
    record_event(
        "build.completed",
        {
            "branch": branch,
            "status": "committed",
            "head_commit": report["head_commit"],
        },
    )
    logger.info(f"DONE: branch '{branch}' committed ({report['commit']}).")
    if report.get("patch"):
        logger.info(f"Patch: {report['patch']}")
    return 0, report

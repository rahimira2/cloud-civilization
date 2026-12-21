"""Builder: execute a Work Order against a cloned repository."""

from __future__ import annotations

import shutil
from pathlib import Path

from .common import (
    CivilizationError,
    Logger,
    now,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)
from .workorder import load_work_order, safe_target

STEP_OUTPUT_LIMIT = 4000


def git(repo_dir, *args: str, timeout: int = 120) -> dict:
    """Run a git command in *repo_dir* and return the structured result."""
    return run_command(["git", *args], cwd=repo_dir, timeout=timeout)


def _compact(result: dict, limit: int = STEP_OUTPUT_LIMIT) -> dict:
    compact = dict(result)
    compact["stdout"] = result["stdout"][-limit:] if limit else result["stdout"]
    compact["stderr"] = result["stderr"][-limit:] if limit else result["stderr"]
    return compact


def rollback(repo_dir, written, logger: Logger | None = None) -> bool:
    """Restore tracked files to HEAD and remove newly created untracked files."""
    repo_dir = Path(repo_dir)
    reset = git(repo_dir, "reset", "--hard", "HEAD")
    ok = reset["exit_code"] == 0
    root = repo_dir.resolve()
    for rel_path in written:
        check = git(repo_dir, "ls-files", "--error-unmatch", "--", rel_path)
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


def build(work_order_path, workspace=None, dry_run: bool = False, logger: Logger | None = None) -> tuple[int, dict]:
    """Execute (or validate, with *dry_run*) a Work Order; return (exit_code, report)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="BUILDER")
    work_order_path = Path(work_order_path).expanduser()
    if not work_order_path.is_absolute():
        work_order_path = work_order_path.resolve()

    order = load_work_order(work_order_path)
    repo_name = order["repo_name"]
    repo_dir = workspace / repo_name
    branch = order["branch"]
    files = order.get("files", [])
    deletes = order.get("delete", [])
    commands = order.get("commands", [])
    order_dir = work_order_path.resolve().parent

    if not (repo_dir / ".git").exists():
        raise CivilizationError(f"{relpath(repo_dir)} is not a git repository")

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
        }
        logger.info("DRY RUN: Work Order is valid; no changes were made.")
        logger.info(
            f"Branch: {branch} | files: {len(files)} | deletions: {len(deletes)} | commands: {len(commands)}"
        )
        return 0, plan

    report = {
        "work_order": relpath(work_order_path),
        "target_repo": order.get("target_repo"),
        "repo_dir": relpath(repo_dir),
        "branch": branch,
        "started_at": now(),
        "status": "failed",
        "steps": [],
        "files_written": [],
        "files_removed": [],
    }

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
    current = git(repo_dir, "branch", "--show-current")
    if current["stdout"].strip() == branch:
        logger.info(f"Already on branch {branch}")
    else:
        exists = git(repo_dir, "rev-parse", "--verify", f"refs/heads/{branch}")
        checkout_args = ("checkout", branch) if exists["exit_code"] == 0 else ("checkout", "-b", branch)
        checkout = git(repo_dir, *checkout_args)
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
                source = Path(entry["from"])
                if not source.is_absolute():
                    source = order_dir / source
                content = source.read_text(encoding="utf-8")
            else:
                content = entry["content"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")
            written.append(entry["path"])
            logger.info(f"wrote {entry['path']}")
    except OSError as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
        report["files_written"] = written
        report["rolled_back"] = rollback(repo_dir, written, logger)
        save_report()
        return 1, report

    report["files_written"] = written

    # 2b) Delete paths (staged removals)
    removed: list[str] = []
    for rel_path in deletes:
        target = safe_target(repo_dir, rel_path)
        if not target.exists():
            continue
        rm = git(repo_dir, "rm", "-r", "--quiet", "--", rel_path)
        if not step(f"git rm {rel_path}", rm):
            report["status"] = "failed"
            report["rolled_back"] = rollback(repo_dir, written, logger)
            save_report()
            return 1, report
        removed.append(rel_path)
        logger.info(f"removed {rel_path}")
    report["files_removed"] = removed

    # 3) Verify
    all_passed = True
    timeout = order.get("command_timeout", 600)
    for cmd in commands:
        result = run_command(cmd, cwd=repo_dir, timeout=timeout)
        if not step(f"run: {cmd}", result):
            all_passed = False
            break

    if not all_passed:
        report["status"] = "failed_verification"
        report["rolled_back"] = rollback(repo_dir, written, logger)
        save_report()
        logger.info("Verification failed. No commit was made.")
        return 1, report

    # 4) Commit only the declared files
    if written:
        add = git(repo_dir, "add", "--", *written)
        if not step("git add", add):
            report["status"] = "failed"
            report["rolled_back"] = rollback(repo_dir, written, logger)
            save_report()
            return 1, report

    diff_check = git(repo_dir, "diff", "--cached", "--quiet")
    patch_path = workspace / f"{repo_name}-{branch.replace('/', '-')}.patch"
    if diff_check["exit_code"] == 0:
        report["status"] = "no_changes"
        if patch_path.exists():
            report["patch"] = relpath(patch_path)
        save_report()
        logger.info("Nothing changed. Nothing to commit.")
        return 0, report

    commit = git(
        repo_dir,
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
        report["rolled_back"] = rollback(repo_dir, written, logger)
        save_report()
        return 1, report

    # 5) Emit the full patch (never truncate patch output)
    patch = git(repo_dir, "format-patch", "-1", "--stdout")
    if patch["exit_code"] == 0:
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(patch["stdout"], encoding="utf-8", newline="\n")
        report["patch"] = relpath(patch_path)

    report["status"] = "committed"
    report["commit"] = git(repo_dir, "rev-parse", "--short", "HEAD")["stdout"].strip()
    save_report()
    logger.info(f"DONE: branch '{branch}' committed ({report['commit']}).")
    if report.get("patch"):
        logger.info(f"Patch: {report['patch']}")
    return 0, report

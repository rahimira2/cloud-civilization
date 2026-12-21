"""Publisher: publish a reviewed branch as a Pull Request after explicit human approval."""

from __future__ import annotations

import json
import re
import time

from . import memory
from .common import (
    ROOT,
    CivilizationError,
    Logger,
    now,
    parse_github_repo,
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


class PublisherError(CivilizationError):
    """Raised when publication is refused or fails."""


def _run(cmd: list[str], cwd=None, timeout: int = 300) -> tuple[int, str, str]:
    result = run_command(cmd, cwd=cwd, timeout=timeout)
    return result["exit_code"], result["stdout"], result["stderr"]


def build_pr_body(workorder: dict, review: dict, repo_name: str) -> str:
    explicit = workorder.get("pr_body")
    if explicit:
        return explicit.strip() + "\n"

    message = workorder.get("commit_message", "").strip()
    lines = message.splitlines()
    subject = lines[0] if lines else ""
    bullets = [line for line in lines[1:] if line.strip()]
    summary = "\n".join(bullets) if bullets else f"- {subject}"

    test_result = review.get("test_result") or {}
    test_cmd = test_result.get("command") or "not detected"
    if test_result.get("ran"):
        test_line = f"- Test suite: `{test_cmd}` {'passed' if test_result.get('exit_code') == 0 else 'failed'}\n"
    else:
        test_line = f"- Test suite: `{test_cmd}` not run\n"
    stats = review.get("stats") or {}
    verdict = review.get("verdict", "UNKNOWN")
    blocking = review.get("blocking_count", 0)

    return (
        "## Summary\n\n"
        f"{summary}\n\n"
        "## Verification\n\n"
        f"{test_line}"
        f"- Reviewer verdict: **{verdict}** ({blocking} blocking findings)\n"
        f"- Diff: {stats.get('files_changed', '?')} files changed, "
        f"{stats.get('lines_added', '?')} lines added\n\n"
        "---\n"
        "Prepared by the Cloud Civilization autonomous repair pipeline and "
        "explicitly approved by a human before publication.\n"
    )


def wait_for_fork(
    repo_dir, branch: str, logger: Logger | None = None, attempts: int = 6, delay: int = 4
) -> tuple[bool, str, str]:
    last = ("", "")
    for attempt in range(1, attempts + 1):
        code, out, err = _run(["git", "push", "-u", "fork", branch], cwd=repo_dir, timeout=300)
        if code == 0:
            return True, out, err
        last = (out, err)
        message = f"push attempt {attempt}/{attempts} failed; retrying in {delay}s ..."
        if logger is not None:
            logger.warn(message)
        else:
            print(f"[PUBLISHER] {message}")
        time.sleep(delay)
    return False, last[0], last[1]


def publish(
    repo_name: str,
    approved: bool = False,
    base: str = "auto",
    fork_name: str | None = None,
    dry_run: bool = False,
    workspace=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Publish a reviewed branch as a PR after explicit approval; return (exit_code, report)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="PUBLISHER")

    if not approved:
        raise PublisherError("publishing requires explicit human approval (--approved)")

    repo_dir = workspace / repo_name
    if not (repo_dir / ".git").exists():
        raise PublisherError(f"{relpath(repo_dir)} is not a git repository")

    pipeline_path = workspace / f"{repo_name}-pipeline.json"
    review_path = workspace / f"{repo_name}-review-report.json"
    publish_path = workspace / f"{repo_name}-publish-report.json"
    workorder_path = WORKORDERS / repo_name / "workorder.json"

    pipeline = read_json(pipeline_path) or {}
    review = read_json(review_path) or {}
    if not workorder_path.exists():
        raise PublisherError(f"no Work Order found at {relpath(workorder_path)}")
    try:
        workorder = load_work_order(workorder_path)
    except WorkOrderError as exc:
        raise PublisherError(str(exc)) from exc

    # --- Gate 1: pipeline status -------------------------------------------
    status = pipeline.get("status") if isinstance(pipeline, dict) else None
    if status == PipelineStatus.PUBLISHED.value:
        existing = read_json(publish_path) or {}
        logger.info(f"already published: {existing.get('pr_url', 'unknown PR')}")
        return 0, {"status": "already_published", **existing}
    if status != PipelineStatus.AWAITING_HUMAN_APPROVAL.value:
        raise PublisherError(f"pipeline status is '{status}', expected 'awaiting_human_approval'")

    # --- Gate 2: review verdict --------------------------------------------
    if review.get("verdict") != "APPROVE" or review.get("blocking_count", 0) != 0:
        raise PublisherError(
            f"review verdict is '{review.get('verdict')}' with "
            f"{review.get('blocking_count')} blocking findings; cannot publish"
        )

    # --- Repository state ---------------------------------------------------
    upstream = parse_github_repo(workorder.get("target_repo") or pipeline.get("repo_url"))
    if not upstream:
        raise PublisherError("could not determine upstream owner/repo")

    branch = workorder.get("branch")
    code, current, err = _run(["git", "branch", "--show-current"], cwd=repo_dir)
    current = current.strip()
    if code != 0 or not current:
        raise PublisherError(f"could not read current branch: {err.strip()}")
    if current != branch:
        raise PublisherError(f"workspace is on branch '{current}', expected '{branch}'")

    code, dirty, _ = _run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo_dir)
    if code != 0 or dirty.strip():
        raise PublisherError("working tree has uncommitted tracked changes")

    pipeline_base = pipeline.get("base") if isinstance(pipeline, dict) else None
    if base and base != "auto":
        resolved_base = base
    elif isinstance(pipeline_base, str) and pipeline_base and pipeline_base != "auto":
        resolved_base = pipeline_base
    else:
        resolved_base = resolve_base_branch(repo_dir, "auto")

    base_check = _run(["git", "rev-parse", "--verify", resolved_base], cwd=repo_dir)
    if base_check[0] != 0:
        raise PublisherError(f"base branch '{resolved_base}' not found")

    code, ahead, _ = _run(["git", "rev-list", "--count", f"{resolved_base}..HEAD"], cwd=repo_dir)
    if code != 0 or not ahead.strip().isdigit() or int(ahead.strip()) == 0:
        raise PublisherError(f"branch '{branch}' has no commits ahead of '{resolved_base}'")

    # Refresh the upstream base and make sure it has not moved underneath us.
    code, _, fetch_err = _run(["git", "fetch", "origin", resolved_base], cwd=repo_dir, timeout=180)
    if code != 0:
        raise PublisherError(f"git fetch origin {resolved_base} failed: {fetch_err.strip()}")
    code, local_base, _ = _run(["git", "rev-parse", resolved_base], cwd=repo_dir)
    code2, remote_base, _ = _run(["git", "rev-parse", f"origin/{resolved_base}"], cwd=repo_dir)
    if code == 0 and code2 == 0 and local_base.strip() != remote_base.strip():
        raise PublisherError(
            f"upstream '{resolved_base}' advanced since the branch was built; re-run the pipeline"
        )

    # --- Fork identity ------------------------------------------------------
    code, fork_owner, err = _run(["gh", "api", "user", "--jq", ".login"])
    if code != 0 or not fork_owner.strip():
        raise PublisherError(f"could not determine authenticated GitHub user: {err.strip()}")
    fork_owner = fork_owner.strip()

    upstream_name = upstream.split("/", 1)[1]
    fork_name_value = fork_name or workorder.get("fork_name") or upstream_name
    fork_full = f"{fork_owner}/{fork_name_value}"
    fork_url = f"https://github.com/{fork_full}.git"

    # --- Plan summary -------------------------------------------------------
    title = workorder.get("pr_title") or workorder.get("commit_message", "").splitlines()[0]
    body = build_pr_body(workorder, review, repo_name)
    body_path = workspace / f"{repo_name}-pr-body.md"

    logger.info(f"Target  : {upstream}")
    logger.info(f"Branch  : {branch} -> {resolved_base}")
    logger.info(f"Fork    : {fork_full}")
    logger.info(f"Title   : {title}")

    plan = {
        "status": "dry_run",
        "repo_name": repo_name,
        "upstream": upstream,
        "fork": fork_full,
        "branch": branch,
        "base": resolved_base,
        "title": title,
        "pr_url": None,
    }
    if dry_run:
        logger.info("DRY RUN: validation passed; nothing pushed or created.")
        return 0, plan

    # --- Ensure fork exists -------------------------------------------------
    code, out, _ = _run(["gh", "repo", "view", fork_full, "--json", "nameWithOwner,isFork,parent"])
    if code == 0:
        try:
            info = json.loads(out)
        except json.JSONDecodeError as exc:
            raise PublisherError(f"could not parse gh repo view output for {fork_full}") from exc
        parent = (info.get("parent") or {}).get("nameWithOwner")
        if not info.get("isFork") or parent != upstream:
            raise PublisherError(
                f"existing repository {fork_full} is not a fork of {upstream} (parent={parent})"
            )
        logger.info(f"fork already exists: {fork_full}")
    else:
        code, out, err = _run(
            [
                "gh",
                "api",
                "--method",
                "POST",
                f"repos/{upstream}/forks",
                "-f",
                f"name={fork_name_value}",
                "-F",
                "default_branch_only=true",
            ],
            timeout=180,
        )
        if code != 0:
            raise PublisherError(f"failed to fork {upstream}: {err.strip() or out.strip()}")
        logger.info(f"forked {upstream} -> {fork_full}")

    # --- Attach fork remote and push ---------------------------------------
    code, out, _ = _run(["git", "remote", "get-url", "fork"], cwd=repo_dir)
    if code == 0:
        if out.strip() != fork_url:
            code, _, err = _run(["git", "remote", "set-url", "fork", fork_url], cwd=repo_dir)
            if code != 0:
                raise PublisherError(f"could not update fork remote: {err.strip()}")
    else:
        code, _, err = _run(["git", "remote", "add", "fork", fork_url], cwd=repo_dir)
        if code != 0:
            raise PublisherError(f"could not add fork remote: {err.strip()}")

    ok, push_out, push_err = wait_for_fork(repo_dir, branch, logger=logger)
    if not ok:
        raise PublisherError(
            f"failed to push '{branch}' to {fork_full}: {push_err.strip() or push_out.strip()}"
        )
    logger.info(f"pushed {branch} to {fork_full}")

    # --- Create PR (or reuse an existing open one) -------------------------
    pr_url = None
    pr_number = None
    code, out, _ = _run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            upstream,
            "--head",
            f"{fork_owner}:{branch}",
            "--state",
            "open",
            "--json",
            "url,number,title",
        ]
    )
    if code == 0 and out.strip():
        try:
            existing_prs = json.loads(out)
            if existing_prs:
                pr_url = existing_prs[0].get("url")
                pr_number = existing_prs[0].get("number")
                logger.info(f"open PR already exists: {pr_url}")
        except json.JSONDecodeError:
            pass

    if not pr_url:
        body_path.parent.mkdir(parents=True, exist_ok=True)
        body_path.write_text(body, encoding="utf-8", newline="\n")
        code, out, err = _run(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                upstream,
                "--base",
                resolved_base,
                "--head",
                f"{fork_owner}:{branch}",
                "--title",
                title,
                "--body-file",
                str(body_path),
            ],
            cwd=repo_dir,
            timeout=180,
        )
        if code != 0:
            raise PublisherError(f"failed to create PR: {err.strip() or out.strip()}")
        match = re.search(r"https://github\.com/[^\s]+/pull/\d+", out)
        pr_url = match.group(0) if match else out.strip().splitlines()[-1]
        num = re.search(r"/pull/(\d+)", pr_url)
        pr_number = int(num.group(1)) if num else None
        logger.info(f"PR created: {pr_url}")

    # --- Persist report, pipeline state, memory ----------------------------
    report = {
        "repo_name": repo_name,
        "upstream": upstream,
        "fork": fork_full,
        "branch": branch,
        "base": resolved_base,
        "title": title,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "human_approved": True,
        "published_at": now(),
    }
    write_json(publish_path, report)

    pipeline.setdefault("stages", []).append(
        {
            "name": "publish",
            "status": "published",
            "at": now(),
            "pr_url": pr_url,
            "fork": fork_full,
        }
    )
    transition(pipeline, PipelineStatus.PUBLISHED)
    pipeline["published_at"] = now()
    write_json(pipeline_path, pipeline)

    try:
        memory.sync_target(repo_name, workspace=workspace, logger=logger)
    except Exception as exc:  # noqa: BLE001
        logger.warn(f"memory sync failed: {exc}")

    logger.info(f"DONE: {pr_url}")
    return 0, report

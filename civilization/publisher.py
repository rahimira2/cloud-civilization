"""Publisher: publish a reviewed branch as a Pull Request after explicit human approval."""

from __future__ import annotations

import json
import re
import time
from typing import Any

from . import attestations, governance, ledger, memory, notify, pqc_ops, pqc_policy
from . import report as report_module
from .common import (
    ROOT,
    CivilizationError,
    Logger,
    hooks_disabled_args,
    now,
    parse_github_repo,
    read_json,
    read_json_strict,
    relpath,
    resolve_base_branch,
    resolve_workspace,
    run_command,
    write_json,
)
from .pqcrypto import PQCryptoError
from .sandbox import current_security_policy
from .state import PipelineStatus, transition
from .workorder import WorkOrderError, load_work_order, workorder_digest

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


def _merge_unique(*groups) -> list[str]:
    seen: set[str] = set()
    merged: list[str] = []
    for group in groups:
        for item in group or []:
            value = str(item).strip()
            if value and value not in seen:
                seen.add(value)
                merged.append(value)
    return merged


def _list_prs(upstream: str, head: str) -> list[dict]:
    code, out, err = _run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            upstream,
            "--head",
            head,
            "--state",
            "all",
            "--json",
            "url,number,title,state,mergedAt",
        ]
    )
    if code != 0:
        raise PublisherError(
            f"could not list existing pull requests for {head}: {err.strip() or out.strip()}"
        )
    try:
        data = json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        raise PublisherError(f"could not parse gh pr list output for {head}") from exc
    if not isinstance(data, list):
        raise PublisherError(f"unexpected gh pr list output for {head}")
    return data


def wait_for_fork(
    repo_dir,
    branch: str,
    logger: Logger | None = None,
    attempts: int = 6,
    delay: int = 4,
    force_with_lease: bool = True,
) -> tuple[bool, str, str]:
    last = ("", "")
    push_cmd = ["git", *hooks_disabled_args(repo_dir), "push"]
    if force_with_lease:
        push_cmd.append("--force-with-lease")
    push_cmd += ["-u", "fork", branch]
    for attempt in range(1, attempts + 1):
        code, out, err = _run(push_cmd, cwd=repo_dir, timeout=300)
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


def fetch_feedback(
    repo_name: str,
    upstream: str | None = None,
    pr_number: int | None = None,
    workspace=None,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Read PR comments/reviews from GitHub and save them for the next cycle."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="PUBLISHER")
    publish = read_json(workspace / f"{repo_name}-publish-report.json") or {}
    if not isinstance(publish, dict):
        publish = {}
    upstream = upstream or publish.get("upstream")
    if pr_number is None:
        pr_number = publish.get("pr_number")
    if not upstream or not pr_number:
        raise PublisherError(
            f"no published PR recorded for '{repo_name}'; pass --upstream and --pr-number"
        )

    code, out, err = _run(
        [
            "gh",
            "pr",
            "view",
            str(pr_number),
            "--repo",
            upstream,
            "--json",
            "number,url,title,state,comments,reviews",
        ],
        timeout=120,
    )
    if code != 0:
        raise PublisherError(
            f"could not read PR #{pr_number} from {upstream}: {err.strip() or out.strip()}"
        )
    try:
        data = json.loads(out or "{}")
    except json.JSONDecodeError as exc:
        raise PublisherError(f"could not parse gh pr view output for PR #{pr_number}") from exc

    def author_login(entry) -> str:
        author = entry.get("author")
        if isinstance(author, dict):
            return str(author.get("login") or "unknown")
        return str(author or "unknown")

    items = []
    for comment in data.get("comments") or []:
        if not isinstance(comment, dict):
            continue
        items.append(
            {
                "source": "comment",
                "author": author_login(comment),
                "state": None,
                "body": comment.get("body") or "",
                "at": comment.get("createdAt"),
                "url": comment.get("url"),
            }
        )
    for review in data.get("reviews") or []:
        if not isinstance(review, dict):
            continue
        items.append(
            {
                "source": "review",
                "author": author_login(review),
                "state": review.get("state"),
                "body": review.get("body") or "",
                "at": review.get("submittedAt"),
                "url": review.get("url"),
            }
        )
    items.sort(key=lambda item: item.get("at") or "")
    changes_requested = any(
        str(item.get("state") or "").upper() == "CHANGES_REQUESTED" for item in items
    )
    feedback = {
        "repo_name": repo_name,
        "upstream": upstream,
        "pr_number": data.get("number") or pr_number,
        "pr_url": data.get("url") or publish.get("pr_url"),
        "title": data.get("title"),
        "state": data.get("state"),
        "fetched_at": now(),
        "comments_count": len(data.get("comments") or []),
        "reviews_count": len(data.get("reviews") or []),
        "changes_requested": changes_requested,
        "items": items,
    }
    out_path = workspace / f"{repo_name}-pr-feedback.json"
    write_json(out_path, feedback)
    logger.info(
        f"PR feedback: {feedback['comments_count']} comment(s), {feedback['reviews_count']} review(s), "
        f"changes_requested={changes_requested}"
    )
    logger.info(f"Feedback saved to: {relpath(out_path)}")
    return 0, feedback


def publish(
    repo_name: str,
    approved: bool = False,
    base: str = "auto",
    fork_name: str | None = None,
    dry_run: bool = False,
    draft: bool = False,
    labels: list[str] | None = None,
    reviewers: list[str] | None = None,
    auto_rebase: bool = False,
    update_existing: bool = True,
    workspace=None,
    logger: Logger | None = None,
    workorder_pubkey: Any = None,
    workorder_ed25519_pubkey: Any = None,
    state_dir=None,
) -> tuple[int, dict]:
    """Publish a reviewed branch as a PR after explicit approval; return (exit_code, report)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="PUBLISHER")
    gov_policy = governance.current_policy()
    gov_mode = gov_policy["mode"]
    governed = governance.requires_attestations(gov_policy)

    if governed:
        if approved:
            logger.warn(
                "--approved is ignored in governance mode "
                f"'{gov_mode}'; a verified signed human approval attestation is required"
            )
    else:
        if not approved:
            raise PublisherError("publishing requires explicit human approval (--approved)")
        logger.warn(
            "--approved is deprecated and runs only in legacy/local governance mode; "
            "use signed review/approval attestations with [governance] mode = 'governed'"
        )

    repo_dir = workspace / repo_name
    if not (repo_dir / ".git").exists():
        raise PublisherError(f"{relpath(repo_dir)} is not a git repository")

    pipeline_path = workspace / f"{repo_name}-pipeline.json"
    review_path = workspace / f"{repo_name}-review-report.json"
    publish_path = workspace / f"{repo_name}-publish-report.json"
    workorder_path = WORKORDERS / repo_name / "workorder.json"

    def read_gate_json(path, label: str) -> dict:
        # SEC-10: security-gate artifacts are read bounded and fail closed on corruption.
        try:
            data = read_json_strict(path)
        except CivilizationError as exc:
            raise PublisherError(f"{label} is missing or unreadable: {exc}") from exc
        if not isinstance(data, dict):
            raise PublisherError(f"{label} must be a JSON object: {relpath(path)}")
        return data

    pipeline = read_gate_json(pipeline_path, "pipeline state")
    review = read_gate_json(review_path, "review report")
    security_policy = current_security_policy()
    effective_allow_external = bool(security_policy["allow_external_templates"])
    if not workorder_path.exists():
        raise PublisherError(f"no Work Order found at {relpath(workorder_path)}")
    try:
        workorder = (
            load_work_order(workorder_path, allow_external_templates=True)
            if effective_allow_external
            else load_work_order(workorder_path)
        )
    except WorkOrderError as exc:
        raise PublisherError(str(exc)) from exc

    trust_keys = pqc_ops.resolve_trusted_pubkeys(workorder_pubkey)
    ed25519_trust_keys = pqc_ops.resolve_trusted_ed25519_pubkeys(workorder_ed25519_pubkey)
    has_trust = bool(trust_keys or ed25519_trust_keys)
    policy = pqc_policy.current_policy()
    signed = isinstance(workorder.get("signature"), dict)
    workorder_signature = None
    if has_trust:
        try:
            workorder_signature = pqc_ops.verify_workorder_file(
                workorder_path,
                trust_keys,
                ed25519_key_path=ed25519_trust_keys,
            )
        except PQCryptoError as exc:
            raise PublisherError(f"Work Order signature verification failed: {exc}") from exc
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
        raise PublisherError(str(exc)) from exc
    if pqc_policy.signature_status(workorder_signature) == "unverified" and policy[
        "allow_unverified_signatures"
    ]:
        logger.warn(
            "Work Order signature is unverified and was explicitly acknowledged by policy "
            "(allow_unverified_signatures=true)"
        )

    # --- Gate 1: pipeline status -------------------------------------------
    status = pipeline.get("status")
    if status == PipelineStatus.PUBLISHED.value:
        try:
            existing = read_json_strict(publish_path, missing_ok=True)
        except CivilizationError as exc:
            raise PublisherError(f"publish report is unreadable: {exc}") from exc
        existing = existing if isinstance(existing, dict) else {}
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
    untracked_code, untracked_out, _ = _run(
        ["git", "status", "--porcelain", "--untracked-files=all"], cwd=repo_dir
    )
    untracked = (
        [line[3:].strip() for line in untracked_out.splitlines() if line.startswith("?? ")]
        if untracked_code == 0
        else []
    )
    if untracked:
        logger.warn(
            f"working tree has {len(untracked)} untracked file(s); they are not committed or "
            "published (see report 'untracked_files')"
        )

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

    # --- Gate: commit- and Work-Order-bound review approval -----------------
    head_result = _run(["git", "rev-parse", "--verify", "HEAD"], cwd=repo_dir)
    if head_result[0] != 0 or not head_result[1].strip():
        raise PublisherError("could not resolve current HEAD commit")
    head_sha = head_result[1].strip()
    base_sha = base_check[1].strip()
    try:
        current_workorder_sha256 = workorder_digest(
            workorder_path, allow_external_templates=effective_allow_external
        )
    except WorkOrderError as exc:
        raise PublisherError(f"could not hash Work Order for approval binding: {exc}") from exc

    reviewed_head = review.get("head_commit")
    reviewed_base = review.get("base_commit")
    reviewed_workorder = review.get("workorder_sha256")
    if not reviewed_head or not reviewed_base or not reviewed_workorder:
        raise PublisherError(
            "review report is not bound to a commit and Work Order "
            "(missing head_commit/base_commit/workorder_sha256); "
            "re-run 'civilization review' before publishing"
        )
    if reviewed_head != head_sha:
        raise PublisherError(
            f"reviewed commit {reviewed_head[:12]} does not match current HEAD {head_sha[:12]}; "
            "code changed since review; re-run review before publishing"
        )
    if reviewed_base != base_sha:
        raise PublisherError(
            f"review base commit {reviewed_base[:12]} does not match current "
            f"'{resolved_base}' ({base_sha[:12]}); base changed since review; re-run review"
        )
    if reviewed_workorder != current_workorder_sha256:
        raise PublisherError(
            "Work Order changed since the review report was created; "
            "re-run review before publishing"
        )
    if review.get("branch") not in (None, branch):
        raise PublisherError(
            f"review was for branch '{review.get('branch')}', expected '{branch}'"
        )

    # --- Governed mode: verify signed review + human approval attestations --
    gov_verification: dict[str, Any] | None = None
    if governed:
        try:
            gov_verification = attestations.verify_publish_authorization(
                repo_name=repo_name,
                branch=branch,
                head_commit=head_sha,
                base_commit=base_sha,
                workorder_sha256=current_workorder_sha256,
                review_report=review,
                state_dir=state_dir,
                policy=gov_policy,
            )
        except attestations.AttestationError as exc:
            raise PublisherError(
                f"governed publication denied: {exc}", code=exc.code, hint=exc.hint
            ) from exc
        logger.info(
            f"Governed approval verified: review={gov_verification['review_attestation_id']} "
            f"({gov_verification['reviewer_actor_id']}), "
            f"approval={gov_verification['approval_attestation_id']} "
            f"({gov_verification['approver_actor_id']}), "
            f"ledger_seq={gov_verification['approval_ledger_seq']}"
        )
        try:
            governance.record_policy_decision(
                gov_policy,
                actor_id="system:publisher",
                subject_ids=[repo_name, gov_verification["approval_attestation_id"]],
                decision="allow",
                input_data={
                    "repo_name": repo_name,
                    "branch": branch,
                    "head_commit": head_sha,
                    "base_commit": base_sha,
                    "workorder_sha256": current_workorder_sha256,
                    "review_attestation_sha256": gov_verification["review_attestation_sha256"],
                    "approval_attestation_sha256": gov_verification["approval_attestation_sha256"],
                },
                rationale=f"governed publication verification passed ({gov_mode})",
                state_dir=state_dir,
                ledger=ledger.AuditLedger(state_dir),
                allow_reference=bool(gov_policy["allow_reference_signatures"]),
                actor_kind="system",
            )
        except Exception as exc:  # noqa: BLE001 - fail closed if policy audit cannot be written
            raise PublisherError(
                f"cannot record publish policy decision: {exc}"
            ) from exc

    # Refresh the upstream base and make sure it has not moved underneath us.
    code, _, fetch_err = _run(["git", "fetch", "origin", resolved_base], cwd=repo_dir, timeout=180)
    if code != 0:
        raise PublisherError(f"git fetch origin {resolved_base} failed: {fetch_err.strip()}")
    code, local_base, _ = _run(["git", "rev-parse", resolved_base], cwd=repo_dir)
    code2, remote_base, _ = _run(["git", "rev-parse", f"origin/{resolved_base}"], cwd=repo_dir)
    if code == 0 and code2 == 0 and local_base.strip() != remote_base.strip():
        local_sha = local_base.strip()[:7]
        remote_sha = remote_base.strip()[:7]
        if not auto_rebase:
            raise PublisherError(
                f"upstream '{resolved_base}' advanced since the branch was built "
                f"(local {local_sha}, remote {remote_sha}); rebase onto origin/{resolved_base} "
                "and re-run review, or pass --auto-rebase"
            )
        if dry_run:
            raise PublisherError(
                f"upstream '{resolved_base}' advanced (local {local_sha}, remote {remote_sha}); "
                "--auto-rebase would rewrite the reviewed commit in a dry run; "
                "run publish --auto-rebase without --dry-run to rebase, then re-run review"
            )
        logger.info(
            f"upstream '{resolved_base}' advanced (local {local_sha}, remote {remote_sha}); "
            f"rebasing '{branch}' onto origin/{resolved_base} ..."
        )
        rebase = _run(
            ["git", *hooks_disabled_args(repo_dir), "rebase", f"origin/{resolved_base}"],
            cwd=repo_dir,
            timeout=300,
        )
        if rebase[0] != 0:
            _run(
                ["git", *hooks_disabled_args(repo_dir), "rebase", "--abort"],
                cwd=repo_dir,
                timeout=120,
            )
            detail = (rebase[2] or rebase[1]).strip()
            raise PublisherError(
                f"automatic rebase onto origin/{resolved_base} failed: {detail}; "
                "resolve the conflicts manually and re-run review"
            )
        # Keep the local base ref in sync with the rebased branch's new base.
        _run(
            [
                "git",
                *hooks_disabled_args(repo_dir),
                "update-ref",
                f"refs/heads/{resolved_base}",
                remote_base.strip(),
            ],
            cwd=repo_dir,
        )
        code, new_head, _ = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
        new_short = new_head.strip()[:12] if code == 0 and new_head.strip() else "new commit"
        raise PublisherError(
            f"rebased '{branch}' onto origin/{resolved_base} (new HEAD {new_short}); "
            f"the approval and review were bound to {head_sha[:12]} and are now stale; "
            "re-run review, then publish --approved again"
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

    # --- Existing PR check (open / closed / merged) -------------------------
    existing_prs = _list_prs(upstream, f"{fork_owner}:{branch}")
    open_pr = next(
        (pr for pr in existing_prs if str(pr.get("state", "")).upper() == "OPEN"),
        None,
    )
    merged_pr = next(
        (
            pr
            for pr in existing_prs
            if str(pr.get("state", "")).upper() == "MERGED" or pr.get("mergedAt")
        ),
        None,
    )
    closed_pr = next(
        (
            pr
            for pr in existing_prs
            if str(pr.get("state", "")).upper() == "CLOSED" and pr is not merged_pr
        ),
        None,
    )
    if merged_pr:
        raise PublisherError(
            f"a merged PR already exists for {fork_owner}:{branch}: {merged_pr.get('url')}"
        )
    if closed_pr and not open_pr:
        raise PublisherError(
            f"a closed PR already exists for {fork_owner}:{branch}: {closed_pr.get('url')}; "
            "refusing to open a duplicate"
        )

    draft_pr = bool(draft or workorder.get("pr_draft", False))
    merged_labels = _merge_unique(workorder.get("pr_labels"), labels)
    merged_reviewers = _merge_unique(workorder.get("pr_reviewers"), reviewers)

    # --- Plan summary -------------------------------------------------------
    title = workorder.get("pr_title") or workorder.get("commit_message", "").splitlines()[0]
    body = build_pr_body(workorder, review, repo_name)
    body_path = workspace / f"{repo_name}-pr-body.md"

    logger.info(f"Target  : {upstream}")
    logger.info(f"Branch  : {branch} -> {resolved_base}")
    logger.info(f"Fork    : {fork_full}")
    logger.info(f"Title   : {title}")
    if draft_pr:
        logger.info("Draft   : yes")
    if merged_labels:
        logger.info(f"Labels  : {', '.join(merged_labels)}")
    if merged_reviewers:
        logger.info(f"Reviewers: {', '.join(merged_reviewers)}")
    if open_pr:
        logger.info(f"Existing open PR: {open_pr.get('url')}")

    attestation_summary = None
    if gov_verification is not None:
        attestation_summary = {
            "review_attestation_id": gov_verification["review_attestation_id"],
            "review_attestation_sha256": gov_verification["review_attestation_sha256"],
            "reviewer_actor_id": gov_verification["reviewer_actor_id"],
            "review_ledger_seq": gov_verification["review_ledger_seq"],
            "approval_attestation_id": gov_verification["approval_attestation_id"],
            "approval_attestation_sha256": gov_verification["approval_attestation_sha256"],
            "approval_nonce": gov_verification.get("approval_nonce"),
            "approval_expires_at": gov_verification.get("approval_expires_at"),
            "approver_actor_id": gov_verification["approver_actor_id"],
            "approval_ledger_seq": gov_verification["approval_ledger_seq"],
            "checkpoint_verified": gov_verification["checkpoint_verified"],
        }
    plan = {
        "status": "dry_run",
        "repo_name": repo_name,
        "upstream": upstream,
        "fork": fork_full,
        "branch": branch,
        "base": resolved_base,
        "title": title,
        "pr_url": open_pr.get("url") if open_pr else None,
        "existing_pr": open_pr.get("url") if open_pr else None,
        "draft": draft_pr,
        "labels": merged_labels,
        "reviewers": merged_reviewers,
        "rebased": False,
        "auto_rebase": auto_rebase,
        "reviewed_commit": head_sha,
        "reviewed_base_commit": base_sha,
        "workorder_sha256": current_workorder_sha256,
        "workorder_signature": workorder_signature,
        "workorder_signature_status": pqc_policy.signature_status(workorder_signature),
        "workorder_signature_summary": pqc_policy.signature_summary(workorder_signature),
        "pqc_policy": pqc_policy.policy_summary(policy),
        "security_policy": security_policy,
        "allow_external_templates": effective_allow_external,
        "untracked_files": untracked,
        "governance_mode": gov_mode,
        "governance": governance.governance_summary(gov_policy),
        "attestations": attestation_summary,
    }
    if dry_run:
        try:
            ledger.record_event(
                "publish.dry_run",
                actor_id="system:publisher",
                actor_kind="system",
                subject_ids=[repo_name],
                payload={
                    "repo_name": repo_name,
                    "branch": branch,
                    "head_commit": head_sha,
                    "base_commit": base_sha,
                    "workorder_sha256": current_workorder_sha256,
                    "dry_run": True,
                    "governance_mode": gov_mode,
                    "attestations": attestation_summary,
                },
                state_dir=state_dir,
                required=governed,
                logger=logger,
                allow_reference=bool(gov_policy["allow_reference_signatures"]),
            )
        except ledger.LedgerError as exc:
            raise PublisherError(f"cannot record publish.dry_run ledger event: {exc}") from exc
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

    # Re-check the reviewed revision immediately before pushing.
    code, push_head, _ = _run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
    if code != 0 or push_head.strip() != head_sha:
        raise PublisherError(
            "HEAD changed during publication validation; aborting before push"
        )

    ok, push_out, push_err = wait_for_fork(repo_dir, branch, logger=logger)
    if not ok:
        raise PublisherError(
            f"failed to push '{branch}' to {fork_full}: {push_err.strip() or push_out.strip()}"
        )
    logger.info(f"pushed {branch} to {fork_full}")

    # --- Create PR (or update an existing open one) ------------------------
    pr_url = None
    pr_number = None
    updated_existing = False
    if open_pr:
        pr_url = open_pr.get("url")
        pr_number = open_pr.get("number")
        logger.info(f"open PR already exists: {pr_url}")
        if update_existing and pr_number is not None:
            body_path.parent.mkdir(parents=True, exist_ok=True)
            body_path.write_text(body, encoding="utf-8", newline="\n")
            edit_cmd = [
                "gh",
                "pr",
                "edit",
                str(pr_number),
                "--repo",
                upstream,
                "--title",
                title,
                "--body-file",
                str(body_path),
            ]
            for label in merged_labels:
                edit_cmd += ["--add-label", label]
            for reviewer in merged_reviewers:
                edit_cmd += ["--add-reviewer", reviewer]
            code, out, err = _run(edit_cmd, cwd=repo_dir, timeout=180)
            if code != 0:
                raise PublisherError(
                    f"failed to update existing PR {pr_url}: {err.strip() or out.strip()}"
                )
            updated_existing = True
            logger.info("updated existing PR body/title/metadata")
        else:
            logger.info(
                "updated_existing disabled; leaving the existing PR body and metadata unchanged"
            )
    else:
        body_path.parent.mkdir(parents=True, exist_ok=True)
        body_path.write_text(body, encoding="utf-8", newline="\n")
        create_cmd = [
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
        ]
        if draft_pr:
            create_cmd.append("--draft")
        for label in merged_labels:
            create_cmd += ["--label", label]
        for reviewer in merged_reviewers:
            create_cmd += ["--reviewer", reviewer]
        code, out, err = _run(create_cmd, cwd=repo_dir, timeout=180)
        if code != 0:
            raise PublisherError(f"failed to create PR: {err.strip() or out.strip()}")
        match = re.search(r"https://github\.com/[^\s]+/pull/\d+", out)
        pr_url = match.group(0) if match else out.strip().splitlines()[-1]
        num = re.search(r"/pull/(\d+)", pr_url)
        pr_number = int(num.group(1)) if num else None
        logger.info(f"PR created: {pr_url}")

    # --- Persist report, pipeline state, memory ----------------------------
    approved_at = now()
    report = {
        "repo_name": repo_name,
        "upstream": upstream,
        "fork": fork_full,
        "branch": branch,
        "base": resolved_base,
        "title": title,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "draft": draft_pr,
        "labels": merged_labels,
        "reviewers": merged_reviewers,
        "rebased": False,
        "updated_existing": updated_existing,
        "force_with_lease": True,
        "human_approved": True,
        "reviewed_commit": head_sha,
        "reviewed_base_commit": base_sha,
        "workorder_sha256": current_workorder_sha256,
        "approval": {
            "approved": True,
            "commit": head_sha,
            "base_commit": base_sha,
            "workorder_sha256": current_workorder_sha256,
            "reviewed_at": review.get("reviewed_at"),
            "approved_at": approved_at,
            **(
                {
                    "review_attestation_id": attestation_summary["review_attestation_id"],
                    "approval_attestation_id": attestation_summary["approval_attestation_id"],
                    "approval_attestation_sha256": attestation_summary["approval_attestation_sha256"],
                    "approver_actor_id": attestation_summary["approver_actor_id"],
                }
                if attestation_summary
                else {}
            ),
        },
        "governance_mode": gov_mode,
        "governance": governance.governance_summary(gov_policy),
        "attestations": attestation_summary,
        "workorder_signature": workorder_signature,
        "workorder_signature_status": pqc_policy.signature_status(workorder_signature),
        "workorder_signature_summary": pqc_policy.signature_summary(workorder_signature),
        "pqc_policy": pqc_policy.policy_summary(policy),
        "security_policy": security_policy,
        "allow_external_templates": effective_allow_external,
        "untracked_files": untracked,
        "published_at": approved_at,
    }
    write_json(publish_path, report)

    pipeline.setdefault("stages", []).append(
        {
            "name": "publish",
            "status": "published",
            "at": now(),
            "pr_url": pr_url,
            "fork": fork_full,
            "commit": head_sha,
        }
    )
    transition(pipeline, PipelineStatus.PUBLISHED)
    pipeline["published_at"] = now()
    write_json(pipeline_path, pipeline)
    try:
        ledger.record_event(
            "publish.completed",
            actor_id="system:publisher",
            actor_kind="system",
            subject_ids=[repo_name, branch],
            payload={
                "repo_name": repo_name,
                "upstream": upstream,
                "fork": fork_full,
                "branch": branch,
                "base": resolved_base,
                "head_commit": head_sha,
                "base_commit": base_sha,
                "workorder_sha256": current_workorder_sha256,
                "pr_url": pr_url,
                "pr_number": pr_number,
                "updated_existing": updated_existing,
                "governance_mode": gov_mode,
                "attestations": attestation_summary,
            },
            state_dir=state_dir,
            required=governed,
            logger=logger,
            allow_reference=bool(gov_policy["allow_reference_signatures"]),
        )
    except ledger.LedgerError as exc:
        raise PublisherError(f"cannot record publish.completed ledger event: {exc}") from exc

    try:
        memory.sync_target(repo_name, workspace=workspace, logger=logger)
    except Exception as exc:  # noqa: BLE001
        logger.warn(f"memory sync failed: {exc}")

    try:
        report_module.write_target_report(repo_name, workspace=workspace, logger=logger)
        report_module.write_dashboard(workspace=workspace, logger=logger)
    except Exception as exc:  # noqa: BLE001
        logger.warn(f"HTML report generation failed: {exc}")
    try:
        notifications = notify.send_notifications(
            repo_name,
            "published",
            workspace=workspace,
            logger=logger,
            extra={"pr_url": pr_url},
        )
        if notifications:
            report["notifications"] = notifications
            write_json(publish_path, report)
    except Exception as exc:  # noqa: BLE001
        logger.warn(f"notification failed: {exc}")

    logger.info(f"DONE: {pr_url}")
    return 0, report

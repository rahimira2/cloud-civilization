"""
PUBLISHER PROTOTYPE - Cloud Civilization
========================================
Publishes a reviewed branch as a Pull Request after an explicit human approval.

The civilization NEVER pushes on its own. This script refuses to run unless:
  1) the pipeline is waiting at the human gate (`awaiting_human_approval`),
  2) the Reviewer verdict is APPROVE with zero blocking findings, and
  3) the caller passes `--approved` (the human gate).

It forks the upstream repository into the authenticated user's account, pushes
the branch to that fork, opens a PR against the upstream base branch, updates
the pipeline state, and syncs collective memory.

Usage:
    python publisher_prototype.py <repo-name> --approved [--base master]
                                  [--fork-name NAME] [--dry-run]

Exit codes:
    0 -> PR created / already open
    1 -> refused or failed
"""

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # cloud-civilization/
WORKSPACE = ROOT / "workspace"
WORKORDERS = ROOT / "workorders"
MEMORY = ROOT / "core" / "memory.py"


def now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def run(cmd, cwd=None, timeout=300):
    try:
        result = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
        return result.returncode, result.stdout or "", result.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return -1, "", str(exc)


def fail(message):
    print(f"[PUBLISHER] REFUSED: {message}")
    sys.exit(1)


def parse_github_repo(url):
    match = re.search(r"github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$", (url or "").strip())
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


def build_pr_body(workorder, review, repo_name):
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
    test_ok = test_result.get("exit_code") == 0
    stats = review.get("stats") or {}
    verdict = review.get("verdict", "UNKNOWN")
    blocking = review.get("blocking_count", 0)

    return (
        "## Summary\n\n"
        f"{summary}\n\n"
        "## Verification\n\n"
        f"- Test suite: `{test_cmd}` {'passed' if test_ok else 'failed'}\n"
        f"- Reviewer verdict: **{verdict}** ({blocking} blocking findings)\n"
        f"- Diff: {stats.get('files_changed', '?')} files changed, "
        f"{stats.get('lines_added', '?')} lines added\n\n"
        "---\n"
        "Prepared by the Cloud Civilization autonomous repair pipeline and "
        "explicitly approved by a human before publication.\n"
    )


def wait_for_fork(repo_dir, fork_full, branch, attempts=6, delay=4):
    last = ("", "")
    for attempt in range(1, attempts + 1):
        code, out, err = run(
            ["git", "push", "-u", "fork", branch], cwd=repo_dir, timeout=300
        )
        if code == 0:
            return True, out, err
        last = (out, err)
        print(f"[PUBLISHER] push attempt {attempt}/{attempts} failed; retrying in {delay}s ...")
        time.sleep(delay)
    return False, last[0], last[1]


def main():
    parser = argparse.ArgumentParser(description="Publisher prototype of the Cloud Civilization")
    parser.add_argument("repo_name", help="Workspace directory name of the target repo")
    parser.add_argument("--approved", action="store_true",
                        help="Explicit human approval to publish (required)")
    parser.add_argument("--base", default="master", help="Upstream base branch (default: master)")
    parser.add_argument("--fork-name", help="Override the fork repository name")
    parser.add_argument("--dry-run", action="store_true",
                        help="Validate and print the plan without pushing or opening a PR")
    args = parser.parse_args()

    if not args.approved:
        fail("publishing requires explicit human approval (--approved)")

    repo_name = args.repo_name
    repo_dir = WORKSPACE / repo_name
    if not (repo_dir / ".git").exists():
        fail(f"{repo_dir} is not a git repository")

    pipeline_path = WORKSPACE / f"{repo_name}-pipeline.json"
    review_path = WORKSPACE / f"{repo_name}-review-report.json"
    publish_path = WORKSPACE / f"{repo_name}-publish-report.json"
    workorder_path = WORKORDERS / repo_name / "workorder.json"

    pipeline = read_json(pipeline_path) or {}
    review = read_json(review_path) or {}
    workorder = read_json(workorder_path) or {}
    if not workorder:
        fail(f"no Work Order found at {workorder_path}")

    # --- Gate 1: pipeline status -------------------------------------------
    status = pipeline.get("status")
    if status == "published":
        existing = read_json(publish_path) or {}
        print(f"[PUBLISHER] already published: {existing.get('pr_url', 'unknown PR')}")
        sys.exit(0)
    if status != "awaiting_human_approval":
        fail(f"pipeline status is '{status}', expected 'awaiting_human_approval'")

    # --- Gate 2: review verdict --------------------------------------------
    if review.get("verdict") != "APPROVE" or review.get("blocking_count", 0) != 0:
        fail(f"review verdict is '{review.get('verdict')}' with "
             f"{review.get('blocking_count')} blocking findings; cannot publish")

    # --- Repository state ---------------------------------------------------
    upstream = parse_github_repo(workorder.get("target_repo") or pipeline.get("repo_url"))
    if not upstream:
        fail("could not determine upstream owner/repo")

    branch = workorder.get("branch")
    code, current, err = run(["git", "branch", "--show-current"], cwd=repo_dir)
    current = current.strip()
    if code != 0 or not current:
        fail(f"could not read current branch: {err}")
    if current != branch:
        fail(f"workspace is on branch '{current}', expected '{branch}'")

    code, dirty, _ = run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo_dir)
    if code != 0 or dirty.strip():
        fail("working tree has uncommitted tracked changes")

    code, ahead, _ = run(["git", "rev-list", "--count", f"{args.base}..HEAD"], cwd=repo_dir)
    if code != 0 or not ahead.strip().isdigit() or int(ahead.strip()) == 0:
        fail(f"branch '{branch}' has no commits ahead of '{args.base}'")

    # Refresh the upstream base and make sure it has not moved underneath us.
    code, _, fetch_err = run(["git", "fetch", "origin", args.base], cwd=repo_dir, timeout=180)
    if code != 0:
        fail(f"git fetch origin {args.base} failed: {fetch_err}")
    code, local_base, _ = run(["git", "rev-parse", args.base], cwd=repo_dir)
    code2, remote_base, _ = run(["git", "rev-parse", f"origin/{args.base}"], cwd=repo_dir)
    if code == 0 and code2 == 0 and local_base.strip() != remote_base.strip():
        fail(f"upstream '{args.base}' advanced since the branch was built; re-run the pipeline")

    # --- Fork identity ------------------------------------------------------
    code, fork_owner, err = run(["gh", "api", "user", "--jq", ".login"])
    if code != 0 or not fork_owner.strip():
        fail(f"could not determine authenticated GitHub user: {err}")
    fork_owner = fork_owner.strip()

    upstream_name = upstream.split("/", 1)[1]
    fork_name = args.fork_name or workorder.get("fork_name") or upstream_name
    fork_full = f"{fork_owner}/{fork_name}"
    fork_url = f"https://github.com/{fork_full}.git"

    # --- Plan summary -------------------------------------------------------
    title = workorder.get("pr_title") or workorder.get("commit_message", "").splitlines()[0]
    body = build_pr_body(workorder, review, repo_name)
    body_path = WORKSPACE / f"{repo_name}-pr-body.md"

    print(f"[PUBLISHER] Target  : {upstream}")
    print(f"[PUBLISHER] Branch  : {branch} -> {args.base}")
    print(f"[PUBLISHER] Fork    : {fork_full}")
    print(f"[PUBLISHER] Title   : {title}")

    if args.dry_run:
        print("[PUBLISHER] DRY RUN: validation passed; nothing pushed or created.")
        sys.exit(0)

    # --- Ensure fork exists -------------------------------------------------
    code, out, _ = run(
        ["gh", "repo", "view", fork_full, "--json", "nameWithOwner,isFork,parent"]
    )
    if code == 0:
        info = json.loads(out)
        parent = (info.get("parent") or {}).get("nameWithOwner")
        if not info.get("isFork") or parent != upstream:
            fail(f"existing repository {fork_full} is not a fork of {upstream} (parent={parent})")
        print(f"[PUBLISHER] fork already exists: {fork_full}")
    else:
        code, out, err = run(
            ["gh", "api", "--method", "POST", f"repos/{upstream}/forks",
             "-f", f"name={fork_name}", "-F", "default_branch_only=true"],
            timeout=180,
        )
        if code != 0:
            fail(f"failed to fork {upstream}: {err.strip() or out.strip()}")
        print(f"[PUBLISHER] forked {upstream} -> {fork_full}")

    # --- Attach fork remote and push ---------------------------------------
    code, out, _ = run(["git", "remote", "get-url", "fork"], cwd=repo_dir)
    if code == 0:
        if out.strip() != fork_url:
            code, _, err = run(["git", "remote", "set-url", "fork", fork_url], cwd=repo_dir)
            if code != 0:
                fail(f"could not update fork remote: {err}")
    else:
        code, _, err = run(["git", "remote", "add", "fork", fork_url], cwd=repo_dir)
        if code != 0:
            fail(f"could not add fork remote: {err}")

    ok, push_out, push_err = wait_for_fork(repo_dir, fork_full, branch)
    if not ok:
        fail(f"failed to push '{branch}' to {fork_full}: {push_err.strip() or push_out.strip()}")
    print(f"[PUBLISHER] pushed {branch} to {fork_full}")

    # --- Create PR (or reuse an existing open one) -------------------------
    pr_url = None
    pr_number = None
    code, out, err = run(
        ["gh", "pr", "list", "--repo", upstream, "--head", f"{fork_owner}:{branch}",
         "--state", "open", "--json", "url,number,title"]
    )
    if code == 0 and out.strip():
        try:
            existing = json.loads(out)
            if existing:
                pr_url = existing[0].get("url")
                pr_number = existing[0].get("number")
                print(f"[PUBLISHER] open PR already exists: {pr_url}")
        except json.JSONDecodeError:
            pass

    if not pr_url:
        body_path.write_text(body, encoding="utf-8")
        code, out, err = run(
            ["gh", "pr", "create", "--repo", upstream, "--base", args.base,
             "--head", f"{fork_owner}:{branch}", "--title", title,
             "--body-file", str(body_path)],
            cwd=repo_dir, timeout=180,
        )
        if code != 0:
            fail(f"failed to create PR: {err.strip() or out.strip()}")
        match = re.search(r"https://github\.com/[^\s]+/pull/\d+", out)
        pr_url = match.group(0) if match else out.strip().splitlines()[-1]
        num = re.search(r"/pull/(\d+)", pr_url)
        pr_number = int(num.group(1)) if num else None
        print(f"[PUBLISHER] PR created: {pr_url}")

    # --- Persist report, pipeline state, memory ----------------------------
    report = {
        "repo_name": repo_name,
        "upstream": upstream,
        "fork": fork_full,
        "branch": branch,
        "base": args.base,
        "title": title,
        "pr_url": pr_url,
        "pr_number": pr_number,
        "human_approved": True,
        "published_at": now(),
    }
    write_json(publish_path, report)

    pipeline.setdefault("stages", []).append({
        "name": "publish",
        "status": "published",
        "at": now(),
        "pr_url": pr_url,
        "fork": fork_full,
    })
    pipeline["status"] = "published"
    pipeline["published_at"] = now()
    write_json(pipeline_path, pipeline)

    try:
        subprocess.run(
            [sys.executable, str(MEMORY), "sync", repo_name],
            capture_output=True, text=True, timeout=120,
        )
    except Exception:  # noqa: BLE001
        pass

    print(f"[PUBLISHER] DONE: {pr_url}")
    sys.exit(0)


if __name__ == "__main__":
    main()

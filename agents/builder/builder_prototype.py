"""
BUILDER PROTOTYPE - Cloud Civilization
======================================
Executes a Work Order (JSON) against a cloned repository:

1. Creates/switches to an isolated branch.
2. Writes the specified files.
3. Runs verification commands (tests/build).
4. Commits only the specified files if every command passes.
5. Emits a patch file and a build report.

Usage:
    python builder_prototype.py <work-order.json>
"""

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[2] / "workspace"


def run(cmd, cwd, timeout=600):
    started = time.time()
    try:
        result = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", shell=isinstance(cmd, str),
        )
        return {
            "command": cmd if isinstance(cmd, str) else " ".join(cmd),
            "exit_code": result.returncode,
            "stdout": (result.stdout or "")[-4000:],
            "stderr": (result.stderr or "")[-4000:],
            "seconds": round(time.time() - started, 2),
        }
    except subprocess.TimeoutExpired:
        return {
            "command": cmd if isinstance(cmd, str) else " ".join(cmd),
            "exit_code": -1,
            "stdout": "",
            "stderr": f"Timed out after {timeout}s",
            "seconds": round(time.time() - started, 2),
        }


def git(repo, *args, timeout=120):
    return run(["git", *args], cwd=repo, timeout=timeout)


def safe_target(repo_dir, rel_path):
    """Resolve a work-order path and refuse anything escaping the repo."""
    target = (repo_dir / rel_path).resolve()
    repo_resolved = repo_dir.resolve()
    if repo_resolved not in target.parents and target != repo_resolved:
        raise ValueError(f"Refusing to write outside the repository: {rel_path}")
    return target


def main():
    if len(sys.argv) != 2:
        print("Usage: python builder_prototype.py <work-order.json>")
        sys.exit(1)

    work_order_path = Path(sys.argv[1])
    order = json.loads(work_order_path.read_text(encoding="utf-8"))

    repo_name = order["repo_name"]
    repo_dir = WORKSPACE / repo_name
    branch = order["branch"]
    commit_message = order["commit_message"]
    files = order.get("files", [])
    commands = order.get("commands", [])

    report = {
        "work_order": str(work_order_path),
        "target_repo": order.get("target_repo"),
        "repo_dir": str(repo_dir),
        "branch": branch,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "failed",
        "steps": [],
    }

    def step(name, result):
        report["steps"].append({"name": name, **result})
        ok = result.get("exit_code", 1) == 0
        print(f"[BUILDER] {name}: {'OK' if ok else 'FAILED'}")
        if not ok:
            print((result.get("stderr") or result.get("stdout") or "")[-1500:])
        return ok

    # 0) Validate the repository
    if not (repo_dir / ".git").exists():
        print(f"[BUILDER] FATAL: {repo_dir} is not a git repository")
        sys.exit(1)

    # 1) Branch
    current = git(repo_dir, "branch", "--show-current")
    if current["stdout"].strip() == branch:
        print(f"[BUILDER] Already on branch {branch}")
    else:
        exists = git(repo_dir, "rev-parse", "--verify", f"refs/heads/{branch}")
        checkout_args = ("checkout", branch) if exists["exit_code"] == 0 else ("checkout", "-b", branch)
        checkout = git(repo_dir, *checkout_args)
        if not step("checkout branch", checkout):
            report["status"] = "failed"
            write_report(report, repo_name)
            sys.exit(1)

    # 2) Write files (inline "content" or "from" a template next to the work order)
    written = []
    order_dir = work_order_path.resolve().parent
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
        print(f"[BUILDER] wrote {entry['path']}")

    # 2b) Delete paths (staged removals)
    removed = []
    for rel_path in order.get("delete", []):
        target = safe_target(repo_dir, rel_path)
        if not target.exists():
            continue
        rm = git(repo_dir, "rm", "-r", "--quiet", "--", rel_path)
        if rm["exit_code"] != 0:
            step(f"git rm {rel_path}", rm)
            report["status"] = "failed"
            write_report(report, repo_name)
            sys.exit(1)
        removed.append(rel_path)
        print(f"[BUILDER] removed {rel_path}")

    report["files_written"] = written
    report["files_removed"] = removed

    # 3) Verify
    all_passed = True
    for cmd in commands:
        result = run(cmd, cwd=repo_dir, timeout=order.get("command_timeout", 600))
        if not step(f"run: {cmd}", result):
            all_passed = False
            break

    if not all_passed:
        report["status"] = "failed_verification"
        report["files_written"] = written
        write_report(report, repo_name)
        print("[BUILDER] Verification failed. No commit was made.")
        sys.exit(1)

    # 4) Commit only the declared files
    add = git(repo_dir, "add", "--", *written)
    if not step("git add", add):
        report["status"] = "failed"
        write_report(report, repo_name)
        sys.exit(1)

    diff_check = git(repo_dir, "diff", "--cached", "--quiet")
    if diff_check["exit_code"] == 0:
        report["status"] = "no_changes"
        patch_path = WORKSPACE / f"{repo_name}-{branch.replace('/', '-')}.patch"
        if patch_path.exists():
            report["patch"] = str(patch_path)
        write_report(report, repo_name)
        print("[BUILDER] Nothing changed. Nothing to commit.")
        return

    commit = git(
        repo_dir, "-c", "user.name=Cloud Civilization",
        "-c", "user.email=civilization@localhost",
        "commit", "-m", commit_message,
    )
    if not step("git commit", commit):
        report["status"] = "failed"
        write_report(report, repo_name)
        sys.exit(1)

    # 5) Emit patch
    patch_path = WORKSPACE / f"{repo_name}-{branch.replace('/', '-')}.patch"
    patch = git(repo_dir, "format-patch", "-1", "--stdout")
    if patch["exit_code"] == 0:
        patch_path.write_text(patch["stdout"], encoding="utf-8")

    report["status"] = "committed"
    report["commit"] = git(repo_dir, "rev-parse", "--short", "HEAD")["stdout"].strip()
    report["patch"] = str(patch_path)
    write_report(report, repo_name)

    print(f"\n[BUILDER] DONE: branch '{branch}' committed ({report['commit']}).")
    print(f"[BUILDER] Patch: {patch_path}")


def write_report(report, repo_name):
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
    out = WORKSPACE / f"{repo_name}-build-report.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[BUILDER] Report: {out}")


if __name__ == "__main__":
    main()

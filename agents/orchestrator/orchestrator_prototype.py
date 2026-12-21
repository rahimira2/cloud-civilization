"""
ORCHESTRATOR PROTOTYPE - Cloud Civilization
===========================================
Drives a target repository through the civilization pipeline:

    analyze -> build -> review -> awaiting_human_approval

It never publishes. Publishing is gated by a human.

Usage:
    python orchestrator_prototype.py --repo-name <name> [--repo-url URL]
                                     [--base master] [--workorder PATH]
"""

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # cloud-civilization/
WORKSPACE = ROOT / "workspace"
AGENTS = ROOT / "agents"
WORKORDERS = ROOT / "workorders"


def now():
    return datetime.now(timezone.utc).isoformat()


def run_stage(cmd, timeout=1800):
    started = time.time()
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout,
        encoding="utf-8", errors="replace",
    )
    return {
        "exit_code": result.returncode,
        "stdout": (result.stdout or "")[-6000:],
        "stderr": (result.stderr or "")[-4000:],
        "seconds": round(time.time() - started, 2),
    }


def resolve_repo_url(repo_name, explicit_url):
    if explicit_url:
        return explicit_url
    blueprint = WORKSPACE / f"{repo_name}-blueprint.json"
    if blueprint.exists():
        try:
            data = json.loads(blueprint.read_text(encoding="utf-8"))
            if data.get("target_repo"):
                return data["target_repo"]
        except (json.JSONDecodeError, OSError):
            pass
    repo_dir = WORKSPACE / repo_name
    if (repo_dir / ".git").exists():
        result = subprocess.run(
            ["git", "remote", "get-url", "origin"], cwd=repo_dir,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        if result.returncode == 0:
            return result.stdout.strip()
    return None


def main():
    parser = argparse.ArgumentParser(description="Orchestrator prototype of the Cloud Civilization")
    parser.add_argument("--repo-name", required=True, help="Workspace directory name of the target repo")
    parser.add_argument("--repo-url", help="GitHub repository URL (auto-detected from blueprint or git remote)")
    parser.add_argument("--base", default="master", help="Base branch for review (default: master)")
    parser.add_argument("--workorder", help="Path to a Builder Work Order JSON")
    parser.add_argument("--force-analyze", action="store_true", help="Re-run the Architect even if a Blueprint exists")
    args = parser.parse_args()

    repo_name = args.repo_name
    repo_url = resolve_repo_url(repo_name, args.repo_url)
    state_path = WORKSPACE / f"{repo_name}-pipeline.json"

    state = {
        "repo_name": repo_name,
        "repo_url": repo_url,
        "base": args.base,
        "status": "running",
        "started_at": now(),
        "stages": [],
    }

    def save_state():
        state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")

    def finish(status):
        state["status"] = status
        state["finished_at"] = now()
        save_state()
        try:
            subprocess.run(
                [sys.executable, str(ROOT / "core" / "memory.py"), "sync", repo_name],
                capture_output=True, text=True, timeout=120,
            )
        except Exception:  # noqa: BLE001
            pass
        print(f"\n[ORCHESTRATOR] PIPELINE STATUS: {status}")
        print(f"[ORCHESTRATOR] State file: {state_path}")
        sys.exit(0 if status == "awaiting_human_approval" else 1)

    def add_stage(name, status, **extra):
        stage = {"name": name, "status": status, "at": now(), **extra}
        state["stages"].append(stage)
        save_state()
        print(f"[ORCHESTRATOR] stage '{name}' -> {status}")

    # ---------- Stage 1: ANALYZE ----------
    blueprint_path = WORKSPACE / f"{repo_name}-blueprint.json"
    if blueprint_path.exists() and not args.force_analyze:
        add_stage("analyze", "reused", artifact=str(blueprint_path))
    else:
        if not repo_url:
            add_stage("analyze", "failed", reason="No repository URL available")
            finish("analyze_failed")
        print(f"[ORCHESTRATOR] Running Architect on {repo_url} ...")
        result = run_stage([
            sys.executable, str(AGENTS / "architect" / "architect_prototype.py"),
            repo_url, "--name", repo_name,
        ])
        if result["exit_code"] != 0 or not blueprint_path.exists():
            add_stage("analyze", "failed", exit_code=result["exit_code"],
                      stderr=result["stderr"], stdout=result["stdout"])
            finish("analyze_failed")
        add_stage("analyze", "ok", artifact=str(blueprint_path), seconds=result["seconds"])

    # ---------- Stage 2: BUILD ----------
    workorder_path = Path(args.workorder) if args.workorder else WORKORDERS / repo_name / "workorder.json"
    if not workorder_path.exists():
        add_stage("build", "skipped_no_workorder",
                  reason=f"No Work Order found at {workorder_path}. "
                         "A Builder agent must derive one from the Blueprint.")
        finish("awaiting_builder_work_order")

    print(f"[ORCHESTRATOR] Running Builder with {workorder_path} ...")
    result = run_stage([
        sys.executable, str(AGENTS / "builder" / "builder_prototype.py"), str(workorder_path),
    ])
    build_report_path = WORKSPACE / f"{repo_name}-build-report.json"
    build_status = None
    if build_report_path.exists():
        try:
            build_status = json.loads(build_report_path.read_text(encoding="utf-8")).get("status")
        except (json.JSONDecodeError, OSError):
            pass
    if result["exit_code"] != 0 or build_status not in ("committed", "no_changes"):
        add_stage("build", "failed", exit_code=result["exit_code"],
                  build_status=build_status, stderr=result["stderr"], stdout=result["stdout"])
        finish("build_failed")
    add_stage("build", "ok", build_status=build_status, seconds=result["seconds"])

    # ---------- Stage 3: REVIEW ----------
    print("[ORCHESTRATOR] Running Reviewer ...")
    test_command = None
    if workorder_path.exists():
        try:
            wdoc = json.loads(workorder_path.read_text(encoding="utf-8"))
            commands = wdoc.get("commands") or []
            if commands:
                test_command = commands[0]
        except (json.JSONDecodeError, OSError):
            pass
    review_cmd = [
        sys.executable, str(AGENTS / "reviewer" / "reviewer_prototype.py"),
        repo_name, "--base", args.base,
    ]
    if test_command:
        review_cmd += ["--test-command", test_command]
    result = run_stage(review_cmd)
    review_report_path = WORKSPACE / f"{repo_name}-review-report.json"
    verdict = None
    if review_report_path.exists():
        try:
            verdict = json.loads(review_report_path.read_text(encoding="utf-8")).get("verdict")
        except (json.JSONDecodeError, OSError):
            pass
    if result["exit_code"] == 0 and verdict == "APPROVE":
        add_stage("review", "approved", verdict=verdict, seconds=result["seconds"])
    elif result["exit_code"] == 2 or verdict == "REQUEST_CHANGES":
        add_stage("review", "changes_requested", verdict=verdict,
                  stdout=result["stdout"], seconds=result["seconds"])
        finish("changes_requested")
    else:
        add_stage("review", "failed", exit_code=result["exit_code"],
                  verdict=verdict, stderr=result["stderr"], stdout=result["stdout"])
        finish("review_failed")

    # ---------- Stage 4: HUMAN GATE ----------
    patch = None
    if build_report_path.exists():
        try:
            patch = json.loads(build_report_path.read_text(encoding="utf-8")).get("patch")
        except (json.JSONDecodeError, OSError):
            pass
    add_stage("publish", "awaiting_human_approval",
              reason="The civilization never pushes on its own.",
              patch=patch)
    finish("awaiting_human_approval")


if __name__ == "__main__":
    main()

"""Workspace-wide status overview for Cloud Civilization targets."""

from __future__ import annotations

import time

from . import focus as focus_module
from . import memory
from .common import (
    CivilizationError,
    Logger,
    read_json,
    relpath,
    resolve_workspace,
)

_ARTIFACT_SUFFIXES = (
    ("blueprint", "-blueprint.json"),
    ("build", "-build-report.json"),
    ("review", "-review-report.json"),
    ("pipeline", "-pipeline.json"),
    ("publish", "-publish-report.json"),
    ("pqc_scan", "-pqc-report.json"),
    ("pqc_plan", "-pqc-plan.json"),
)


def _pqc_next_action(pqc_risk, pqc_findings, pqc_plan: dict) -> str:
    if not pqc_risk:
        return "-"
    if pqc_plan.get("migrations"):
        return "review the PQC migration plan and run: civilization pqc draft <path>"
    if pqc_findings:
        return "run: civilization pqc plan <path>"
    return "-"


def _next_action(status: str | None, pr_url: str | None, repo_name: str) -> str:
    if status == "awaiting_human_approval":
        return f"review the patch and report, then run: civilization publish {repo_name} --approved"
    if status == "published":
        return f"published PR: {pr_url}" if pr_url else "published"
    if status == "changes_requested":
        return f"update the Work Order and re-run orchestrate, or run: civilization resume {repo_name}"
    if status == "build_failed":
        return (
            "inspect the build report, fix the Work Order, and re-run orchestrate "
            f"or run: civilization resume {repo_name}"
        )
    if status == "review_failed":
        return f"inspect the review error and run: civilization resume {repo_name}"
    if status == "awaiting_builder_work_order":
        return f"write workorders/{repo_name}/workorder.json and re-run orchestrate"
    if status == "analyze_failed":
        return f"check the repository URL and run: civilization resume {repo_name}"
    if status == "running":
        return f"pipeline is running or was interrupted; run: civilization resume {repo_name}"
    if status == "analyzed":
        return "write a Work Order and run orchestrate"
    if status == "discovered":
        return "run analyze for this target"
    if status and status.startswith("reviewed_"):
        return "inspect the review report and publish if approved"
    if status and status.startswith("built_"):
        return "run review for this target"
    return "-"


def collect_status(workspace=None, memory_dir=None, repo_name: str | None = None) -> dict:
    """Collect pipeline/build/review/publish status for all known targets."""
    workspace = resolve_workspace(workspace)
    names: set[str] = set()
    for _, suffix in _ARTIFACT_SUFFIXES:
        for path in workspace.glob(f"*{suffix}"):
            name = path.name[: -len(suffix)]
            if name:
                names.add(name)

    data = memory.load(memory_dir)
    names.update(data.get("targets", {}).keys())
    if repo_name:
        if repo_name not in names:
            raise CivilizationError(f"No target found: {repo_name}")
        names = {repo_name}

    targets: list[dict] = []
    for name in sorted(names):
        artifacts = {}
        loaded: dict[str, dict] = {}
        for key, suffix in _ARTIFACT_SUFFIXES:
            path = workspace / f"{name}{suffix}"
            artifacts[key] = path.exists()
            loaded[key] = read_json(path) if path.exists() else {}
        blueprint = loaded["blueprint"] if isinstance(loaded["blueprint"], dict) else {}
        build = loaded["build"] if isinstance(loaded["build"], dict) else {}
        review = loaded["review"] if isinstance(loaded["review"], dict) else {}
        pipeline = loaded["pipeline"] if isinstance(loaded["pipeline"], dict) else {}
        publish = loaded["publish"] if isinstance(loaded["publish"], dict) else {}
        pqc_scan = loaded["pqc_scan"] if isinstance(loaded["pqc_scan"], dict) else {}
        pqc_plan = loaded["pqc_plan"] if isinstance(loaded["pqc_plan"], dict) else {}
        memory_entry = data.get("targets", {}).get(name, {}) or {}
        pqc_risk = pqc_scan.get("quantum_risk") or pqc_plan.get("quantum_risk")
        pqc_findings = pqc_scan.get("finding_count")
        pqc_schemes = pqc_scan.get("schemes_detected") or pqc_plan.get("schemes_detected") or []

        status = pipeline.get("status")
        if not status:
            if publish.get("pr_url"):
                status = "published"
            elif review.get("verdict"):
                status = "reviewed_" + str(review["verdict"]).lower()
            elif build.get("status"):
                status = "built_" + str(build["status"])
            elif blueprint:
                status = "analyzed"
            else:
                status = memory_entry.get("status", "discovered")

        pr_url = publish.get("pr_url") or (memory_entry.get("publish") or {}).get("pr_url")
        targets.append(
            {
                "name": name,
                "status": status,
                "base": pipeline.get("base") or review.get("base") or publish.get("base"),
                "build_status": build.get("status"),
                "commit": build.get("commit"),
                "review_verdict": review.get("verdict"),
                "blocking_count": review.get("blocking_count"),
                "pr_url": pr_url,
                "published_at": publish.get("published_at"),
                "updated_at": pipeline.get("finished_at")
                or pipeline.get("started_at")
                or memory_entry.get("last_run"),
                "next_action": _next_action(status, pr_url, name),
                "pqc_risk": pqc_risk,
                "pqc_findings": pqc_findings,
                "pqc_schemes": pqc_schemes,
                "pqc_next_action": _pqc_next_action(pqc_risk, pqc_findings, pqc_plan),
                "artifacts": artifacts,
            }
        )

    return {
        "workspace": relpath(workspace),
        "focus": focus_module.get_focus(workspace=workspace),
        "count": len(targets),
        "targets": targets,
    }


def run_status(
    workspace=None,
    memory_dir=None,
    repo_name: str | None = None,
    logger: Logger | None = None,
    dashboard: bool = False,
) -> tuple[int, dict]:
    """Collect status and print a human-readable table; return (exit_code, report)."""
    logger = logger or Logger(prefix="STATUS")
    report = collect_status(workspace=workspace, memory_dir=memory_dir, repo_name=repo_name)
    logger.info("=== Cloud Civilization - Status ===")
    logger.info(f"Workspace: {report['workspace']}")
    if report.get("focus"):
        logger.info(f"Focus    : {focus_module.describe(report['focus'])}")
    logger.info(f"Targets  : {report['count']}")
    if not report["targets"]:
        logger.info("No targets found in the workspace or memory.")
        if dashboard:
            from . import report as report_module

            path = report_module.write_dashboard(workspace=workspace, memory_dir=memory_dir, logger=logger)
            report["dashboard"] = relpath(path)
        return 0, report

    name_width = max(len("NAME"), *(len(target["name"]) for target in report["targets"]))
    status_width = max(len("STATUS"), *(len(str(target["status"] or "-")) for target in report["targets"]))
    pqc_width = max(len("PQC"), *(len(str(target.get("pqc_risk") or "-")) for target in report["targets"]))
    logger.info(
        f"{'NAME':<{name_width}}  {'STATUS':<{status_width}}  {'PQC':<{pqc_width}}  BASE  BUILD  REVIEW  PR"
    )
    for target in report["targets"]:
        logger.info(
            f"{target['name']:<{name_width}}  {str(target['status'] or '-'):<{status_width}}  "
            f"{str(target.get('pqc_risk') or '-'):<{pqc_width}}  "
            f"{target.get('base') or '-'}  {target.get('build_status') or '-'}  "
            f"{target.get('review_verdict') or '-'}  {target.get('pr_url') or '-'}"
        )
    for target in report["targets"]:
        if target["next_action"] != "-":
            logger.info(f"  {target['name']}: {target['next_action']}")
        if target.get("pqc_next_action") and target["pqc_next_action"] != "-":
            logger.info(f"  {target['name']} [PQC]: {target['pqc_next_action']}")
    if dashboard:
        from . import report as report_module

        path = report_module.write_dashboard(workspace=workspace, memory_dir=memory_dir, logger=logger)
        report["dashboard"] = relpath(path)
    return 0, report


def run_watch(
    workspace=None,
    memory_dir=None,
    repo_name: str | None = None,
    interval: float = 5,
    iterations: int = 0,
    logger: Logger | None = None,
    dashboard: bool = False,
    sleep=None,
) -> tuple[int, dict]:
    """Refresh the status table (and optional dashboard) until interrupted or *iterations*."""
    logger = logger or Logger(prefix="STATUS")
    sleep = sleep or time.sleep
    last_report: dict = {"workspace": "", "count": 0, "targets": []}
    count = 0
    try:
        while iterations <= 0 or count < iterations:
            _, last_report = run_status(
                workspace=workspace,
                memory_dir=memory_dir,
                repo_name=repo_name,
                logger=logger,
                dashboard=dashboard,
            )
            count += 1
            if iterations > 0 and count >= iterations:
                break
            sleep(max(0.0, float(interval)))
    except KeyboardInterrupt:
        logger.info("Status watch stopped.")
    return 0, last_report

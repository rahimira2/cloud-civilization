"""Command-line interface for the Cloud Civilization."""

from __future__ import annotations

import argparse
import json

from . import (
    architect,
    builder,
    cleanup,
    doctor,
    drafter,
    loop,
    memory,
    orchestrator,
    pqc,
    pqcrypto,
    publisher,
    report,
    reviewer,
    scout,
    status,
)
from . import focus as focus_module
from .common import CivilizationError, Logger, emit_json, write_json


def _add_common_flags(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    workspace_default = argparse.SUPPRESS if suppress else None
    json_default = argparse.SUPPRESS if suppress else False
    verbose_default = argparse.SUPPRESS if suppress else False
    parser.add_argument(
        "--workspace",
        default=workspace_default,
        help="Workspace directory for cloned targets and artifacts (env: CLOUD_CIVILIZATION_WORKSPACE)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=json_default,
        help="Emit machine-readable JSON output",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=verbose_default,
        help="Enable verbose logging",
    )


def _add_container_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--container-sandbox",
        action="store_true",
        help="Run verification commands inside a network-isolated Docker/Podman container",
    )
    parser.add_argument(
        "--container-image",
        help="Container image used with --container-sandbox (default: python:3.12-slim)",
    )
    parser.add_argument(
        "--container-engine",
        default="auto",
        choices=("auto", "docker", "podman"),
        help="Container engine for --container-sandbox (default: auto)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="civilization",
        description="Cloud Civilization: a human-gated autonomous repair pipeline for GitHub repositories.",
    )
    _add_common_flags(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scout", help="Search GitHub for ripe repositories")
    _add_common_flags(p, suppress=True)
    p.add_argument("--limit", type=int, default=5, help="Number of repositories to fetch (default: 5)")
    p.add_argument("--query", default=scout.DEFAULT_QUERY, help="GitHub repository search query")

    p = sub.add_parser("analyze", help="Clone and analyze a repository into a Completion Blueprint")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_url", help="GitHub repository URL")
    p.add_argument("--name", help="Short name for the workspace directory")

    p = sub.add_parser("build", help="Execute a Work Order on a cloned repository")
    _add_common_flags(p, suppress=True)
    p.add_argument("workorder", help="Path to a Work Order JSON file")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate the Work Order and print the plan without changing files",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run verification commands under the sandbox allowlist with an isolated home/tmp",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)

    p = sub.add_parser("review", help="Audit a Builder branch against its base branch")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--base", default="auto", help="Base branch to diff against (default: auto-detect)")
    p.add_argument(
        "--test-command",
        action="append",
        help="Test/verification command to run (repeatable)",
    )
    p.add_argument(
        "--test-timeout",
        type=int,
        default=600,
        help="Timeout per test command in seconds (default: 600)",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run test commands under the sandbox allowlist with an isolated home/tmp",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)

    p = sub.add_parser("orchestrate", help="Run analyze -> build -> review and stop at the human gate")
    _add_common_flags(p, suppress=True)
    p.add_argument("--repo-name", required=True, help="Workspace directory name of the target repository")
    p.add_argument("--repo-url", help="GitHub repository URL (auto-detected from blueprint or git remote)")
    p.add_argument("--base", default="auto", help="Base branch for review (default: auto-detect)")
    p.add_argument("--workorder", help="Path to a Builder Work Order JSON")
    p.add_argument(
        "--force-analyze",
        action="store_true",
        help="Re-run the Architect even if a Blueprint exists",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run Builder and Reviewer commands under the sandbox allowlist",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)
    p.add_argument("--resume", action="store_true", help="Reuse the last good pipeline stages")
    p.add_argument(
        "--force-unlock",
        action="store_true",
        help="Break an existing workspace lock even if its owner appears alive",
    )
    p.add_argument(
        "--lock-stale-seconds",
        type=int,
        default=6 * 60 * 60,
        help="Consider a lock abandoned after this many seconds without updates (default: 21600)",
    )

    for resume_name in ("resume", "retry"):
        rp = sub.add_parser(
            resume_name,
            help="Resume an interrupted/failed pipeline for a target from its last good stage",
        )
        _add_common_flags(rp, suppress=True)
        rp.add_argument("repo_name", help="Workspace directory name of the target repository")
        rp.add_argument("--repo-url", help="GitHub repository URL (auto-detected)")
        rp.add_argument("--base", default="auto", help="Base branch for review (default: auto-detect)")
        rp.add_argument("--workorder", help="Path to a Builder Work Order JSON")
        rp.add_argument(
            "--sandbox",
            action="store_true",
            help="Run Builder and Reviewer commands under the sandbox allowlist",
        )
        rp.add_argument(
            "--allow-command",
            action="append",
            default=[],
            metavar="NAME",
            help="Extra executable name to allow in sandbox mode (repeatable)",
        )
        _add_container_flags(rp)
        rp.add_argument(
            "--force-unlock",
            action="store_true",
            help="Break an existing workspace lock even if its owner appears alive",
        )
        rp.add_argument(
            "--lock-stale-seconds",
            type=int,
            default=6 * 60 * 60,
            help="Consider a lock abandoned after this many seconds (default: 21600)",
        )

    p = sub.add_parser("draft", help="Generate a draft Work Order and context pack from a Blueprint")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--output", help="Where to write the draft Work Order JSON")
    p.add_argument(
        "--no-feedback",
        action="store_true",
        help="Do not include stored Pull Request feedback in the draft/context pack",
    )

    p = sub.add_parser("cleanup", help="Remove isolated sandboxes, stale locks, and temp files")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Limit cleanup to one target repository")
    p.add_argument(
        "--stale-seconds",
        type=int,
        default=6 * 60 * 60,
        help="Only remove locks older than this many seconds (default: 21600)",
    )

    p = sub.add_parser("publish", help="Publish a reviewed branch as a PR after explicit human approval")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--approved", action="store_true", help="Explicit human approval to publish (required)")
    p.add_argument("--base", default="auto", help="Upstream base branch (default: auto-detect)")
    p.add_argument("--fork-name", help="Override the fork repository name")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and print the plan without pushing or opening a PR",
    )
    p.add_argument("--draft", action="store_true", help="Create the Pull Request as a draft")
    p.add_argument(
        "--label",
        action="append",
        dest="labels",
        default=[],
        metavar="LABEL",
        help="Label to add to a new Pull Request (repeatable)",
    )
    p.add_argument(
        "--reviewer",
        action="append",
        dest="reviewers",
        default=[],
        metavar="LOGIN",
        help="GitHub login to request review from on a new Pull Request (repeatable)",
    )
    p.add_argument(
        "--auto-rebase",
        action="store_true",
        help="Rebase the branch onto origin/<base> if the upstream base advanced",
    )
    p.add_argument(
        "--no-update-existing",
        dest="update_existing",
        action="store_false",
        default=True,
        help="Leave an existing open PR's title/body/labels/reviewers untouched",
    )

    p = sub.add_parser("feedback", help="Read PR comments/reviews from GitHub for the next cycle")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--upstream", help="Upstream owner/repo (auto-detected from publish report)")
    p.add_argument("--pr-number", type=int, help="Pull Request number (auto-detected from publish report)")

    p = sub.add_parser("report", help="Generate HTML report and workspace dashboard")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Target repository name (omit for dashboard only)")

    p = sub.add_parser("loop", help="Run one autonomous Scout sweep")
    _add_common_flags(p, suppress=True)
    p.add_argument("--limit", type=int, default=10, help="How many candidates to fetch from GitHub")
    p.add_argument("--max-targets", type=int, default=1, help="How many new targets to analyze per sweep")
    p.add_argument("--max-size-kb", type=int, default=15000, help="Skip repositories larger than this (KB)")
    p.add_argument("--query", default=scout.DEFAULT_QUERY, help="GitHub repository search query")
    p.add_argument(
        "--only",
        metavar="REPO",
        help="Focus this sweep on one project (GitHub URL, owner/repo, or workspace target name)",
    )
    p.add_argument(
        "--no-focus",
        action="store_true",
        help="Ignore the saved project focus and run a normal Scout sweep",
    )

    p = sub.add_parser("focus", help="Restrict autonomous loop sweeps to one specific project")
    _add_common_flags(p, suppress=True)
    p.add_argument(
        "target",
        nargs="?",
        help="GitHub URL, owner/repo, or workspace target name (omit to show current focus)",
    )
    p.add_argument("--name", help="Workspace target directory name (default: owner-repo)")
    p.add_argument("--clear", action="store_true", help="Clear the focused project")

    p = sub.add_parser("pqc", help="Post-quantum cryptography scan, plan, and migration scaffold")
    _add_common_flags(p, suppress=True)
    pqc_sub = p.add_subparsers(dest="pqc_command", required=True)

    pqc_scan = pqc_sub.add_parser("scan", help="Scan a path for quantum-vulnerable cryptography")
    _add_common_flags(pqc_scan, suppress=True)
    pqc_scan.add_argument("path", help="Directory or file to scan")
    pqc_scan.add_argument("--output", help="Write the scan report JSON to this path")

    pqc_plan = pqc_sub.add_parser("plan", help="Scan a path and emit a post-quantum migration plan")
    _add_common_flags(pqc_plan, suppress=True)
    pqc_plan.add_argument("path", help="Directory or file to scan")
    pqc_plan.add_argument("--output", help="Write the migration plan JSON to this path")

    pqc_draft = pqc_sub.add_parser("draft", help="Scan + plan and generate a buildable Work Order + context pack")
    _add_common_flags(pqc_draft, suppress=True)
    pqc_draft.add_argument("path", help="Directory to scan and scaffold")
    pqc_draft.add_argument("--output", help="Where to write the draft Work Order JSON")

    pqc_fix = pqc_sub.add_parser("fix", help="Alias for pqc draft (generates migration Work Order)")
    _add_common_flags(pqc_fix, suppress=True)
    pqc_fix.add_argument("path", help="Directory to scan and scaffold")
    pqc_fix.add_argument("--output", help="Where to write the draft Work Order JSON")

    pqc_selftest = pqc_sub.add_parser("selftest", help="Run the PQC reference toolkit self-test")
    _add_common_flags(pqc_selftest, suppress=True)
    pqc_selftest.add_argument(
        "--quick",
        action="store_true",
        help="Run only the fast hash/X25519/address/DEM checks",
    )

    p = sub.add_parser("memory", help="Inspect or update the collective memory")
    _add_common_flags(p, suppress=True)
    mem_sub = p.add_subparsers(dest="memory_command", required=True)

    for name, help_text in (
        ("sync", "Record workspace artifacts for one target"),
        ("sync-all", "Sync every target found in workspace"),
        ("summary", "Print the civilization ledger"),
    ):
        mp = mem_sub.add_parser(name, help=help_text)
        _add_common_flags(mp, suppress=True)
        if name == "sync":
            mp.add_argument("repo_name", help="Target repository name")

    mp = mem_sub.add_parser("show", help="Show the full memory record for one target")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("repo_name", help="Target repository name")

    mp = mem_sub.add_parser("search", help="Search collective lessons")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("query", nargs="?", help="Free-text query")
    mp.add_argument("--repo", help="Only lessons from this target repository")
    mp.add_argument("--category", help="Filter by lesson category (security, tests, build, ...)")
    mp.add_argument("--language", help="Filter by programming language")
    mp.add_argument("--limit", type=int, default=20, help="Maximum lessons to print (default: 20)")

    mp = mem_sub.add_parser("add-lesson", help="Record a collective lesson")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("repo_name", help="Target repository name")
    mp.add_argument("text", help="Lesson text")
    mp.add_argument("--category", help="Lesson category (auto-detected when omitted)")
    mp.add_argument("--language", help="Programming language for this lesson")
    mp.add_argument(
        "--tag",
        action="append",
        default=[],
        dest="tags",
        metavar="TAG",
        help="Extra tag for the lesson (repeatable)",
    )

    p = sub.add_parser("doctor", help="Check the local toolchain, authentication, and workspace")
    _add_common_flags(p, suppress=True)

    p = sub.add_parser("status", help="Show pipeline status for all targets")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Limit output to one target")
    p.add_argument("--watch", action="store_true", help="Refresh status periodically")
    p.add_argument("--interval", type=float, default=5, help="Watch refresh interval in seconds (default: 5)")
    p.add_argument(
        "--iterations",
        type=int,
        default=0,
        help="Stop after this many refreshes; 0 means run until interrupted",
    )
    p.add_argument(
        "--dashboard",
        action="store_true",
        help="Also write the workspace dashboard.html",
    )

    return parser


def _cmd_scout(args, logger: Logger) -> int:
    projects = scout.scout_search(args.query, args.limit, logger=logger)
    findings = []
    for index, repo in enumerate(projects, 1):
        findings.append(
            {
                "id": index,
                "name": repo.get("fullName", "Unknown"),
                "url": repo.get("url", ""),
                "description": repo.get("description") or "",
                "language": repo.get("language"),
                "stars": repo.get("stargazersCount"),
            }
        )
    if args.json:
        emit_json({"status": "ok", "query": args.query, "count": len(findings), "projects": findings})
    elif findings:
        logger.info(f"SUCCESS: Scout has discovered {len(findings)} potential targets:")
        for finding in findings:
            logger.info(f"{finding['id']}. REPO: {finding['name']}")
            logger.info(f"   DESC: {finding['description'] or 'No description provided'}")
            logger.info(f"   URL: {finding['url']}")
        logger.info("Next Step for the Civilization: Hand these to the Architect.")
    else:
        logger.info("The digital void is empty. No ripe projects found.")
    return 0


def _cmd_analyze(args, logger: Logger) -> int:
    blueprint = architect.analyze(args.repo_url, name=args.name, workspace=args.workspace, logger=logger)
    if args.json:
        emit_json(blueprint)
    return 0


def _cmd_build(args, logger: Logger) -> int:
    code, report = builder.build(
        args.workorder,
        workspace=args.workspace,
        dry_run=args.dry_run,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        logger=logger,
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_review(args, logger: Logger) -> int:
    code, report = reviewer.review(
        args.repo_name,
        base=args.base,
        test_commands=args.test_command,
        timeout=args.test_timeout,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_orchestrate(args, logger: Logger) -> int:
    code, state = orchestrator.orchestrate(
        args.repo_name,
        repo_url=args.repo_url,
        base=args.base,
        workorder=args.workorder,
        force_analyze=getattr(args, "force_analyze", False),
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        resume=getattr(args, "resume", False),
        force_unlock=getattr(args, "force_unlock", False),
        lock_stale_seconds=getattr(args, "lock_stale_seconds", 6 * 60 * 60),
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(state)
    return code


def _cmd_resume(args, logger: Logger) -> int:
    code, state = orchestrator.resume(
        args.repo_name,
        repo_url=args.repo_url,
        base=args.base,
        workorder=args.workorder,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        force_unlock=args.force_unlock,
        lock_stale_seconds=args.lock_stale_seconds,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(state)
    return code


def _cmd_draft(args, logger: Logger) -> int:
    code, report_data = drafter.create_draft(
        args.repo_name,
        workspace=args.workspace,
        output=args.output,
        include_feedback=not args.no_feedback,
        logger=logger,
    )
    if args.json:
        emit_json(report_data)
    return code


def _cmd_cleanup(args, logger: Logger) -> int:
    code, report_data = cleanup.cleanup_workspace(
        workspace=args.workspace,
        repo_name=args.repo_name,
        stale_seconds=args.stale_seconds,
        logger=logger,
    )
    if args.json:
        emit_json(report_data)
    return code


def _cmd_feedback(args, logger: Logger) -> int:
    code, feedback = publisher.fetch_feedback(
        args.repo_name,
        upstream=args.upstream,
        pr_number=args.pr_number,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(feedback)
    return code


def _cmd_report(args, logger: Logger) -> int:
    if args.repo_name:
        code, report_data = report.generate_report(
            args.repo_name,
            workspace=args.workspace,
            logger=logger,
        )
    else:
        path = report.write_dashboard(workspace=args.workspace, logger=logger)
        code, report_data = 0, {
            "status": "ok",
            "repo_name": None,
            "dashboard_html": _display_path(path),
        }
    if args.json:
        emit_json(report_data)
    return code


def _cmd_publish(args, logger: Logger) -> int:
    code, report = publisher.publish(
        args.repo_name,
        approved=args.approved,
        base=args.base,
        fork_name=args.fork_name,
        dry_run=args.dry_run,
        draft=args.draft,
        labels=args.labels,
        reviewers=args.reviewers,
        auto_rebase=args.auto_rebase,
        update_existing=args.update_existing,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_loop(args, logger: Logger) -> int:
    code, sweep = loop.run_loop(
        limit=args.limit,
        max_targets=args.max_targets,
        max_size_kb=args.max_size_kb,
        query=args.query,
        only=args.only,
        use_focus=not args.no_focus,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(sweep)
    return code


def _cmd_focus(args, logger: Logger) -> int:
    if args.clear:
        if args.target:
            raise CivilizationError("focus --clear does not take a target")
        cleared = focus_module.clear_focus(workspace=args.workspace)
        if args.json:
            emit_json({"status": "ok", "action": "cleared", "cleared": cleared, "focus": None})
        elif cleared:
            logger.info("Focus cleared. Loop sweeps will scan GitHub normally again.")
        else:
            logger.info("No focus was set.")
        return 0

    if args.target:
        record = focus_module.set_focus(
            args.target, name=args.name, workspace=args.workspace, logger=logger
        )
        logger.info("Loop sweeps will only process this project.")
        if args.json:
            emit_json({"status": "ok", "action": "set", "focus": record})
        return 0

    if args.name:
        raise CivilizationError("focus --name requires a target")
    record = focus_module.get_focus(workspace=args.workspace)
    if args.json:
        emit_json({"status": "ok", "action": "show", "focus": record})
    elif record:
        logger.info(f"Focus: {focus_module.describe(record)}")
    else:
        logger.info("No focus set. Loop sweeps scan GitHub normally.")
    return 0


def _cmd_pqc(args, logger: Logger) -> int:
    from pathlib import Path

    if args.pqc_command == "scan":
        report = pqc.scan_path(args.path, logger=logger)
        if getattr(args, "output", None):
            out_path = Path(args.output).expanduser().resolve()
            write_json(out_path, report)
            report["output"] = _display_path(out_path)
    elif args.pqc_command == "plan":
        combined = pqc.scan_and_plan(args.path, logger=logger)
        plan = combined["plan"]
        logger.info(
            f"PQC plan: {len(plan['migrations'])} migration(s), quantum risk={plan['quantum_risk']}"
        )
        for migration in plan["migrations"]:
            logger.info(
                f"  [{migration['priority']}] {migration['scheme']} -> "
                f"{migration['replacement']} ({migration['finding_count']} hit(s))"
            )
        report = {"status": "ok", "scan": combined["scan"], "plan": plan}
        if getattr(args, "output", None):
            out_path = Path(args.output).expanduser().resolve()
            write_json(out_path, plan)
            report["output"] = _display_path(out_path)
    elif args.pqc_command in ("draft", "fix"):
        report = pqc.draft_work_order(
            args.path, output=args.output, workspace=args.workspace, logger=logger
        )
    elif args.pqc_command == "selftest":
        report = pqcrypto.self_test(include_large=not args.quick, quick=args.quick)
        logger.info(
            f"PQC self-test: {report['status']} ({len(report['checks'])} check(s))"
        )
        for item in report["checks"]:
            logger.info(f"  [{'ok' if item['ok'] else 'FAIL'}] {item['name']}")
        if report["status"] != "ok":
            return 1
    else:
        return 1
    if args.json:
        emit_json(report)
    return 0


def _cmd_memory(args, logger: Logger) -> int:
    sub = args.memory_command
    if sub == "sync":
        entry = memory.sync_target(args.repo_name, workspace=args.workspace, logger=logger)
        if args.json:
            emit_json({"status": "ok", "repo": args.repo_name, "entry": entry})
        else:
            logger.info(
                f"Synced {args.repo_name}: status={entry.get('status')}, "
                f"graph_synced={entry.get('graph_synced')}"
            )
        return 0
    if sub == "sync-all":
        synced = memory.sync_all(workspace=args.workspace, logger=logger)
        if args.json:
            emit_json({"status": "ok", "synced": synced})
        else:
            logger.info(f"Synced {len(synced)} target(s): {', '.join(synced) if synced else 'none'}")
        return 0
    if sub == "summary":
        data = memory.summary()
        if args.json:
            emit_json(data)
        else:
            logger.info("=== Cloud Civilization - Collective Memory ===")
            logger.info(f"Memory file : {data['memory_file']}")
            logger.info(f"Targets     : {data['targets_count']}")
            logger.info(f"Events      : {data['events_count']}")
            for target in data["targets"]:
                gaps = target["gaps"] if target["gaps"] is not None else "-"
                verdict = target["review"] or "-"
                logger.info(
                    f"  {target['name']:28} {target['status']:28} gaps={gaps}  review={verdict}"
                )
        return 0
    if sub == "show":
        entry = memory.show(args.repo_name)
        if args.json:
            emit_json(entry)
        else:
            print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0
    if sub == "add-lesson":
        memory.add_lesson(
            args.repo_name,
            args.text,
            category=args.category,
            tags=args.tags,
            language=args.language,
        )
        if args.json:
            emit_json(
                {
                    "status": "ok",
                    "repo": args.repo_name,
                    "lesson": args.text,
                    "category": args.category,
                    "language": args.language,
                    "tags": args.tags,
                }
            )
        else:
            logger.info(f"Lesson recorded for {args.repo_name}.")
        return 0
    if sub == "search":
        results = memory.search_lessons(
            query=args.query,
            repo_name=args.repo,
            category=args.category,
            language=args.language,
        )[: max(0, args.limit)]
        if args.json:
            emit_json({"status": "ok", "count": len(results), "lessons": results})
        else:
            if not results:
                logger.info("No matching lessons found.")
            for item in results:
                logger.info(
                    f"[{item['category']}] ({item['repo_name']}) "
                    f"{item['text']}  (score={item['score']})"
                )
        return 0
    return 1


def _cmd_doctor(args, logger: Logger) -> int:
    code, report = doctor.run_doctor(workspace=args.workspace, logger=logger)
    if args.json:
        emit_json(report)
    return code


def _display_path(path) -> str:
    from .common import relpath

    return relpath(path)


def _cmd_status(args, logger: Logger) -> int:
    if args.watch:
        code, report_data = status.run_watch(
            workspace=args.workspace,
            repo_name=args.repo_name,
            interval=args.interval,
            iterations=args.iterations,
            logger=logger,
            dashboard=args.dashboard,
        )
    else:
        code, report_data = status.run_status(
            workspace=args.workspace,
            repo_name=args.repo_name,
            logger=logger,
            dashboard=args.dashboard,
        )
    if args.json:
        emit_json(report_data)
    return code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    prefix = {
        "scout": "SCOUT",
        "analyze": "ARCHITECT",
        "build": "BUILDER",
        "review": "REVIEWER",
        "orchestrate": "ORCHESTRATOR",
        "resume": "ORCHESTRATOR",
        "retry": "ORCHESTRATOR",
        "draft": "DRAFT",
        "cleanup": "CLEANUP",
        "publish": "PUBLISHER",
        "feedback": "PUBLISHER",
        "report": "REPORT",
        "loop": "LOOP",
        "focus": "FOCUS",
        "memory": "MEMORY",
        "doctor": "DOCTOR",
        "status": "STATUS",
        "pqc": "PQC",
    }.get(args.command, "CIVILIZATION")
    logger = Logger(prefix=prefix, json_mode=args.json, verbose=args.verbose)

    handlers = {
        "scout": _cmd_scout,
        "analyze": _cmd_analyze,
        "build": _cmd_build,
        "review": _cmd_review,
        "orchestrate": _cmd_orchestrate,
        "resume": _cmd_resume,
        "retry": _cmd_resume,
        "draft": _cmd_draft,
        "cleanup": _cmd_cleanup,
        "publish": _cmd_publish,
        "feedback": _cmd_feedback,
        "report": _cmd_report,
        "loop": _cmd_loop,
        "focus": _cmd_focus,
        "memory": _cmd_memory,
        "doctor": _cmd_doctor,
        "status": _cmd_status,
        "pqc": _cmd_pqc,
    }
    try:
        return handlers[args.command](args, logger)
    except (CivilizationError, OSError) as exc:
        logger.error(str(exc))
        if args.json:
            emit_json({"status": "error", "error": str(exc)})
        return 1

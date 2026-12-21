"""Command-line interface for the Cloud Civilization."""

from __future__ import annotations

import argparse
import json

from . import (
    architect,
    builder,
    doctor,
    loop,
    memory,
    orchestrator,
    publisher,
    reviewer,
    scout,
    status,
)
from .common import CivilizationError, Logger, emit_json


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

    p = sub.add_parser("loop", help="Run one autonomous Scout sweep")
    _add_common_flags(p, suppress=True)
    p.add_argument("--limit", type=int, default=10, help="How many candidates to fetch from GitHub")
    p.add_argument("--max-targets", type=int, default=1, help="How many new targets to analyze per sweep")
    p.add_argument("--max-size-kb", type=int, default=15000, help="Skip repositories larger than this (KB)")
    p.add_argument("--query", default=scout.DEFAULT_QUERY, help="GitHub repository search query")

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

    mp = mem_sub.add_parser("add-lesson", help="Record a collective lesson")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("repo_name", help="Target repository name")
    mp.add_argument("text", help="Lesson text")

    p = sub.add_parser("doctor", help="Check the local toolchain, authentication, and workspace")
    _add_common_flags(p, suppress=True)

    p = sub.add_parser("status", help="Show pipeline status for all targets")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Limit output to one target")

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
        force_analyze=args.force_analyze,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(state)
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
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(sweep)
    return code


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
        memory.add_lesson(args.repo_name, args.text)
        if args.json:
            emit_json({"status": "ok", "repo": args.repo_name, "lesson": args.text})
        else:
            logger.info(f"Lesson recorded for {args.repo_name}.")
        return 0
    return 1


def _cmd_doctor(args, logger: Logger) -> int:
    code, report = doctor.run_doctor(workspace=args.workspace, logger=logger)
    if args.json:
        emit_json(report)
    return code


def _cmd_status(args, logger: Logger) -> int:
    code, report = status.run_status(
        workspace=args.workspace,
        repo_name=args.repo_name,
        logger=logger,
    )
    if args.json:
        emit_json(report)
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
        "publish": "PUBLISHER",
        "loop": "LOOP",
        "memory": "MEMORY",
        "doctor": "DOCTOR",
        "status": "STATUS",
    }.get(args.command, "CIVILIZATION")
    logger = Logger(prefix=prefix, json_mode=args.json, verbose=args.verbose)

    handlers = {
        "scout": _cmd_scout,
        "analyze": _cmd_analyze,
        "build": _cmd_build,
        "review": _cmd_review,
        "orchestrate": _cmd_orchestrate,
        "publish": _cmd_publish,
        "loop": _cmd_loop,
        "memory": _cmd_memory,
        "doctor": _cmd_doctor,
        "status": _cmd_status,
    }
    try:
        return handlers[args.command](args, logger)
    except (CivilizationError, OSError) as exc:
        logger.error(str(exc))
        if args.json:
            emit_json({"status": "error", "error": str(exc)})
        return 1

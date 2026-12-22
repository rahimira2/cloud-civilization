"""Draft assistant: derive a Work Order skeleton and context pack from a Blueprint."""

from __future__ import annotations

import re
from pathlib import Path

from . import memory
from .common import (
    CivilizationError,
    Logger,
    now,
    read_json,
    relpath,
    resolve_workspace,
    write_json,
)


def _branch_name(repo_name: str, feedback: dict | None) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", repo_name).strip("-._") or "target"
    if isinstance(feedback, dict) and feedback.get("changes_requested"):
        prefix = "civilization/followup"
    else:
        prefix = "civilization/draft"
    return f"{prefix}-{slug[:48].rstrip('-._')}"


def _feedback_items(feedback) -> list[dict]:
    if not isinstance(feedback, dict):
        return []
    items = feedback.get("items")
    return items if isinstance(items, list) else []


def render_context_pack(
    repo_name: str,
    blueprint: dict,
    lessons: list[dict],
    feedback: dict | None,
    pqc: dict | None = None,
) -> str:
    """Render a human-readable Markdown context pack for Work Order authors."""
    gaps = blueprint.get("identified_gaps") or []
    steps = blueprint.get("proposed_steps") or []
    evidence = blueprint.get("evidence") or {}
    lines = [
        f"# Context Pack: {repo_name}",
        "",
        f"- Target: {blueprint.get('target_repo') or 'unknown'}",
        f"- Generated: {now()}",
        f"- Summary: {blueprint.get('analysis_summary') or 'n/a'}",
        "",
        "## Identified gaps",
        "",
    ]
    if gaps:
        for gap in gaps:
            lines.append(
                f"- [{gap.get('type', '?')}/{gap.get('complexity', '?')}] "
                f"{gap.get('description', '')} ({gap.get('location', 'n/a')})"
            )
    else:
        lines.append("- None detected by the Architect.")
    lines += ["", "## Proposed steps", ""]
    if steps:
        lines += [f"{index}. {step}" for index, step in enumerate(steps, 1)]
    else:
        lines.append("- None proposed.")
    lines += ["", "## Evidence samples", ""]
    for label, key in (
        ("TODO/FIXME", "todos_sample"),
        ("Not implemented", "not_implemented_sample"),
        ("Empty functions", "empty_functions_sample"),
    ):
        sample = evidence.get(key) or []
        if sample:
            lines.append(f"### {label}")
            for item in sample[:10]:
                where = item.get("file", "?")
                if item.get("line"):
                    where += f":{item['line']}"
                lines.append(f"- `{where}`: {item.get('text') or item.get('function') or ''}")
            lines.append("")
    lines += ["## Relevant collective lessons", ""]
    if lessons:
        for lesson in lessons:
            lines.append(
                f"- [{lesson.get('category', 'general')}] ({lesson.get('repo_name', '?')}) "
                f"{lesson.get('text', '')}"
            )
    else:
        lines.append("- No matching lessons yet.")
    items = _feedback_items(feedback)
    lines += ["", "## Pull Request feedback", ""]
    if items:
        for item in items[:20]:
            state = f" [{item['state']}]" if item.get("state") else ""
            author = item.get("author") or "unknown"
            lines.append(f"- {author}{state} ({item.get('source', 'comment')}): {item.get('body', '')}")
    else:
        lines.append("- No stored PR feedback.")
    if pqc:
        scan = pqc.get("scan") if isinstance(pqc.get("scan"), dict) else {}
        plan = pqc.get("plan") if isinstance(pqc.get("plan"), dict) else {}
        risk = scan.get("quantum_risk") or plan.get("quantum_risk") or "unknown"
        schemes = scan.get("schemes_detected") or plan.get("schemes_detected") or []
        lines += [
            "",
            "## Post-quantum cryptography",
            "",
            f"- Quantum risk: {risk}",
            f"- Findings: {scan.get('finding_count', 0)}",
            f"- Detected schemes: {', '.join(str(s) for s in schemes) if schemes else 'none'}",
        ]
        migrations = plan.get("migrations") or []
        if migrations:
            lines.append("- Migration candidates:")
            for migration in migrations:
                lines.append(
                    f"  - [{migration.get('priority', '?')}] {migration.get('scheme', '?')} -> "
                    f"{migration.get('replacement', '?')} ({migration.get('finding_count', 0)} hit(s))"
                )
    lines += [
        "",
        "## Next steps for the Work Order author",
        "",
        "1. Fill `files` (or `delete`) and `commands` in the draft Work Order.",
        "2. Keep the change minimal and focused on one gap.",
        "3. Set `allow_protected_files` only if CI, manifests, or lockfiles must change.",
        "4. Run `civilization build <workorder.json> --dry-run` and `--sandbox` before review.",
        "",
    ]
    return "\n".join(lines)


def create_draft(
    repo_name: str,
    workspace=None,
    output=None,
    include_feedback: bool = True,
    logger: Logger | None = None,
) -> tuple[int, dict]:
    """Create a draft Work Order JSON and Markdown context pack from a Blueprint."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="DRAFT")
    blueprint_path = workspace / f"{repo_name}-blueprint.json"
    blueprint = read_json(blueprint_path)
    if not isinstance(blueprint, dict):
        raise CivilizationError(
            f"No Blueprint found at {relpath(blueprint_path)}; run analyze first"
        )

    feedback = None
    if include_feedback:
        candidate = read_json(workspace / f"{repo_name}-pr-feedback.json")
        if isinstance(candidate, dict):
            feedback = candidate

    pqc_scan = read_json(workspace / f"{repo_name}-pqc-report.json")
    pqc_plan = read_json(workspace / f"{repo_name}-pqc-plan.json")
    pqc_context = None
    if isinstance(pqc_scan, dict) or isinstance(pqc_plan, dict):
        pqc_context = {
            "scan": pqc_scan if isinstance(pqc_scan, dict) else {},
            "plan": pqc_plan if isinstance(pqc_plan, dict) else {},
        }

    blueprint_lessons = blueprint.get("relevant_lessons")
    lessons = blueprint_lessons if isinstance(blueprint_lessons, list) else []
    if not lessons:
        context_parts = [
            str(blueprint.get("analysis_summary", "")),
            *(gap.get("description", "") for gap in blueprint.get("identified_gaps") or []),
            *(blueprint.get("proposed_steps") or []),
        ]
        if pqc_context:
            pqc_scan_data = pqc_context["scan"]
            context_parts.extend(
                [
                    "post-quantum cryptography pqc",
                    " ".join(str(s) for s in pqc_scan_data.get("schemes_detected", [])),
                ]
            )
        context = " ".join(context_parts)
        categories = []
        if feedback and feedback.get("changes_requested"):
            categories.append("review")
        if pqc_context:
            categories.append("security")
        lessons = memory.relevant_lessons(repo_name, text=context, categories=categories, limit=5)

    steps = blueprint.get("proposed_steps") or []
    first_step = steps[0] if steps else f"Address the top gap in {repo_name}"
    commit_message = first_step if len(first_step) <= 72 else first_step[:69].rstrip() + "..."
    target_repo = blueprint.get("target_repo") or ""

    draft = {
        "repo_name": repo_name,
        "target_repo": target_repo,
        "branch": _branch_name(repo_name, feedback),
        "commit_message": commit_message,
        "files": [],
        "commands": [],
        "pr_draft": True,
        "draft": True,
        "context": {
            "generated_at": now(),
            "blueprint": relpath(blueprint_path),
            "gaps": blueprint.get("identified_gaps") or [],
            "proposed_steps": steps,
            "lessons": lessons,
            "pr_feedback": feedback,
            **({"pqc": pqc_context} if pqc_context else {}),
        },
    }

    draft_path = (
        Path(output).expanduser().resolve()
        if output
        else workspace / f"{repo_name}-workorder-draft.json"
    )
    write_json(draft_path, draft)

    context_path = workspace / f"{repo_name}-context-pack.md"
    context_path.parent.mkdir(parents=True, exist_ok=True)
    context_path.write_text(
        render_context_pack(repo_name, blueprint, lessons, feedback, pqc=pqc_context),
        encoding="utf-8",
        newline="\n",
    )

    report = {
        "status": "draft",
        "repo_name": repo_name,
        "work_order_draft": relpath(draft_path),
        "context_pack": relpath(context_path),
        "draft": draft,
        "lessons_count": len(lessons),
        "feedback_items": len(_feedback_items(feedback)),
    }
    logger.info(f"Work Order draft: {relpath(draft_path)}")
    logger.info(f"Context pack    : {relpath(context_path)}")
    logger.info(
        f"Draft includes {len(blueprint.get('identified_gaps') or [])} gap(s), "
        f"{len(lessons)} lesson(s), {report['feedback_items']} feedback item(s)."
    )
    if not draft["files"]:
        logger.info("Draft is not buildable yet: fill 'files' or 'delete' and 'commands'.")
    return 0, report

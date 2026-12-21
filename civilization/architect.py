"""Architect: clone a repository, map it with graphify, and emit a Completion Blueprint."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from . import memory
from .common import (
    CivilizationError,
    Logger,
    now,
    relpath,
    resolve_workspace,
    run_command,
    write_json,
)

TODO_PATTERN = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b[:\s-]*(.*)", re.IGNORECASE)
EMPTY_BODY_PATTERNS = [
    ("python", re.compile(r"def\s+(\w+)\s*\([^)]*\)[^:]*:\s*\n\s*(pass|\.\.\.)\s*(?:\n|$)")),
    ("js/ts", re.compile(r"(?:function\s+(\w+)|(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)\s*\{\s*\}")),
    ("go", re.compile(r"func\s+(?:\([^)]*\)\s*)?(\w+)\s*\([^)]*\)[^{]*\{\s*\}")),
]
NOT_IMPLEMENTED_PATTERN = re.compile(
    r"(NotImplementedError|raise\s+NotImplemented|unimplemented!\(\)|panic\(\"TODO\"|"
    r"throw\s+new\s+Error\(\s*[\"']not implemented)",
    re.IGNORECASE,
)
CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".kt", ".c", ".cpp",
    ".h", ".hpp", ".cs", ".rb", ".php", ".swift", ".scala", ".sh", ".lua", ".dart",
    ".ex", ".exs", ".erl", ".hs", ".ml", ".clj", ".vue", ".svelte",
}
TEST_PATTERNS = [
    "test_", "_test.", ".test.", ".spec.", "tests/", "test/", "__tests__",
    "spec/", "src/test/",
]
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv",
    "__pycache__", ".tox", "target", "bin", "obj", "graphify-out",
}


def acquire_repo(repo_url: str, name: str, workspace=None, logger: Logger | None = None) -> Path:
    """Clone the repo via graphify clone (falls back to git clone)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="ARCHITECT")
    dest = workspace / name
    if (dest / ".git").exists():
        logger.info(f"Target already acquired at {relpath(dest)}")
        return dest

    workspace.mkdir(parents=True, exist_ok=True)
    logger.info(f"Acquiring target: {repo_url}")
    result = run_command(["graphify", "clone", repo_url, "--out", str(dest)], timeout=600)
    if result["exit_code"] != 0:
        logger.info(f"graphify clone failed, falling back to git clone: {result['stderr'].strip()}")
        result = run_command(["git", "clone", "--depth", "1", repo_url, str(dest)], timeout=600)
    if result["exit_code"] != 0:
        raise CivilizationError(f"Could not acquire {repo_url}: {result['stderr'].strip()}")
    logger.info(f"Target acquired at {relpath(dest)}")
    return dest


def build_graph(repo_dir: Path, logger: Logger | None = None) -> Path | None:
    """Run graphify code-only extraction (no API key needed)."""
    logger = logger or Logger(prefix="ARCHITECT")
    graph_path = repo_dir / "graphify-out" / "graph.json"
    if graph_path.exists():
        logger.info("Existing graph found, reusing it.")
        return graph_path

    logger.info("Mapping the codebase with graphify (code-only)...")
    result = run_command(
        ["graphify", "extract", str(repo_dir), "--code-only", "--no-cluster"],
        timeout=900,
    )
    if result["exit_code"] != 0 or not graph_path.exists():
        logger.warn(f"graphify extraction failed: {result['stderr'].strip()[:500]}")
        return None
    logger.info("Graph built.")
    return graph_path


def graphify_json(graph_path: Path, *args: str):
    """Call a graphify subcommand that supports --json."""
    result = run_command(["graphify", *args, "--json", "--graph", str(graph_path)], timeout=120)
    if result["exit_code"] != 0:
        return None
    try:
        return json.loads(result["stdout"])
    except json.JSONDecodeError:
        return None


def scan_files(repo_dir) -> dict:
    """Walk the repo and collect structural facts."""
    repo_dir = Path(repo_dir)
    stats = {
        "files": 0,
        "code_files": 0,
        "test_files": 0,
        "languages": {},
        "todos": [],
        "empty_functions": [],
        "not_implemented": [],
        "has_readme": False,
        "readme_chars": 0,
        "has_license": False,
        "has_ci": False,
        "has_tests": False,
    }

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        root_path = Path(root)

        for filename in files:
            file_path = root_path / filename
            rel = file_path.relative_to(repo_dir).as_posix()
            stats["files"] += 1

            lower = filename.lower()
            if lower.startswith("readme"):
                stats["has_readme"] = True
                try:
                    stats["readme_chars"] = max(
                        stats["readme_chars"],
                        len(file_path.read_text(encoding="utf-8", errors="replace")),
                    )
                except OSError:
                    pass
            if lower.startswith("license"):
                stats["has_license"] = True

            ext = file_path.suffix.lower()
            if ext not in CODE_EXTENSIONS:
                continue

            stats["code_files"] += 1
            stats["languages"][ext] = stats["languages"].get(ext, 0) + 1

            if any(pattern in rel.lower() for pattern in TEST_PATTERNS):
                stats["test_files"] += 1

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for lineno, line in enumerate(content.splitlines(), 1):
                if TODO_PATTERN.search(line):
                    stats["todos"].append(
                        {
                            "file": rel,
                            "line": lineno,
                            "text": line.strip()[:200],
                        }
                    )
                if NOT_IMPLEMENTED_PATTERN.search(line):
                    stats["not_implemented"].append(
                        {
                            "file": rel,
                            "line": lineno,
                            "text": line.strip()[:200],
                        }
                    )

            for lang, pattern in EMPTY_BODY_PATTERNS:
                for match in pattern.finditer(content):
                    name = next((g for g in match.groups() if g), "?")
                    line = content[: match.start()].count("\n") + 1
                    stats["empty_functions"].append(
                        {
                            "file": rel,
                            "line": line,
                            "function": name,
                            "language": lang,
                        }
                    )

    if (repo_dir / ".github" / "workflows").is_dir():
        stats["has_ci"] = True
    stats["has_tests"] = stats["test_files"] > 0
    return stats


def build_blueprint(repo_url, repo_dir, stats, graph_path, lessons: list[dict] | None = None) -> dict:
    """Synthesize findings into a Completion Blueprint."""
    gaps = []
    steps = []

    if not stats["has_readme"]:
        gaps.append(
            {
                "type": "documentation",
                "description": "No README found. The project is invisible to newcomers.",
                "location": "repository root",
                "complexity": "Low",
            }
        )
        steps.append("Write a README with purpose, install, usage, and contribution sections.")
    elif stats["readme_chars"] < 500:
        gaps.append(
            {
                "type": "documentation",
                "description": f"README is very thin ({stats['readme_chars']} chars).",
                "location": "README",
                "complexity": "Low",
            }
        )
        steps.append("Expand the README with setup instructions and examples.")

    if not stats["has_license"]:
        gaps.append(
            {
                "type": "documentation",
                "description": "No LICENSE file. The project cannot be legally reused.",
                "location": "repository root",
                "complexity": "Low",
            }
        )
        steps.append("Add an OSI-approved LICENSE file.")

    if not stats["has_ci"]:
        gaps.append(
            {
                "type": "infrastructure",
                "description": "No CI workflows found. Changes cannot be verified automatically.",
                "location": ".github/workflows",
                "complexity": "Medium",
            }
        )
        steps.append("Add a minimal CI workflow (lint + test) under .github/workflows.")

    if not stats["has_tests"]:
        gaps.append(
            {
                "type": "test",
                "description": "No test files detected. Behavior is unverified.",
                "location": "repository",
                "complexity": "High",
            }
        )
        steps.append("Introduce a test suite for the most critical module(s).")

    if stats["todos"]:
        sample = stats["todos"][:10]
        gaps.append(
            {
                "type": "feature",
                "description": f"{len(stats['todos'])} TODO/FIXME markers found in code.",
                "location": ", ".join(sorted({todo["file"] for todo in sample})),
                "complexity": "Medium",
            }
        )
        steps.append(f"Triage the {len(stats['todos'])} TODOs and implement the highest-value ones.")

    if stats["not_implemented"]:
        gaps.append(
            {
                "type": "bug",
                "description": f"{len(stats['not_implemented'])} explicit 'not implemented' markers found.",
                "location": ", ".join(sorted({item["file"] for item in stats["not_implemented"][:10]})),
                "complexity": "High",
            }
        )
        steps.append("Replace 'not implemented' stubs with working implementations or explicit errors.")

    if stats["empty_functions"]:
        gaps.append(
            {
                "type": "bug",
                "description": f"{len(stats['empty_functions'])} empty function bodies detected.",
                "location": ", ".join(sorted({item["file"] for item in stats["empty_functions"][:10]})),
                "complexity": "Medium",
            }
        )
        steps.append("Implement or remove the empty function bodies.")

    god_nodes = []
    cycles = []
    if graph_path and Path(graph_path).exists():
        god_nodes = graphify_json(graph_path, "god-nodes", "--top", "10") or []
        cycles = graphify_json(graph_path, "cycles", "--top", "10") or []

        if cycles:
            gaps.append(
                {
                    "type": "architecture",
                    "description": f"{len(cycles)} circular import chains detected.",
                    "location": "; ".join(
                        " -> ".join(
                            cycle.get("cycle", [cycle]) if isinstance(cycle, dict) else [str(cycle)]
                        )
                        for cycle in cycles[:3]
                    ),
                    "complexity": "Medium",
                }
            )
            steps.append("Break the circular import chains found by graphify.")

    langs = sorted(stats["languages"].items(), key=lambda kv: kv[1], reverse=True)
    lang_summary = ", ".join(f"{ext} ({count})" for ext, count in langs[:5]) or "unknown"

    summary = (
        f"Repository contains {stats['files']} files "
        f"({stats['code_files']} code, {stats['test_files']} test). "
        f"Primary languages: {lang_summary}. "
        f"Documentation: {'present' if stats['has_readme'] else 'missing'}, "
        f"license: {'present' if stats['has_license'] else 'missing'}, "
        f"CI: {'present' if stats['has_ci'] else 'missing'}. "
        f"Structural markers: {len(stats['todos'])} TODO, "
        f"{len(stats['not_implemented'])} not-implemented, "
        f"{len(stats['empty_functions'])} empty bodies."
    )

    if not steps:
        steps.append("No critical gaps detected. Consider dependency upgrades and broader tests.")

    return {
        "target_repo": repo_url,
        "generated_at": now(),
        "analysis_summary": summary,
        "statistics": {
            "files": stats["files"],
            "code_files": stats["code_files"],
            "test_files": stats["test_files"],
            "languages": dict(langs),
            "has_readme": stats["has_readme"],
            "readme_chars": stats["readme_chars"],
            "has_license": stats["has_license"],
            "has_ci": stats["has_ci"],
            "has_tests": stats["has_tests"],
            "todo_count": len(stats["todos"]),
            "not_implemented_count": len(stats["not_implemented"]),
            "empty_function_count": len(stats["empty_functions"]),
        },
        "god_nodes": god_nodes,
        "cycles": cycles,
        "identified_gaps": gaps,
        "proposed_steps": steps,
        "evidence": {
            "todos_sample": stats["todos"][:20],
            "not_implemented_sample": stats["not_implemented"][:20],
            "empty_functions_sample": stats["empty_functions"][:20],
        },
        "relevant_lessons": lessons or [],
    }


def analyze(repo_url: str, name: str | None = None, workspace=None, logger: Logger | None = None) -> dict:
    """Clone, map, scan, and write a Completion Blueprint; return the blueprint dict."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="ARCHITECT")
    if not name:
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", repo_url.rstrip("/").split("/")[-1]).strip("-")
        name = slug or "target"

    repo_dir = acquire_repo(repo_url, name, workspace=workspace, logger=logger)
    graph_path = build_graph(repo_dir, logger=logger)
    logger.info("Scanning for structural gaps...")
    stats = scan_files(repo_dir)
    blueprint = build_blueprint(repo_url, repo_dir, stats, graph_path)

    languages = []
    for ext in stats.get("languages", {}):
        language = memory.language_from_path(f"file{ext}")
        if language and language not in languages:
            languages.append(language)
    gap_categories = []
    for gap in blueprint.get("identified_gaps", []):
        mapping = {"test": "tests", "infrastructure": "ci", "bug": "tests", "documentation": "docs"}
        category = mapping.get(gap.get("type"))
        if category and category not in gap_categories:
            gap_categories.append(category)
    lesson_context = " ".join(
        [
            blueprint.get("analysis_summary", ""),
            *(gap.get("description", "") for gap in blueprint.get("identified_gaps", [])),
            *blueprint.get("proposed_steps", []),
        ]
    )
    try:
        blueprint["relevant_lessons"] = memory.relevant_lessons(
            name,
            text=lesson_context,
            languages=languages,
            categories=gap_categories,
            limit=5,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warn(f"could not load relevant lessons: {exc}")
        blueprint["relevant_lessons"] = []

    out_path = workspace / f"{name}-blueprint.json"
    write_json(out_path, blueprint)

    logger.info("================ BLUEPRINT ================")
    logger.info(f"Target : {blueprint['target_repo']}")
    logger.info(f"Summary: {blueprint['analysis_summary']}")
    logger.info(f"Gaps   : {len(blueprint['identified_gaps'])}")
    if blueprint.get("relevant_lessons"):
        logger.info(f"Relevant lessons: {len(blueprint['relevant_lessons'])}")
    for gap in blueprint["identified_gaps"]:
        logger.info(f"  - [{gap['type']}/{gap['complexity']}] {gap['description']}")
    logger.info("Steps:")
    for index, step in enumerate(blueprint["proposed_steps"], 1):
        logger.info(f"  {index}. {step}")
    logger.info(f"Blueprint saved to: {relpath(out_path)}")
    logger.info("===========================================")
    return blueprint

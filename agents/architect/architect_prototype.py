"""
ARCHITECT PROTOTYPE - Cloud Civilization
=========================================
The Architect takes a repository URL, acquires it, maps it with graphify,
scans for structural gaps, and produces a "Completion Blueprint" (JSON).

Usage:
    python architect_prototype.py <repo-url> [--name <short-name>]
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[2] / "workspace"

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
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv",
             "__pycache__", ".tox", "target", "bin", "obj", "graphify-out"}


def run(cmd, cwd=None, timeout=300):
    """Run a command, return (ok, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
        )
        return result.returncode == 0, result.stdout or "", result.stderr or ""
    except Exception as exc:  # noqa: BLE001
        return False, "", str(exc)


def acquire_repo(repo_url, name):
    """Clone the repo via graphify clone (falls back to git clone)."""
    dest = WORKSPACE / name
    if (dest / ".git").exists():
        print(f"[ARCHITECT] Target already acquired at {dest}")
        return dest

    WORKSPACE.mkdir(parents=True, exist_ok=True)
    print(f"[ARCHITECT] Acquiring target: {repo_url}")
    ok, out, err = run(["graphify", "clone", repo_url, "--out", str(dest)], timeout=600)
    if not ok:
        print(f"[ARCHITECT] graphify clone failed, falling back to git clone: {err.strip()}")
        ok, out, err = run(["git", "clone", "--depth", "1", repo_url, str(dest)], timeout=600)
    if not ok:
        raise RuntimeError(f"Could not acquire {repo_url}: {err.strip()}")
    print(f"[ARCHITECT] Target acquired at {dest}")
    return dest


def build_graph(repo_dir):
    """Run graphify code-only extraction (no API key needed)."""
    graph_path = repo_dir / "graphify-out" / "graph.json"
    if graph_path.exists():
        print("[ARCHITECT] Existing graph found, reusing it.")
        return graph_path

    print("[ARCHITECT] Mapping the codebase with graphify (code-only)...")
    ok, out, err = run(
        ["graphify", "extract", str(repo_dir), "--code-only", "--no-cluster"],
        timeout=900,
    )
    if not ok or not graph_path.exists():
        print(f"[ARCHITECT] WARNING: graphify extraction failed: {err.strip()[:500]}")
        return None
    print("[ARCHITECT] Graph built.")
    return graph_path


def graphify_json(graph_path, *args):
    """Call a graphify subcommand that supports --json."""
    ok, out, _ = run(["graphify", *args, "--json", "--graph", str(graph_path)], timeout=120)
    if not ok:
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def scan_files(repo_dir):
    """Walk the repo and collect structural facts."""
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

            if any(p in rel.lower() for p in TEST_PATTERNS):
                stats["test_files"] += 1

            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            for lineno, line in enumerate(content.splitlines(), 1):
                if TODO_PATTERN.search(line):
                    stats["todos"].append({
                        "file": rel,
                        "line": lineno,
                        "text": line.strip()[:200],
                    })
                if NOT_IMPLEMENTED_PATTERN.search(line):
                    stats["not_implemented"].append({
                        "file": rel,
                        "line": lineno,
                        "text": line.strip()[:200],
                    })

            for lang, pattern in EMPTY_BODY_PATTERNS:
                for match in pattern.finditer(content):
                    name = next((g for g in match.groups() if g), "?")
                    line = content[: match.start()].count("\n") + 1
                    stats["empty_functions"].append({
                        "file": rel,
                        "line": line,
                        "function": name,
                        "language": lang,
                    })

    if (repo_dir / ".github" / "workflows").is_dir():
        stats["has_ci"] = True
    stats["has_tests"] = stats["test_files"] > 0
    return stats


def build_blueprint(repo_url, repo_dir, stats, graph_path):
    """Synthesize findings into a Completion Blueprint."""
    gaps = []
    steps = []

    if not stats["has_readme"]:
        gaps.append({
            "type": "documentation",
            "description": "No README found. The project is invisible to newcomers.",
            "location": "repository root",
            "complexity": "Low",
        })
        steps.append("Write a README with purpose, install, usage, and contribution sections.")
    elif stats["readme_chars"] < 500:
        gaps.append({
            "type": "documentation",
            "description": f"README is very thin ({stats['readme_chars']} chars).",
            "location": "README",
            "complexity": "Low",
        })
        steps.append("Expand the README with setup instructions and examples.")

    if not stats["has_license"]:
        gaps.append({
            "type": "documentation",
            "description": "No LICENSE file. The project cannot be legally reused.",
            "location": "repository root",
            "complexity": "Low",
        })
        steps.append("Add an OSI-approved LICENSE file.")

    if not stats["has_ci"]:
        gaps.append({
            "type": "infrastructure",
            "description": "No CI workflows found. Changes cannot be verified automatically.",
            "location": ".github/workflows",
            "complexity": "Medium",
        })
        steps.append("Add a minimal CI workflow (lint + test) under .github/workflows.")

    if not stats["has_tests"]:
        gaps.append({
            "type": "test",
            "description": "No test files detected. Behavior is unverified.",
            "location": "repository",
            "complexity": "High",
        })
        steps.append("Introduce a test suite for the most critical module(s).")

    if stats["todos"]:
        sample = stats["todos"][:10]
        gaps.append({
            "type": "feature",
            "description": f"{len(stats['todos'])} TODO/FIXME markers found in code.",
            "location": ", ".join(sorted({t['file'] for t in sample})),
            "complexity": "Medium",
        })
        steps.append(f"Triage the {len(stats['todos'])} TODOs and implement the highest-value ones.")

    if stats["not_implemented"]:
        gaps.append({
            "type": "bug",
            "description": f"{len(stats['not_implemented'])} explicit 'not implemented' markers found.",
            "location": ", ".join(sorted({t['file'] for t in stats['not_implemented'][:10]})),
            "complexity": "High",
        })
        steps.append("Replace 'not implemented' stubs with working implementations or explicit errors.")

    if stats["empty_functions"]:
        gaps.append({
            "type": "bug",
            "description": f"{len(stats['empty_functions'])} empty function bodies detected.",
            "location": ", ".join(sorted({f['file'] for f in stats['empty_functions'][:10]})),
            "complexity": "Medium",
        })
        steps.append("Implement or remove the empty function bodies.")

    god_nodes = []
    cycles = []
    if graph_path and graph_path.exists():
        god_nodes = graphify_json(graph_path, "god-nodes", "--top", "10") or []
        cycles = graphify_json(graph_path, "cycles", "--top", "10") or []

        if cycles:
            gaps.append({
                "type": "architecture",
                "description": f"{len(cycles)} circular import chains detected.",
                "location": "; ".join(
                    " -> ".join(c.get("cycle", [c]) if isinstance(c, dict) else [str(c)])
                    for c in cycles[:3]
                ),
                "complexity": "Medium",
            })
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
        "generated_at": datetime.now(timezone.utc).isoformat(),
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
    }


def main():
    parser = argparse.ArgumentParser(description="Architect prototype of the Cloud Civilization")
    parser.add_argument("repo_url", help="GitHub repository URL")
    parser.add_argument("--name", help="Short name for the workspace directory")
    args = parser.parse_args()

    name = args.name or re.sub(r"[^A-Za-z0-9_.-]+", "-", args.repo_url.rstrip("/").split("/")[-1])

    try:
        repo_dir = acquire_repo(args.repo_url, name)
        graph_path = build_graph(repo_dir)
        print("[ARCHITECT] Scanning for structural gaps...")
        stats = scan_files(repo_dir)
        blueprint = build_blueprint(args.repo_url, repo_dir, stats, graph_path)

        out_path = WORKSPACE / f"{name}-blueprint.json"
        out_path.write_text(json.dumps(blueprint, indent=2, ensure_ascii=False), encoding="utf-8")

        print("\n================ BLUEPRINT ================")
        print(f"Target : {blueprint['target_repo']}")
        print(f"Summary: {blueprint['analysis_summary']}")
        print(f"Gaps   : {len(blueprint['identified_gaps'])}")
        for gap in blueprint["identified_gaps"]:
            print(f"  - [{gap['type']}/{gap['complexity']}] {gap['description']}")
        print("Steps:")
        for i, step in enumerate(blueprint["proposed_steps"], 1):
            print(f"  {i}. {step}")
        print(f"\nBlueprint saved to: {out_path}")
        print("===========================================\n")
    except Exception as exc:  # noqa: BLE001
        print(f"[ARCHITECT] FATAL: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()

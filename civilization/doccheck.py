"""Automated documentation and packaging consistency checks.

These checks keep the repository honest: internal Markdown links resolve, the
package version in :mod:`civilization` matches ``pyproject.toml``, and documented
CLI commands actually exist. They are dependency-free (pure stdlib) and are
intended to run in CI so documentation cannot silently rot.

Each function returns a list of human-readable violation strings (empty when a
check passes) so callers can combine them and produce a single report.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

# Directory names skipped while scanning Markdown files. ``workorders`` holds
# vendored upstream repositories (including their own READMEs) whose relative
# links point at files that are not copied into this repository.
DOC_LINK_SKIP_DIRS = {
    ".git",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "graphify-out",
    "workspace",
    "workorders",
}

_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_BADGE_LINK_RE = re.compile(r";url=(?:https?://|raw\.githubusercontent\.com/)")
_CODE_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_DOC_COMMAND_RE = re.compile(
    r"(?:\bpython(?:3)?\s+-m\s+civilization|\bcivilization)\s+([a-z][a-z0-9_-]*)"
)
_TOP_LEVEL_PARSER_RE = re.compile(
    r'(?<![A-Za-z0-9_])sub\.add_parser\(\s*"([a-z0-9_-]+)"'
)
_PARSER_LOOP_RE = re.compile(r"for\s+(\w+)\s+in\s+\(([^)]+)\)\s*:")
_QUOTED_RE = re.compile(r'"([a-z0-9_-]+)"')


def _is_remote_or_anchor(link: str) -> bool:
    return (
        link.startswith(("http://", "https://", "mailto:", "//", "data:", "tel:"))
        or link.startswith("{%")  # jinja
        or bool(_BADGE_LINK_RE.search(link))
    )


def _normalize_anchor(text: str) -> str:
    """Approximate GitHub's heading anchor slug generation."""
    normalized = text.strip().lower()
    # Keep unicode word characters, whitespace, and hyphens; drop the rest
    # (backticks, punctuation, emoji) then collapse spaces to hyphens.
    normalized = re.sub(r"[^\w\s-]", "", normalized, flags=re.UNICODE)
    return re.sub(r"\s+", "-", normalized.strip())


def _collect_anchors(path: Path) -> set[str]:
    anchors: set[str] = set()
    in_fence = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if _CODE_FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = re.match(r"^#{1,6}\s+(.*)$", line)
        if not m:
            continue
        title = m.group(1).strip()
        title = title.split("{:")[0].strip().strip("#").strip()
        # Strip inline code ticks, emphasis markers, and Markdown links.
        title = title.replace("`", "").replace("**", "").replace("__", "")
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        anchors.add(_normalize_anchor(title))
    return anchors


def _anchor_exists(
    path_rel: str, line_map: dict[str, set[str]], target: str
) -> bool:
    """Check that a same-or-other-.md anchor exists in the target file."""
    normalized = _normalize_anchor(target)
    if not normalized:
        return False
    anchors = line_map.get(path_rel, set())
    if normalized in anchors:
        return True
    # GitHub de-duplicates repeated headings with -1, -2, ... suffixes.
    return any(
        re.fullmatch(re.escape(normalized) + r"-\d+", anchor) for anchor in anchors
    )


def _iter_markdown(root: Path):
    for path in sorted(root.rglob("*.md")):
        rel_parts = path.relative_to(root).parts
        if any(part in DOC_LINK_SKIP_DIRS for part in rel_parts):
            continue
        yield path


def _iter_markdown_lines(path: Path):
    """Yield ``(line_number, line)`` pairs outside fenced code blocks."""
    in_fence = False
    for line_no, line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
    ):
        if _CODE_FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        yield line_no, line


def check_markdown_links(repo_root: Path) -> list[str]:
    """Return broken internal Markdown links within *repo_root* .md files."""
    problems: list[str] = []
    root = Path(repo_root).resolve()
    markdown_files = list(_iter_markdown(root))

    anchor_map: dict[str, set[str]] = {
        path.relative_to(root).as_posix(): _collect_anchors(path)
        for path in markdown_files
    }

    for path in markdown_files:
        rel = path.relative_to(root).as_posix()
        for line_no, line in _iter_markdown_lines(path):
            for target in _MD_LINK_RE.findall(line):
                if _is_remote_or_anchor(target):
                    continue
                if target.startswith("#"):
                    if not _anchor_exists(rel, anchor_map, target[1:]):
                        problems.append(
                            f"{rel}:{line_no}: broken internal anchor -> {target}"
                        )
                    continue
                href, _, fragment = target.partition("#")
                norm_href = unquote(href).replace("\\", "/")
                while norm_href.startswith("./"):
                    norm_href = norm_href[2:]
                if not norm_href:
                    continue
                target_path = (path.parent / norm_href).resolve()
                if not target_path.exists():
                    problems.append(f"{rel}:{line_no}: broken link -> {target}")
                    continue
                if fragment and target_path.suffix.lower() == ".md":
                    try:
                        rel_target = target_path.relative_to(root).as_posix()
                    except ValueError:
                        # Link points outside the repository; existence checked.
                        continue
                    if not _anchor_exists(rel_target, anchor_map, fragment):
                        problems.append(
                            f"{rel}:{line_no}: broken fragment -> {target}"
                        )
    return problems


def check_version_consistency(repo_root: Path) -> list[str]:
    """Ensure ``pyproject.toml`` version and package ``__version__`` agree."""
    root = Path(repo_root).resolve()
    pyproject = root / "pyproject.toml"
    init = root / "civilization" / "__init__.py"
    problems: list[str] = []

    pyproject_version = None
    if pyproject.exists():
        text = pyproject.read_text(encoding="utf-8")
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if m:
            pyproject_version = m.group(1)
        else:
            problems.append("pyproject.toml has no [project] version field")
    else:
        problems.append("pyproject.toml not found")

    init_version = None
    if init.exists():
        text = init.read_text(encoding="utf-8")
        m = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if m:
            init_version = m.group(1)
        else:
            problems.append("civilization/__init__.py has no __version__")
    else:
        problems.append("civilization/__init__.py not found")

    if pyproject_version and init_version and pyproject_version != init_version:
        problems.append(
            f"version mismatch: pyproject.toml={pyproject_version!r} "
            f"civilization/__init__.py={init_version!r}"
        )
    return problems


def _actual_cli_commands(cli_path: Path) -> set[str]:
    text = cli_path.read_text(encoding="utf-8")
    commands = set(_TOP_LEVEL_PARSER_RE.findall(text))
    # Dynamic top-level loops such as:
    #   for resume_name in ("resume", "retry"):
    #       rp = sub.add_parser(resume_name, ...)
    lines = text.splitlines()
    for index, line in enumerate(lines):
        loop = _PARSER_LOOP_RE.search(line)
        if not loop:
            continue
        body = "\n".join(lines[index + 1 : index + 4])
        if re.search(r"(?<![A-Za-z0-9_])sub\.add_parser\(", body):
            commands.update(_QUOTED_RE.findall(loop.group(2)))
    return commands


def _documented_cli_commands(paths: list[Path]) -> set[str]:
    documented: set[str] = set()
    for path in paths:
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            # Ignore Python imports such as ``from civilization import pqc``.
            if stripped.startswith(("from civilization import", "import civilization")):
                continue
            documented.update(_DOC_COMMAND_RE.findall(line))
    return documented


def check_cli_commands_documented(repo_root: Path, marshal=None) -> list[str]:
    """Cross-check documented ``civilization <cmd>`` against the real CLI.

    *marshal* is an optional callable returning the subcommand names; when it is
    ``None`` we parse ``civilization/cli.py`` for top-level ``add_parser`` calls.

    Only top-level commands are compared; documented subcommands such as
    ``civilization pqc scan`` are covered by documenting the top-level ``pqc``
    command.
    """
    root = Path(repo_root).resolve()
    cli_path = root / "civilization" / "cli.py"

    doc_paths = [root / "README.md", root / "CONTRIBUTING.md"]
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        doc_paths.extend(sorted(docs_dir.glob("*.md")))
    documented = _documented_cli_commands(doc_paths)

    if marshal is not None:
        actual = set(marshal())
    elif cli_path.exists():
        actual = _actual_cli_commands(cli_path)
    else:
        return ["civilization/cli.py not found; cannot verify CLI docs"]

    problems: list[str] = []
    for cmd in sorted(actual - documented):
        problems.append(
            f"CLI command `{cmd}` exists but is not mentioned in README/docs"
        )
    for cmd in sorted(documented - actual):
        problems.append(
            f"documented command `{cmd}` does not exist in civilization/cli.py"
        )
    return problems


def run_doc_checks(repo_root) -> list[str]:
    """Run all documentation/consistency checks and return violations."""
    root = Path(repo_root).resolve()
    problems: list[str] = []
    problems.extend(check_markdown_links(root))
    problems.extend(check_version_consistency(root))
    problems.extend(check_cli_commands_documented(root))
    return problems


if __name__ == "__main__":  # pragma: no cover
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    problems = run_doc_checks(root)
    if problems:
        for problem in problems:
            print(problem)
        raise SystemExit(1)
    print(f"doccheck: OK ({root})")

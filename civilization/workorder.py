"""Work Order loading, validation, and path-safety helpers."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .common import CivilizationError

REQUIRED_FIELDS = ("repo_name", "branch", "commit_message")
ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:|[\\/])")
BRANCH_RE = re.compile(r"^(?!/)(?!-)(?!.*\.\.)(?!.*\s)[A-Za-z0-9._/-]+(?<!/)$")


class WorkOrderError(CivilizationError):
    """Raised when a Work Order is missing or invalid."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("Invalid Work Order: " + "; ".join(errors))


def is_safe_relpath(rel_path) -> bool:
    """Return True if *rel_path* is a relative path that cannot escape a repository."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        return False
    if "\x00" in rel_path:
        return False
    if ABS_PATH_RE.match(rel_path):
        return False
    parts = [part for part in re.split(r"[\\/]+", rel_path) if part]
    if not parts:
        return False
    return all(part not in (".", "..") for part in parts)


def safe_target(repo_dir, rel_path) -> Path:
    """Resolve a work-order path inside *repo_dir* and refuse escapes."""
    if not is_safe_relpath(rel_path):
        raise ValueError(f"Refusing unsafe path: {rel_path!r}")
    repo_resolved = Path(repo_dir).resolve()
    target = (repo_resolved / rel_path).resolve()
    if target == repo_resolved or repo_resolved not in target.parents:
        raise ValueError(f"Refusing to write outside the repository: {rel_path}")
    return target


def validate_work_order(order, order_dir=None) -> list[str]:
    """Return a list of validation error messages (empty when valid)."""
    if not isinstance(order, dict):
        return ["Work Order must be a JSON object"]

    errors: list[str] = []
    for field in REQUIRED_FIELDS:
        value = order.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"missing or invalid required field: {field}")

    repo_name = order.get("repo_name")
    if isinstance(repo_name, str) and repo_name.strip():
        if "/" in repo_name or "\\" in repo_name or repo_name in (".", ".."):
            errors.append("repo_name must be a plain directory name")

    branch = order.get("branch")
    if isinstance(branch, str) and branch.strip() and not BRANCH_RE.match(branch):
        errors.append("branch is not a valid git branch name")

    files = order.get("files", [])
    if not isinstance(files, list):
        errors.append("files must be a list")
        files = []

    seen_paths: set[str] = set()
    for index, entry in enumerate(files):
        prefix = f"files[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be an object")
            continue
        path = entry.get("path")
        if not isinstance(path, str) or not path.strip():
            errors.append(f"{prefix}.path is required")
        elif not is_safe_relpath(path):
            errors.append(f"{prefix}.path escapes repository: {path}")
        else:
            normalized = Path(path).as_posix()
            if normalized in seen_paths:
                errors.append(f"{prefix}.path is duplicated: {path}")
            seen_paths.add(normalized)

        has_content = "content" in entry
        has_from = "from" in entry
        if has_content == has_from:
            errors.append(f"{prefix} must define exactly one of 'content' or 'from'")
        elif has_content and not isinstance(entry.get("content"), str):
            errors.append(f"{prefix}.content must be a string")
        elif has_from:
            source = entry.get("from")
            if not isinstance(source, str) or not source.strip():
                errors.append(f"{prefix}.from must be a non-empty path")
            elif order_dir is not None:
                source_path = Path(source)
                if not source_path.is_absolute():
                    source_path = Path(order_dir) / source_path
                if not source_path.is_file():
                    errors.append(f"{prefix}.from not found: {source}")

    delete = order.get("delete", [])
    if not isinstance(delete, list):
        errors.append("delete must be a list")
        delete = []
    for index, rel_path in enumerate(delete):
        if not isinstance(rel_path, str) or not is_safe_relpath(rel_path):
            errors.append(f"delete[{index}] escapes repository: {rel_path!r}")
        elif Path(rel_path).as_posix() in seen_paths:
            errors.append(f"delete[{index}] conflicts with a written file: {rel_path}")

    if not files and not delete:
        errors.append("Work Order has no files or deletions")

    commands = order.get("commands", [])
    if not isinstance(commands, list) or not all(
        isinstance(command, str) and command.strip() for command in commands
    ):
        errors.append("commands must be a list of non-empty strings")

    timeout = order.get("command_timeout", 600)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
        errors.append("command_timeout must be a positive integer")

    for field in ("target_repo", "fork_name", "pr_title", "pr_body"):
        if field in order and not isinstance(order[field], str):
            errors.append(f"{field} must be a string")

    if "sandbox" in order and not isinstance(order["sandbox"], bool):
        errors.append("sandbox must be a boolean")
    if "pr_draft" in order and not isinstance(order["pr_draft"], bool):
        errors.append("pr_draft must be a boolean")

    for field in ("allowed_commands", "pr_labels", "pr_reviewers"):
        if field in order:
            value = order[field]
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item.strip() for item in value
            ):
                errors.append(f"{field} must be a list of non-empty strings")

    return errors


def load_work_order(path, check_sources: bool = True) -> dict:
    """Load and validate a Work Order JSON file."""
    path = Path(path)
    try:
        order = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise WorkOrderError([f"Work Order not found: {path}"]) from exc
    except (json.JSONDecodeError, OSError) as exc:
        raise WorkOrderError([f"Invalid Work Order JSON: {exc}"]) from exc

    order_dir = path.resolve().parent if check_sources else None
    errors = validate_work_order(order, order_dir=order_dir)
    if errors:
        raise WorkOrderError(errors)
    return order

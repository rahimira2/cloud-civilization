"""Work Order loading, validation, and path-safety helpers."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from pathlib import Path

from .common import CivilizationError

REQUIRED_FIELDS = ("repo_name", "branch", "commit_message")
ABS_PATH_RE = re.compile(r"^(?:[A-Za-z]:|[\\/])")
BRANCH_RE = re.compile(r"^(?!/)(?!-)(?!.*\.\.)(?!.*\s)[A-Za-z0-9._/-]+(?<!/)$")
DEFAULT_MAX_FILE_SIZE_KB = 1024

# Files that change build, dependency, CI, or release behavior. Work Orders must opt in
# explicitly with "allow_protected_files": true before the Builder may touch them.
PROTECTED_PATH_PREFIXES = (".github/workflows/", ".github/actions/")
PROTECTED_FILENAMES = (
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "requirements*.txt",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "composer.json",
    "composer.lock",
    "Gemfile",
    "Gemfile.lock",
    "Dockerfile",
    "Makefile",
    "Makefile.*",
)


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


def is_protected_path(rel_path) -> bool:
    """Return True for CI, dependency manifest, lockfile, or build-config paths."""
    if not isinstance(rel_path, str):
        return False
    normalized = rel_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lower()
    if any(normalized.startswith(prefix) for prefix in PROTECTED_PATH_PREFIXES):
        return True
    name = normalized.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, pattern.lower()) for pattern in PROTECTED_FILENAMES)


def safe_target(repo_dir, rel_path) -> Path:
    """Resolve a work-order path inside *repo_dir* and refuse escapes."""
    if not is_safe_relpath(rel_path):
        raise ValueError(f"Refusing unsafe path: {rel_path!r}")
    repo_resolved = Path(repo_dir).resolve()
    target = (repo_resolved / rel_path).resolve()
    if target == repo_resolved or repo_resolved not in target.parents:
        raise ValueError(f"Refusing to write outside the repository: {rel_path}")
    return target


def check_template_limits(source_path: Path, prefix: str, max_size_bytes: int, errors: list[str]) -> None:
    """Validate a ``from`` template source against binary and size limits."""
    try:
        data = source_path.read_bytes()
    except OSError as exc:
        errors.append(f"{prefix}.from cannot be read: {exc}")
        return
    if b"\x00" in data[:8192]:
        errors.append(f"{prefix}.from is binary (contains NUL bytes): {source_path.name}")
    if len(data) > max_size_bytes:
        errors.append(
            f"{prefix}.from exceeds max_file_size_kb "
            f"({len(data)} bytes > {max_size_bytes} bytes)"
        )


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

    allow_protected = order.get("allow_protected_files", False)
    if not isinstance(allow_protected, bool):
        errors.append("allow_protected_files must be a boolean")
        allow_protected = False

    max_size_kb = order.get("max_file_size_kb", DEFAULT_MAX_FILE_SIZE_KB)
    if not isinstance(max_size_kb, int) or isinstance(max_size_kb, bool) or max_size_kb <= 0:
        errors.append("max_file_size_kb must be a positive integer")
        max_size_kb = DEFAULT_MAX_FILE_SIZE_KB
    max_size_bytes = max_size_kb * 1024

    seen_paths: set[str] = set()

    def check_protected(raw_path: str, label: str) -> None:
        if is_protected_path(raw_path) and not allow_protected:
            errors.append(
                f"{label} is protected and requires explicit permission "
                f'(set "allow_protected_files": true): {raw_path}'
            )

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
            check_protected(path, f"{prefix}.path")

        has_content = "content" in entry
        has_from = "from" in entry
        if has_content == has_from:
            errors.append(f"{prefix} must define exactly one of 'content' or 'from'")
        elif has_content and not isinstance(entry.get("content"), str):
            errors.append(f"{prefix}.content must be a string")
        elif has_content:
            content = entry.get("content")
            if isinstance(content, str):
                if "\x00" in content:
                    errors.append(f"{prefix}.content is binary (contains NUL bytes)")
                size = len(content.encode("utf-8"))
                if size > max_size_bytes:
                    errors.append(
                        f"{prefix}.content exceeds max_file_size_kb "
                        f"({size} bytes > {max_size_bytes} bytes)"
                    )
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
                else:
                    check_template_limits(source_path, prefix, max_size_bytes, errors)

    delete = order.get("delete", [])
    if not isinstance(delete, list):
        errors.append("delete must be a list")
        delete = []
    for index, rel_path in enumerate(delete):
        if not isinstance(rel_path, str) or not is_safe_relpath(rel_path):
            errors.append(f"delete[{index}] escapes repository: {rel_path!r}")
        elif Path(rel_path).as_posix() in seen_paths:
            errors.append(f"delete[{index}] conflicts with a written file: {rel_path}")
        else:
            check_protected(rel_path, f"delete[{index}]")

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
    if "container_sandbox" in order and not isinstance(order["container_sandbox"], bool):
        errors.append("container_sandbox must be a boolean")
    if "container_image" in order and (
        not isinstance(order["container_image"], str) or not order["container_image"].strip()
    ):
        errors.append("container_image must be a non-empty string")
    if "container_engine" in order and (
        not isinstance(order["container_engine"], str)
        or order["container_engine"].strip().lower() not in ("auto", "docker", "podman")
    ):
        errors.append("container_engine must be one of: auto, docker, podman")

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
        order = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as exc:
        raise WorkOrderError([f"Work Order not found: {path}"]) from exc
    except (json.JSONDecodeError, OSError) as exc:
        raise WorkOrderError([f"Invalid Work Order JSON: {exc}"]) from exc

    order_dir = path.resolve().parent if check_sources else None
    errors = validate_work_order(order, order_dir=order_dir)
    if errors:
        raise WorkOrderError(errors)
    return order


def lint_work_order(path: str, check_sources: bool = True) -> dict:
    """Lint a Work Order without raising, returning a structured report.

    Unlike :func:`load_work_order`, this never clones, runs commands, or mutates
    a repository: it only reports structural and path problems. Useful for
    ``civilization workorder lint`` and editor integration.
    """
    path = Path(path)
    report: dict = {
        "workorder": str(path),
        "ok": False,
        "valid": False,
        "errors": [],
        "warnings": [],
    }
    if not path.is_file():
        report["errors"].append(f"Work Order not found: {path}")
        report["message"] = "file not found"
        return report

    try:
        data = path.read_bytes()
    except OSError as exc:
        report["errors"].append(f"cannot read work order: {exc}")
        report["message"] = "read error"
        return report

    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]

    try:
        order = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        report["errors"].append(f"invalid JSON: {exc}")
        report["message"] = "invalid json"
        return report

    report["schema"] = "cloud-civilization/workorder/v1"
    if not isinstance(order, dict):
        report["errors"].append("Work Order must be a JSON object")
        report["message"] = "not an object"
        return report

    order_dir = path.resolve().parent if check_sources else None
    errors = validate_work_order(order, order_dir=order_dir)

    # Warnings (non-blocking): recommended but not required fields.
    for recommended in ("target_repo", "pr_title"):
        if recommended not in order:
            report["warnings"].append(f"recommended field missing: {recommended}")

    report["errors"] = errors
    report["valid"] = not errors
    report["ok"] = not errors
    report["error_count"] = len(errors)
    report["warning_count"] = len(report["warnings"])
    report["message"] = "ok" if report["ok"] else "invalid work order; see errors"
    if isinstance(order, dict):
        report["repo_name"] = order.get("repo_name")
        report["branch"] = order.get("branch")
    return report


def workorder_digest(path) -> str:
    """Return a deterministic SHA-256 digest of a Work Order and its templates.

    The digest covers canonical JSON (so formatting-only edits do not matter),
    every field, and the bytes of each ``"from"`` template file. Reviewer
    reports and Publisher approval checks use it to detect Work Order changes
    made after review.
    """
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise WorkOrderError([f"cannot read Work Order for digest: {exc}"]) from exc
    try:
        order = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkOrderError([f"cannot parse Work Order for digest: {exc}"]) from exc
    if not isinstance(order, dict):
        raise WorkOrderError(["Work Order must be a JSON object"])

    digest = hashlib.sha256()
    digest.update(b"cloud-civilization/workorder-digest/v1\n")
    canonical = json.dumps(
        order, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest.update(canonical)
    base_dir = path.resolve().parent
    files = order.get("files")
    for entry in files if isinstance(files, list) else []:
        if not isinstance(entry, dict):
            continue
        ref = entry.get("from")
        if not isinstance(ref, str):
            continue
        source = Path(ref)
        if not source.is_absolute():
            source = base_dir / source
        digest.update(b"\nfrom\0" + ref.encode("utf-8") + b"\0")
        try:
            digest.update(hashlib.sha256(source.read_bytes()).hexdigest().encode("ascii"))
        except OSError:
            digest.update(b"<missing>")
    return digest.hexdigest()

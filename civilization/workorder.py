"""Work Order loading, validation, and path-safety helpers."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .common import (
    MAX_JSON_BYTES,
    ROOT,
    CivilizationError,
    check_json_nesting_depth,
    load_json_bounded,
    relpath,
    write_json,
)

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


class TemplatePathError(CivilizationError):
    """Raised when a ``files[].from`` template path is unsafe or cannot be resolved."""

    def __init__(self, message: str):
        super().__init__(message)
        self.code = "template_path"


def resolve_template_source(
    order_dir,
    ref,
    *,
    allow_external: bool = False,
) -> Path:
    """Resolve a ``files[].from`` template path to a real file inside *order_dir*.

    By default the path must be a relative path whose ``resolve()`` result stays inside
    *order_dir* (so ``..``, absolute paths, drive/UNC paths, and symlink escapes are all
    rejected). This closes the SEC-01 template-containement gap. When *allow_external* is
    true (an explicit operator opt-in for trusted legacy workflows), absolute paths and
    relative escapes are permitted and resolved against *order_dir* for relative values.

    Raises :class:`TemplatePathError` on containment or formatting violations. Existence is
    intentionally *not* checked here so callers can distinguish "escapes" from "not found".
    """
    if not isinstance(ref, str) or not ref.strip() or "\x00" in ref:
        raise TemplatePathError("must be a non-empty path without NUL bytes")
    if not allow_external:
        if ABS_PATH_RE.match(ref) or Path(ref).is_absolute():
            raise TemplatePathError(
                "must be a relative path inside the Work Order directory "
                "(absolute paths are not allowed)"
            )
        parts = [part for part in re.split(r"[\\/]+", ref) if part]
        if not parts:
            raise TemplatePathError("must be a non-empty file path")
        if any(part == ".." for part in parts):
            raise TemplatePathError("must not contain '..' path segments")

    base = Path(order_dir).expanduser().resolve()
    raw = Path(ref)
    candidate = (raw if raw.is_absolute() else base / raw).resolve()
    if not allow_external and (candidate == base or base not in candidate.parents):
        raise TemplatePathError("escapes the Work Order directory")
    return candidate


def _template_ref_violation(ref, allow_external: bool) -> str | None:
    """Return a structural violation message for *ref* or None when benign."""
    try:
        resolve_template_source(Path("."), ref, allow_external=allow_external)
    except TemplatePathError as exc:
        return str(exc)
    return None


def read_template_source(source_path: Path, max_size_bytes: int) -> bytes:
    """Read a template file bounded to *max_size_bytes* + a small NUL-scan head."""
    try:
        size = source_path.stat().st_size
    except OSError as exc:
        raise TemplatePathError(f"cannot stat template: {source_path}") from exc
    if size > max_size_bytes:
        raise TemplatePathError(
            f"template exceeds max_file_size_kb ({size} bytes > {max_size_bytes} bytes)"
        )
    try:
        with source_path.open("rb") as handle:
            data = handle.read(max_size_bytes + 1)
    except OSError as exc:
        raise TemplatePathError(f"cannot read template: {exc}") from exc
    if len(data) > max_size_bytes:
        raise TemplatePathError(
            f"template exceeds max_file_size_kb "
            f"({len(data)} bytes > {max_size_bytes} bytes)"
        )
    return data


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
        size = source_path.stat().st_size
        with source_path.open("rb") as handle:
            head = handle.read(8192)
    except OSError as exc:
        errors.append(f"{prefix}.from cannot be read: {exc}")
        return
    if b"\x00" in head:
        errors.append(f"{prefix}.from is binary (contains NUL bytes): {source_path.name}")
    if size > max_size_bytes:
        errors.append(
            f"{prefix}.from exceeds max_file_size_kb "
            f"({size} bytes > {max_size_bytes} bytes)"
        )


def validate_work_order(
    order,
    order_dir=None,
    allow_external_templates: bool = False,
) -> list[str]:
    """Return a list of validation error messages (empty when valid).

    *order_dir* must be supplied to check that ``files[].from`` templates exist and stay
    inside the Work Order directory. ``files[].from`` must resolve relative to *order_dir*
    unless *allow_external_templates* is explicitly enabled (operator opt-in for trusted
    legacy workflows, recorded in reports); absolute paths, ``..``, and symlink escapes are
    rejected by default.
    """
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
            if not isinstance(source, str) or not source.strip() or "\x00" in source:
                errors.append(f"{prefix}.from must be a non-empty path")
            elif order_dir is None:
                violation = _template_ref_violation(source, allow_external_templates)
                if violation:
                    errors.append(f"{prefix}.from {violation}: {source}")
            else:
                try:
                    source_path = resolve_template_source(
                        order_dir, source, allow_external=allow_external_templates
                    )
                except TemplatePathError as exc:
                    errors.append(f"{prefix}.from {exc}: {source}")
                else:
                    if not source_path.exists():
                        errors.append(f"{prefix}.from not found: {source}")
                    elif not source_path.is_file():
                        errors.append(f"{prefix}.from is not a regular file: {source}")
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


def _load_workorder_json(text: str) -> Any:
    check_json_nesting_depth(text)
    return json.loads(text)


def load_work_order(
    path,
    check_sources: bool = True,
    allow_external_templates: bool = False,
) -> dict:
    """Load and validate a Work Order JSON file.

    ``files[].from`` templates must resolve inside the Work Order directory unless
    *allow_external_templates* is explicitly enabled (opt-in for trusted legacy workflows).
    """
    path = Path(path)
    try:
        order = load_json_bounded(path)
    except FileNotFoundError as exc:
        raise WorkOrderError([f"Work Order not found: {path}"]) from exc
    except (ValueError, OSError, RecursionError) as exc:
        raise WorkOrderError([f"Invalid Work Order JSON: {exc}"]) from exc

    order_dir = path.resolve().parent if check_sources else None
    errors = validate_work_order(
        order, order_dir=order_dir, allow_external_templates=allow_external_templates
    )
    if errors:
        raise WorkOrderError(errors)
    return order


WORKORDER_SCHEMA_ID = "cloud-civilization/workorder/v1"
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _string_list_schema(description: str) -> dict:
    return {
        "type": "array",
        "description": description,
        "items": {"type": "string", "minLength": 1, "pattern": r"\S"},
    }


def workorder_schema() -> dict:
    """Return the JSON Schema (draft 2020-12) for a Work Order v1 document."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://github.com/rahimira2/cloud-civilization/blob/main/schema/workorder.schema.json",
        "title": "Cloud Civilization Work Order",
        "description": (
            "Contract consumed by the deterministic Builder, Reviewer, and Publisher. "
            "Structural rules are enforced by civilization.workorder.validate_work_order; "
            "template existence, size, binary, and duplicate checks happen during validation."
        ),
        "x-schema-version": WORKORDER_SCHEMA_ID,
        "type": "object",
        "required": ["repo_name", "branch", "commit_message"],
        "additionalProperties": True,
        "properties": {
            "repo_name": {
                "type": "string",
                "minLength": 1,
                "pattern": r"^(?!\.{1,2}$)[^/\\]+$",
                "description": "Workspace directory name of the cloned target (plain name, no slashes).",
            },
            "branch": {
                "type": "string",
                "pattern": r"^(?!/)(?!-)(?!.*\.\.)(?!.*\s)[A-Za-z0-9._/-]+(?<!/)$",
                "description": "Git branch to create/check out.",
            },
            "commit_message": {
                "type": "string",
                "minLength": 1,
                "pattern": r"\S",
                "description": "Commit message; the first line is the fallback PR title.",
            },
            "target_repo": {"type": "string", "description": "Upstream GitHub URL."},
            "fork_name": {"type": "string", "description": "Fork repository name to publish from."},
            "pr_title": {"type": "string", "description": "Pull Request title override."},
            "pr_body": {"type": "string", "description": "Pull Request body override."},
            "files": {
                "type": "array",
                "description": "Files to write. Each entry needs 'path' and exactly one of 'content' or 'from'.",
                "items": {
                    "type": "object",
                    "required": ["path"],
                    "additionalProperties": True,
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Repository-relative path (no absolute paths, '.' or '..').",
                        },
                        "content": {"type": "string", "description": "Inline UTF-8 text content."},
                        "from": {
                            "type": "string",
                            "minLength": 1,
                            "description": (
                                "Template path resolved relative to the Work Order directory. "
                                "Absolute paths, '..' segments, and symlink escapes are rejected "
                                "unless the operator explicitly opts in with "
                                "--allow-external-templates."
                            ),
                        },
                    },
                    "oneOf": [{"required": ["content"]}, {"required": ["from"]}],
                },
            },
            "delete": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
                "description": "Repository-relative paths to remove with git rm -r.",
            },
            "commands": _string_list_schema("Verification commands executed in the target repository."),
            "command_timeout": {
                "type": "integer",
                "minimum": 1,
                "default": 600,
                "description": "Timeout in seconds per command.",
            },
            "sandbox": {
                "type": "boolean",
                "default": False,
                "description": "Force sandbox mode for Builder and Reviewer commands.",
            },
            "allowed_commands": _string_list_schema(
                "Extra executable names allowed by the sandbox command policy."
            ),
            "allow_protected_files": {
                "type": "boolean",
                "default": False,
                "description": "Permit writing or deleting protected paths (CI, manifests, lockfiles).",
            },
            "max_file_size_kb": {
                "type": "integer",
                "minimum": 1,
                "default": DEFAULT_MAX_FILE_SIZE_KB,
                "description": "Maximum size in KiB for each written file.",
            },
            "container_sandbox": {
                "type": "boolean",
                "default": False,
                "description": "Run verification commands inside Docker/Podman with --network=none.",
            },
            "container_image": {
                "type": "string",
                "minLength": 1,
                "pattern": r"\S",
                "description": "Container image used when container_sandbox is enabled.",
            },
            "container_engine": {
                "type": "string",
                "enum": ["auto", "docker", "podman"],
                "default": "auto",
                "description": "Container engine selection.",
            },
            "pr_draft": {
                "type": "boolean",
                "default": False,
                "description": "Open the Pull Request as a draft.",
            },
            "pr_labels": _string_list_schema("Labels for new Pull Requests."),
            "pr_reviewers": _string_list_schema("GitHub logins to request review from."),
            "signature": {
                "type": ["object", "string"],
                "description": "Optional ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2) Work Order signature.",
            },
        },
        "anyOf": [
            {"properties": {"files": {"minItems": 1}}, "required": ["files"]},
            {"properties": {"delete": {"minItems": 1}}, "required": ["delete"]},
        ],
    }


def _read_order_object(path) -> dict:
    path = Path(path)
    try:
        data = load_json_bounded(path)
    except FileNotFoundError as exc:
        raise WorkOrderError([f"Work Order not found: {path}"]) from exc
    except (ValueError, OSError, RecursionError) as exc:
        raise WorkOrderError([f"Invalid Work Order JSON: {exc}"]) from exc
    if not isinstance(data, dict):
        raise WorkOrderError(["Work Order must be a JSON object"])
    return data


def new_work_order(
    repo_name: str,
    repo_url: str | None = None,
    branch: str | None = None,
    commit_message: str | None = None,
    output=None,
    force: bool = False,
) -> dict:
    """Write a starter Work Order skeleton and return a report.

    The skeleton is intentionally not buildable (``files``/``commands`` are
    empty) until a human or agent fills in the repair. Existing files are never
    overwritten unless *force* is true.
    """
    if (
        not isinstance(repo_name, str)
        or not repo_name.strip()
        or "/" in repo_name
        or "\\" in repo_name
        or repo_name in (".", "..")
    ):
        raise WorkOrderError(["repo_name must be a plain directory name"])
    repo_name = repo_name.strip()
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", repo_name).strip("-._") or "target"
    target_branch = branch or f"civilization/draft-{slug[:48].rstrip('-._')}"
    order: dict = {"repo_name": repo_name}
    if repo_url:
        order["target_repo"] = repo_url
    order.update(
        {
            "branch": target_branch,
            "commit_message": commit_message or f"Update {repo_name}",
            "files": [],
            "commands": [],
        }
    )
    path = (
        Path(output).expanduser().resolve()
        if output
        else (ROOT / "workorders" / repo_name / "workorder.json")
    )
    existed = path.exists()
    if existed and not force:
        raise CivilizationError(
            f"Work Order already exists: {path}",
            hint="Pass --force to overwrite it or choose --output.",
            code="file_exists",
        )
    write_json(path, order)
    return {
        "status": "ok",
        "action": "workorder new",
        "workorder": str(path),
        "path": relpath(path),
        "written": True,
        "overwritten": existed,
        "schema": WORKORDER_SCHEMA_ID,
        "order": order,
        "warnings": [
            "files and commands are empty; add the repair and verification commands before build"
        ],
    }


def _diff_values(a, b, path: str, changes: list[dict]) -> None:
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            child = f"{path}.{key}" if path else str(key)
            if key not in a:
                changes.append({"path": child, "change": "added", "new": b[key]})
            elif key not in b:
                changes.append({"path": child, "change": "removed", "old": a[key]})
            else:
                _diff_values(a[key], b[key], child, changes)
        return
    if isinstance(a, list) and isinstance(b, list):
        for index in range(max(len(a), len(b))):
            child = f"{path}[{index}]"
            if index >= len(a):
                changes.append({"path": child, "change": "added", "new": b[index]})
            elif index >= len(b):
                changes.append({"path": child, "change": "removed", "old": a[index]})
            else:
                _diff_values(a[index], b[index], child, changes)
        return
    if a != b:
        changes.append({"path": path or "$", "change": "changed", "old": a, "new": b})


def diff_work_orders(path_a, path_b) -> dict:
    """Return a deterministic recursive diff between two Work Order files."""
    a_path = Path(path_a)
    b_path = Path(path_b)
    order_a = _read_order_object(a_path)
    order_b = _read_order_object(b_path)
    changes: list[dict] = []
    _diff_values(order_a, order_b, "", changes)
    digest_a = workorder_digest(a_path)
    digest_b = workorder_digest(b_path)
    return {
        "status": "ok",
        "action": "workorder diff",
        "a": str(a_path),
        "b": str(b_path),
        "equal": not changes,
        "change_count": len(changes),
        "changes": changes,
        "digest_a": digest_a,
        "digest_b": digest_b,
        "templates_equal": digest_a == digest_b,
    }


def lint_work_order(
    path: str,
    check_sources: bool = True,
    allow_external_templates: bool = False,
) -> dict:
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

    if len(data) > MAX_JSON_BYTES:
        report["errors"].append("invalid JSON: file exceeds maximum readable size")
        report["message"] = "invalid json"
        return report

    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]

    try:
        order = _load_workorder_json(data.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        report["errors"].append(f"invalid JSON: {exc}")
        report["message"] = "invalid json"
        return report

    report["schema"] = WORKORDER_SCHEMA_ID
    if not isinstance(order, dict):
        report["errors"].append("Work Order must be a JSON object")
        report["message"] = "not an object"
        return report

    order_dir = path.resolve().parent if check_sources else None
    errors = validate_work_order(
        order, order_dir=order_dir, allow_external_templates=allow_external_templates
    )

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


def workorder_digest(path, allow_external_templates: bool = False) -> str:
    """Return a deterministic SHA-256 digest of a Work Order and its templates.

    The digest covers canonical JSON (so formatting-only edits do not matter),
    every field, and the bytes of each ``"from"`` template file. Reviewer
    reports and Publisher approval checks use it to detect Work Order changes
    made after review. Templates escaping the Work Order directory are rejected
    (recorded as ``<unsafe>``) unless *allow_external_templates* is explicitly
    enabled by policy.
    """
    path = Path(path)
    try:
        order = load_json_bounded(path)
    except FileNotFoundError as exc:
        raise WorkOrderError([f"cannot read Work Order for digest: {exc}"]) from exc
    except (ValueError, OSError, RecursionError) as exc:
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
        try:
            source = resolve_template_source(
                base_dir, ref, allow_external=allow_external_templates
            )
        except TemplatePathError:
            digest.update(b"\nfrom\0" + ref.encode("utf-8") + b"\0<unsafe>")
            continue
        digest.update(b"\nfrom\0" + ref.encode("utf-8") + b"\0")
        try:
            digest.update(hashlib.sha256(source.read_bytes()).hexdigest().encode("ascii"))
        except OSError:
            digest.update(b"<missing>")
    return digest.hexdigest()

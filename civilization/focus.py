"""Focus mode: restrict autonomous loop sweeps to one specific project."""

from __future__ import annotations

import re
from pathlib import Path

from .common import (
    CivilizationError,
    Logger,
    now,
    parse_github_repo,
    read_json,
    relpath,
    resolve_workspace,
    write_json,
)

FOCUS_FILE_NAME = "focus.json"
_PLAIN_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def focus_path(workspace=None) -> Path:
    """Return the workspace path of the persisted focus file."""
    return resolve_workspace(workspace) / FOCUS_FILE_NAME


def _is_plain_name(value: str) -> bool:
    return bool(value) and value not in (".", "..") and bool(_PLAIN_NAME_RE.match(value))


def _normalize_full_name(target: str) -> str | None:
    """Return owner/repo for a GitHub URL, owner/repo string, or None."""
    raw = (target or "").strip()
    parsed = parse_github_repo(raw)
    if parsed:
        return parsed
    cleaned = raw.rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if _OWNER_REPO_RE.match(cleaned):
        return cleaned
    return None


def _artifact_url(repo_name: str, workspace: Path) -> str | None:
    for suffix, key in (
        ("-blueprint.json", "target_repo"),
        ("-pipeline.json", "repo_url"),
    ):
        data = read_json(workspace / f"{repo_name}{suffix}")
        if isinstance(data, dict) and data.get(key):
            return str(data[key]).strip()
    return None


def build_focus(target: str, name: str | None = None, workspace=None) -> dict:
    """Resolve *target* (GitHub URL, owner/repo, or workspace target) into a focus record."""
    workspace = resolve_workspace(workspace)
    raw = (target or "").strip()
    if not raw:
        raise CivilizationError(
            "focus target is required (GitHub URL, owner/repo, or workspace target name)"
        )

    full_name = _normalize_full_name(raw)
    if full_name:
        repo_url = f"https://github.com/{full_name}"
        default_name = full_name.replace("/", "-")
    else:
        if not _is_plain_name(raw) or not (workspace / raw).exists():
            raise CivilizationError(
                f"Could not resolve focus target {raw!r}; pass a GitHub URL, owner/repo, "
                "or an existing workspace target name"
            )
        repo_url = _artifact_url(raw, workspace)
        if not repo_url:
            raise CivilizationError(
                f"Could not resolve repository URL for workspace target {raw!r}; "
                "pass the GitHub URL or owner/repo"
            )
        full_name = _normalize_full_name(repo_url)
        default_name = raw

    repo_name = name if name is not None else default_name
    if not isinstance(repo_name, str) or not _is_plain_name(repo_name):
        raise CivilizationError("repo_name must be a plain directory name")

    return {
        "repo_name": repo_name,
        "repo_url": repo_url,
        "full_name": full_name,
        "created_at": now(),
    }


def describe(focus: dict | None) -> str:
    """Return a short human-readable label for a focus record."""
    if not focus:
        return "none"
    label = focus.get("full_name") or focus.get("repo_url") or "?"
    return f"{label} (target: {focus.get('repo_name')})"


def view(focus: dict | None) -> dict | None:
    """Return the public fields of a focus record for reports."""
    if not focus:
        return None
    return {
        "repo_name": focus.get("repo_name"),
        "repo_url": focus.get("repo_url"),
        "full_name": focus.get("full_name"),
    }


def get_focus(workspace=None) -> dict | None:
    """Load the persisted focus record, or None when no focus is set."""
    path = focus_path(workspace)
    if not path.exists():
        return None
    data = read_json(path)
    valid = (
        isinstance(data, dict)
        and isinstance(data.get("repo_name"), str)
        and _is_plain_name(data["repo_name"])
        and isinstance(data.get("repo_url"), str)
        and bool(data["repo_url"].strip())
    )
    if not valid:
        raise CivilizationError(
            f"Invalid focus file at {relpath(path)}; clear it with: civilization focus --clear"
        )
    return data


def set_focus(target: str, name: str | None = None, workspace=None, logger: Logger | None = None) -> dict:
    """Resolve and persist a focus target; return the stored record."""
    workspace = resolve_workspace(workspace)
    record = build_focus(target, name=name, workspace=workspace)
    # A rerun keeps the original creation timestamp when the target is unchanged.
    previous = None
    try:
        previous = get_focus(workspace)
    except CivilizationError:
        previous = None
    if (
        isinstance(previous, dict)
        and previous.get("repo_name") == record["repo_name"]
        and previous.get("repo_url") == record["repo_url"]
        and previous.get("full_name") == record["full_name"]
        and previous.get("created_at")
    ):
        record["created_at"] = previous["created_at"]
    write_json(focus_path(workspace), record)
    if logger is not None:
        logger.info(f"Focus set to {describe(record)}")
    return record


def clear_focus(workspace=None) -> bool:
    """Remove the persisted focus file; return True when one existed."""
    path = focus_path(workspace)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True

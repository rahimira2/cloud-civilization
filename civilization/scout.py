"""Scout: find ripe GitHub repositories."""

from __future__ import annotations

import json

from .common import Logger, run_command

DEFAULT_QUERY = "label:help-wanted"
SEARCH_FIELDS = "fullName,description,url,language,stargazersCount,updatedAt,size,isArchived"


def scout_search(query: str = DEFAULT_QUERY, limit: int = 5, logger: Logger | None = None, timeout: int = 120) -> list[dict]:
    """Search GitHub for candidate repositories, returning [] on any failure."""
    logger = logger or Logger(prefix="SCOUT")
    logger.info(f"Scanning GitHub for ripe projects (query: {query}, limit: {limit})...")
    result = run_command(
        ["gh", "search", "repos", query, "--json", SEARCH_FIELDS, "--limit", str(limit)],
        timeout=timeout,
    )
    if result["exit_code"] != 0:
        detail = (result["stderr"] or result["stdout"]).strip()
        logger.warn(f"Scout failed: {detail or 'gh command failed'}")
        return []
    try:
        data = json.loads(result["stdout"])
    except json.JSONDecodeError:
        logger.warn("Scout returned invalid JSON")
        return []
    if not isinstance(data, list):
        logger.warn("Scout returned an unexpected payload")
        return []
    return data

from __future__ import annotations

import io

from civilization import loop, memory
from civilization.common import Logger


def test_loop_no_fresh_creates_workspace_and_sweep(tmp_path, monkeypatch):
    workspace = tmp_path / "new-workspace"
    mem_dir = tmp_path / "memory"
    monkeypatch.setattr(loop.scout, "scout_search", lambda query, limit, logger=None, timeout=120: [])

    code, sweep = loop.run_loop(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert sweep["candidates_seen"] == 0
    assert sweep["selected"] == []
    assert (workspace / "last-sweep.json").exists()


def test_loop_filters_candidates(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    mem_dir = tmp_path / "memory"
    memory.save(
        {
            "version": 1,
            "targets": {"known": {"repo_url": "https://github.com/owner/known"}},
            "events": [],
        },
        mem_dir,
    )
    candidates = [
        {"fullName": "owner/archived", "url": "https://github.com/owner/archived", "isArchived": True, "size": 10},
        {"fullName": "owner/known", "url": "https://github.com/owner/known", "isArchived": False, "size": 10},
        {"fullName": "owner/huge", "url": "https://github.com/owner/huge", "isArchived": False, "size": 999999},
        {"fullName": "owner/fresh", "url": "https://github.com/owner/fresh", "isArchived": False, "size": 20},
    ]
    monkeypatch.setattr(
        loop.scout,
        "scout_search",
        lambda query, limit, logger=None, timeout=120: candidates,
    )

    code, sweep = loop.run_loop(
        max_targets=0,
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert [candidate["name"] for candidate in sweep["fresh_candidates"]] == ["owner/fresh"]
    assert sweep["selected"] == []
    assert (workspace / "last-sweep.json").exists()

"""Opt-in integration tests that exercise a real Docker/Podman container.

These tests are skipped by default so the dependency-free local/CI matrix does
not require a container engine. The dedicated ``container-sandbox`` CI job sets
``CIVILIZATION_TEST_CONTAINERS=1`` after pulling ``python:3.12-slim``.
"""

from __future__ import annotations

import os

import pytest

from civilization import sandbox

RUN_CONTAINERS = os.environ.get("CIVILIZATION_TEST_CONTAINERS") == "1"

pytestmark = [
    pytest.mark.container,
    pytest.mark.skipif(
        not RUN_CONTAINERS,
        reason="set CIVILIZATION_TEST_CONTAINERS=1 to run real container sandbox tests",
    ),
]


def test_real_container_mounts_workspace_and_scrubs_environment(tmp_path, monkeypatch):
    engine = sandbox.resolve_container_engine("auto")
    image = os.environ.get("CIVILIZATION_TEST_CONTAINER_IMAGE", "python:3.12-slim")
    (tmp_path / "hello.txt").write_text("from-host", encoding="utf-8")
    monkeypatch.setenv("CIVILIZATION_CONTAINER_SECRET", "must-not-leak")

    script = (
        "from pathlib import Path; import os; "
        "print(Path('hello.txt').read_text()); "
        "print(os.environ.get('CIVILIZATION_CONTAINER_SECRET', 'missing')); "
        "Path('written-in-container.txt').write_text('from-container')"
    )
    result = sandbox.run_container_command(
        engine,
        image,
        tmp_path,
        f'python -c "{script}"',
        timeout=180,
    )

    assert result["exit_code"] == 0, result["stderr"]
    lines = result["stdout"].strip().splitlines()
    assert lines[0] == "from-host"
    assert lines[1] == "missing"
    assert (tmp_path / "written-in-container.txt").read_text(encoding="utf-8") == "from-container"
    assert result["container"] == engine
    assert result["container_image"] == image
    assert result["container_network"] == "none"


def test_real_container_has_no_network(tmp_path):
    engine = sandbox.resolve_container_engine("auto")
    image = os.environ.get("CIVILIZATION_TEST_CONTAINER_IMAGE", "python:3.12-slim")
    # Network access must fail immediately because the container runs with --network=none.
    # Single-line code (no newlines or compound statements) so it survives shell quoting
    # without repr() escaping line breaks into literal backslash-n text.
    script = (
        "import socket; s = socket.socket(); s.settimeout(3); "
        "a = s.connect_ex(('1.1.1.1', 443)); "
        "b = s.connect_ex(('8.8.8.8', 443)); "
        "print('blocked' if (a and b) else 'connected')"
    )
    result = sandbox.run_container_command(
        engine,
        image,
        tmp_path,
        f'python -c "{script}"',
        timeout=120,
    )
    assert result["exit_code"] == 0, result["stderr"]
    assert "blocked" in result["stdout"]

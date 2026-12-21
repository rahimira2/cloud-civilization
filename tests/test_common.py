from __future__ import annotations

import io
import json
import sys

from civilization import common


def test_write_json_atomic_and_read_json(tmp_path):
    target = tmp_path / "nested" / "data.json"
    common.write_json(target, {"a": 1, "unicode": "سلام"})
    assert common.read_json(target) == {"a": 1, "unicode": "سلام"}
    assert common.read_json(tmp_path / "missing.json", default="fallback") == "fallback"
    common.write_json(target, {"a": 2})
    assert common.read_json(target) == {"a": 2}
    assert list(target.parent.glob("*.tmp")) == []


def test_read_json_invalid_returns_default(tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert common.read_json(broken, default={}) == {}


def test_relpath_is_relative():
    assert common.relpath(common.ROOT / "civilization" / "cli.py") == "civilization/cli.py"
    assert common.relpath(common.ROOT / "civilization", base=common.ROOT) == "civilization"


def test_run_command_success_and_failure():
    ok = common.run_command([sys.executable, "-c", "print('ok')"])
    assert ok["exit_code"] == 0
    assert ok["stdout"].strip() == "ok"
    assert ok["timed_out"] is False

    failed = common.run_command(
        [sys.executable, "-c", "import sys; print('bad', file=sys.stderr); sys.exit(3)"]
    )
    assert failed["exit_code"] == 3
    assert "bad" in failed["stderr"]


def test_run_command_timeout_and_missing_executable():
    timed_out = common.run_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.2,
    )
    assert timed_out["exit_code"] == -1
    assert timed_out["timed_out"] is True
    assert "Timed out" in timed_out["stderr"]

    missing = common.run_command(["definitely-not-a-real-executable-xyz"])
    assert missing["exit_code"] == -1
    assert missing["stderr"]


def test_run_command_shell_string_and_max_output():
    result = common.run_command("echo hello", max_output=3)
    assert result["exit_code"] == 0
    assert result["stdout"] == "lo\n"


def test_resolve_base_branch(make_repo):
    repo = make_repo(branch="main")
    assert common.resolve_base_branch(repo, "auto") == "main"
    assert common.resolve_base_branch(repo, "develop") == "develop"

    master_repo = make_repo(branch="master")
    assert common.resolve_base_branch(master_repo) == "master"


def test_parse_github_repo():
    assert common.parse_github_repo("https://github.com/cli/cli") == "cli/cli"
    assert common.parse_github_repo("https://github.com/cli/cli.git") == "cli/cli"
    assert common.parse_github_repo("git@github.com:owner/repo.git") == "owner/repo"
    assert common.parse_github_repo("https://example.com/owner/repo") is None
    assert common.parse_github_repo(None) is None


def test_logger_plain_and_json():
    plain_stream = io.StringIO()
    logger = common.Logger(prefix="TEST", stream=plain_stream)
    logger.info("hello")
    logger.debug("hidden")
    assert plain_stream.getvalue() == "[TEST] hello\n"

    json_stream = io.StringIO()
    json_logger = common.Logger(prefix="TEST", json_mode=True, verbose=True, stream=json_stream)
    json_logger.info("hello", count=2)
    json_logger.debug("details")
    lines = [json.loads(line) for line in json_stream.getvalue().splitlines()]
    assert lines[0]["component"] == "TEST"
    assert lines[0]["message"] == "hello"
    assert lines[0]["count"] == 2
    assert lines[1]["level"] == "debug"


def test_resolve_workspace_precedence(tmp_path, monkeypatch):
    env_dir = tmp_path / "env-ws"
    explicit_dir = tmp_path / "explicit-ws"
    monkeypatch.setenv(common.WORKSPACE_ENV, str(env_dir))
    assert common.resolve_workspace() == env_dir.resolve()
    assert common.resolve_workspace(explicit_dir) == explicit_dir.resolve()

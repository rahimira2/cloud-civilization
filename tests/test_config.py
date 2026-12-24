"""Tests for .civilization.toml config, structured errors, and run ids."""

from __future__ import annotations

import io
import json
from argparse import Namespace

import pytest

from civilization import cli, common, config


def test_fallback_toml_parser_subset():
    text = """
    # comment
    workspace = "ws dir"  # inline comment
    base = 'main'
    command_timeout = 1_200
    log_format = "json"

    [publish]
    auto_rebase = true
    draft = false
    labels = ["automated", "bug"]

    [review]
    sandbox = true
    container_image = "python:3.12-slim"
    """
    parsed = config._parse_toml_fallback(text)
    assert parsed["workspace"] == "ws dir"
    assert parsed["base"] == "main"
    assert parsed["command_timeout"] == 1200
    assert parsed["publish"] == {
        "auto_rebase": True,
        "draft": False,
        "labels": ["automated", "bug"],
    }
    assert parsed["review"]["container_image"] == "python:3.12-slim"

    with pytest.raises(config.ConfigError):
        config._parse_toml_fallback("[a]\nx = ")
    with pytest.raises(config.ConfigError):
        config._parse_toml_fallback("x = 1\nx = 2\n")
    with pytest.raises(config.ConfigError):
        config._parse_toml_fallback('[[table]]\nx = "y"')


def test_load_config_merges_defaults_and_reports_missing_file(tmp_path):
    missing = config.load_config(path=tmp_path / "absent.toml")
    assert missing["found"] is False
    assert missing["values"] == {}
    assert missing["effective"]["base"] == "auto"
    assert missing["effective"]["publish"]["auto_rebase"] is False

    path = tmp_path / ".civilization.toml"
    path.write_text(
        'workspace = "custom-ws"\ntest_timeout = 90\n\n[publish]\nauto_rebase = true\n',
        encoding="utf-8",
    )
    loaded = config.load_config(path=path)
    assert loaded["found"] is True
    assert loaded["values"] == {
        "workspace": "custom-ws",
        "test_timeout": 90,
        "publish": {"auto_rebase": True},
    }
    assert loaded["effective"]["workspace"] == "custom-ws"
    assert loaded["effective"]["test_timeout"] == 90
    assert loaded["effective"]["publish"]["auto_rebase"] is True
    assert loaded["effective"]["publish"]["draft"] is False
    assert loaded["effective"]["log_format"] == "text"


def test_load_config_finds_file_from_root_or_start(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / ".civilization.toml").write_text("base = 'main'\n", encoding="utf-8")
    sub = tmp_path / "other"
    sub.mkdir()
    loaded = config.load_config(root=root)
    assert loaded["found"] is True
    assert loaded["effective"]["base"] == "main"

    local = sub / ".civilization.toml"
    local.write_text("base = 'trunk'\n", encoding="utf-8")
    loaded_local = config.load_config(root=sub)
    assert loaded_local["effective"]["base"] == "trunk"


@pytest.mark.parametrize(
    "text,expected",
    [
        ('github_token = "ghp_123456789012345678901234567890123456"\n', "looks like a secret"),
        ('workspace = "ghp_123456789012345678901234567890123456"\n', "secret-like material"),
        ('unknown_key = "value"\n', "unknown key"),
        ("command_timeout = 0\n", "positive integer"),
        ('log_format = "xml"\n', "log_format"),
        ("publish = [1, 2]\n", "publish"),
        ("[publish]\nlabels = [1, 2]\n", "list of strings"),
        ("[review]\ncontainer_engine = 'nerdctl'\n", "container_engine"),
    ],
)
def test_load_config_rejects_secrets_invalid_keys_and_types(tmp_path, text, expected):
    path = tmp_path / ".civilization.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(config.ConfigError) as excinfo:
        config.load_config(path=path)
    message = str(excinfo.value)
    assert expected in message
    assert isinstance(excinfo.value.hint, str) and excinfo.value.hint


def test_load_config_rejects_pem_private_key_value(tmp_path):
    path = tmp_path / ".civilization.toml"
    path.write_text(
        'workspace = "-----BEGIN PRIVATE KEY-----abc"\n', encoding="utf-8"
    )
    with pytest.raises(config.ConfigError) as excinfo:
        config.load_config(path=path)
    assert "secret-like material" in str(excinfo.value)


def test_redact_masks_secret_keys_and_values():
    data = {
        "workspace": "ok",
        "api_token": "abc",
        "nested": {"password": "p", "private_key": "k", "note": "ghp_" + "a" * 36},
        "list": ["keep", "AKIA" + "A" * 16],
    }
    redacted = config.redact(data)
    assert redacted["workspace"] == "ok"
    assert redacted["api_token"] == "[REDACTED]"
    assert redacted["nested"]["password"] == "[REDACTED]"
    assert redacted["nested"]["private_key"] == "[REDACTED]"
    assert redacted["nested"]["note"] == "[REDACTED]"
    assert redacted["list"] == ["keep", "[REDACTED]"]


def test_apply_cli_defaults_only_fills_missing_values(tmp_path):
    path = tmp_path / ".civilization.toml"
    path.write_text('workspace = "from-config"\nlog_format = "json"\n', encoding="utf-8")
    data = config.load_config(path=path)

    args = Namespace(workspace=None, log_format=None)
    config.apply_cli_defaults(args, data)
    assert args.workspace == "from-config"
    assert args.log_format == "json"

    explicit = Namespace(workspace="from-flag", log_format="text")
    config.apply_cli_defaults(explicit, data)
    assert explicit.workspace == "from-flag"
    assert explicit.log_format == "text"


def test_cli_config_show_json_and_text(tmp_path, capsys):
    path = tmp_path / ".civilization.toml"
    path.write_text(
        'workspace = "ws"\nbase = "main"\n\n[publish]\ndraft = true\n', encoding="utf-8"
    )
    code = cli.main(
        ["config", "show", "--config", str(path), "--json"]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["found"] is True
    assert payload["config"]["workspace"] == "ws"
    assert payload["config"]["base"] == "main"
    assert payload["config"]["publish"]["draft"] is True
    assert "secret_policy" in payload
    assert payload["next_steps"]

    code = cli.main(["config", "show", "--config", str(path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "Config loaded" in out
    assert "workspace: ws" in out


def test_cli_config_rejects_secrets_with_structured_error(tmp_path, capsys):
    path = tmp_path / ".civilization.toml"
    path.write_text('token = "ghp_' + "a" * 36 + '"\n', encoding="utf-8")
    code = cli.main(["config", "show", "--config", str(path), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert payload["ok"] is False
    assert payload["error_type"] == "ConfigError"
    assert "secret" in payload["error"]
    assert payload["hint"]
    assert payload["next_action"] == payload["hint"]
    assert payload["run_id"]
    assert payload["command"] == "config"


def test_cli_error_payload_includes_run_id_and_hint(capsys):
    code = cli.main(["--json", "memory", "show", "missing-target"])
    assert code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] == "error"
    assert payload["error_type"] == "CivilizationError"
    assert "No memory record" in payload["error"]
    assert payload["run_id"]
    assert payload["hint"]

    code = cli.main(["memory", "show", "missing-target"])
    assert code == 1
    out = capsys.readouterr().out
    assert "No memory record" in out
    assert "Next step:" in out


def test_logger_json_lines_include_run_id_and_timestamp():
    stream = io.StringIO()
    logger = common.Logger(prefix="TEST", log_format="json", run_id="run-123", stream=stream)
    logger.info("hello", count=2)
    payload = json.loads(stream.getvalue().splitlines()[0])
    assert payload["component"] == "TEST"
    assert payload["message"] == "hello"
    assert payload["count"] == 2
    assert payload["run_id"] == "run-123"
    assert payload["timestamp"]

    run_a = common.new_run_id()
    run_b = common.new_run_id()
    assert run_a != run_b


def test_cli_log_format_json_writes_structured_logs_to_stderr(tmp_path, capsys):
    code = cli.main(
        [
            "--log-format",
            "json",
            "config",
            "show",
            "--config",
            str(tmp_path / "missing.toml"),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.err.splitlines() if line.strip()]
    assert lines
    assert all("run_id" in line and "timestamp" in line for line in lines)
    assert r"Config not found (defaults active)" in captured.err

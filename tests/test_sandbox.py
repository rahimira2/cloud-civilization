from __future__ import annotations

import pytest

from civilization.sandbox import (
    SandboxError,
    allowed_command_names,
    command_violations,
    is_sensitive_env_name,
    normalize_command_name,
    sanitize_env,
    validate_commands,
)


def test_sensitive_environment_detection():
    for name in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "OPENAI_API_KEY",
        "SSH_AUTH_SOCK",
        "NODE_AUTH_TOKEN",
        "KUBECONFIG",
        "MY_API_KEY",
        "DB_PASSWORD",
        "SERVICE_SECRET",
    ):
        assert is_sensitive_env_name(name), name
    for name in ("PATH", "HOME", "GIT_AUTHOR_NAME", "NODE_OPTIONS", "PYTHONPATH", "CI"):
        assert not is_sensitive_env_name(name), name


def test_sanitize_env_removes_credentials_and_isolates_home(tmp_path):
    base = {
        "PATH": "/usr/bin",
        "HOME": "/home/user",
        "GITHUB_TOKEN": "secret",
        "GH_TOKEN": "secret",
        "AWS_SECRET_ACCESS_KEY": "secret",
        "OPENAI_API_KEY": "secret",
        "SAFE_VALUE": "keep",
    }
    env = sanitize_env(base=base, isolate_home=tmp_path / "sandbox", extra={"CUSTOM": "1", "MY_TOKEN": "drop"})
    assert env["PATH"] == "/usr/bin"
    assert env["SAFE_VALUE"] == "keep"
    assert env["CUSTOM"] == "1"
    assert "GITHUB_TOKEN" not in env
    assert "GH_TOKEN" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "OPENAI_API_KEY" not in env
    assert "MY_TOKEN" not in env
    assert env["HOME"] == str((tmp_path / "sandbox" / "home").resolve())
    assert env["TMP"] == str((tmp_path / "sandbox" / "tmp").resolve())
    assert (tmp_path / "sandbox" / "home").is_dir()
    assert (tmp_path / "sandbox" / "tmp").is_dir()


def test_normalize_and_extend_allowlist():
    assert normalize_command_name("C:\\Program Files\\Python\\python.exe") == "python"
    assert normalize_command_name("npm.cmd") == "npm"
    assert normalize_command_name("/usr/bin/go") == "go"
    assert "python" in allowed_command_names()
    assert "custom-tool" in allowed_command_names(["custom-tool"])


def test_command_policy_accepts_normal_build_commands():
    for command in (
        "python -m pytest -q",
        "npm test",
        "go test ./...",
        "set NODE_OPTIONS=--openssl-legacy-provider&& npm run build",
        'FOO=bar python -c "import sys; sys.exit(0)"',
        '"C:\\Program Files\\Python\\python.exe" -c "print(1)"',
        'python -c "print(\'a > b\')"',
    ):
        assert command_violations(command) == [], command


def test_command_policy_rejects_disallowed_and_shell_operators():
    assert any("not in the sandbox allowlist" in item for item in command_violations("curl https://example.com"))
    assert any("background operator" in item for item in command_violations("python -c 'print(1)' &"))
    assert any("pipe" in item for item in command_violations("python -c 'print(1)' | cat"))
    assert any("command separator" in item for item in command_violations("python -c 'print(1)'; whoami"))
    assert any("redirection" in item for item in command_violations("python -c 'print(1)' > out.txt"))
    assert any("command substitution" in item for item in command_violations("python -c \"print($(whoami))\""))
    assert any("backtick" in item for item in command_violations("python -c 'print(`whoami`)'"))
    assert any("unterminated quote" in item for item in command_violations('python -c "print(1)'))
    assert any("no executable" in item for item in command_violations("FOO=bar"))
    assert any("sensitive environment" in item for item in command_violations("GITHUB_TOKEN=secret python -c 'print(1)'"))
    assert any("not in the sandbox allowlist" in item for item in command_violations("rm -rf /"))


def test_validate_commands_raises_sandbox_error():
    validate_commands(["python -m pytest -q"], allowed=["custom-tool"])
    with pytest.raises(SandboxError) as excinfo:
        validate_commands(["curl https://example.com"], allowed=["custom-tool"])
    assert "Sandbox policy rejected commands" in str(excinfo.value)

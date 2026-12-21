from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from conftest import run_git

from civilization import builder, memory, reviewer, sandbox
from civilization.common import Logger
from civilization.sandbox import SandboxError
from civilization.workorder import WorkOrderError, is_protected_path, validate_work_order


def valid_order(**overrides):
    order = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Fix the thing",
        "files": [{"path": "src/app.py", "content": "print('hi')\n"}],
        "commands": [],
    }
    order.update(overrides)
    return order


def test_protected_paths_detection():
    for path in (
        ".github/workflows/ci.yml",
        "./.github/workflows/release.yaml",
        ".github/actions/setup/action.yml",
        "package.json",
        "web/package-lock.json",
        "go.mod",
        "go.sum",
        "pyproject.toml",
        "requirements-dev.txt",
        "Dockerfile",
        "tools/Makefile.release",
    ):
        assert is_protected_path(path), path
    for path in ("src/app.py", "README.md", "docs/package.json.md", "tests/test_app.py"):
        assert not is_protected_path(path), path
    assert is_protected_path(None) is False


def test_protected_files_require_explicit_permission(tmp_path):
    for rel_path in (".github/workflows/ci.yml", "package.json", "sub/go.mod"):
        order = valid_order(files=[{"path": rel_path, "content": "x\n"}])
        errors = validate_work_order(order)
        assert any("protected" in error and "allow_protected_files" in error for error in errors), errors

    deletion = valid_order(files=[], delete=["Cargo.lock"])
    errors = validate_work_order(deletion)
    assert any("delete[0] is protected" in error for error in errors)

    allowed = valid_order(
        allow_protected_files=True,
        files=[{"path": ".github/workflows/ci.yml", "content": "x\n"}],
        delete=["package-lock.json"],
    )
    assert validate_work_order(allowed) == []

    bad_flag = valid_order(allow_protected_files="yes")
    assert any("allow_protected_files must be a boolean" in error for error in validate_work_order(bad_flag))

    template = tmp_path / "ci.yml"
    template.write_text("name: CI\n", encoding="utf-8")
    order = valid_order(files=[{"path": ".github/workflows/ci.yml", "from": "ci.yml"}])
    errors = validate_work_order(order, order_dir=tmp_path)
    assert any("protected" in error for error in errors)


def test_file_size_and_binary_validation(tmp_path):
    too_big = valid_order(max_file_size_kb=1, files=[{"path": "big.txt", "content": "x" * 1025}])
    errors = validate_work_order(too_big)
    assert any("exceeds max_file_size_kb" in error for error in errors)

    fits = valid_order(max_file_size_kb=1, files=[{"path": "fit.txt", "content": "x" * 1024}])
    assert validate_work_order(fits) == []

    binary_inline = valid_order(files=[{"path": "bin.txt", "content": "a\x00b"}])
    assert any("binary" in error for error in validate_work_order(binary_inline))

    for bad in (0, -1, "big", True):
        order = valid_order(max_file_size_kb=bad)
        assert any("max_file_size_kb must be a positive integer" in error for error in validate_work_order(order))

    (tmp_path / "blob.bin").write_bytes(b"abc\x00def")
    (tmp_path / "huge.txt").write_text("y" * 2048, encoding="utf-8")
    order = valid_order(max_file_size_kb=1, files=[{"path": "a.bin", "from": "blob.bin"}])
    assert any("binary" in error for error in validate_work_order(order, order_dir=tmp_path))
    order = valid_order(max_file_size_kb=1, files=[{"path": "a.txt", "from": "huge.txt"}])
    assert any("exceeds max_file_size_kb" in error for error in validate_work_order(order, order_dir=tmp_path))


def test_container_workorder_fields_validation():
    good = valid_order(
        container_sandbox=True,
        container_image="python:3.11-slim",
        container_engine="podman",
    )
    assert validate_work_order(good) == []
    assert any(
        "container_sandbox must be a boolean" in error
        for error in validate_work_order(valid_order(container_sandbox="yes"))
    )
    assert any(
        "container_image must be a non-empty string" in error
        for error in validate_work_order(valid_order(container_image=" "))
    )
    assert any(
        "container_engine must be one of" in error
        for error in validate_work_order(valid_order(container_engine="lxc"))
    )


def make_target(workspace, make_repo, name="target"):
    repo = make_repo(name=f"tmp-{name}")
    repo.rename(workspace / name)
    target = workspace / name
    run_git(target, "checkout", "-b", "civilization/test")
    return target


def write_order(tmp_path, **overrides):
    order = valid_order(commands=[f'"{sys.executable}" -c "print(1)"'])
    if "files" not in overrides:
        order["files"] = [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}]
    order.update(overrides)
    path = tmp_path / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")
    return path


def test_builder_rejects_protected_without_permission_and_accepts_with_it(tmp_path, make_repo, workspace):
    make_target(workspace, make_repo)
    path = write_order(
        tmp_path,
        files=[{"path": ".github/workflows/ci.yml", "content": "name: CI\n# changed\n"}],
    )
    with pytest.raises(WorkOrderError) as excinfo:
        builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "protected" in str(excinfo.value)

    path = write_order(
        tmp_path,
        allow_protected_files=True,
        files=[{"path": ".github/workflows/ci.yml", "content": "name: CI\n# changed\n"}],
    )
    code, report = builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert code == 0
    assert report["status"] == "committed"
    assert report["files_written"] == [".github/workflows/ci.yml"]


@pytest.mark.parametrize(
    ("files", "max_kb", "message"),
    [
        ([{"path": "src/big.txt", "content": "x" * 2048}], 1, "exceeds max_file_size_kb"),
        ([{"path": "src/text.txt", "content": "ok\x00bad"}], 1024, "binary"),
    ],
)
def test_builder_rejects_size_and_binary_on_load(tmp_path, make_repo, workspace, files, max_kb, message):
    make_target(workspace, make_repo)
    path = write_order(tmp_path, files=files, max_file_size_kb=max_kb)
    with pytest.raises(WorkOrderError) as excinfo:
        builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert message in str(excinfo.value)


@pytest.mark.parametrize(
    ("files", "max_kb", "message"),
    [
        ([{"path": "src/big.txt", "content": "x" * 2048}], 1, "oversized"),
        ([{"path": "src/text.txt", "content": "ok\x00bad"}], 1024, "binary"),
    ],
)
def test_builder_runtime_size_and_binary_guard_rolls_back(
    tmp_path, make_repo, workspace, monkeypatch, files, max_kb, message
):
    target = make_target(workspace, make_repo)
    path = write_order(tmp_path, files=files, max_file_size_kb=max_kb)
    # Bypass load-time validation to exercise the Builder's runtime write guard.
    monkeypatch.setattr(builder, "load_work_order", lambda _path: valid_order(files=files, max_file_size_kb=max_kb))
    code, report = builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert code == 1
    assert report["status"] == "failed"
    assert message in report["error"]
    assert report["rolled_back"] is True
    assert run_git(target, "status", "--porcelain").stdout.strip() == ""
    assert not (target / files[0]["path"]).exists()


def test_builder_rejects_binary_template(tmp_path, make_repo, workspace, monkeypatch):
    target = make_target(workspace, make_repo)
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02")
    path = write_order(tmp_path, files=[{"path": "src/blob.bin", "from": "blob.bin"}])
    with pytest.raises(WorkOrderError) as excinfo:
        builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "binary" in str(excinfo.value)

    # Bypass validation to ensure the runtime template read guard also refuses binary data.
    monkeypatch.setattr(
        builder,
        "load_work_order",
        lambda _path: valid_order(files=[{"path": "src/blob.bin", "from": "blob.bin"}]),
    )
    code, report = builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert code == 1
    assert "binary" in report["error"]
    assert report["rolled_back"] is True
    assert not (target / "src" / "blob.bin").exists()


def test_builder_uses_container_sandbox_when_requested(tmp_path, make_repo, workspace, monkeypatch):
    make_target(workspace, make_repo)
    path = write_order(tmp_path, commands=["echo inside-container"])
    calls = []

    def fake_container(engine, image, repo_dir, command, timeout=600, runner=None):
        calls.append((engine, image, Path(repo_dir), command, timeout))
        return {
            "exit_code": 0,
            "stdout": "ok\n",
            "stderr": "",
            "seconds": 0.01,
            "container": engine,
            "container_image": image,
            "container_network": "none",
        }

    monkeypatch.setattr(builder, "resolve_container_engine", lambda engine=None, which=None: "docker")
    monkeypatch.setattr(builder, "run_container_command", fake_container)

    code, report = builder.build(
        path,
        workspace=workspace,
        container_sandbox=True,
        container_image="python:3.11-slim",
        container_engine="docker",
        logger=Logger(stream=io.StringIO()),
    )
    assert code == 0
    assert report["status"] == "committed"
    assert report["container_sandbox"] is True
    assert report["container_image"] == "python:3.11-slim"
    assert report["container_engine"] == "docker"
    assert calls == [("docker", "python:3.11-slim", (workspace / "target").resolve(), "echo inside-container", 600)]

    plan_order = write_order(tmp_path)
    code, plan = builder.build(
        plan_order,
        workspace=workspace,
        dry_run=True,
        container_sandbox=True,
        container_image="python:3.11-slim",
        container_engine="docker",
        logger=Logger(stream=io.StringIO()),
    )
    assert code == 0
    assert plan["container_sandbox"] is True
    assert plan["container_image"] == "python:3.11-slim"
    assert plan["container_engine"] == "docker"


def test_container_sandbox_from_workorder_without_cli_flags(tmp_path, make_repo, workspace, monkeypatch):
    make_target(workspace, make_repo)
    path = write_order(tmp_path, container_sandbox=True, commands=["echo hi"])
    passed = []

    def fake_container(engine, image, repo_dir, command, timeout=600, runner=None):
        passed.append((engine, image, command))
        return {"exit_code": 0, "stdout": "", "stderr": "", "seconds": 0.01}

    monkeypatch.setattr(builder, "resolve_container_engine", lambda engine=None, which=None: "podman")
    monkeypatch.setattr(builder, "run_container_command", fake_container)
    code, report = builder.build(path, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert code == 0
    assert report["container_sandbox"] is True
    assert report["container_engine"] == "podman"
    assert report["container_image"] == sandbox.DEFAULT_CONTAINER_IMAGE
    assert passed and passed[0][0] == "podman"


def make_feature_repo(workspace, make_repo, name="target", branch="civilization/test"):
    target = make_repo(name=f"tmp-{name}")
    target.rename(workspace / name)
    target = workspace / name
    run_git(target, "checkout", "-b", branch)
    (target / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    (target / "tests").mkdir()
    (target / "tests" / "test_app.py").write_text(
        "import unittest\nfrom src.app import greet\n\n"
        "class T(unittest.TestCase):\n    def test_g(self):\n        self.assertEqual(greet(), 'hi')\n",
        encoding="utf-8",
    )
    run_git(target, "add", "-A")
    run_git(target, "commit", "-m", "Update greeting")
    return target


def test_reviewer_full_file_scan_catches_secret_outside_diff_hunks(tmp_path, make_repo, workspace):
    secret_line = 'GITHUB_TOKEN = "ghp_' + "a" * 36 + '"'
    filler = "\n".join(f"# filler line {index}" for index in range(1, 20))
    repo = make_repo(
        name="tmp-target",
        files={"src/app.py": secret_line + "\n" + filler + "\ndef greet():\n    return 'old'\n"},
    )
    repo.rename(workspace / "target")
    target = workspace / "target"
    run_git(target, "checkout", "-b", "civilization/test")
    (target / "src" / "app.py").write_text(
        secret_line + "\n" + filler + "\ndef greet():\n    return 'hi'\n", encoding="utf-8"
    )
    (target / "tests").mkdir()
    (target / "tests" / "test_app.py").write_text(
        "import unittest\nfrom src.app import greet\n\n"
        "class T(unittest.TestCase):\n    def test_g(self):\n        self.assertEqual(greet(), 'hi')\n",
        encoding="utf-8",
    )
    run_git(target, "add", "-A")
    run_git(target, "commit", "-m", "Update greeting")

    code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "print(1)"'],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 2
    assert report["verdict"] == "REQUEST_CHANGES"
    assert "src/app.py" in report["full_scan_files"]
    secret_findings = [
        finding
        for finding in report["findings"]
        if finding["category"] == "security" and finding["file"] == "src/app.py" and finding["line"] == 1
    ]
    assert secret_findings
    assert secret_findings[0]["severity"] == "critical"
    diff_text = run_git(target, "diff", "--no-ext-diff", "--unified=0", "main..HEAD").stdout
    assert all(
        not (path == "src/app.py" and lineno == 1)
        for path, lineno, _text in reviewer.parse_added_lines(diff_text)
    )


def test_reviewer_injects_relevant_lessons_and_pr_feedback(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    memory.add_lesson("target", "Always verify Python tests with pytest before review")
    (workspace / "target-pr-feedback.json").write_text(
        json.dumps(
            {
                "pr_number": 5,
                "changes_requested": True,
                "items": [{"source": "review", "author": "maintainer", "state": "CHANGES_REQUESTED", "body": "Add tests"}],
            }
        ),
        encoding="utf-8",
    )
    code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "print(1)"'],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 0
    assert report["relevant_lessons"]
    assert report["relevant_lessons"][0]["repo_name"] == "target"
    assert report["pr_feedback"]["pr_number"] == 5
    assert report["pr_feedback"]["items"][0]["body"] == "Add tests"


def test_reviewer_container_sandbox_executes_tests_in_container(tmp_path, make_repo, workspace, monkeypatch):
    make_feature_repo(workspace, make_repo)
    calls = []

    def fake_container(engine, image, repo_dir, command, timeout=600, runner=None):
        calls.append((engine, image, command))
        return {
            "exit_code": 0,
            "stdout": "ok",
            "stderr": "",
            "seconds": 0.01,
            "container": engine,
            "container_image": image,
            "container_network": "none",
        }

    monkeypatch.setattr(reviewer, "resolve_container_engine", lambda engine=None, which=None: "docker")
    monkeypatch.setattr(reviewer, "run_container_command", fake_container)
    code, report = reviewer.review(
        "target",
        test_commands=["python -m pytest -q"],
        container_sandbox=True,
        container_image="python:3.12-slim",
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 0
    assert report["container_sandbox"] is True
    assert report["container_engine"] == "docker"
    assert report["container_image"] == "python:3.12-slim"
    assert report["test_results"][0]["container"] == "docker"
    assert report["test_results"][0]["container_network"] == "none"
    assert calls == [("docker", "python:3.12-slim", "python -m pytest -q")]


def test_sandbox_resolve_container_engine():
    def which_with(mapping):
        return lambda name: mapping.get(name)

    assert sandbox.resolve_container_engine("auto", which=which_with({"docker": "/usr/bin/docker"})) == "docker"
    assert sandbox.resolve_container_engine("auto", which=which_with({"podman": "/usr/bin/podman"})) == "podman"
    assert sandbox.resolve_container_engine("podman", which=which_with({"podman": "/bin/podman"})) == "podman"
    with pytest.raises(SandboxError) as excinfo:
        sandbox.resolve_container_engine("docker", which=which_with({"podman": "/bin/podman"}))
    assert "no container engine was found" in str(excinfo.value)
    with pytest.raises(SandboxError) as excinfo:
        sandbox.resolve_container_engine("lxc", which=which_with({}))
    assert "container_engine must be one of" in str(excinfo.value)


def test_container_run_command_is_network_isolated(tmp_path):
    cmd = sandbox.container_run_command("docker", "python:3.12-slim", tmp_path, "echo hi")
    assert cmd[:2] == ["docker", "run"]
    assert "--rm" in cmd
    assert "--network=none" in cmd
    assert "type=bind,source=" in " ".join(cmd)
    assert "/work" in cmd
    assert "--tmpfs" in cmd
    assert cmd[-4:] == ["python:3.12-slim", "sh", "-lc", "echo hi"]
    assert "HOME=/tmp" in cmd
    assert "TMPDIR=/tmp" in cmd


def test_run_container_command_returns_metadata(tmp_path, monkeypatch):
    seen = {}

    def fake_runner(cmd, cwd=None, timeout=300):
        seen["cmd"] = cmd
        seen["cwd"] = cwd
        seen["timeout"] = timeout
        return {"exit_code": 0, "stdout": "ok", "stderr": "", "seconds": 0.02}

    monkeypatch.setattr(sandbox, "resolve_container_engine", lambda engine=None, which=None: "docker")
    result = sandbox.run_container_command(
        "docker", "python:3.12-slim", tmp_path, "echo hi", timeout=42, runner=fake_runner
    )
    assert result["exit_code"] == 0
    assert result["container"] == "docker"
    assert result["container_image"] == "python:3.12-slim"
    assert result["container_network"] == "none"
    assert seen["timeout"] == 42
    assert seen["cwd"] == tmp_path
    assert "--network=none" in seen["cmd"]

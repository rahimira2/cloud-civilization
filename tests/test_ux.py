"""Phase B ergonomics tests: CLI UX, schema, completion, plugins, metrics, parallel loop."""

from __future__ import annotations

import io
import json
import sys
import threading
from pathlib import Path

import pytest
from conftest import run_git

from civilization import (
    __version__,
    cli,
    completion,
    config,
    doctor,
    lock,
    loop,
    memory,
    plugins,
    pqc,
    reviewer,
    status,
    workorder,
)
from civilization.common import CivilizationError, Logger, error_payload, write_json


class FakeEntryPoint:
    def __init__(self, name, value):
        self.name = name
        self._value = value

    def load(self):
        if isinstance(self._value, Exception):
            raise self._value
        return self._value


def test_version_flag_and_command(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert f"civilization {__version__}" in capsys.readouterr().out

    assert cli.main(["version"]) == 0
    assert __version__ in capsys.readouterr().out

    assert cli.main(["version", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == __version__
    assert payload["name"] == "cloud-civilization"


def test_init_creates_valid_template_and_refuses_overwrite(tmp_path, capsys):
    project = tmp_path / "project"
    workspace = tmp_path / "ws"
    code = cli.main(
        ["--workspace", str(workspace), "init", str(project), "--json"]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["created"] is True
    assert payload["overwritten"] is False
    config_path = Path(payload["config_path"])
    assert config_path.is_file()
    template = config_path.read_text(encoding="utf-8")
    assert "[pqc]" in template and "require_native_backend" in template
    assert workspace.is_dir()

    loaded = config.load_config(path=config_path)
    assert loaded["found"] is True
    assert loaded["effective"]["base"] == "auto"

    code = cli.main(["--workspace", str(workspace), "init", str(project), "--json"])
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"
    assert error["error_type"] == "ConfigError"
    assert error["error_code"] == "file_exists"
    assert error["hint"]

    code = cli.main(
        ["--workspace", str(workspace), "init", str(project), "--force", "--json"]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["overwritten"] is True


def test_doctor_fix_initializes_workspace_and_memory(tmp_path):
    workspace = tmp_path / "new-workspace"
    mem_dir = tmp_path / "new-memory"

    def fake_runner(command, timeout=15):
        return {"exit_code": 0, "stdout": "tool 1.0\n", "stderr": ""}

    code, report = doctor.run_doctor(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=fake_runner,
        which=lambda name: None,
        fix=True,
    )
    assert code == 0
    assert report["fix_requested"] is True
    actions = {item["action"]: item["status"] for item in report["fixes"]}
    assert actions["create_workspace"] == "applied"
    assert actions["create_memory_dir"] == "applied"
    assert actions["init_memory"] == "applied"
    assert (workspace / ".doctor-write-test").exists() is False
    assert (mem_dir / memory.MEMORY_FILE_NAME).is_file()
    assert isinstance(json.loads((mem_dir / memory.MEMORY_FILE_NAME).read_text(encoding="utf-8")), dict)

    # Second run skips already-existing resources.
    _, second = doctor.run_doctor(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=fake_runner,
        which=lambda name: None,
        fix=True,
    )
    second_actions = {item["action"]: item["status"] for item in second["fixes"]}
    assert second_actions["create_workspace"] == "skipped"
    assert second_actions["init_memory"] == "skipped"

    # Corrupt memory is left untouched for manual recovery.
    mem_file = mem_dir / memory.MEMORY_FILE_NAME
    mem_file.write_text("{not json", encoding="utf-8")
    _, third = doctor.run_doctor(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="DOCTOR", stream=io.StringIO()),
        runner=fake_runner,
        which=lambda name: None,
        fix=True,
    )
    third_actions = {item["action"]: item["status"] for item in third["fixes"]}
    assert third_actions["init_memory"] == "skipped"
    assert mem_file.read_text(encoding="utf-8") == "{not json"
    assert any(
        "invalid memory file left untouched" in item["detail"]
        for item in third["fixes"]
        if item["action"] == "init_memory"
    )
    assert cli.build_parser().parse_args(["doctor", "--fix"]).fix is True


def test_explain_target_json_lock_and_artifacts(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "alpha-blueprint.json", {"summary": "demo"})
    write_json(
        workspace / "alpha-review-report.json",
        {"verdict": "APPROVE", "blocking_count": 0},
    )
    write_json(
        workspace / "alpha-pqc-report.json",
        {"quantum_risk": "critical", "finding_count": 3, "schemes_detected": ["rsa"]},
    )
    memory.save(
        {
            "version": 1,
            "targets": {"alpha": {"repo_url": "https://github.com/o/alpha", "status": "published"}},
            "events": [],
        },
        tmp_path / "memory",
    )
    held = lock.acquire_lock("alpha", workspace=workspace)
    try:
        code = cli.main(["--workspace", str(workspace), "explain", "alpha", "--json"])
    finally:
        held.release()
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["repo_name"] == "alpha"
    assert payload["lock"]["present"] is True
    assert payload["lock"]["stale"] is False
    assert payload["lock"]["holder"]["repo_name"] == "alpha"
    assert "blueprint" in payload["artifacts"]["present"]
    assert "build" in payload["artifacts"]["missing"]
    assert payload["pqc"]["risk"] == "critical"
    assert payload["pqc"]["findings"] == 3
    assert payload["workorder"]["exists"] is (Path("workorders") / "alpha" / "workorder.json").exists()
    assert payload["memory"]["repo_url"] == "https://github.com/o/alpha"
    assert any("explain alpha" in cmd or "status alpha" in cmd for cmd in payload["suggested_commands"])

    assert cli.main(["--workspace", str(workspace), "explain", "alpha"]) == 0
    text = capsys.readouterr().out
    assert "Explain: alpha" in text
    assert "Lock" in text and "PQC" in text

    code = cli.main(["--workspace", str(workspace), "explain", "missing", "--json"])
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"
    assert error["error_code"] == "civilization_error"


def test_workorder_new_diff_and_schema_cli(tmp_path, capsys):
    a_path = tmp_path / "a.json"
    b_path = tmp_path / "b.json"
    first = workorder.new_work_order(
        "demo",
        repo_url="https://github.com/o/demo",
        output=a_path,
        branch="civilization/fix-demo",
        commit_message="Fix demo",
    )
    assert first["written"] is True
    assert first["overwritten"] is False
    assert json.loads(a_path.read_text(encoding="utf-8"))["repo_name"] == "demo"

    with pytest.raises(CivilizationError) as excinfo:
        workorder.new_work_order("demo", output=a_path)
    assert excinfo.value.code == "file_exists"

    second = workorder.new_work_order(
        "demo",
        repo_url="https://github.com/o/demo",
        output=b_path,
        branch="civilization/other",
        commit_message="Fix demo",
        force=True,
    )
    assert second["overwritten"] is False

    same = workorder.diff_work_orders(a_path, a_path)
    assert same["equal"] is True
    assert same["change_count"] == 0
    assert same["digest_a"] == same["digest_b"]

    different = workorder.diff_work_orders(a_path, b_path)
    assert different["equal"] is False
    assert different["change_count"] == 1
    assert different["changes"][0] == {
        "path": "branch",
        "change": "changed",
        "old": "civilization/fix-demo",
        "new": "civilization/other",
    }
    assert different["digest_a"] != different["digest_b"]

    # Nested list/dict changes are reported by path.
    c_path = tmp_path / "c.json"
    order = json.loads(a_path.read_text(encoding="utf-8"))
    order["files"] = [{"path": "src/app.py", "content": "x\n"}]
    order["commands"] = ["python -m pytest"]
    c_path.write_text(json.dumps(order), encoding="utf-8")
    nested = workorder.diff_work_orders(a_path, c_path)
    paths = {change["path"] for change in nested["changes"]}
    assert "files[0]" in paths
    assert "commands[0]" in paths

    schema = workorder.workorder_schema()
    assert schema["required"] == ["repo_name", "branch", "commit_message"]
    assert "files" in schema["properties"] and "signature" in schema["properties"]
    assert schema["x-schema-version"] == workorder.WORKORDER_SCHEMA_ID

    repo_schema_path = Path(__file__).resolve().parents[1] / "schema" / "workorder.schema.json"
    assert repo_schema_path.is_file()
    assert json.loads(repo_schema_path.read_text(encoding="utf-8")) == schema

    out_schema = tmp_path / "schema.json"
    assert cli.main(["workorder", "schema", "--output", str(out_schema), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == workorder.WORKORDER_SCHEMA_ID
    assert json.loads(out_schema.read_text(encoding="utf-8")) == schema

    assert cli.main(["workorder", "schema"]) == 0
    assert json.loads(capsys.readouterr().out)["title"] == schema["title"]

    new_out = tmp_path / "new.json"
    code = cli.main(
        ["workorder", "new", "fresh", "--output", str(new_out), "--json"]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "workorder new"
    assert Path(payload["workorder"]) == new_out.resolve()

    assert cli.main(["workorder", "diff", str(a_path), str(b_path), "--json"]) == 1
    diff_payload = json.loads(capsys.readouterr().out)
    assert diff_payload["change_count"] == 1
    assert cli.main(["workorder", "diff", str(a_path), str(a_path)]) == 0
    assert "identical" in capsys.readouterr().out


def test_completion_scripts_and_cli(tmp_path, capsys):
    for shell in completion.SHELLS:
        script = completion.generate_completion(shell)
        assert "pqc" in script and "workorder" in script and "--json" in script
        assert "init" in script and "explain" in script
    assert "complete -F _civilization_completions civilization" in completion.generate_completion("bash")
    assert "#compdef civilization" in completion.generate_completion("zsh")
    assert "Register-ArgumentCompleter -Native -CommandName civilization" in (
        completion.generate_completion("powershell")
    )
    with pytest.raises(ValueError):
        completion.generate_completion("fish")

    assert cli.main(["completion", "bash"]) == 0
    assert capsys.readouterr().out.startswith("# bash completion")

    out_path = tmp_path / "comp.zsh"
    assert cli.main(["completion", "zsh", "--output", str(out_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["shell"] == "zsh"
    assert out_path.read_text(encoding="utf-8").startswith("#compdef civilization")


def test_status_summary_and_prometheus(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "alpha-blueprint.json", {"summary": "alpha"})
    review = {"verdict": "APPROVE", "blocking_count": 0}
    write_json(workspace / "alpha-review-report.json", review)
    write_json(
        workspace / "alpha-pqc-report.json",
        {"quantum_risk": "high", "finding_count": 4},
    )
    write_json(workspace / "beta-pipeline.json", {"status": "awaiting_human_approval"})

    report = status.collect_status(workspace=workspace, memory_dir=tmp_path / "memory")
    assert report["summary"]["total"] == 2
    assert report["summary"]["by_pqc_risk"] == {"high": 1, "none": 1}
    assert report["summary"]["by_status"]["reviewed_approve"] == 1

    text = status.render_prometheus(report)
    assert "civilization_targets 2" in text
    assert 'civilization_status_targets{status="reviewed_approve"} 1' in text
    assert 'civilization_pqc_risk_targets{risk="high"} 1' in text
    assert 'civilization_target_info{pqc_risk="high",status="reviewed_approve",target="alpha"} 1' in text
    assert 'civilization_target_artifact{artifact="blueprint",target="alpha"} 1' in text
    assert 'civilization_target_pqc_findings{target="alpha"} 4' in text
    assert 'civilization_target_blocking_findings{target="alpha"} 0' in text

    assert cli.main(["--workspace", str(workspace), "status", "--prometheus"]) == 0
    output = capsys.readouterr().out
    assert output.startswith("# HELP civilization_targets")
    assert "civilization_targets 2" in output
    assert "Status" not in output

    assert cli.main(["--workspace", str(workspace), "status", "--prometheus", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 2

    assert cli.main(["--workspace", str(workspace), "status", "--watch", "--prometheus", "--json"]) == 1
    error = json.loads(capsys.readouterr().out)
    assert "--prometheus cannot be combined with --watch" in error["error"]


def test_loop_parallel_runs_candidates_concurrently(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    mem_dir = tmp_path / "memory"
    candidates = [
        {
            "fullName": "owner/alpha",
            "url": "https://github.com/owner/alpha",
            "isArchived": False,
            "size": 10,
            "language": "Python",
            "stargazersCount": 1,
        },
        {
            "fullName": "owner/beta",
            "url": "https://github.com/owner/beta",
            "isArchived": False,
            "size": 20,
            "language": "Python",
            "stargazersCount": 2,
        },
    ]
    monkeypatch.setattr(loop.scout, "scout_search", lambda *a, **k: list(candidates))
    barrier = threading.Barrier(2, timeout=10)
    calls: list[str] = []
    calls_lock = threading.Lock()

    def fake_run(command, cwd=None, timeout=None, env=None):
        name = command[command.index("--name") + 1]
        with calls_lock:
            calls.append(name)
        barrier.wait()
        write_json(
            workspace / f"{name}-blueprint.json",
            {"target_repo": f"https://github.com/{name}", "statistics": {"code_files": 2}},
        )
        return {"exit_code": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(loop, "run_command", fake_run)
    code, sweep = loop.run_loop(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
        max_targets=2,
        parallel=2,
    )
    assert code == 0
    assert sweep["parallel"] == 2
    assert sorted(calls) == ["owner-alpha", "owner-beta"]
    assert [item["name"] for item in sweep["selected"]] == ["owner-alpha", "owner-beta"]
    assert all(item["action"] == "analyze_only" for item in sweep["selected"])
    data = memory.load(mem_dir)
    assert sorted(data["targets"]) == ["owner-alpha", "owner-beta"]
    event_types = [event["type"] for event in data["events"]]
    assert event_types.count("awaiting_builder_work_order") == 2

    with pytest.raises(CivilizationError) as excinfo:
        loop.run_loop(
            workspace=workspace,
            memory_dir=mem_dir,
            logger=Logger(prefix="LOOP", stream=io.StringIO()),
            parallel=0,
        )
    assert excinfo.value.code == "invalid_parallel"
    parser = cli.build_parser()
    assert parser.parse_args(["loop", "--parallel", "4"]).parallel == 4
    with pytest.raises(CivilizationError):
        loop.run_loop(
            workspace=workspace,
            memory_dir=mem_dir,
            logger=Logger(prefix="LOOP", stream=io.StringIO()),
            parallel=99,
        )


@pytest.mark.parametrize(
    ("filename", "content", "expected"),
    [
        ("Cargo.toml", "[package]\nname = 'x'\n", "cargo test"),
        ("pom.xml", "<project/>\n", "mvn -q test"),
        ("build.gradle", "plugins {}\n", "gradle test"),
        ("gradlew", "#!/bin/sh\n", "./gradlew test"),
        ("gradlew.bat", "@echo off\n", "gradlew.bat test"),
        ("mix.exs", "defmodule X.MixProject do end\n", "mix test"),
        ("demo.sln", "Microsoft Visual Studio Solution File\n", "dotnet test"),
        ("demo.csproj", "<Project/>\n", "dotnet test"),
    ],
)
def test_detect_test_command_ecosystems(tmp_path, filename, content, expected):
    (tmp_path / filename).write_text(content, encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == expected


def test_detect_test_command_node_lockfiles_and_composer(tmp_path):
    cases = [
        ("pnpm-lock.yaml", "pnpm test"),
        ("yarn.lock", "yarn test"),
        ("bun.lockb", "bun test"),
        (None, "npm test"),
    ]
    for index, (lockfile, expected) in enumerate(cases):
        repo = tmp_path / f"node-{index}"
        repo.mkdir()
        (repo / "package.json").write_text(
            json.dumps({"scripts": {"test": "node --test"}}), encoding="utf-8"
        )
        if lockfile:
            (repo / lockfile).write_text("", encoding="utf-8")
        assert reviewer.detect_test_command(repo) == expected

    composer_repo = tmp_path / "php"
    composer_repo.mkdir()
    (composer_repo / "composer.json").write_text(
        json.dumps({"scripts": {"test": "phpunit"}}), encoding="utf-8"
    )
    assert reviewer.detect_test_command(composer_repo) == "composer test"

    (composer_repo / "composer.json").write_text(
        json.dumps({"scripts": {"lint": "phpcs"}}), encoding="utf-8"
    )
    assert reviewer.detect_test_command(composer_repo) is None


def test_plugins_valid_malformed_and_scanner(tmp_path, monkeypatch):
    malformed = {
        "rule": "bad_rule",
        "scheme": "bad",
        "severity": "extreme",
        "pattern": "(",
    }
    valid_reviewer = {
        "id": "no-forbidden-token",
        "severity": "high",
        "category": "custom",
        "pattern": r"FORBIDDEN_TOKEN",
        "message": "Forbidden token marker found",
        "path_pattern": r"\.py$",
    }
    valid_scanner = {
        "rule": "custom_toy_cipher",
        "scheme": "toy-cipher",
        "category": "custom",
        "severity": "high",
        "quantum_risk": "high",
        "pattern": r"\btoy_cipher\b",
        "recommendation": "Replace toy_cipher with ML-KEM-768.",
        "migration_target": "ml-kem-768",
        "path_pattern": r"\.py$",
    }

    def fake_entry_points(group):
        if group == plugins.REVIEWER_GROUP:
            return [
                FakeEntryPoint("good-reviewer", lambda: [valid_reviewer, malformed]),
                FakeEntryPoint("broken-reviewer", RuntimeError("boom")),
            ]
        if group == plugins.SCANNER_GROUP:
            return [FakeEntryPoint("good-scanner", [valid_scanner, malformed])]
        return []

    monkeypatch.setattr(plugins, "_iter_entry_points", fake_entry_points)

    stream = io.StringIO()
    warnings = Logger(prefix="PLUGIN", stream=stream)
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("toy_cipher.encrypt(message)\n", encoding="utf-8")
    (source / "notes.txt").write_text("toy_cipher mentioned only in notes\n", encoding="utf-8")
    # Plugins are disabled by default; opt in with an explicit allowlist.
    assert plugins.load_reviewer_rules(logger=warnings) == []
    assert plugins.load_scanner_rules(logger=warnings) == []
    with plugins.policy_scope(
        {"enabled": True, "allowlist": ["good-reviewer", "broken-reviewer", "good-scanner"]}
    ):
        loaded_reviewer = plugins.load_reviewer_rules(logger=warnings)
        assert [rule.id for rule in loaded_reviewer] == ["no-forbidden-token"]
        loaded_scanner = plugins.load_scanner_rules(logger=warnings)
        assert [rule.rule for rule in loaded_scanner] == ["custom_toy_cipher"]
        # Scanner: plugin finding and path_pattern filtering.
        scan = pqc.scan_path(source, logger=Logger(prefix="PQC", stream=io.StringIO()))
    log_text = stream.getvalue()
    assert "skipping invalid plugin rule" in log_text
    assert "failed to load plugin" in log_text
    plugin_findings = [f for f in scan["findings"] if f["rule"] == "custom_toy_cipher"]
    assert len(plugin_findings) == 1
    assert plugin_findings[0]["file"] == "app.py"
    assert plugin_findings[0]["scheme"] == "toy-cipher"
    assert plugin_findings[0]["detail"] == "toy_cipher"
    assert scan["plugin_rules"] == ["custom_toy_cipher"]


def test_reviewer_plugin_rules_integration(tmp_path, make_repo, workspace, monkeypatch):
    rule = {
        "id": "no-forbidden-token",
        "severity": "high",
        "category": "custom",
        "pattern": r"FORBIDDEN_TOKEN",
        "message": "Forbidden token marker found",
        "path_pattern": r"\.py$",
    }
    monkeypatch.setattr(
        plugins,
        "_iter_entry_points",
        lambda group: [FakeEntryPoint("rules", [rule])]
        if group == plugins.REVIEWER_GROUP
        else [],
    )
    repo = make_repo(name="plugin-review")
    repo.rename(workspace / "plugin-review")
    repo = workspace / "plugin-review"
    run_git(repo, "checkout", "-b", "civilization/plugin-review")
    (repo / "src" / "app.py").write_text(
        "def greet():\n    return 'hello'\n\nFORBIDDEN_TOKEN = 1\n", encoding="utf-8"
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-m", "Add plugin fixture")

    with plugins.policy_scope({"enabled": True, "allowlist": ["rules"]}):
        code, report = reviewer.review(
            "plugin-review",
            test_commands=[f'"{sys.executable}" -c "print(1)"'],
            workspace=workspace,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
    assert code == 2
    assert report["verdict"] == "REQUEST_CHANGES"
    assert report["plugin_rules"] == ["no-forbidden-token"]
    matches = [
        finding
        for finding in report["findings"]
        if "plugin rule no-forbidden-token" in finding["message"]
    ]
    assert len(matches) == 1
    assert matches[0]["category"] == "custom"
    assert matches[0]["severity"] == "high"


def test_error_payload_error_codes():
    assert error_payload(workorder.WorkOrderError(["bad"]))["error_code"] == "workorder_invalid"
    assert error_payload(config.ConfigError("bad"))["error_code"] == "config_invalid"
    assert error_payload(CivilizationError("bad", code="my_code"))["error_code"] == "my_code"
    assert error_payload(FileNotFoundError("gone"))["error_code"] == "file_not_found"
    assert error_payload(ValueError("nope"))["error_code"] == "invalid_value"
    manifest = plugins.plugin_manifest()
    assert manifest["reviewer_group"] == plugins.REVIEWER_GROUP
    assert manifest["scanner_group"] == plugins.SCANNER_GROUP

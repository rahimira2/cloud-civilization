from __future__ import annotations

import json

from conftest import run_git

from civilization import cli, doctor, memory


def test_cli_memory_add_lesson_show_summary(tmp_path, capsys):
    code = cli.main(["memory", "add-lesson", "demo", "Use the lockfile."])
    assert code == 0
    assert "Lesson recorded for demo." in capsys.readouterr().out

    code = cli.main(["memory", "show", "demo", "--json"])
    assert code == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["lessons"][-1]["text"] == "Use the lockfile."

    code = cli.main(["--json", "memory", "summary"])
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["targets_count"] == 1
    assert summary["targets"][0]["name"] == "demo"


def test_cli_memory_global_flag_before_subcommand(capsys):
    code = cli.main(["memory", "--json", "summary"])
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["targets_count"] == 0


def test_cli_error_handling_json_and_plain(capsys):
    code = cli.main(["memory", "show", "missing"])
    assert code == 1
    assert "No memory record for missing" in capsys.readouterr().out

    code = cli.main(["--json", "memory", "show", "missing"])
    assert code == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] == "error"
    assert "No memory record" in payload["error"]


def test_cli_build_missing_workorder_returns_error(tmp_path, capsys):
    code = cli.main(["build", str(tmp_path / "missing.json")])
    assert code == 1
    assert "Work Order not found" in capsys.readouterr().out


def test_cli_workspace_flag_on_subcommand(tmp_path, capsys, monkeypatch):
    memory.add_lesson("demo", "note")
    custom_workspace = tmp_path / "ws"
    code = cli.main(["memory", "sync-all", "--workspace", str(custom_workspace)])
    assert code == 0
    assert "Synced" in capsys.readouterr().out


def test_cli_parser_new_phase1_flags():
    parser = cli.build_parser()
    args = parser.parse_args(["build", "wo.json", "--sandbox", "--allow-command", "tool"])
    assert args.sandbox is True
    assert args.allow_command == ["tool"]

    args = parser.parse_args(["review", "target", "--sandbox", "--allow-command", "tool"])
    assert args.sandbox is True
    assert args.allow_command == ["tool"]

    args = parser.parse_args(
        ["orchestrate", "--repo-name", "target", "--sandbox", "--allow-command", "tool"]
    )
    assert args.sandbox is True
    assert args.allow_command == ["tool"]

    args = parser.parse_args(
        [
            "publish",
            "target",
            "--approved",
            "--draft",
            "--label",
            "bug",
            "--label",
            "automated",
            "--reviewer",
            "maintainer",
            "--auto-rebase",
        ]
    )
    assert args.draft is True
    assert args.labels == ["bug", "automated"]
    assert args.reviewers == ["maintainer"]
    assert args.auto_rebase is True


def test_cli_status_json(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "target-pipeline.json").write_text(
        json.dumps({"status": "awaiting_human_approval", "base": "main"}), encoding="utf-8"
    )
    code = cli.main(["--workspace", str(workspace), "status", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["targets"][0]["name"] == "target"
    assert payload["targets"][0]["status"] == "awaiting_human_approval"


def test_cli_doctor_json(tmp_path, capsys, monkeypatch):
    def fake_run(cmd, cwd=None, timeout=300, max_output=None, env=None):
        if cmd[:2] == ["git", "--version"]:
            return {"exit_code": 0, "stdout": "git version 2.43.0\n", "stderr": ""}
        if cmd[:2] == ["gh", "--version"]:
            return {"exit_code": 0, "stdout": "gh version 2.50.0\n", "stderr": ""}
        if cmd[:3] == ["gh", "api", "user"]:
            return {"exit_code": 0, "stdout": "tester\n", "stderr": ""}
        if cmd[:3] == ["gh", "auth", "status"]:
            return {"exit_code": 0, "stdout": "Logged in\n", "stderr": ""}
        return {"exit_code": -1, "stdout": "", "stderr": "unexpected"}

    monkeypatch.setattr(doctor, "run_command", fake_run)
    workspace = tmp_path / "ws"
    code = cli.main(["--workspace", str(workspace), "doctor", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    checks = {check["name"]: check for check in payload["checks"]}
    assert checks["gh-auth"]["detail"] == "authenticated as tester"


def test_cli_build_sandbox_rejects_disallowed_command(tmp_path, make_repo, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    repo = make_repo(name="tmp-target")
    repo.rename(workspace / "target")
    workorder = tmp_path / "workorder.json"
    workorder.write_text(
        json.dumps(
            {
                "repo_name": "target",
                "branch": "civilization/sandbox-test",
                "commit_message": "Try disallowed command",
                "files": [{"path": "a.txt", "content": "x\n"}],
                "commands": ["curl --version"],
            }
        ),
        encoding="utf-8",
    )
    code = cli.main(["--workspace", str(workspace), "build", str(workorder), "--sandbox"])
    assert code == 1
    assert "Sandbox policy rejected commands" in capsys.readouterr().out
    assert run_git(workspace / "target", "branch", "--show-current").stdout.strip() == "main"

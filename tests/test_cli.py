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


def test_cli_parser_phase2_flags():
    parser = cli.build_parser()

    args = parser.parse_args(
        [
            "build",
            "wo.json",
            "--container-sandbox",
            "--container-image",
            "python:3.11",
            "--container-engine",
            "podman",
        ]
    )
    assert args.container_sandbox is True
    assert args.container_image == "python:3.11"
    assert args.container_engine == "podman"

    args = parser.parse_args(["review", "target", "--container-sandbox", "--container-image", "img"])
    assert args.container_sandbox is True
    assert args.container_image == "img"
    assert args.container_engine == "auto"

    args = parser.parse_args(
        [
            "orchestrate",
            "--repo-name",
            "target",
            "--resume",
            "--force-unlock",
            "--lock-stale-seconds",
            "10",
            "--container-sandbox",
            "--container-engine",
            "docker",
        ]
    )
    assert args.repo_name == "target"
    assert args.resume is True
    assert args.force_unlock is True
    assert args.lock_stale_seconds == 10
    assert args.container_sandbox is True
    assert args.container_engine == "docker"

    args = parser.parse_args(
        [
            "resume",
            "target",
            "--sandbox",
            "--allow-command",
            "tool",
            "--container-sandbox",
            "--container-image",
            "img",
            "--force-unlock",
            "--lock-stale-seconds",
            "30",
        ]
    )
    assert args.repo_name == "target"
    assert args.sandbox is True
    assert args.allow_command == ["tool"]
    assert args.container_sandbox is True
    assert args.force_unlock is True
    assert args.lock_stale_seconds == 30

    args = parser.parse_args(["retry", "target", "--repo-url", "https://github.com/o/r"])
    assert args.repo_name == "target"
    assert args.repo_url == "https://github.com/o/r"

    args = parser.parse_args(["draft", "target", "--output", "out.json", "--no-feedback"])
    assert args.repo_name == "target"
    assert args.output == "out.json"
    assert args.no_feedback is True

    args = parser.parse_args(["cleanup", "target", "--stale-seconds", "60"])
    assert args.repo_name == "target"
    assert args.stale_seconds == 60

    args = parser.parse_args(["publish", "target"])
    assert args.update_existing is True
    args = parser.parse_args(["publish", "target", "--no-update-existing"])
    assert args.update_existing is False

    args = parser.parse_args(["feedback", "target", "--upstream", "o/r", "--pr-number", "7"])
    assert args.repo_name == "target"
    assert args.upstream == "o/r"
    assert args.pr_number == 7

    args = parser.parse_args(["report", "target"])
    assert args.repo_name == "target"
    assert parser.parse_args(["report"]).repo_name is None

    args = parser.parse_args(
        [
            "memory",
            "search",
            "lockfile",
            "--repo",
            "demo",
            "--category",
            "build",
            "--language",
            "python",
            "--limit",
            "5",
        ]
    )
    assert args.memory_command == "search"
    assert args.query == "lockfile"
    assert args.repo == "demo"
    assert args.category == "build"
    assert args.language == "python"
    assert args.limit == 5

    args = parser.parse_args(
        [
            "memory",
            "add-lesson",
            "demo",
            "lesson text",
            "--category",
            "ci",
            "--language",
            "go",
            "--tag",
            "x",
            "--tag",
            "y",
        ]
    )
    assert args.category == "ci"
    assert args.language == "go"
    assert args.tags == ["x", "y"]

    args = parser.parse_args(["status", "--watch", "--interval", "0.5", "--iterations", "3", "--dashboard"])
    assert args.watch is True
    assert args.interval == 0.5
    assert args.iterations == 3
    assert args.dashboard is True


def test_cli_cleanup_json_and_plain(tmp_path, capsys):
    workspace = tmp_path / "ws"
    (workspace / ".sandbox" / "target").mkdir(parents=True)
    (workspace / ".sandbox" / "target" / "f.txt").write_text("abc", encoding="utf-8")
    (workspace / "target-build.tmp").write_text("t", encoding="utf-8")

    code = cli.main(["--workspace", str(workspace), "cleanup", "target", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["repo_name"] == "target"
    assert payload["removed_count"] == 3
    assert ".sandbox" in payload["removed"]
    assert not (workspace / ".sandbox" / "target").exists()
    assert not (workspace / ".sandbox").exists()
    assert not (workspace / "target-build.tmp").exists()

    code = cli.main(["--workspace", str(workspace), "cleanup", "target"])
    assert code == 0
    assert "Nothing to clean up." in capsys.readouterr().out

    code = cli.main(["--workspace", str(workspace), "cleanup", "../evil", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "plain directory name" in payload["error"]


def test_cli_memory_lesson_options_and_search(tmp_path, capsys):
    code = cli.main(
        [
            "memory",
            "add-lesson",
            "demo",
            "Never leak a token; run pytest with python",
            "--category",
            "security",
            "--language",
            "python",
            "--tag",
            "a",
            "--tag",
            "b",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["category"] == "security"
    assert payload["language"] == "python"
    assert payload["tags"] == ["a", "b"]

    code = cli.main(
        [
            "memory",
            "search",
            "token",
            "--category",
            "security",
            "--language",
            "python",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["lessons"][0]["repo_name"] == "demo"
    assert payload["lessons"][0]["category"] == "security"

    code = cli.main(["memory", "search", "token"])
    assert code == 0
    output = capsys.readouterr().out
    assert "[security] (demo)" in output
    assert "Never leak a token" in output

    code = cli.main(["memory", "search", "absent-query", "--json"])
    assert code == 0
    assert json.loads(capsys.readouterr().out)["count"] == 0
    code = cli.main(["memory", "search", "absent-query"])
    assert code == 0
    assert "No matching lessons found." in capsys.readouterr().out


def test_cli_draft_and_report_json(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "demo-blueprint.json").write_text(
        json.dumps(
            {
                "target_repo": "https://github.com/owner/demo",
                "analysis_summary": "Demo",
                "identified_gaps": [{"type": "test", "description": "Add tests"}],
                "proposed_steps": ["Add unit tests"],
            }
        ),
        encoding="utf-8",
    )
    code = cli.main(["--workspace", str(workspace), "draft", "demo", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "draft"
    assert (workspace / "demo-workorder-draft.json").exists()
    assert (workspace / "demo-context-pack.md").exists()

    code = cli.main(["--workspace", str(workspace), "report", "demo", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["report_html"].endswith("demo-report.html")
    assert payload["dashboard_html"].endswith("dashboard.html")
    assert (workspace / "demo-report.html").exists()
    assert (workspace / "dashboard.html").exists()

    code = cli.main(["--workspace", str(workspace), "report", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["repo_name"] is None
    assert not payload["dashboard_html"].startswith(str(tmp_path))

    code = cli.main(["--workspace", str(workspace), "draft", "missing", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "run analyze first" in payload["error"]


def test_cli_status_watch_and_dashboard_json(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "target-pipeline.json").write_text(
        json.dumps({"status": "awaiting_human_approval", "base": "main"}), encoding="utf-8"
    )
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "status",
            "--watch",
            "--iterations",
            "1",
            "--interval",
            "0",
            "--dashboard",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["dashboard"].endswith("dashboard.html")
    assert (workspace / "dashboard.html").exists()


def test_cli_feedback_and_resume_errors(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    code = cli.main(["--workspace", str(workspace), "feedback", "target", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "no published PR recorded" in payload["error"]

    code = cli.main(["--workspace", str(workspace), "resume", "target", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "no previous pipeline state" in payload["error"]

    code = cli.main(["--workspace", str(workspace), "retry", "target"])
    assert code == 1
    assert "no previous pipeline state" in capsys.readouterr().out

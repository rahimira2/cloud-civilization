from __future__ import annotations

import io
import json

import pytest

from civilization import cli, focus, loop, memory, status
from civilization.common import CivilizationError, Logger, write_json


def test_focus_normalizes_github_targets(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()

    record = focus.set_focus("https://github.com/Owner/Demo.git", workspace=workspace)
    assert record["repo_name"] == "Owner-Demo"
    assert record["repo_url"] == "https://github.com/Owner/Demo"
    assert record["full_name"] == "Owner/Demo"
    assert record["created_at"]
    assert (workspace / "focus.json").exists()
    assert focus.get_focus(workspace=workspace) == record
    assert focus.describe(record) == "Owner/Demo (target: Owner-Demo)"
    assert focus.view(record) == {
        "repo_name": "Owner-Demo",
        "repo_url": "https://github.com/Owner/Demo",
        "full_name": "Owner/Demo",
    }

    for target in ("owner/demo", "https://github.com/owner/demo/", "git@github.com:owner/demo.git"):
        built = focus.build_focus(target, workspace=workspace)
        assert built["full_name"] == "owner/demo"
        assert built["repo_name"] == "owner-demo"
        assert built["repo_url"] == "https://github.com/owner/demo"

    custom = focus.build_focus("owner/demo", name="my-target", workspace=workspace)
    assert custom["repo_name"] == "my-target"
    assert custom["full_name"] == "owner/demo"


def test_focus_validation_errors(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()

    with pytest.raises(CivilizationError) as excinfo:
        focus.build_focus("", workspace=workspace)
    assert "focus target is required" in str(excinfo.value)

    with pytest.raises(CivilizationError) as excinfo:
        focus.build_focus("https://gitlab.com/owner/demo", workspace=workspace)
    assert "Could not resolve focus target" in str(excinfo.value)

    with pytest.raises(CivilizationError) as excinfo:
        focus.build_focus("missing-dir", workspace=workspace)
    assert "Could not resolve focus target" in str(excinfo.value)

    with pytest.raises(CivilizationError) as excinfo:
        focus.build_focus("owner/demo", name="../evil", workspace=workspace)
    assert "plain directory name" in str(excinfo.value)


def test_focus_resolves_existing_workspace_target(tmp_path):
    workspace = tmp_path / "ws"
    target = workspace / "demo"
    target.mkdir(parents=True)
    write_json(
        workspace / "demo-blueprint.json",
        {"target_repo": "https://github.com/owner/demo"},
    )

    from_blueprint = focus.build_focus("demo", workspace=workspace)
    assert from_blueprint["repo_name"] == "demo"
    assert from_blueprint["full_name"] == "owner/demo"
    assert from_blueprint["repo_url"] == "https://github.com/owner/demo"

    write_json(
        workspace / "pipe-blueprint.json",
        {"target_repo": "https://github.com/owner/pipe"},
    )
    (workspace / "pipe").mkdir()
    from_pipeline = focus.build_focus("pipe", workspace=workspace)
    assert from_pipeline["full_name"] == "owner/pipe"

    (workspace / "empty").mkdir()
    with pytest.raises(CivilizationError) as excinfo:
        focus.build_focus("empty", workspace=workspace)
    assert "Could not resolve repository URL" in str(excinfo.value)


def test_focus_reuses_created_at_and_clear(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    first = focus.set_focus("owner/demo", workspace=workspace)
    second = focus.set_focus("https://github.com/owner/demo", workspace=workspace)
    assert second["created_at"] == first["created_at"]

    assert focus.clear_focus(workspace=workspace) is True
    assert focus.clear_focus(workspace=workspace) is False
    assert focus.get_focus(workspace=workspace) is None
    assert focus.view(None) is None
    assert focus.describe(None) == "none"


def test_corrupt_focus_file_fails_loud(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "focus.json").write_text("{bad json", encoding="utf-8")
    with pytest.raises(CivilizationError) as excinfo:
        focus.get_focus(workspace=workspace)
    assert "Invalid focus file" in str(excinfo.value)

    (workspace / "focus.json").write_text(
        json.dumps({"repo_name": "../escape", "repo_url": "https://github.com/o/r"}),
        encoding="utf-8",
    )
    with pytest.raises(CivilizationError):
        focus.get_focus(workspace=workspace)


def test_loop_focus_skips_scout_and_processes_known_project(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    memory.save(
        {
            "version": 1,
            "targets": {
                "owner-demo": {
                    "repo_name": "owner-demo",
                    "repo_url": "https://github.com/owner/demo",
                }
            },
            "events": [],
        },
        mem_dir,
    )
    focus.set_focus("https://github.com/owner/demo", workspace=workspace)

    def fail_scout(*args, **kwargs):
        raise AssertionError("Scout must not run while focus mode is active")

    monkeypatch.setattr(loop.scout, "scout_search", fail_scout)
    commands = []

    def fake_run(cmd, cwd=None, timeout=300, max_output=None, env=None):
        commands.append(cmd)
        assert "analyze" in cmd
        name = cmd[cmd.index("--name") + 1]
        assert name == "owner-demo"
        assert cmd[cmd.index("analyze") + 1] == "https://github.com/owner/demo"
        write_json(
            workspace / f"{name}-blueprint.json",
            {
                "target_repo": "https://github.com/owner/demo",
                "statistics": {"code_files": 3},
            },
        )
        return {"exit_code": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(loop, "run_command", fake_run)
    code, sweep = loop.run_loop(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert sweep["query"] is None
    assert sweep["focus"] == {
        "repo_name": "owner-demo",
        "repo_url": "https://github.com/owner/demo",
        "full_name": "owner/demo",
    }
    assert sweep["candidates_seen"] == 1
    assert [item["name"] for item in sweep["fresh_candidates"]] == ["owner/demo"]
    assert sweep["selected"][0]["name"] == "owner-demo"
    assert sweep["selected"][0]["action"] == "analyze_only"
    assert sweep["selected"][0]["status"] == "analyzed"
    assert len(commands) == 1
    assert (workspace / "last-sweep.json").exists()


def test_loop_focus_runs_pipeline_when_workorder_exists(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    focus.set_focus("owner/demo", name="demo", workspace=workspace)

    workorders = tmp_path / "workorders"
    (workorders / "demo").mkdir(parents=True)
    (workorders / "demo" / "workorder.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(loop, "WORKORDERS", workorders)
    monkeypatch.setattr(
        loop.scout,
        "scout_search",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Scout skipped")),
    )

    commands = []

    def fake_run(cmd, cwd=None, timeout=300, max_output=None, env=None):
        commands.append(cmd)
        if "analyze" in cmd:
            write_json(
                workspace / "demo-blueprint.json",
                {"target_repo": "https://github.com/owner/demo", "statistics": {"code_files": 2}},
            )
        elif "orchestrate" in cmd:
            write_json(
                workspace / "demo-pipeline.json",
                {"status": "awaiting_human_approval"},
            )
        return {"exit_code": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(loop, "run_command", fake_run)
    code, sweep = loop.run_loop(
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert sweep["focus"]["repo_name"] == "demo"
    assert sweep["selected"] == [
        {
            "name": "demo",
            "repo_url": "https://github.com/owner/demo",
            "action": "pipeline",
            "status": "awaiting_human_approval",
        }
    ]
    assert len(commands) == 2
    analyze_cmd, orchestrate_cmd = commands
    assert analyze_cmd[analyze_cmd.index("--name") + 1] == "demo"
    assert orchestrate_cmd[orchestrate_cmd.index("--repo-name") + 1] == "demo"
    assert orchestrate_cmd[orchestrate_cmd.index("--repo-url") + 1] == "https://github.com/owner/demo"


def test_loop_only_overrides_saved_focus_and_no_focus_bypasses_it(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    mem_dir = tmp_path / "memory"
    focus.set_focus("owner/saved", workspace=workspace)
    scout_calls = []

    def fake_scout(query, limit, logger=None, timeout=120):
        scout_calls.append((query, limit))
        return []

    monkeypatch.setattr(loop.scout, "scout_search", fake_scout)

    code, sweep = loop.run_loop(
        only="owner/override",
        max_targets=0,
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert sweep["focus"]["repo_name"] == "owner-override"
    assert sweep["focus"]["full_name"] == "owner/override"
    assert sweep["candidates_seen"] == 1
    assert scout_calls == []

    code, sweep = loop.run_loop(
        use_focus=False,
        max_targets=0,
        workspace=workspace,
        memory_dir=mem_dir,
        logger=Logger(prefix="LOOP", stream=io.StringIO()),
    )
    assert code == 0
    assert sweep["focus"] is None
    assert sweep["query"] == loop.scout.DEFAULT_QUERY
    assert len(scout_calls) == 1


def test_status_includes_active_focus(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    focus.set_focus("owner/demo", workspace=workspace)
    write_json(workspace / "owner-demo-pipeline.json", {"status": "running", "base": "main"})

    report = status.collect_status(workspace=workspace, memory_dir=tmp_path / "memory")
    assert report["focus"]["repo_name"] == "owner-demo"
    assert report["targets"][0]["name"] == "owner-demo"

    stream = io.StringIO()
    code, report = status.run_status(
        workspace=workspace,
        memory_dir=tmp_path / "memory",
        logger=Logger(prefix="STATUS", stream=stream),
    )
    assert code == 0
    assert "Focus    : owner/demo (target: owner-demo)" in stream.getvalue()

    from civilization import report as report_module

    dashboard = report_module.render_dashboard(workspace=workspace, memory_dir=tmp_path / "memory")
    assert "focus: <strong>owner/demo</strong>" in dashboard


def test_cli_focus_set_show_clear_json_and_plain(tmp_path, capsys):
    workspace = tmp_path / "ws"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "focus",
            "https://github.com/owner/demo",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "set"
    assert payload["focus"]["repo_name"] == "owner-demo"
    assert payload["focus"]["full_name"] == "owner/demo"
    assert (workspace / "focus.json").exists()

    code = cli.main(["--workspace", str(workspace), "focus", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "show"
    assert payload["focus"]["repo_url"] == "https://github.com/owner/demo"

    code = cli.main(["--workspace", str(workspace), "focus"])
    assert code == 0
    assert "Focus: owner/demo (target: owner-demo)" in capsys.readouterr().out

    code = cli.main(["--workspace", str(workspace), "focus", "--clear", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "cleared"
    assert payload["cleared"] is True
    assert payload["focus"] is None
    assert not (workspace / "focus.json").exists()

    code = cli.main(["--workspace", str(workspace), "focus", "--clear"])
    assert code == 0
    assert "No focus was set." in capsys.readouterr().out

    code = cli.main(["--workspace", str(workspace), "focus"])
    assert code == 0
    assert "No focus set." in capsys.readouterr().out


def test_cli_focus_errors_and_parser_flags(tmp_path, capsys):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    parser = cli.build_parser()

    args = parser.parse_args(["loop", "--only", "owner/demo", "--no-focus"])
    assert args.only == "owner/demo"
    assert args.no_focus is True

    args = parser.parse_args(["focus", "owner/demo", "--name", "demo"])
    assert args.target == "owner/demo"
    assert args.name == "demo"

    code = cli.main(["--workspace", str(workspace), "focus", "--name", "demo", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "requires a target" in payload["error"]

    code = cli.main(["--workspace", str(workspace), "focus", "--clear", "owner/demo", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "does not take a target" in payload["error"]

    (workspace / "focus.json").write_text(
        json.dumps({"repo_name": "bad/name", "repo_url": "https://github.com/o/r"}),
        encoding="utf-8",
    )
    code = cli.main(["--workspace", str(workspace), "focus", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "Invalid focus file" in payload["error"]

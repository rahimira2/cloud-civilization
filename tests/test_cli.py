from __future__ import annotations

import json

from civilization import cli, memory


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

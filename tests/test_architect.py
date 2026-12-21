from __future__ import annotations

import io

from civilization import architect
from civilization.common import Logger


def test_scan_files_collects_structural_facts(tmp_path):
    repo = tmp_path / "target"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    (repo / "LICENSE").write_text("MIT\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "# TODO: implement feature\n"
        "def empty():\n"
        "    pass\n"
        "\n"
        "def missing():\n"
        "    raise NotImplementedError()\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    stats = architect.scan_files(repo)
    assert stats["files"] >= 5
    assert stats["code_files"] == 2
    assert stats["test_files"] == 1
    assert stats["has_readme"] is True
    assert stats["has_license"] is True
    assert stats["has_ci"] is True
    assert stats["has_tests"] is True
    assert stats["todos"][0]["file"] == "app.py"
    assert stats["not_implemented"]
    assert stats["empty_functions"]
    assert stats["languages"][".py"] == 2


def test_build_blueprint_reports_gaps(tmp_path):
    repo = tmp_path / "empty"
    repo.mkdir()
    (repo / "main.py").write_text("# TODO: x\nprint(1)\n", encoding="utf-8")
    stats = architect.scan_files(repo)
    blueprint = architect.build_blueprint("https://github.com/o/r", repo, stats, None)

    gap_types = {gap["type"] for gap in blueprint["identified_gaps"]}
    assert "documentation" in gap_types
    assert "infrastructure" in gap_types
    assert "test" in gap_types
    assert blueprint["statistics"]["code_files"] == 1
    assert blueprint["identified_gaps"]
    assert blueprint["proposed_steps"]


def test_build_blueprint_fallback_when_no_gaps():
    stats = {
        "files": 10,
        "code_files": 5,
        "test_files": 1,
        "languages": {".py": 5},
        "todos": [],
        "empty_functions": [],
        "not_implemented": [],
        "has_readme": True,
        "readme_chars": 1000,
        "has_license": True,
        "has_ci": True,
        "has_tests": True,
    }
    blueprint = architect.build_blueprint("https://github.com/o/r", None, stats, None)
    assert blueprint["identified_gaps"] == []
    assert blueprint["proposed_steps"] == [
        "No critical gaps detected. Consider dependency upgrades and broader tests."
    ]


def test_analyze_writes_blueprint(tmp_path, make_repo, monkeypatch):
    repo = make_repo(files={"src/app.py": "# TODO: improve\nprint('x')\n"})
    workspace = tmp_path / "workspace"

    monkeypatch.setattr(architect, "acquire_repo", lambda url, name, workspace=None, logger=None: repo)
    monkeypatch.setattr(architect, "build_graph", lambda repo_dir, logger=None: None)

    logger = Logger(prefix="ARCHITECT", stream=io.StringIO())
    blueprint = architect.analyze("https://github.com/owner/demo", name="demo", workspace=workspace, logger=logger)

    out = workspace / "demo-blueprint.json"
    assert out.exists()
    assert blueprint["target_repo"] == "https://github.com/owner/demo"
    assert blueprint["statistics"]["code_files"] == 2
    assert "demo-blueprint.json" in out.name


def test_analyze_derives_name(tmp_path, make_repo, monkeypatch):
    repo = make_repo()
    workspace = tmp_path / "workspace"
    monkeypatch.setattr(architect, "acquire_repo", lambda url, name, workspace=None, logger=None: repo)
    monkeypatch.setattr(architect, "build_graph", lambda repo_dir, logger=None: None)

    architect.analyze(
        "https://github.com/owner/my-repo/",
        workspace=workspace,
        logger=Logger(prefix="ARCHITECT", stream=io.StringIO()),
    )
    assert (workspace / "my-repo-blueprint.json").exists()

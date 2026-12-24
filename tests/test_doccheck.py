from __future__ import annotations

import json

from civilization import cli, doccheck


def make_doc_repo(root, version="0.9.0", init_version=None, readme=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "cine"\nversion = "{version}"\n', encoding="utf-8"
    )
    (root / "civilization").mkdir(exist_ok=True)
    (root / "civilization" / "__init__.py").write_text(
        f'__version__ = "{init_version or version}"\n', encoding="utf-8"
    )
    (root / "civilization" / "cli.py").write_text(
        'def build_parser():\n'
        '    p = sub.add_parser("doctor", help="x")\n'
        '    p = sub.add_parser("pqc", help="x")\n'
        '    pqc_sub.add_parser("scan", help="nested")\n'
        '    for resume_name in ("resume", "retry"):\n'
        '        sub.add_parser(resume_name, help="dynamic")\n',
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        readme
        if readme is not None
        else "# Docs\n\nRun `civilization doctor`, `civilization pqc scan`, "
        "`civilization resume`, and `civilization retry`.\n",
        encoding="utf-8",
    )
    return root


def test_doccheck_repo_with_links_and_anchors(tmp_path):
    root = make_doc_repo(tmp_path / "repo")
    (root / "docs").mkdir()
    (root / "docs" / "GUIDE.md").write_text(
        "# Guide\n\n## Install Steps\n\nSee [readme](../README.md) and "
        "[ci](../.github/workflows/release.yml).\n",
        encoding="utf-8",
    )
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "release.yml").write_text("name: R\n", encoding="utf-8")
    (root / "README.md").write_text(
        (root / "README.md").read_text(encoding="utf-8")
        + "\nSee [guide](docs/GUIDE.md#install-steps) and "
        "[bad](https://example.com) and [top](#docs).\n",
        encoding="utf-8",
    )
    assert doccheck.run_doc_checks(root) == []


def test_doccheck_detects_broken_links_fragments_and_missing_root_files(tmp_path):
    root = make_doc_repo(tmp_path / "repo")
    (root / "README.md").write_text(
        (root / "README.md").read_text(encoding="utf-8")
        + "\n[missing](docs/nope.md)\n"
        + "[bad fragment](README.md#does-not-exist)\n"
        + "[bad anchor](#missing-anchor)\n",
        encoding="utf-8",
    )
    problems = doccheck.check_markdown_links(root)
    assert any("broken link -> docs/nope.md" in p for p in problems)
    assert any("broken fragment -> README.md#does-not-exist" in p for p in problems)
    assert any("broken internal anchor -> #missing-anchor" in p for p in problems)


def test_doccheck_skips_vendored_workorders_and_code_blocks(tmp_path):
    root = make_doc_repo(tmp_path / "repo")
    (root / "workorders" / "vendor").mkdir(parents=True)
    (root / "workorders" / "vendor" / "README.md").write_text(
        "[upstream only](LICENSE)\n", encoding="utf-8"
    )
    (root / "README.md").write_text(
        (root / "README.md").read_text(encoding="utf-8")
        + "\n```markdown\n[not a real link](missing.md)\n```\n",
        encoding="utf-8",
    )
    assert doccheck.check_markdown_links(root) == []


def test_doccheck_version_consistency(tmp_path):
    root = make_doc_repo(tmp_path / "repo", version="1.0.0", init_version="0.9.0")
    problems = doccheck.check_version_consistency(root)
    assert any("version mismatch" in p for p in problems)

    missing = tmp_path / "empty"
    missing.mkdir()
    problems = doccheck.check_version_consistency(missing)
    assert any("pyproject.toml not found" in p for p in problems)
    assert any("civilization/__init__.py not found" in p for p in problems)


def test_doccheck_cli_commands_only_top_level(tmp_path):
    root = make_doc_repo(tmp_path / "repo")
    # Nested pqc scan is not treated as a missing top-level command.
    assert doccheck.check_cli_commands_documented(root) == []

    (root / "README.md").write_text(
        "Run `civilization doctor` and `civilization nonsense`.\n"
        "from civilization import pqc\n",
        encoding="utf-8",
    )
    problems = doccheck.check_cli_commands_documented(root)
    assert any("`pqc` exists but is not mentioned" in p for p in problems)
    assert any("`resume` exists but is not mentioned" in p for p in problems)
    assert any("`retry` exists but is not mentioned" in p for p in problems)
    assert any("documented command `nonsense` does not exist" in p for p in problems)
    assert not any("`import`" in p for p in problems)
    assert not any("`scan`" in p for p in problems)


def test_doccheck_cli_marshal_and_missing_cli(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "README.md").write_text("`civilization doctor`\n", encoding="utf-8")
    assert doccheck.check_cli_commands_documented(root, marshal=lambda: ["doctor"]) == []
    assert any("cli.py not found" in p for p in doccheck.check_cli_commands_documented(root))


def test_cli_doccheck_command_json(tmp_path, capsys):
    root = make_doc_repo(tmp_path / "repo")
    code = cli.main(["doccheck", str(root), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["problem_count"] == 0

    (root / "README.md").write_text("No commands here.\n", encoding="utf-8")
    code = cli.main(["doccheck", str(root), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["status"] == "failed"
    assert payload["problems"]

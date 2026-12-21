from __future__ import annotations

import json

import pytest

from civilization.workorder import (
    WorkOrderError,
    is_safe_relpath,
    load_work_order,
    safe_target,
    validate_work_order,
)


def valid_order(**overrides):
    order = {
        "repo_name": "demo",
        "target_repo": "https://github.com/owner/demo",
        "branch": "civilization/fix",
        "commit_message": "Fix the thing",
        "files": [{"path": "src/app.py", "content": "print('hi')\n"}],
        "commands": ["python -c \"print('ok')\""],
    }
    order.update(overrides)
    return order


def test_valid_order_has_no_errors():
    assert validate_work_order(valid_order()) == []


@pytest.mark.parametrize(
    "field",
    ["repo_name", "branch", "commit_message"],
)
def test_required_fields(field):
    order = valid_order()
    del order[field]
    errors = validate_work_order(order)
    assert any(field in error for error in errors)


@pytest.mark.parametrize(
    "path",
    ["../outside.py", "/etc/passwd", "C:\\Windows\\file.txt", "a/../b.py", ".", "", "a/./b.py"],
)
def test_unsafe_paths_rejected(path):
    assert is_safe_relpath(path) is False
    order = valid_order(files=[{"path": path, "content": "x"}])
    assert validate_work_order(order)


def test_safe_paths_accepted():
    assert is_safe_relpath("src/app.py") is True
    assert is_safe_relpath(".github/workflows/ci.yml") is True


def test_file_entry_requires_content_or_from(tmp_path):
    order = valid_order(files=[{"path": "a.txt"}])
    assert any("exactly one" in error for error in validate_work_order(order))

    order = valid_order(files=[{"path": "a.txt", "content": "x", "from": "b.txt"}])
    assert any("exactly one" in error for error in validate_work_order(order))

    order = valid_order(files=[{"path": "a.txt", "from": "missing.txt"}])
    errors = validate_work_order(order, order_dir=tmp_path)
    assert any("not found" in error for error in errors)


def test_from_source_found_relative_to_order(tmp_path):
    (tmp_path / "template.txt").write_text("hello", encoding="utf-8")
    order = valid_order(files=[{"path": "a.txt", "from": "template.txt"}])
    assert validate_work_order(order, order_dir=tmp_path) == []


def test_duplicate_and_conflicting_paths():
    order = valid_order(
        files=[
            {"path": "a.txt", "content": "1"},
            {"path": "a.txt", "content": "2"},
        ]
    )
    assert any("duplicated" in error for error in validate_work_order(order))

    order = valid_order(files=[{"path": "a.txt", "content": "1"}], delete=["a.txt"])
    assert any("conflicts" in error for error in validate_work_order(order))


def test_delete_only_order_is_valid():
    order = valid_order(files=[], delete=["vendor"])
    assert validate_work_order(order) == []


def test_empty_order_rejected():
    order = valid_order(files=[], delete=[])
    assert any("no files or deletions" in error for error in validate_work_order(order))


def test_delete_and_commands_validation():
    order = valid_order(delete=["../escape"])
    assert any("delete[0]" in error for error in validate_work_order(order))

    order = valid_order(commands="not-a-list")
    assert any("commands" in error for error in validate_work_order(order))

    order = valid_order(commands=[""])
    assert any("commands" in error for error in validate_work_order(order))

    order = valid_order(command_timeout=0)
    assert any("command_timeout" in error for error in validate_work_order(order))

    order = valid_order(branch="-bad branch")
    assert any("branch" in error for error in validate_work_order(order))


def test_safe_target_stays_inside_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    target = safe_target(repo, "src/app.py")
    assert target == (repo / "src" / "app.py").resolve()
    with pytest.raises(ValueError):
        safe_target(repo, "../escape.txt")
    with pytest.raises(ValueError):
        safe_target(repo, ".")


def test_load_work_order_missing_and_invalid(tmp_path):
    with pytest.raises(WorkOrderError):
        load_work_order(tmp_path / "missing.json")

    broken = tmp_path / "broken.json"
    broken.write_text("{bad", encoding="utf-8")
    with pytest.raises(WorkOrderError):
        load_work_order(broken)

    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"repo_name": "demo"}), encoding="utf-8")
    with pytest.raises(WorkOrderError) as excinfo:
        load_work_order(invalid)
    assert excinfo.value.errors

    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps(valid_order()), encoding="utf-8")
    assert load_work_order(valid)["repo_name"] == "demo"


def test_load_work_order_accepts_utf8_bom(tmp_path):
    bom = tmp_path / "bom.json"
    bom.write_bytes(json.dumps(valid_order()).encode("utf-8-sig"))
    assert load_work_order(bom)["repo_name"] == "demo"


def test_sandbox_and_pr_metadata_validation():
    valid = valid_order(
        sandbox=True,
        allowed_commands=["custom-tool"],
        pr_draft=True,
        pr_labels=["bug"],
        pr_reviewers=["maintainer"],
    )
    assert validate_work_order(valid) == []

    assert any("sandbox must be a boolean" in error for error in validate_work_order(valid_order(sandbox="yes")))
    assert any("pr_draft must be a boolean" in error for error in validate_work_order(valid_order(pr_draft=1)))
    assert any("allowed_commands" in error for error in validate_work_order(valid_order(allowed_commands="tool")))
    assert any("allowed_commands" in error for error in validate_work_order(valid_order(allowed_commands=[""])))
    assert any("pr_labels" in error for error in validate_work_order(valid_order(pr_labels=[""])))
    assert any("pr_reviewers" in error for error in validate_work_order(valid_order(pr_reviewers="maintainer")))

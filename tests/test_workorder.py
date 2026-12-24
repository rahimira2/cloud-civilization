from __future__ import annotations

import json

import pytest

from civilization.workorder import (
    WorkOrderError,
    is_safe_relpath,
    load_work_order,
    safe_target,
    validate_work_order,
    workorder_digest,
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


def test_lint_work_order_reports_validity_without_executing(tmp_path):
    from civilization.workorder import lint_work_order

    valid = tmp_path / "workorder.json"
    order = valid_order(pr_title="Fix the thing")
    valid.write_text(json.dumps(order), encoding="utf-8")
    report = lint_work_order(valid)
    assert report["ok"] is True
    assert report["valid"] is True
    assert report["errors"] == []
    assert report["warnings"] == []
    assert report["schema"] == "cloud-civilization/workorder/v1"
    assert report["repo_name"] == "demo"
    assert report["branch"] == "civilization/fix"
    assert report["error_count"] == 0

    # Non-blocking warnings for recommended fields.
    minimal = valid_order()
    valid.write_text(json.dumps(minimal), encoding="utf-8")
    report = lint_work_order(valid)
    assert report["ok"] is True
    assert any("recommended field missing: pr_title" in w for w in report["warnings"])


def test_lint_work_order_error_cases(tmp_path):
    from civilization.workorder import lint_work_order

    missing = lint_work_order(tmp_path / "nope.json")
    assert missing["ok"] is False
    assert "not found" in missing["errors"][0]

    broken = tmp_path / "broken.json"
    broken.write_text("{bad", encoding="utf-8")
    report = lint_work_order(broken)
    assert report["ok"] is False
    assert report["valid"] is False
    assert any("invalid JSON" in error for error in report["errors"])

    not_object = tmp_path / "array.json"
    not_object.write_text("[1, 2]", encoding="utf-8")
    report = lint_work_order(not_object)
    assert report["ok"] is False
    assert any("JSON object" in error for error in report["errors"])

    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"repo_name": "demo"}), encoding="utf-8")
    report = lint_work_order(invalid)
    assert report["ok"] is False
    assert report["error_count"] == len(report["errors"]) > 0

    bom = tmp_path / "bom.json"
    bom.write_bytes(json.dumps(valid_order(pr_title="x")).encode("utf-8-sig"))
    assert lint_work_order(bom)["ok"] is True


def test_lint_work_order_source_check_toggle(tmp_path):
    from civilization.workorder import lint_work_order

    order = valid_order(files=[{"path": "a.txt", "from": "template.txt"}])
    path = tmp_path / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")
    report = lint_work_order(path, check_sources=True)
    assert report["ok"] is False
    assert any("not found" in error for error in report["errors"])

    report = lint_work_order(path, check_sources=False)
    assert report["ok"] is True


def test_workorder_digest_is_stable_and_covers_templates(tmp_path):
    (tmp_path / "template.txt").write_text("one\n", encoding="utf-8")
    order = valid_order(
        pr_title="Digest",
        files=[{"path": "a.txt", "from": "template.txt"}],
    )
    path = tmp_path / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")
    first = workorder_digest(path)

    # Formatting-only changes keep the same canonical digest.
    path.write_text(json.dumps(order, indent=4), encoding="utf-8")
    assert workorder_digest(path) == first

    # Changing a template changes the digest.
    (tmp_path / "template.txt").write_text("two\n", encoding="utf-8")
    template_changed = workorder_digest(path)
    assert template_changed != first

    # Changing a Work Order field changes the digest.
    order["pr_title"] = "Different"
    path.write_text(json.dumps(order), encoding="utf-8")
    assert workorder_digest(path) != template_changed

    broken = tmp_path / "broken.json"
    broken.write_text("{bad", encoding="utf-8")
    with pytest.raises(WorkOrderError):
        workorder_digest(broken)
    with pytest.raises(WorkOrderError):
        workorder_digest(tmp_path / "missing.json")


def test_cli_workorder_lint_json_and_exit_codes(tmp_path, capsys):
    from civilization import cli

    order = valid_order(pr_title="Fix the thing")
    path = tmp_path / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")

    code = cli.main(["workorder", "lint", str(path), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["valid"] is True
    assert payload["errors"] == []

    path.write_text(json.dumps({"repo_name": "demo"}), encoding="utf-8")
    code = cli.main(["workorder", "lint", str(path), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["errors"]

    code = cli.main(["workorder", "lint", str(path)])
    assert code == 1
    assert "Work Order lint failed" in capsys.readouterr().out

from __future__ import annotations

import io
import json
import sys

import pytest
from conftest import run_git

from civilization import reviewer
from civilization.common import Logger
from civilization.sandbox import SandboxError


def test_parse_added_lines():
    diff = (
        "diff --git a/src/app.py b/src/app.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1,2 +1,3 @@\n"
        " def greet():\n"
        "+    return 'hi'\n"
        " \n"
        "diff --git a/old.txt b/old.txt\n"
        "--- a/old.txt\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-old\n"
    )
    assert reviewer.parse_added_lines(diff) == [("src/app.py", 2, "    return 'hi'")]


def test_detect_test_command(tmp_path):
    assert reviewer.detect_test_command(tmp_path) is None

    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"scripts": {"test": "node --test"}}), encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "npm test"
    pkg.write_text(json.dumps({"scripts": {"test": "echo \"Error: no test specified\""}}), encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) is None

    (tmp_path / "go.mod").write_text("module demo\n", encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "go test ./..."
    (tmp_path / "go.mod").unlink()

    (tmp_path / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "pytest -q"
    (tmp_path / "pytest.ini").unlink()

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_x.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "python -m unittest discover -s tests -q"
    (tests_dir / "test_x.py").unlink()
    tests_dir.rmdir()

    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "pytest -q"
    (tmp_path / "pyproject.toml").unlink()

    (tmp_path / "test_root.py").write_text("def test_root():\n    pass\n", encoding="utf-8")
    assert reviewer.detect_test_command(tmp_path) == "python -m unittest discover -q"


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


def test_review_approves_passing_branch(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    logger = Logger(prefix="REVIEWER", stream=io.StringIO())
    code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "print(1)"'],
        workspace=workspace,
        logger=logger,
    )
    assert code == 0
    assert report["verdict"] == "APPROVE"
    assert report["base"] == "main"
    assert report["blocking_count"] == 0
    assert report["test_result"]["ran"] is True
    assert report["test_result"]["exit_code"] == 0
    assert report["stats"]["files_changed"] == 2
    assert (workspace / "target-review-report.json").exists()


def test_review_failing_test_requests_changes(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "import sys; sys.exit(1)"'],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 2
    assert report["verdict"] == "REQUEST_CHANGES"
    assert any(finding["severity"] == "high" for finding in report["findings"])
    assert report["blocking_count"] >= 1


def test_review_multiple_test_commands_aggregate(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    commands = [
        f'"{sys.executable}" -c "print(1)"',
        f'"{sys.executable}" -c "import sys; sys.exit(1)"',
    ]
    code, report = reviewer.review(
        "target",
        test_commands=commands,
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 2
    assert len(report["test_results"]) == 2
    assert report["test_result"]["exit_code"] == 1
    assert report["test_result"]["commands"] == commands


def test_review_detects_secret_in_added_line(tmp_path, make_repo, workspace):
    target = make_feature_repo(workspace, make_repo)
    (target / "src" / "leak.py").write_text('TOKEN = "ghp_' + "a" * 36 + '"\n', encoding="utf-8")
    run_git(target, "add", "src/leak.py")
    run_git(target, "commit", "-m", "Add leak")
    code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "print(1)"'],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 2
    assert any(finding["category"] == "security" and finding["severity"] == "critical" for finding in report["findings"])


def test_review_fatal_errors(tmp_path, workspace):
    with pytest.raises(reviewer.ReviewerError):
        reviewer.review("missing", workspace=workspace, logger=Logger(stream=io.StringIO()))

    target = tmp_path / "target"
    target.mkdir()
    (target / ".git").mkdir()
    with pytest.raises(reviewer.ReviewerError):
        reviewer.review("target", workspace=workspace, logger=Logger(stream=io.StringIO()))


def test_review_scrubs_sensitive_environment(tmp_path, make_repo, workspace, monkeypatch):
    make_feature_repo(workspace, make_repo)
    monkeypatch.setenv("GH_TOKEN", "secret-token")
    command = (
        f'"{sys.executable}" -c "import os,sys; '
        "sys.exit(1 if os.environ.get('GH_TOKEN') else 0)\""
    )
    code, report = reviewer.review(
        "target",
        test_commands=[command],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 0, report["findings"]
    assert report["env_scrubbed"] is True
    assert report["test_result"]["exit_code"] == 0


def test_review_sandbox_rejects_disallowed_command(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    with pytest.raises(SandboxError):
        reviewer.review(
            "target",
            test_commands=["curl https://example.com"],
            sandbox=True,
            workspace=workspace,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
    assert not (workspace / "target-review-report.json").exists()


def test_review_sandbox_isolates_home(tmp_path, make_repo, workspace):
    make_feature_repo(workspace, make_repo)
    code = (
        "import os,sys; "
        "home=os.environ.get('HOME','') or os.environ.get('USERPROFILE',''); "
        "sys.exit(0 if '.sandbox' in home else 1)"
    )
    exit_code, report = reviewer.review(
        "target",
        test_commands=[f'"{sys.executable}" -c "{code}"'],
        sandbox=True,
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert exit_code == 0, report["findings"]
    assert report["sandbox"] is True
    assert (workspace / ".sandbox" / "target" / "home").is_dir()

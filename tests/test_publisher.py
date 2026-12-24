from __future__ import annotations

import io
import json

import pytest
from conftest import run_git

from civilization import publisher, reviewer
from civilization.common import Logger
from civilization.workorder import workorder_digest


def test_build_pr_body_explicit_and_generated():
    workorder = {"commit_message": "Fix bug\n\n- bullet one\n- bullet two", "pr_body": "Custom body"}
    assert publisher.build_pr_body(workorder, {}, "demo") == "Custom body\n"

    body = publisher.build_pr_body(
        {"commit_message": "Fix bug\n\n- bullet one"},
        {
            "verdict": "APPROVE",
            "blocking_count": 0,
            "stats": {"files_changed": 2, "lines_added": 5},
            "test_result": {"command": "pytest -q", "ran": True, "exit_code": 0},
        },
        "demo",
    )
    assert "## Summary" in body
    assert "- bullet one" in body
    assert "pytest -q` passed" in body
    assert "APPROVE" in body
    assert "2 files changed" in body

    skipped = publisher.build_pr_body(
        {"commit_message": "Fix bug"},
        {"verdict": "APPROVE", "blocking_count": 0, "test_result": {"command": None, "ran": False}},
        "demo",
    )
    assert "not run" in skipped


def make_publish_setup(
    tmp_path,
    make_repo,
    monkeypatch,
    *,
    pipeline_status="awaiting_human_approval",
    verdict="APPROVE",
    workorder_extra=None,
):
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    source = make_repo(name="tmp-source")
    bare = tmp_path / "origin.git"
    run_git(tmp_path, "clone", "--bare", str(source), str(bare))
    target = workspace / "target"
    run_git(tmp_path, "clone", str(bare), str(target))
    run_git(target, "config", "user.email", "test@example.com")
    run_git(target, "config", "user.name", "Test User")
    run_git(target, "checkout", "-b", "civilization/test")
    (target / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    run_git(target, "add", "-A")
    run_git(target, "commit", "-m", "Update greeting")

    workorders = tmp_path / "workorders"
    (workorders / "target").mkdir(parents=True)
    workorder = {
        "repo_name": "target",
        "target_repo": "https://github.com/upstream/target",
        "fork_name": "target-fork",
        "branch": "civilization/test",
        "commit_message": "Update greeting",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
    }
    workorder.update(workorder_extra or {})
    workorder_file = workorders / "target" / "workorder.json"
    workorder_file.write_text(json.dumps(workorder), encoding="utf-8")
    monkeypatch.setattr(publisher, "WORKORDERS", workorders)

    head_commit = run_git(target, "rev-parse", "HEAD").stdout.strip()
    base_commit = run_git(target, "rev-parse", "main").stdout.strip()

    (workspace / "target-pipeline.json").write_text(
        json.dumps(
            {
                "repo_name": "target",
                "repo_url": "https://github.com/upstream/target",
                "base": "auto",
                "status": pipeline_status,
                "stages": [],
            }
        ),
        encoding="utf-8",
    )
    (workspace / "target-review-report.json").write_text(
        json.dumps(
            {
                "verdict": verdict,
                "blocking_count": 0,
                "findings": [],
                "branch": "civilization/test",
                "base": "main",
                "head_commit": head_commit,
                "base_commit": base_commit,
                "workorder_sha256": workorder_digest(workorder_file),
                "stats": {"files_changed": 1, "lines_added": 1},
                "test_result": {"command": "pytest", "ran": True, "exit_code": 0},
            }
        ),
        encoding="utf-8",
    )
    return workspace


def test_publish_requires_approval(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    with pytest.raises(publisher.PublisherError):
        publisher.publish("target", approved=False, workspace=workspace, logger=Logger(stream=io.StringIO()))


def test_publish_gates(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch, pipeline_status="running")
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish("target", approved=True, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "awaiting_human_approval" in str(excinfo.value)

    workspace = make_publish_setup(
        tmp_path / "second", make_repo, monkeypatch, verdict="REQUEST_CHANGES"
    )
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish("target", approved=True, workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert "review verdict" in str(excinfo.value)


def test_publish_already_published(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch, pipeline_status="published")
    (workspace / "target-publish-report.json").write_text(
        json.dumps({"pr_url": "https://github.com/upstream/target/pull/9"}),
        encoding="utf-8",
    )
    code, report = publisher.publish(
        "target",
        approved=True,
        workspace=workspace,
        logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
    )
    assert code == 0
    assert report["status"] == "already_published"
    assert report["pr_url"] == "https://github.com/upstream/target/pull/9"


def test_publish_dry_run_resolves_base_and_fork(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    real_run = publisher._run

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, "[]\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command in dry run: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    try:
        code, plan = publisher.publish(
            "target",
            approved=True,
            base="auto",
            dry_run=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["upstream"] == "upstream/target"
    assert plan["fork"] == "tester/target-fork"
    assert plan["base"] == "main"
    assert plan["branch"] == "civilization/test"
    assert plan["existing_pr"] is None
    assert plan["reviewed_commit"] == run_git(workspace / "target", "rev-parse", "HEAD").stdout.strip()
    assert not (workspace / "target-publish-report.json").exists()


def test_publish_dry_run_reuses_open_pr_and_merges_metadata(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(
        tmp_path,
        make_repo,
        monkeypatch,
        workorder_extra={
            "pr_draft": True,
            "pr_labels": ["bug"],
            "pr_reviewers": ["maintainer"],
        },
    )
    real_run = publisher._run
    open_pr = {
        "url": "https://github.com/upstream/target/pull/7",
        "number": 7,
        "title": "Existing PR",
        "state": "OPEN",
        "mergedAt": None,
    }

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, json.dumps([open_pr]), ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command in dry run: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    try:
        code, plan = publisher.publish(
            "target",
            approved=True,
            dry_run=True,
            labels=["cli-label"],
            reviewers=["second"],
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert plan["existing_pr"] == open_pr["url"]
    assert plan["pr_url"] == open_pr["url"]
    assert plan["draft"] is True
    assert plan["labels"] == ["bug", "cli-label"]
    assert plan["reviewers"] == ["maintainer", "second"]


@pytest.mark.parametrize(
    ("state", "expected"),
    [("MERGED", "merged PR"), ("CLOSED", "closed PR")],
)
def test_publish_refuses_existing_merged_or_closed_pr(tmp_path, make_repo, monkeypatch, state, expected):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    real_run = publisher._run
    existing = {
        "url": "https://github.com/upstream/target/pull/3",
        "number": 3,
        "title": "Existing PR",
        "state": state,
        "mergedAt": "2026-01-01T00:00:00Z" if state == "MERGED" else None,
    }

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, json.dumps([existing]), ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    try:
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "target",
                approved=True,
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert expected in str(excinfo.value)
    assert existing["url"] in str(excinfo.value)


def test_wait_for_fork_uses_force_with_lease_and_disables_hooks(tmp_path, make_repo, monkeypatch):
    repo = make_repo()
    calls = []

    def fake_run(cmd, cwd=None, timeout=300):
        calls.append(cmd)
        return 0, "pushed\n", ""

    monkeypatch.setattr(publisher, "_run", fake_run)
    ok, out, err = publisher.wait_for_fork(
        repo,
        "civilization/test",
        logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        attempts=1,
        delay=0,
    )
    assert ok is True
    assert out == "pushed\n"
    command = calls[0]
    assert "push" in command
    assert "--force-with-lease" in command
    assert "-u" in command
    assert any(str(part).startswith("core.hooksPath=") for part in command)


def advance_origin_base(tmp_path):
    bare = tmp_path / "origin.git"
    advance = tmp_path / "advance"
    run_git(tmp_path, "clone", str(bare), str(advance))
    run_git(advance, "config", "user.email", "test@example.com")
    run_git(advance, "config", "user.name", "Test User")
    (advance / "README.md").write_text("# Test Repo\n\nadvanced\n", encoding="utf-8")
    run_git(advance, "add", "README.md")
    run_git(advance, "commit", "-m", "advance base")
    run_git(advance, "push", "origin", "main")


def test_publish_base_advance_requires_rebase_then_fresh_review(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    target = workspace / "target"
    workorder_path = tmp_path / "workorders" / "target" / "workorder.json"
    old_head = run_git(target, "rev-parse", "HEAD").stdout.strip()
    advance_origin_base(tmp_path)
    real_run = publisher._run

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, "[]\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    try:
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "target",
                approved=True,
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            )
        assert "advanced" in str(excinfo.value)
        assert "--auto-rebase" in str(excinfo.value)

        # Dry run with --auto-rebase must not rewrite the reviewed commit.
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "target",
                approved=True,
                dry_run=True,
                auto_rebase=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            )
        assert "dry run" in str(excinfo.value)
        assert run_git(target, "rev-parse", "HEAD").stdout.strip() == old_head

        # A real --auto-rebase rewrites history, so the old approval is stale.
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "target",
                approved=True,
                auto_rebase=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            )
        assert "rebased" in str(excinfo.value)
        assert "stale" in str(excinfo.value)
        new_head = run_git(target, "rev-parse", "HEAD").stdout.strip()
        assert new_head != old_head
        assert run_git(target, "merge-base", "--is-ancestor", "origin/main", "HEAD", check=False).returncode == 0

        # The old review report is bound to the pre-rebase commit and rejected.
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "target",
                approved=True,
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            )
        assert "does not match current HEAD" in str(excinfo.value)

        # Re-running the Reviewer produces a report bound to the new revision.
        review_code, review_report = reviewer.review(
            "target",
            base="main",
            workorder=str(workorder_path),
            workspace=workspace,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
        assert review_code == 0
        assert review_report["verdict"] == "APPROVE"
        assert review_report["head_commit"] == new_head

        code, plan = publisher.publish(
            "target",
            approved=True,
            dry_run=True,
            auto_rebase=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert plan["rebased"] is False
    assert plan["reviewed_commit"] == new_head
    assert plan["workorder_sha256"] == workorder_digest(workorder_path)


def test_publish_requires_review_bound_to_commit_and_workorder(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    review_path = workspace / "target-review-report.json"
    review = json.loads(review_path.read_text(encoding="utf-8"))
    del review["head_commit"]
    review_path.write_text(json.dumps(review), encoding="utf-8")
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish(
            "target",
            approved=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    assert "not bound" in str(excinfo.value)


def test_publish_rejects_code_changed_after_review(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    target = workspace / "target"
    (target / "src" / "app.py").write_text("def greet():\n    return 'changed'\n", encoding="utf-8")
    run_git(target, "add", "src/app.py")
    run_git(target, "commit", "-m", "Change after review")
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish(
            "target",
            approved=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    assert "does not match current HEAD" in str(excinfo.value)
    assert "code changed since review" in str(excinfo.value)


def test_publish_rejects_workorder_changed_after_review(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    workorder_path = tmp_path / "workorders" / "target" / "workorder.json"
    workorder = json.loads(workorder_path.read_text(encoding="utf-8"))
    workorder["pr_title"] = "Changed after review"
    workorder_path.write_text(json.dumps(workorder), encoding="utf-8")
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish(
            "target",
            approved=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    assert "Work Order changed since the review" in str(excinfo.value)


def test_publish_creates_draft_pr_with_labels_and_reviewers(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(
        tmp_path,
        make_repo,
        monkeypatch,
        workorder_extra={
            "pr_draft": True,
            "pr_labels": ["bug", "automated"],
            "pr_reviewers": ["maintainer"],
        },
    )
    real_run = publisher._run
    created = {}

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, "[]\n", ""
        if cmd[:3] == ["gh", "repo", "view"]:
            return 0, json.dumps(
                {
                    "nameWithOwner": "tester/target-fork",
                    "isFork": True,
                    "parent": {"nameWithOwner": "upstream/target"},
                }
            ), ""
        if cmd[:3] == ["gh", "pr", "create"]:
            created["command"] = cmd
            return 0, "https://github.com/upstream/target/pull/42\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    monkeypatch.setattr(
        publisher,
        "wait_for_fork",
        lambda repo_dir, branch, logger=None: (True, "pushed\n", ""),
    )
    try:
        code, report = publisher.publish(
            "target",
            approved=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert report["pr_url"] == "https://github.com/upstream/target/pull/42"
    assert report["draft"] is True
    assert report["labels"] == ["bug", "automated"]
    assert report["reviewers"] == ["maintainer"]
    assert report["force_with_lease"] is True
    head = run_git(workspace / "target", "rev-parse", "HEAD").stdout.strip()
    assert report["reviewed_commit"] == head
    assert report["approval"]["approved"] is True
    assert report["approval"]["commit"] == head
    assert report["approval"]["workorder_sha256"] == workorder_digest(
        tmp_path / "workorders" / "target" / "workorder.json"
    )

    command = created["command"]
    assert "--draft" in command
    assert command.count("--label") == 2
    assert "--reviewer" in command
    pipeline = json.loads((workspace / "target-pipeline.json").read_text(encoding="utf-8"))
    assert pipeline["status"] == "published"
    assert (workspace / "target-publish-report.json").exists()


def test_fetch_feedback_parses_comments_reviews_and_saves(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "target-publish-report.json").write_text(
        json.dumps(
            {
                "upstream": "upstream/target",
                "pr_number": 5,
                "pr_url": "https://github.com/upstream/target/pull/5",
            }
        ),
        encoding="utf-8",
    )
    seen = []

    def fake_run(cmd, cwd=None, timeout=300):
        seen.append(cmd)
        if cmd[:3] == ["gh", "pr", "view"]:
            assert cmd[3] == "5"
            assert cmd[cmd.index("--repo") + 1] == "upstream/target"
            return (
                0,
                json.dumps(
                    {
                        "number": 5,
                        "url": "https://github.com/upstream/target/pull/5",
                        "title": "Update greeting",
                        "state": "OPEN",
                        "comments": [
                            {
                                "author": {"login": "alice"},
                                "body": "Please add tests",
                                "createdAt": "2026-01-02T00:00:00Z",
                                "url": "https://github.com/upstream/target/pull/5#c1",
                            },
                            {
                                "author": None,
                                "body": "Second comment",
                                "createdAt": "2026-01-01T00:00:00Z",
                            },
                        ],
                        "reviews": [
                            {
                                "author": {"login": "bob"},
                                "state": "CHANGES_REQUESTED",
                                "body": "Fix the bug",
                                "submittedAt": "2026-01-03T00:00:00Z",
                                "url": "https://github.com/upstream/target/pull/5#r1",
                            },
                            {
                                "author": {"login": "carol"},
                                "state": "COMMENTED",
                                "body": "Looks close",
                                "submittedAt": "2026-01-04T00:00:00Z",
                            },
                        ],
                    }
                ),
                "",
            )
        return 1, "", f"unexpected: {cmd}"

    monkeypatch.setattr(publisher, "_run", fake_run)
    code, feedback = publisher.fetch_feedback(
        "target",
        workspace=workspace,
        logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
    )
    assert code == 0
    assert feedback["upstream"] == "upstream/target"
    assert feedback["pr_number"] == 5
    assert feedback["title"] == "Update greeting"
    assert feedback["state"] == "OPEN"
    assert feedback["comments_count"] == 2
    assert feedback["reviews_count"] == 2
    assert feedback["changes_requested"] is True
    assert [item["author"] for item in feedback["items"]] == ["unknown", "alice", "bob", "carol"]
    assert [item["source"] for item in feedback["items"]] == ["comment", "comment", "review", "review"]
    assert feedback["items"][2]["state"] == "CHANGES_REQUESTED"
    assert (workspace / "target-pr-feedback.json").exists()
    saved = json.loads((workspace / "target-pr-feedback.json").read_text(encoding="utf-8"))
    assert saved["items"] == feedback["items"]
    assert seen and seen[0][:4] == ["gh", "pr", "view", "5"]


def test_fetch_feedback_errors_and_no_changes_requested(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.fetch_feedback("target", workspace=workspace)
    assert "no published PR recorded" in str(excinfo.value)

    monkeypatch.setattr(
        publisher,
        "_run",
        lambda cmd, cwd=None, timeout=300: (
            0,
            json.dumps({"number": 2, "comments": [{"author": {"login": "a"}, "body": "nit"}], "reviews": []}),
            "",
        ),
    )
    code, feedback = publisher.fetch_feedback(
        "target", upstream="upstream/target", pr_number=2, workspace=workspace
    )
    assert code == 0
    assert feedback["changes_requested"] is False
    assert feedback["comments_count"] == 1
    assert feedback["reviews_count"] == 0

    monkeypatch.setattr(publisher, "_run", lambda cmd, cwd=None, timeout=300: (1, "", "not found"))
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.fetch_feedback("target", upstream="upstream/target", pr_number=2, workspace=workspace)
    assert "could not read PR #2" in str(excinfo.value)

    monkeypatch.setattr(publisher, "_run", lambda cmd, cwd=None, timeout=300: (0, "{bad json", ""))
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.fetch_feedback("target", upstream="upstream/target", pr_number=2, workspace=workspace)
    assert "could not parse" in str(excinfo.value)


@pytest.mark.parametrize("update_existing", [True, False])
def test_publish_updates_or_leaves_existing_open_pr(tmp_path, make_repo, monkeypatch, update_existing):
    workspace = make_publish_setup(
        tmp_path,
        make_repo,
        monkeypatch,
        workorder_extra={"pr_draft": True, "pr_labels": ["bug"], "pr_reviewers": ["maintainer"]},
    )
    real_run = publisher._run
    open_pr = {
        "url": "https://github.com/upstream/target/pull/7",
        "number": 7,
        "title": "Existing PR",
        "state": "OPEN",
        "mergedAt": None,
    }
    commands = []

    def fake_run(cmd, cwd=None, timeout=300):
        commands.append(cmd)
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, json.dumps([open_pr]), ""
        if cmd[:3] == ["gh", "repo", "view"]:
            return (
                0,
                json.dumps(
                    {
                        "nameWithOwner": "tester/target-fork",
                        "isFork": True,
                        "parent": {"nameWithOwner": "upstream/target"},
                    }
                ),
                "",
            )
        if cmd[:3] == ["gh", "pr", "edit"]:
            return 0, "edited\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    monkeypatch.setattr(publisher, "_run", fake_run)
    monkeypatch.setattr(
        publisher,
        "wait_for_fork",
        lambda repo_dir, branch, logger=None: (True, "pushed\n", ""),
    )
    try:
        code, report_data = publisher.publish(
            "target",
            approved=True,
            labels=["needs-review"],
            reviewers=["second"],
            update_existing=update_existing,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert report_data["pr_url"] == open_pr["url"]
    assert report_data["pr_number"] == 7
    assert report_data["updated_existing"] is update_existing
    assert report_data["labels"] == ["bug", "needs-review"]
    assert report_data["reviewers"] == ["maintainer", "second"]
    edit_commands = [cmd for cmd in commands if cmd[:3] == ["gh", "pr", "edit"]]
    if update_existing:
        assert len(edit_commands) == 1
        edit = edit_commands[0]
        assert edit[:4] == ["gh", "pr", "edit", "7"]
        assert edit[edit.index("--repo") + 1] == "upstream/target"
        assert edit[edit.index("--title") + 1] == "Update greeting"
        body_file = edit[edit.index("--body-file") + 1]
        assert body_file == str(workspace / "target-pr-body.md")
        assert "## Summary" in (workspace / "target-pr-body.md").read_text(encoding="utf-8")
        assert [edit[index + 1] for index, value in enumerate(edit) if value == "--add-label"] == [
            "bug",
            "needs-review",
        ]
        assert [edit[index + 1] for index, value in enumerate(edit) if value == "--add-reviewer"] == [
            "maintainer",
            "second",
        ]
    else:
        assert edit_commands == []
    assert (workspace / "target-report.html").exists()
    assert (workspace / "dashboard.html").exists()
    assert (workspace / "target-report.html").read_text(encoding="utf-8").find("updated_existing") == -1


def test_publish_sends_publication_notification(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    real_run = publisher._run

    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, "[]\n", ""
        if cmd[:3] == ["gh", "repo", "view"]:
            return 0, json.dumps({"nameWithOwner": "tester/target-fork", "isFork": True, "parent": {"nameWithOwner": "upstream/target"}}), ""
        if cmd[:3] == ["gh", "pr", "create"]:
            return 0, "https://github.com/upstream/target/pull/11\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    sent = []

    def fake_notify(repo_name, status_value, workspace=None, logger=None, extra=None):
        sent.append((repo_name, status_value, extra))
        return [{"channel": "webhook", "ok": True, "status": 200, "detail": "ok"}]

    monkeypatch.setattr(publisher, "_run", fake_run)
    monkeypatch.setattr(publisher.notify, "send_notifications", fake_notify)
    monkeypatch.setattr(
        publisher,
        "wait_for_fork",
        lambda repo_dir, branch, logger=None: (True, "pushed\n", ""),
    )
    try:
        code, report_data = publisher.publish(
            "target",
            approved=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
        )
    finally:
        monkeypatch.setattr(publisher, "_run", real_run)

    assert code == 0
    assert sent == [
        ("target", "published", {"pr_url": "https://github.com/upstream/target/pull/11"})
    ]
    assert report_data["notifications"][0]["channel"] == "webhook"
    saved = json.loads((workspace / "target-publish-report.json").read_text(encoding="utf-8"))
    assert saved["notifications"][0]["ok"] is True


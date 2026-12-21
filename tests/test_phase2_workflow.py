from __future__ import annotations

import io
import json

import pytest

from civilization import drafter, memory, notify, report, status
from civilization.common import CivilizationError, Logger, write_json


def write_blueprint(workspace, name="demo", **overrides):
    blueprint = {
        "target_repo": "https://github.com/owner/demo",
        "analysis_summary": "Demo repository with a gap.",
        "identified_gaps": [
            {
                "type": "test",
                "complexity": "small",
                "description": "Add tests for <greet>",
                "location": "src/app.py",
            }
        ],
        "proposed_steps": ["Add unit tests for greet", "Run pytest"],
        "evidence": {
            "todos_sample": [{"file": "src/app.py", "line": 3, "text": "TODO: test greet"}],
            "not_implemented_sample": [{"file": "src/io.py", "line": 7, "text": "NotImplementedError"}],
            "empty_functions_sample": [{"file": "src/x.py", "function": "todo()"}],
        },
        "relevant_lessons": [],
    }
    blueprint.update(overrides)
    write_json(workspace / f"{name}-blueprint.json", blueprint)
    return blueprint


def test_draft_assistant_creates_work_order_and_context_pack(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_blueprint(workspace)
    stream = io.StringIO()
    code, report_data = drafter.create_draft(
        "demo",
        workspace=workspace,
        logger=Logger(prefix="DRAFT", stream=stream),
    )
    assert code == 0
    draft_path = workspace / "demo-workorder-draft.json"
    context_path = workspace / "demo-context-pack.md"
    assert draft_path.exists()
    assert context_path.exists()
    assert report_data["status"] == "draft"
    assert report_data["work_order_draft"].endswith("demo-workorder-draft.json")
    assert report_data["context_pack"].endswith("demo-context-pack.md")

    draft = json.loads(draft_path.read_text(encoding="utf-8"))
    assert draft["repo_name"] == "demo"
    assert draft["target_repo"] == "https://github.com/owner/demo"
    assert draft["branch"] == "civilization/draft-demo"
    assert draft["commit_message"] == "Add unit tests for greet"
    assert draft["files"] == []
    assert draft["commands"] == []
    assert draft["pr_draft"] is True
    assert draft["draft"] is True
    assert draft["context"]["pr_feedback"] is None
    assert draft["context"]["gaps"][0]["type"] == "test"

    context = context_path.read_text(encoding="utf-8")
    assert "# Context Pack: demo" in context
    assert "Add tests for <greet>" in context
    assert "Add unit tests for greet" in context
    assert "TODO: test greet" in context
    assert "No matching lessons yet." in context
    assert "No stored PR feedback." in context
    assert "allow_protected_files" in context
    assert "Work Order draft:" in stream.getvalue()


def test_draft_uses_feedback_and_existing_lessons(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_blueprint(workspace)
    write_json(
        workspace / "demo-pr-feedback.json",
        {
            "pr_number": 12,
            "changes_requested": True,
            "items": [
                {
                    "source": "review",
                    "author": "maintainer",
                    "state": "CHANGES_REQUESTED",
                    "body": "Please add a regression test",
                }
            ],
        },
    )
    memory.add_lesson("demo", "Always test Python fixtures with pytest")

    code, report_data = drafter.create_draft("demo", workspace=workspace)
    assert code == 0
    draft = json.loads((workspace / "demo-workorder-draft.json").read_text(encoding="utf-8"))
    assert draft["branch"] == "civilization/followup-demo"
    assert draft["context"]["pr_feedback"]["pr_number"] == 12
    assert report_data["feedback_items"] == 1

    # Feedback triggers the review lesson category, so the stored lesson is relevant.
    assert report_data["lessons_count"] >= 1
    assert any("pytest" in lesson["text"] for lesson in draft["context"]["lessons"])

    context = (workspace / "demo-context-pack.md").read_text(encoding="utf-8")
    assert "Please add a regression test" in context
    assert "maintainer [CHANGES_REQUESTED] (review)" in context
    assert "pytest" in context

    code, report_no_feedback = drafter.create_draft(
        "demo",
        workspace=workspace,
        output=tmp_path / "custom-draft.json",
        include_feedback=False,
    )
    assert code == 0
    custom = json.loads((tmp_path / "custom-draft.json").read_text(encoding="utf-8"))
    assert custom["context"]["pr_feedback"] is None
    assert custom["branch"] == "civilization/draft-demo"
    assert report_no_feedback["feedback_items"] == 0


def test_draft_and_read_json_tolerate_utf8_bom(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    blueprint = {
        "target_repo": "https://github.com/owner/demo",
        "analysis_summary": "BOM blueprint",
        "identified_gaps": [],
        "proposed_steps": ["Fix it"],
    }
    (workspace / "demo-blueprint.json").write_bytes(
        json.dumps(blueprint).encode("utf-8-sig")
    )
    code, result = drafter.create_draft("demo", workspace=workspace)
    assert code == 0
    assert result["status"] == "draft"
    assert (workspace / "demo-workorder-draft.json").exists()


def test_draft_requires_blueprint(tmp_path):
    with pytest.raises(CivilizationError) as excinfo:
        drafter.create_draft("missing", workspace=tmp_path / "ws")
    assert "run analyze first" in str(excinfo.value)


def test_render_context_pack_handles_empty_blueprint():
    text = drafter.render_context_pack("empty", {}, [], None)
    assert "None detected by the Architect." in text
    assert "None proposed." in text
    assert "No matching lessons yet." in text
    assert "No stored PR feedback." in text


def write_report_artifacts(workspace, name="demo"):
    write_json(
        workspace / f"{name}-blueprint.json",
        {
            "target_repo": "https://github.com/owner/demo",
            "analysis_summary": "Summary with <script>alert(1)</script> & stuff",
            "identified_gaps": [
                {
                    "type": "test",
                    "complexity": "small",
                    "description": "Add tests <img src=x onerror=alert(1)>",
                }
            ],
            "proposed_steps": ["Write tests", "Run pytest"],
            "relevant_lessons": [
                {"category": "tests", "repo_name": "other", "text": "Use pytest <b>fixtures</b>"}
            ],
        },
    )
    write_json(
        workspace / f"{name}-build-report.json",
        {
            "status": "committed",
            "commit": "abc1234",
            "branch": "civilization/test",
            "patch": str(workspace / f"{name}-civilization-test.patch"),
        },
    )
    write_json(
        workspace / f"{name}-review-report.json",
        {
            "verdict": "REQUEST_CHANGES",
            "blocking_count": 2,
            "base": "main",
            "stats": {"files_changed": 2, "lines_added": 10},
            "changed_files": [
                {"status": "M", "path": "src/app.py"},
                {"status": "A", "path": "src/leak.py"},
            ],
            "findings": [
                {
                    "severity": "critical",
                    "category": "security",
                    "file": "src/leak.py",
                    "line": 3,
                    "message": "Possible secret <token>",
                },
                {
                    "severity": "high",
                    "category": "correctness",
                    "file": None,
                    "line": None,
                    "message": "Tests failed",
                },
            ],
            "test_results": [
                {
                    "command": "pytest -q",
                    "exit_code": 1,
                    "stdout": "FAILED test_x <script>",
                    "stderr": "",
                    "container": "docker",
                }
            ],
            "test_result": {"command": "pytest -q", "ran": True, "exit_code": 1},
            "relevant_lessons": [],
        },
    )
    write_json(
        workspace / f"{name}-pipeline.json",
        {"status": "changes_requested", "base": "main", "repo_url": "https://github.com/owner/demo"},
    )
    write_json(
        workspace / f"{name}-publish-report.json",
        {"pr_url": "javascript:alert(1)"},
    )
    write_json(
        workspace / f"{name}-pr-feedback.json",
        {
            "items": [
                {
                    "author": "maintainer",
                    "state": "CHANGES_REQUESTED",
                    "body": "Please fix <script> issues",
                }
            ]
        },
    )


def test_html_report_escapes_content_and_renders_sections(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_report_artifacts(workspace)
    html = report.render_target_report("demo", workspace=workspace)

    assert "<!doctype html>" in html
    assert "<title>Cloud Civilization report: demo</title>" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;token&gt;" in html
    assert "&lt;b&gt;fixtures&lt;/b&gt;" in html
    assert "changes_requested" in html
    assert "REQUEST_CHANGES" in html
    assert "src/leak.py:3" in html
    assert "pytest -q" in html
    assert "container docker" in html
    assert "FAILED test_x &lt;script&gt;" in html
    assert "demo-civilization-test.patch" in html
    assert "javascript:alert(1)" not in html
    assert "not published" in html
    assert "Please fix &lt;script&gt; issues" in html
    assert "Write tests" in html
    assert "Add tests &lt;img" in html


def test_html_report_unknown_status_and_publish_url(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "demo-publish-report.json", {"pr_url": "https://github.com/o/d/pull/9"})
    html = report.render_target_report("demo", workspace=workspace)
    assert "published" in html  # derived status from publish report
    assert '<a href="https://github.com/o/d/pull/9">' in html
    assert "No findings recorded." in html

    unknown = report.render_target_report("missing", workspace=workspace)
    assert "unknown" in unknown
    assert "not published" in unknown


def test_generate_report_and_dashboard(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_report_artifacts(workspace, "demo")
    (workspace / "other-pipeline.json").write_text(
        json.dumps({"status": "awaiting_human_approval", "base": "main"}), encoding="utf-8"
    )
    code, payload = report.generate_report("demo", workspace=workspace)
    assert code == 0
    assert payload["status"] == "ok"
    assert (workspace / "demo-report.html").exists()
    assert (workspace / "dashboard.html").exists()
    assert payload["report_html"].endswith("demo-report.html")
    assert payload["dashboard_html"].endswith("dashboard.html")

    dashboard = (workspace / "dashboard.html").read_text(encoding="utf-8")
    assert 'href="demo-report.html"' in dashboard
    assert 'href="other-report.html"' in dashboard
    assert "awaiting_human_approval" in dashboard
    assert "changes_requested" in dashboard

    empty = report.render_dashboard(workspace=tmp_path / "empty")
    assert "No targets found" in empty


def test_write_dashboard_creates_file(tmp_path):
    workspace = tmp_path / "ws"
    path = report.write_dashboard(workspace=workspace, logger=Logger(stream=io.StringIO()))
    assert path == workspace / "dashboard.html"
    assert path.exists()


class FakeResponse:
    def __init__(self, status=200, body=b'{"ok":true}'):
        self.status = status
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_notify_no_config_returns_empty(tmp_path):
    calls = []

    def opener(req, timeout=10):
        calls.append(req)
        return FakeResponse()

    results = notify.send_notifications(
        "demo", "awaiting_human_approval", workspace=tmp_path, env={}, opener=opener
    )
    assert results == []
    assert calls == []


def test_notify_webhook_and_telegram_success(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "demo-review-report.json", {"verdict": "APPROVE", "blocking_count": 0})
    write_json(
        workspace / "demo-publish-report.json",
        {"pr_url": "https://github.com/o/d/pull/2"},
    )
    (workspace / "demo-report.html").write_text("<html></html>", encoding="utf-8")
    requests = []

    def opener(req, timeout=10):
        requests.append((req.full_url, req.get_header("Content-type"), req.data, timeout))
        if "telegram" in req.full_url:
            return FakeResponse(200, b'{"ok":true}')
        return FakeResponse(201, b"accepted")

    env = {
        notify.WEBHOOK_ENV: "https://hooks.example/notify",
        notify.TELEGRAM_TOKEN_ENV: "123:abc",
        notify.TELEGRAM_CHAT_ENV: "999",
    }
    stream = io.StringIO()
    results = notify.send_notifications(
        "demo",
        "awaiting_human_approval",
        workspace=workspace,
        logger=Logger(prefix="NOTIFY", stream=stream),
        extra={"patch": "demo.patch"},
        env=env,
        opener=opener,
    )
    assert [item["channel"] for item in results] == ["webhook", "telegram"]
    assert all(item["ok"] for item in results)
    assert results[0]["status"] == 201
    assert len(requests) == 2
    assert requests[0][0] == "https://hooks.example/notify"
    assert requests[0][1] == "application/json"
    assert requests[1][0] == "https://api.telegram.org/bot123:abc/sendMessage"

    payload = json.loads(requests[0][2].decode("utf-8"))
    assert payload["event"] == "civilization_status"
    assert payload["repo_name"] == "demo"
    assert payload["status"] == "awaiting_human_approval"
    assert payload["review_verdict"] == "APPROVE"
    assert payload["blocking_count"] == 0
    assert payload["pr_url"] == "https://github.com/o/d/pull/2"
    assert payload["patch"] == "demo.patch"
    assert payload["report_html"].endswith("demo-report.html")

    telegram_payload = json.loads(requests[1][2].decode("utf-8"))
    assert telegram_payload["chat_id"] == "999"
    message = telegram_payload["text"]
    assert "Cloud Civilization: demo -> awaiting_human_approval" in message
    assert "Review: APPROVE (0 blocking)" in message
    assert "Patch: demo.patch" in message
    assert "PR: https://github.com/o/d/pull/2" in message
    assert "Report:" in message
    assert "Notification sent via webhook" in stream.getvalue()


def test_notify_failures_are_reported_not_raised(tmp_path):
    def failing_opener(req, timeout=10):
        if "telegram" in req.full_url:
            return FakeResponse(500, b"boom")
        raise OSError("network down")

    env = {
        notify.WEBHOOK_ENV: "https://hooks.example/notify",
        notify.TELEGRAM_TOKEN_ENV: "123:abc",
        notify.TELEGRAM_CHAT_ENV: "999",
    }
    stream = io.StringIO()
    results = notify.send_notifications(
        "demo",
        "published",
        workspace=tmp_path,
        logger=Logger(prefix="NOTIFY", stream=stream),
        env=env,
        opener=failing_opener,
    )
    assert [item["ok"] for item in results] == [False, False]
    assert "network down" in results[0]["detail"]
    assert results[1]["status"] == 500
    assert "Notification via webhook failed" in stream.getvalue()
    assert "Notification via telegram failed" in stream.getvalue()


def test_format_message_and_build_payload_defaults(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    payload = notify.build_payload("demo", "build_failed", workspace=workspace)
    assert payload["repo_name"] == "demo"
    assert payload["pr_url"] is None
    assert payload["report_html"] is None
    assert payload["review_verdict"] is None
    assert notify.format_message(payload) == "Cloud Civilization: demo -> build_failed"


def test_status_watch_refreshes_and_stops(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "demo-pipeline.json", {"status": "running", "base": "main"})
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        write_json(workspace / "demo-pipeline.json", {"status": "awaiting_human_approval", "base": "main"})

    code, last = status.run_watch(
        workspace=workspace,
        interval=0.25,
        iterations=2,
        logger=Logger(prefix="STATUS", stream=io.StringIO()),
        sleep=fake_sleep,
    )
    assert code == 0
    assert sleeps == [0.25]
    assert last["targets"][0]["status"] == "awaiting_human_approval"

    sleeps.clear()
    code, last = status.run_watch(
        workspace=workspace,
        interval=0,
        iterations=1,
        logger=Logger(prefix="STATUS", stream=io.StringIO()),
        sleep=fake_sleep,
    )
    assert code == 0
    assert sleeps == []


def test_status_watch_handles_keyboard_interrupt(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "demo-pipeline.json", {"status": "running", "base": "main"})

    def interrupting_sleep(seconds):
        raise KeyboardInterrupt

    stream = io.StringIO()
    code, last = status.run_watch(
        workspace=workspace,
        interval=1,
        iterations=0,
        logger=Logger(prefix="STATUS", stream=stream),
        sleep=interrupting_sleep,
    )
    assert code == 0
    assert last["count"] == 1
    assert "Status watch stopped." in stream.getvalue()


def test_status_dashboard_flag_writes_dashboard(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(workspace / "demo-pipeline.json", {"status": "running", "base": "main"})
    code, payload = status.run_status(
        workspace=workspace,
        logger=Logger(prefix="STATUS", stream=io.StringIO()),
        dashboard=True,
    )
    assert code == 0
    assert payload["dashboard"].endswith("dashboard.html")
    assert (workspace / "dashboard.html").exists()

    code, last = status.run_watch(
        workspace=workspace,
        iterations=1,
        logger=Logger(prefix="STATUS", stream=io.StringIO()),
        dashboard=True,
        sleep=lambda _seconds: None,
    )
    assert code == 0
    assert last["dashboard"].endswith("dashboard.html")

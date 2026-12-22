"""Readable HTML reports and a lightweight workspace dashboard."""

from __future__ import annotations

from html import escape
from pathlib import Path

from . import status as status_module
from .common import Logger, now, read_json, relpath, resolve_workspace

_CSS = """
:root { color-scheme: light dark; --bg:#f6f8fa; --card:#ffffff; --fg:#1f2328; --muted:#57606a;
  --border:#d0d7de; --ok:#1a7f37; --warn:#9a6700; --bad:#cf222e; --accent:#0969da; }
@media (prefers-color-scheme: dark) { :root { --bg:#0d1117; --card:#161b22; --fg:#e6edf3;
  --muted:#8b949e; --border:#30363d; --ok:#3fb950; --warn:#d29922; --bad:#f85149; --accent:#58a6ff; } }
* { box-sizing: border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--fg);
  font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; }
main { max-width: 980px; margin: 0 auto; }
h1 { font-size: 22px; margin: 0 0 4px; } h2 { font-size: 16px; margin: 24px 0 8px; }
a { color: var(--accent); }
.muted { color: var(--muted); }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px; margin:12px 0; }
table { width:100%; border-collapse:collapse; }
th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }
th { font-weight:600; color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.03em; }
pre { background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:10px;
  overflow-x:auto; white-space:pre-wrap; word-break:break-word; margin:6px 0 0; font-size:12px; }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600;
  border:1px solid var(--border); }
.ok { color: var(--ok); border-color: var(--ok); } .warn { color: var(--warn); border-color: var(--warn); }
.bad { color: var(--bad); border-color: var(--bad); }
ul { margin: 6px 0; padding-left: 20px; }
"""


def _badge_class(value: str) -> str:
    lowered = (value or "").lower()
    if any(
        word in lowered
        for word in ("approve", "published", "ok", "pass", "committed", "awaiting_human", "none")
    ):
        return "ok"
    if any(word in lowered for word in ("fail", "failed", "changes", "request", "blocked", "error", "critical")):
        return "bad"
    return "warn"


def _safe_url(url) -> str | None:
    if isinstance(url, str) and url.startswith(("https://", "http://")):
        return url
    return None


def _list(items, empty: str = "None") -> str:
    if not items:
        return f'<p class="muted">{escape(empty)}</p>'
    return "<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"


def _target_artifacts(workspace: Path, repo_name: str) -> dict:
    names = (
        ("blueprint", "-blueprint.json"),
        ("build", "-build-report.json"),
        ("review", "-review-report.json"),
        ("pipeline", "-pipeline.json"),
        ("publish", "-publish-report.json"),
        ("feedback", "-pr-feedback.json"),
        ("pqc_scan", "-pqc-report.json"),
        ("pqc_plan", "-pqc-plan.json"),
    )
    loaded = {}
    for key, suffix in names:
        value = read_json(workspace / f"{repo_name}{suffix}")
        loaded[key] = value if isinstance(value, dict) else {}
    return loaded


def render_target_report(repo_name: str, workspace=None) -> str:
    """Render a self-contained HTML report for one target."""
    workspace = resolve_workspace(workspace)
    data = _target_artifacts(workspace, repo_name)
    blueprint, build, review = data["blueprint"], data["build"], data["review"]
    pipeline, publish, feedback = data["pipeline"], data["publish"], data["feedback"]
    pqc_scan, pqc_plan = data["pqc_scan"], data["pqc_plan"]

    status_value = (
        pipeline.get("status")
        or ("published" if publish.get("pr_url") else None)
        or "unknown"
    )
    verdict = review.get("verdict") or ""
    test_result = review.get("test_result") or {}
    test_status = (
        "PASS" if test_result.get("ran") and test_result.get("exit_code") == 0
        else "FAIL" if test_result.get("ran")
        else "SKIPPED"
    )
    patch_path = build.get("patch")
    patch_link = ""
    if isinstance(patch_path, str) and patch_path:
        patch_link = f'<a href="{escape(Path(patch_path).name)}">{escape(Path(patch_path).name)}</a>'
    pr_url = _safe_url(publish.get("pr_url"))
    pr_html = f'<a href="{escape(pr_url)}">{escape(pr_url)}</a>' if pr_url else '<span class="muted">not published</span>'

    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Cloud Civilization report: {escape(repo_name)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body><main>",
        f"<h1>{escape(repo_name)}</h1>",
        f'<p class="muted">Generated {escape(now())} &middot; '
        f'<a href="dashboard.html">Workspace dashboard</a></p>',
        '<div class="card"><table>',
        f'<tr><th>Pipeline status</th><td><span class="badge {_badge_class(str(status_value))}">'
        f"{escape(str(status_value))}</span></td></tr>",
        f"<tr><th>Target</th><td>{escape(str(blueprint.get('target_repo') or pipeline.get('repo_url') or '-'))}</td></tr>",
        f"<tr><th>Branch / base</th><td>{escape(str(build.get('branch') or publish.get('branch') or '-'))} "
        f"&rarr; {escape(str(pipeline.get('base') or review.get('base') or publish.get('base') or '-'))}</td></tr>",
        f"<tr><th>Build</th><td>{escape(str(build.get('status') or '-'))}"
        + (f" ({escape(str(build.get('commit')))})" if build.get("commit") else "")
        + (f" &middot; patch: {patch_link}" if patch_link else "")
        + "</td></tr>",
        f"<tr><th>Review</th><td><span class=\"badge {_badge_class(verdict)}\">{escape(verdict or '-')}</span> "
        f"&middot; {escape(str(review.get('blocking_count', '-')))} blocking finding(s)</td></tr>",
        f"<tr><th>Tests</th><td><span class=\"badge {_badge_class(test_status)}\">{escape(test_status)}</span> "
        f"&middot; {escape(str(test_result.get('command') or 'not detected'))}</td></tr>",
        f"<tr><th>Pull Request</th><td>{pr_html}</td></tr>",
        "</table></div>",
    ]

    findings = review.get("findings") or []
    parts.append(f"<h2>Review findings ({len(findings)})</h2>")
    if findings:
        rows = []
        for finding in findings:
            location = "-"
            if finding.get("file"):
                location = finding["file"]
                if finding.get("line"):
                    location += f":{finding['line']}"
            severity = str(finding.get("severity", ""))
            rows.append(
                "<tr>"
                f'<td><span class="badge {_badge_class(severity)}">{escape(severity)}</span></td>'
                f"<td>{escape(str(finding.get('category', '')))}</td>"
                f"<td><code>{escape(location)}</code></td>"
                f"<td>{escape(str(finding.get('message', '')))}</td>"
                "</tr>"
            )
        parts.append(
            '<div class="card"><table><tr><th>Severity</th><th>Category</th><th>Location</th>'
            "<th>Message</th></tr>" + "".join(rows) + "</table></div>"
        )
    else:
        parts.append('<p class="muted">No findings recorded.</p>')

    test_results = review.get("test_results") or []
    if test_results:
        parts.append(f"<h2>Test commands ({len(test_results)})</h2>")
        for entry in test_results:
            parts.append(
                '<div class="card">'
                f"<strong>{escape(str(entry.get('command', '')))}</strong> "
                f"&middot; exit {escape(str(entry.get('exit_code')))}"
                + (f" &middot; container {escape(str(entry.get('container')))}" if entry.get("container") else "")
                + (f"<pre>{escape((entry.get('stdout') or '')[-2000:])}</pre>" if entry.get("stdout") else "")
                + (f"<pre>{escape((entry.get('stderr') or '')[-2000:])}</pre>" if entry.get("stderr") else "")
                + "</div>"
            )

    changed = review.get("changed_files") or []
    if changed:
        parts.append(f"<h2>Changed files ({len(changed)})</h2>")
        parts.append(
            _list(
                [
                    f"<code>{escape(str(item.get('status', '')))}</code> {escape(str(item.get('path', '')))}"
                    for item in changed
                ]
            )
        )

    lessons = review.get("relevant_lessons") or blueprint.get("relevant_lessons") or []
    if lessons:
        parts.append(f"<h2>Relevant collective lessons ({len(lessons)})</h2>")
        parts.append(
            _list(
                [
                    f"<strong>[{escape(str(item.get('category', 'general')))}]</strong> "
                    f"({escape(str(item.get('repo_name', '?')))}) {escape(str(item.get('text', '')))}"
                    for item in lessons
                ]
            )
        )

    feedback_items = feedback.get("items") or []
    if feedback_items:
        parts.append(f"<h2>Pull Request feedback ({len(feedback_items)})</h2>")
        parts.append(
            _list(
                [
                    f"<strong>{escape(str(item.get('author') or 'unknown'))}</strong>"
                    + (f" [{escape(str(item.get('state')))}]" if item.get("state") else "")
                    + f": {escape(str(item.get('body', '')))}"
                    for item in feedback_items
                ]
            )
        )

    if pqc_scan or pqc_plan:
        risk = pqc_scan.get("quantum_risk") or pqc_plan.get("quantum_risk") or "unknown"
        finding_count = pqc_scan.get("finding_count", 0)
        schemes = pqc_scan.get("schemes_detected") or pqc_plan.get("schemes_detected") or []
        broken_count = pqc_scan.get("quantum_broken_count", 0)
        parts.append("<h2>Post-quantum cryptography</h2>")
        parts.append(
            '<div class="card"><table>'
            f'<tr><th>Quantum risk</th><td><span class="badge {_badge_class(str(risk))}">'
            f"{escape(str(risk))}</span></td></tr>"
            f"<tr><th>Findings</th><td>{escape(str(finding_count))}</td></tr>"
            f"<tr><th>Quantum-broken findings</th><td>{escape(str(broken_count))}</td></tr>"
            f"<tr><th>Detected schemes</th><td>{escape(', '.join(str(s) for s in schemes) or 'none')}</td></tr>"
            "</table></div>"
        )
        migrations = pqc_plan.get("migrations") or []
        if migrations:
            rows = []
            for migration in migrations:
                priority = str(migration.get("priority", ""))
                rows.append(
                    "<tr>"
                    f'<td><span class="badge {_badge_class(priority)}">{escape(priority)}</span></td>'
                    f"<td>{escape(str(migration.get('scheme', '')))}</td>"
                    f"<td>{escape(str(migration.get('replacement', '')))}</td>"
                    f"<td>{escape(str(migration.get('finding_count', 0)))}</td>"
                    "</tr>"
                )
            parts.append(
                '<div class="card"><table><tr><th>Priority</th><th>Scheme</th>'
                "<th>Replacement</th><th>Hits</th></tr>" + "".join(rows) + "</table></div>"
            )
        steps = pqc_plan.get("steps") or []
        if steps:
            parts.append(_list([escape(str(step)) for step in steps]))

    if blueprint:
        parts.append("<h2>Blueprint</h2>")
        parts.append(f'<div class="card">{escape(str(blueprint.get("analysis_summary", "")))}</div>')
        gaps = blueprint.get("identified_gaps") or []
        parts.append("<h2>Identified gaps</h2>")
        parts.append(
            _list(
                [
                    f"[{escape(str(gap.get('type', '?')))}/{escape(str(gap.get('complexity', '?')))}] "
                    f"{escape(str(gap.get('description', '')))}"
                    for gap in gaps
                ],
                "No gaps recorded.",
            )
        )
        steps = blueprint.get("proposed_steps") or []
        parts.append("<h2>Proposed steps</h2>")
        parts.append(_list([escape(str(step)) for step in steps], "No steps recorded."))

    parts += ["</main></body></html>", ""]
    return "\n".join(parts)


def write_target_report(repo_name: str, workspace=None, logger: Logger | None = None) -> Path:
    """Write ``workspace/<repo_name>-report.html`` and return its path."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="REPORT")
    path = workspace / f"{repo_name}-report.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_target_report(repo_name, workspace=workspace), encoding="utf-8", newline="\n")
    logger.info(f"HTML report: {relpath(path)}")
    return path


def render_dashboard(workspace=None, memory_dir=None) -> str:
    """Render an HTML overview linking every known target's report."""
    workspace = resolve_workspace(workspace)
    data = status_module.collect_status(workspace=workspace, memory_dir=memory_dir)
    rows = []
    for target in data["targets"]:
        name = str(target["name"])
        status_value = str(target.get("status") or "-")
        pr_url = _safe_url(target.get("pr_url"))
        pr_cell = f'<a href="{escape(pr_url)}">{escape(pr_url)}</a>' if pr_url else "-"
        pqc_risk = str(target.get("pqc_risk") or "-")
        pqc_cell = (
            f'<span class="badge {_badge_class(pqc_risk)}">{escape(pqc_risk)}</span>'
            if target.get("pqc_risk")
            else "-"
        )
        rows.append(
            "<tr>"
            f'<td><a href="{escape(name)}-report.html">{escape(name)}</a></td>'
            f'<td><span class="badge {_badge_class(status_value)}">{escape(status_value)}</span></td>'
            f"<td>{escape(str(target.get('build_status') or '-'))}</td>"
            f"<td>{escape(str(target.get('review_verdict') or '-'))}</td>"
            f"<td>{pqc_cell}</td>"
            f"<td>{pr_cell}</td>"
            f"<td>{escape(str(target.get('next_action') or '-'))}</td>"
            "</tr>"
        )
    table = (
        '<div class="card"><table><tr><th>Target</th><th>Status</th><th>Build</th>'
        "<th>Review</th><th>PQC</th><th>PR</th><th>Next action</th></tr>"
        + "".join(rows)
        + "</table></div>"
        if rows
        else '<div class="card"><p class="muted">No targets found in the workspace or memory.</p></div>'
    )
    focus_value = data.get("focus")
    focus_html = ""
    if isinstance(focus_value, dict):
        focus_label = focus_value.get("full_name") or focus_value.get("repo_name") or "?"
        focus_html = f" &middot; focus: <strong>{escape(str(focus_label))}</strong>"
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            "<title>Cloud Civilization dashboard</title>",
            f"<style>{_CSS}</style>",
            "</head>",
            "<body><main>",
            "<h1>Cloud Civilization dashboard</h1>",
            f'<p class="muted">Generated {escape(now())} &middot; {len(data["targets"])} target(s){focus_html}</p>',
            table,
            "</main></body></html>",
            "",
        ]
    )


def write_dashboard(workspace=None, memory_dir=None, logger: Logger | None = None) -> Path:
    """Write ``workspace/dashboard.html`` and return its path."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="REPORT")
    path = workspace / "dashboard.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_dashboard(workspace=workspace, memory_dir=memory_dir), encoding="utf-8", newline="\n")
    logger.info(f"Dashboard  : {relpath(path)}")
    return path


def generate_report(repo_name: str, workspace=None, memory_dir=None, logger: Logger | None = None) -> tuple[int, dict]:
    """Write the per-target HTML report and the workspace dashboard."""
    logger = logger or Logger(prefix="REPORT")
    workspace = resolve_workspace(workspace)
    report_path = write_target_report(repo_name, workspace=workspace, logger=logger)
    dashboard_path = write_dashboard(workspace=workspace, memory_dir=memory_dir, logger=logger)
    return 0, {
        "status": "ok",
        "repo_name": repo_name,
        "report_html": relpath(report_path),
        "dashboard_html": relpath(dashboard_path),
        "generated_at": now(),
    }

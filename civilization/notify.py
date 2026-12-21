"""Human-gate and publication notifications (generic webhook + Telegram)."""

from __future__ import annotations

import json
import os
import urllib.request

from .common import Logger, now, read_json, relpath, resolve_workspace

WEBHOOK_ENV = "CLOUD_CIVILIZATION_NOTIFY_WEBHOOK"
TELEGRAM_TOKEN_ENV = "CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN"
TELEGRAM_CHAT_ENV = "CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID"


def build_payload(repo_name: str, status: str, workspace=None, extra: dict | None = None) -> dict:
    """Build the notification payload describing a pipeline status change."""
    workspace = resolve_workspace(workspace)
    publish = read_json(workspace / f"{repo_name}-publish-report.json") or {}
    review = read_json(workspace / f"{repo_name}-review-report.json") or {}
    report_file = workspace / f"{repo_name}-report.html"
    payload = {
        "event": "civilization_status",
        "repo_name": repo_name,
        "status": status,
        "generated_at": now(),
        "review_verdict": review.get("verdict") if isinstance(review, dict) else None,
        "blocking_count": review.get("blocking_count") if isinstance(review, dict) else None,
        "pr_url": publish.get("pr_url") if isinstance(publish, dict) else None,
        "report_html": relpath(report_file) if report_file.exists() else None,
        "workspace": relpath(workspace),
    }
    if extra:
        payload.update(extra)
    return payload


def format_message(payload: dict) -> str:
    """Render a compact plain-text message for chat channels."""
    lines = [
        f"Cloud Civilization: {payload.get('repo_name')} -> {payload.get('status')}",
    ]
    if payload.get("review_verdict"):
        lines.append(f"Review: {payload['review_verdict']} ({payload.get('blocking_count')} blocking)")
    if payload.get("patch"):
        lines.append(f"Patch: {payload['patch']}")
    if payload.get("report_html"):
        lines.append(f"Report: {payload['report_html']}")
    if payload.get("pr_url"):
        lines.append(f"PR: {payload['pr_url']}")
    return "\n".join(lines)


def _post_json(url: str, payload: dict, timeout: int = 10, opener=None) -> tuple[int, str]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "cloud-civilization",
        },
        method="POST",
    )
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=timeout) as response:
        status = int(getattr(response, "status", 200) or 200)
        body = response.read().decode("utf-8", errors="replace")
        return status, body[:500]


def send_notifications(
    repo_name: str,
    status: str,
    workspace=None,
    logger: Logger | None = None,
    extra: dict | None = None,
    env=None,
    opener=None,
) -> list[dict]:
    """Deliver notifications to every configured channel; never raises."""
    logger = logger or Logger(prefix="NOTIFY")
    env = os.environ if env is None else env
    webhook = (env.get(WEBHOOK_ENV) or "").strip()
    token = (env.get(TELEGRAM_TOKEN_ENV) or "").strip()
    chat_id = (env.get(TELEGRAM_CHAT_ENV) or "").strip()
    if not webhook and not (token and chat_id):
        return []

    payload = build_payload(repo_name, status, workspace=workspace, extra=extra)
    results: list[dict] = []

    if webhook:
        try:
            code, body = _post_json(webhook, payload, opener=opener)
            ok = 200 <= code < 300
            results.append({"channel": "webhook", "ok": ok, "status": code, "detail": body})
        except Exception as exc:  # noqa: BLE001
            results.append({"channel": "webhook", "ok": False, "status": None, "detail": str(exc)})

    if token and chat_id:
        try:
            code, body = _post_json(
                f"https://api.telegram.org/bot{token}/sendMessage",
                {
                    "chat_id": chat_id,
                    "text": format_message(payload),
                    "disable_web_page_preview": True,
                },
                opener=opener,
            )
            ok = 200 <= code < 300
            results.append({"channel": "telegram", "ok": ok, "status": code, "detail": body})
        except Exception as exc:  # noqa: BLE001
            results.append({"channel": "telegram", "ok": False, "status": None, "detail": str(exc)})

    for result in results:
        if result["ok"]:
            logger.info(f"Notification sent via {result['channel']} for {repo_name} ({status})")
        else:
            logger.warn(
                f"Notification via {result['channel']} failed for {repo_name}: {result.get('detail')}"
            )
    return results

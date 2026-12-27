"""Environment diagnostics for Cloud Civilization."""

from __future__ import annotations

import shutil
import sys

from . import __version__, memory, pqc_backend
from .common import (
    ROOT,
    Logger,
    read_json,
    relpath,
    resolve_workspace,
    run_command,
)
from .workorder import WorkOrderError, load_work_order

MIN_PYTHON = (3, 10)


def _first_line(text: str) -> str:
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[0] if lines else ""


def _check(name: str, status: str, detail: str, required: bool = True) -> dict:
    return {
        "name": name,
        "status": status,
        "detail": detail,
        "required": required,
    }


def run_doctor(
    workspace=None,
    memory_dir=None,
    logger: Logger | None = None,
    runner=None,
    which=None,
    fix: bool = False,
) -> tuple[int, dict]:
    """Check the local toolchain and workspace; return (exit_code, report).

    With ``fix=True`` only safe, non-destructive repairs are applied (creating
    missing directories and initializing a missing collective-memory ledger).
    Existing or corrupt user data is never overwritten.
    """
    runner = runner or run_command
    which = which or shutil.which
    workspace = resolve_workspace(workspace)
    mem_dir = memory.resolve_memory_dir(memory_dir)
    logger = logger or Logger(prefix="DOCTOR")
    checks: list[dict] = []
    fixes: list[dict] = []

    def record_fix(action: str, status: str, detail: str) -> None:
        fixes.append({"action": action, "status": status, "detail": detail})

    if fix:
        if workspace.exists():
            record_fix("create_workspace", "skipped", f"already exists: {relpath(workspace)}")
        else:
            try:
                workspace.mkdir(parents=True, exist_ok=True)
                record_fix("create_workspace", "applied", f"created {relpath(workspace)}")
            except OSError as exc:
                record_fix("create_workspace", "failed", f"{relpath(workspace)}: {exc}")

        leftover_probe = workspace / ".doctor-write-test"
        if leftover_probe.exists():
            try:
                leftover_probe.unlink()
                record_fix("remove_stale_probe", "applied", f"removed {relpath(leftover_probe)}")
            except OSError as exc:
                record_fix("remove_stale_probe", "failed", f"{relpath(leftover_probe)}: {exc}")

        mem_path = mem_dir / memory.MEMORY_FILE_NAME
        if mem_dir.exists():
            record_fix("create_memory_dir", "skipped", f"already exists: {relpath(mem_dir)}")
        else:
            try:
                mem_dir.mkdir(parents=True, exist_ok=True)
                record_fix("create_memory_dir", "applied", f"created {relpath(mem_dir)}")
            except OSError as exc:
                record_fix("create_memory_dir", "failed", f"{relpath(mem_dir)}: {exc}")

        if mem_path.exists():
            if isinstance(read_json(mem_path, default=None), dict):
                record_fix("init_memory", "skipped", f"already exists: {relpath(mem_path)}")
            else:
                record_fix(
                    "init_memory",
                    "skipped",
                    f"invalid memory file left untouched for manual recovery: {relpath(mem_path)}",
                )
        else:
            try:
                memory.save(memory.load(mem_dir), mem_dir)
                record_fix("init_memory", "applied", f"initialized {relpath(mem_path)}")
            except OSError as exc:
                record_fix("init_memory", "failed", f"{relpath(mem_path)}: {exc}")

    # Python
    python_version = ".".join(str(part) for part in sys.version_info[:3])
    if sys.version_info[:2] >= MIN_PYTHON:
        checks.append(_check("python", "ok", f"Python {python_version}"))
    else:
        checks.append(
            _check(
                "python",
                "fail",
                f"Python {python_version} is too old; requires >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]}",
            )
        )

    # Git
    git_result = runner(["git", "--version"], timeout=15)
    if git_result["exit_code"] == 0:
        checks.append(_check("git", "ok", _first_line(git_result["stdout"]) or "git available"))
    else:
        detail = _first_line(git_result["stderr"] or git_result["stdout"]) or "git not found"
        checks.append(_check("git", "fail", detail))

    # GitHub CLI
    gh_result = runner(["gh", "--version"], timeout=15)
    if gh_result["exit_code"] == 0:
        checks.append(_check("gh", "ok", _first_line(gh_result["stdout"]) or "gh available"))
    else:
        detail = _first_line(gh_result["stderr"] or gh_result["stdout"]) or "gh not found"
        checks.append(_check("gh", "fail", detail))

    auth_result = runner(["gh", "auth", "status"], timeout=30)
    if auth_result["exit_code"] == 0:
        user_result = runner(["gh", "api", "user", "--jq", ".login"], timeout=30)
        user = _first_line(user_result["stdout"]) if user_result["exit_code"] == 0 else ""
        detail = f"authenticated as {user}" if user else "authenticated"
        checks.append(_check("gh-auth", "ok", detail))
    else:
        detail = _first_line(auth_result["stderr"] or auth_result["stdout"]) or "not authenticated"
        checks.append(_check("gh-auth", "fail", detail))

    # graphify (optional)
    graphify_path = which("graphify")
    if graphify_path:
        checks.append(_check("graphify", "ok", str(graphify_path), required=False))
    else:
        checks.append(
            _check(
                "graphify",
                "warn",
                "not found on PATH; Architect falls back to git clone and graph sync is skipped",
                required=False,
            )
        )

    # Post-quantum cryptography toolkit (native backend when installed, reference fallback)
    try:
        pqc_result = pqc_backend.self_test("auto", quick=True)
        if pqc_result.get("status") == "ok":
            backend = pqc_result.get("backend", "reference")
            native = [
                name
                for name in pqc_result.get("available_backends", [])
                if name != "reference"
            ]
            suffix = (
                f"native available: {', '.join(native)}"
                if native
                else "reference fallback only, not audited"
            )
            checks.append(
                _check(
                    "pqc",
                    "ok",
                    "PQC self-test passed "
                    f"(backend={backend}, {len(pqc_result.get('checks', []))} checks; {suffix})",
                    required=False,
                )
            )
        else:
            checks.append(
                _check(
                    "pqc",
                    "warn",
                    "PQC self-test failed: " + ", ".join(pqc_result.get("failed", [])),
                    required=False,
                )
            )
    except Exception as exc:  # pragma: no cover - defensive diagnostics
        checks.append(_check("pqc", "warn", f"PQC toolkit unavailable: {exc}", required=False))

    # Optional container sandbox engine
    engine_path = which("docker") or which("podman")
    if engine_path:
        checks.append(_check("container", "ok", f"engine available: {engine_path}", required=False))
    else:
        checks.append(
            _check(
                "container",
                "warn",
                "docker/podman not found on PATH; container sandbox unavailable",
                required=False,
            )
        )

    # Workspace writability
    try:
        workspace.mkdir(parents=True, exist_ok=True)
        probe = workspace / ".doctor-write-test"
        probe.write_text("ok\n", encoding="utf-8")
        probe.unlink()
        checks.append(_check("workspace", "ok", f"writable: {relpath(workspace)}"))
    except OSError as exc:
        checks.append(_check("workspace", "fail", f"not writable: {relpath(workspace)} ({exc})"))

    # Collective memory
    mem_path = mem_dir / memory.MEMORY_FILE_NAME
    if not mem_path.exists():
        checks.append(
            _check(
                "memory",
                "ok",
                f"no memory file yet at {relpath(mem_path)}; it will be created on first sync",
                required=False,
            )
        )
    else:
        data = read_json(mem_path, default=None)
        if not isinstance(data, dict):
            checks.append(
                _check(
                    "memory",
                    "fail",
                    f"memory file is not a valid JSON object: {relpath(mem_path)}",
                    required=False,
                )
            )
        else:
            targets = data.get("targets") if isinstance(data.get("targets"), dict) else {}
            checks.append(
                _check(
                    "memory",
                    "ok",
                    f"{len(targets)} target(s) in {relpath(mem_path)}",
                    required=False,
                )
            )

    # Work Orders
    workorders_dir = ROOT / "workorders"
    order_paths = sorted(workorders_dir.glob("*/workorder.json")) if workorders_dir.is_dir() else []
    invalid: list[str] = []
    for path in order_paths:
        try:
            load_work_order(path)
        except WorkOrderError as exc:
            invalid.append(f"{path.parent.name}: {exc}")
    if invalid:
        checks.append(
            _check(
                "workorders",
                "warn",
                f"{len(order_paths) - len(invalid)}/{len(order_paths)} valid; invalid: "
                + "; ".join(invalid),
                required=False,
            )
        )
    else:
        checks.append(
            _check(
                "workorders",
                "ok",
                f"{len(order_paths)} Work Order(s) valid",
                required=False,
            )
        )

    failed = any(check["status"] == "fail" and check["required"] for check in checks)
    degraded = any(check["status"] != "ok" for check in checks)
    overall = "failed" if failed else ("degraded" if degraded else "ok")

    for item in fixes:
        logger.info(f"[FIX:{item['status'].upper()}] {item['action']}: {item['detail']}")
    for check in checks:
        logger.info(f"[{check['status'].upper()}] {check['name']}: {check['detail']}")
    logger.info(f"Doctor result: {overall} (Cloud Civilization {__version__})")

    report = {
        "status": overall,
        "version": __version__,
        "workspace": relpath(workspace),
        "memory_dir": relpath(mem_dir),
        "checks": checks,
        "fix_requested": bool(fix),
        "fixes": fixes,
    }
    return (1 if failed else 0), report

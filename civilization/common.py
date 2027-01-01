"""Shared helpers used across the Cloud Civilization package."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_WORKSPACE = None  # resolved lazily so ROOT can be detected first
WORKSPACE_ENV = "CLOUD_CIVILIZATION_WORKSPACE"
HOME_ENV = "CLOUD_CIVILIZATION_HOME"
DEFAULT_HOME_DIR_NAME = ".cloud-civilization"


def _detect_root(package_file=None, environ=None, home=None) -> Path:
    """Return the source checkout root or an explicit user data directory.

    Source checkouts are detected by the presence of ``agents/``, ``memory/``,
    or ``pyproject.toml`` next to the package. Packaged/installed runs never
    silently fall back to the current working directory; they use
    ``CLOUD_CIVILIZATION_HOME`` or ``~/.cloud-civilization`` instead.
    """
    env = os.environ if environ is None else environ
    override = env.get(HOME_ENV)
    if override:
        return Path(override).expanduser().resolve()
    package_path = Path(package_file) if package_file is not None else Path(__file__)
    candidate = package_path.resolve().parents[1]
    if (
        (candidate / "agents").is_dir()
        or (candidate / "memory").is_dir()
        or (candidate / "pyproject.toml").is_file()
    ):
        return candidate
    base_home = Path(home).expanduser() if home is not None else Path.home()
    return (base_home / DEFAULT_HOME_DIR_NAME).resolve()


ROOT = _detect_root()
DEFAULT_WORKSPACE = ROOT / "workspace"
MAX_JSON_BYTES = 16 * 1024 * 1024


class CivilizationError(Exception):
    """Base exception for expected, user-facing errors."""

    def __init__(
        self,
        message: str,
        hint: str | None = None,
        *,
        code: str | None = None,
    ):
        super().__init__(message)
        self.hint = hint
        self.code = code


def new_run_id() -> str:
    """Return a short, unique, sortable identifier for one CLI run."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


_HINT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"run analyze first|blueprint", re.IGNORECASE),
        "Run 'civilization analyze <repo_url>' to create the blueprint, then retry.",
    ),
    (
        re.compile(r"not a git repository", re.IGNORECASE),
        "Clone the target into the workspace first, or check --workspace.",
    ),
    (
        re.compile(r"requires explicit human approval|--approved", re.IGNORECASE),
        "Review the branch and report, then re-run publish with --approved.",
    ),
    (
        re.compile(r"reviewed commit .* does not match|code changed since review", re.IGNORECASE),
        "Run 'civilization review <repo>' on the current commit, then publish again.",
    ),
    (
        re.compile(r"Work Order changed since", re.IGNORECASE),
        "Restore the reviewed Work Order or re-run review, then publish again.",
    ),
    (
        re.compile(r"has no commits ahead|not found", re.IGNORECASE),
        "Check the branch/base names and make sure the Builder committed on the target branch.",
    ),
    (
        re.compile(r"No pipeline state|no previous pipeline state", re.IGNORECASE),
        "Run 'civilization orchestrate <repo>' instead of resume, or check the repo name.",
    ),
    (
        re.compile(r"No memory record", re.IGNORECASE),
        "Run 'civilization memory sync <repo>' after a pipeline run, or check the target name.",
    ),
    (
        re.compile(r"no published PR recorded", re.IGNORECASE),
        "Publish the reviewed branch with 'civilization publish <repo> --approved' first.",
    ),
    (
        re.compile(r"workorder.*(invalid|missing)|no such file", re.IGNORECASE),
        "Run 'civilization workorder lint <path>' and fix the reported fields.",
    ),
)


def suggest_next_action(exc: BaseException) -> str | None:
    """Return a short next-step hint for a user-facing error, if known."""
    hint = getattr(exc, "hint", None)
    if hint:
        return hint
    text = str(exc)
    for pattern, action in _HINT_RULES:
        if pattern.search(text):
            return action
    return None


# Stable machine-readable error codes keyed by exception class name (checked in
# MRO order so subclasses inherit the closest known code).
_ERROR_CODE_BY_CLASS = {
    "CivilizationError": "civilization_error",
    "WorkOrderError": "workorder_invalid",
    "ConfigError": "config_invalid",
    "WorkspaceLockedError": "workspace_locked",
    "SandboxError": "sandbox_error",
    "ReviewerError": "reviewer_error",
    "PublisherError": "publisher_error",
    "InvalidTransition": "invalid_transition",
    "PQCryptoError": "pqc_error",
}


def error_code_for(exc: BaseException) -> str:
    """Return a stable snake_case error code for *exc*."""
    explicit = getattr(exc, "code", None)
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for cls in type(exc).__mro__:
        code = _ERROR_CODE_BY_CLASS.get(cls.__name__)
        if code:
            return code
    if isinstance(exc, FileNotFoundError):
        return "file_not_found"
    if isinstance(exc, OSError):
        return "io_error"
    if isinstance(exc, ValueError):
        return "invalid_value"
    return "error"


def error_payload(
    exc: BaseException,
    *,
    command: str | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Build the stable JSON shape emitted for CLI failures."""
    hint = suggest_next_action(exc)
    payload: dict[str, Any] = {
        "status": "error",
        "ok": False,
        "error": str(exc),
        "error_type": type(exc).__name__,
        "error_code": error_code_for(exc),
        "hint": hint,
        "next_action": hint,
    }
    if command:
        payload["command"] = command
    if run_id:
        payload["run_id"] = run_id
    return payload


def now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


MAX_JSON_NESTING_DEPTH = 64


def check_json_nesting_depth(text: str, max_depth: int = MAX_JSON_NESTING_DEPTH) -> None:
    """Raise ``ValueError`` when JSON containers nest deeper than *max_depth*.

    Brackets inside strings (respecting backslash escapes) are ignored. The scan
    enforces a deterministic bound instead of relying on Python's version-specific
    ``json`` recursion behavior.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth {max_depth}")
        elif char in "}]" and depth:
            depth -= 1


def resolve_workspace(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Resolve the workspace directory from an explicit value, env var, or default."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_value = os.environ.get(WORKSPACE_ENV)
    if env_value:
        return Path(env_value).expanduser().resolve()
    return DEFAULT_WORKSPACE


def _load_json_file(path: Path, max_bytes: int, max_depth: int) -> Any:
    if not path.exists():
        raise FileNotFoundError(str(path))
    if not path.is_file():
        raise OSError(f"not a regular file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"JSON file exceeds maximum size of {max_bytes} bytes ({size} bytes)")
    raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError(f"JSON file exceeds maximum size of {max_bytes} bytes ({len(raw)} bytes)")
    text = raw.decode("utf-8-sig")
    check_json_nesting_depth(text, max_depth=max_depth)
    return json.loads(text)


def load_json_bounded(
    path,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
) -> Any:
    """Read a bounded JSON file or raise a subclasses-of-``OSError``/``ValueError`` error.

    Raises ``FileNotFoundError`` when missing, ``OSError`` for non-regular files, and
    ``ValueError`` for oversized, deeply nested, or invalid UTF-8/JSON. Callers that need a
    sturdy policy boundary should prefer :func:`read_json_strict` (which maps these to a
    ``CivilizationError``) or contain these exceptions themselves.
    """
    return _load_json_file(Path(path), max_bytes=max_bytes, max_depth=max_depth)


def read_json(
    path,
    default: Any = None,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
) -> Any:
    """Read a bounded JSON file, returning *default* if it is missing or invalid.

    The read is capped in bytes and nesting depth so corrupt or hostile
    workspace artifacts cannot exhaust memory or the Python recursion limit.
    Security-gate callers should prefer :func:`read_json_strict` so unreadable
    evidence fails closed with a structured error instead of silently defaulting.
    """
    path = Path(path)
    try:
        return _load_json_file(path, max_bytes=max_bytes, max_depth=max_depth)
    except (ValueError, OSError, RecursionError):
        return default


def read_json_strict(
    path,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    missing_ok: bool = False,
) -> Any:
    """Read bounded JSON or raise ``CivilizationError`` with code ``json_invalid``.

    With ``missing_ok=True`` a missing file returns ``None``; corrupt, oversized,
    deeply nested, or non-UTF-8 files still fail closed.
    """
    path = Path(path)
    try:
        return _load_json_file(path, max_bytes=max_bytes, max_depth=max_depth)
    except FileNotFoundError as exc:
        if missing_ok:
            return None
        raise CivilizationError(f"JSON file not found: {path}", code="json_missing") from exc
    except RecursionError as exc:
        raise CivilizationError(
            f"cannot parse JSON file {path}: nesting exceeds maximum depth {max_depth}",
            code="json_invalid",
        ) from exc
    except (ValueError, OSError) as exc:
        raise CivilizationError(f"cannot read JSON file {path}: {exc}", code="json_invalid") from exc


def write_json(path, data: Any) -> None:
    """Atomically write *data* as pretty-printed UTF-8 JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def relpath(path, base=None) -> str:
    """Return *path* relative to the repository root (or *base*) when possible."""
    resolved = Path(path).resolve()
    anchor = Path(base).resolve() if base else ROOT
    try:
        return resolved.relative_to(anchor).as_posix()
    except ValueError:
        try:
            return Path(os.path.relpath(resolved, anchor)).as_posix()
        except ValueError:
            # Windows cannot express a relative path across drives. Keep the
            # value relative-looking (for reports/logs) instead of leaking a
            # drive-absolute path; callers only use relpath for display.
            return "./" + resolved.as_posix()


def truncate(text: str, limit: int) -> str:
    """Keep only the last *limit* characters of *text*."""
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[-limit:]


def _decode(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def run_command(
    cmd: str | list[str],
    cwd=None,
    timeout: int = 300,
    max_output: int | None = None,
    env: dict[str, str] | None = None,
) -> dict:
    """Run a command and return a structured result instead of raising."""
    started = time.time()
    command = cmd if isinstance(cmd, str) else " ".join(str(part) for part in cmd)
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            shell=isinstance(cmd, str),
            env=env,
        )
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        if max_output is not None:
            stdout = truncate(stdout, max_output)
            stderr = truncate(stderr, max_output)
        return {
            "command": command,
            "exit_code": result.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "seconds": round(time.time() - started, 2),
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        stdout = _decode(exc.stdout)
        if max_output is not None:
            stdout = truncate(stdout, max_output)
        return {
            "command": command,
            "exit_code": -1,
            "stdout": stdout,
            "stderr": f"Timed out after {timeout}s",
            "seconds": round(time.time() - started, 2),
            "timed_out": True,
        }
    except OSError as exc:
        return {
            "command": command,
            "exit_code": -1,
            "stdout": "",
            "stderr": str(exc),
            "seconds": round(time.time() - started, 2),
            "timed_out": False,
        }


def hooks_disabled_args(repo_dir) -> list[str]:
    """Return ``git -c`` arguments that disable repository hooks and fsmonitor.

    The hooks directory is an empty directory inside the repository's git dir so an
    untrusted target cannot execute code during checkout, commit, or push.
    """
    repo_path = Path(repo_dir)
    git_dir = repo_path / ".git"
    if git_dir.is_file():
        try:
            text = git_dir.read_text(encoding="utf-8", errors="replace").strip()
            match = re.match(r"gitdir:\s*(.+)", text)
            if match:
                candidate = Path(match.group(1).strip())
                git_dir = candidate if candidate.is_absolute() else (repo_path / candidate)
        except OSError:
            pass

    hooks_dir: Path | None = None
    try:
        candidate = git_dir / "civilization-no-hooks"
        candidate.mkdir(parents=True, exist_ok=True)
        hooks_dir = candidate
    except OSError:
        try:
            fallback = Path(tempfile.gettempdir()) / "cloud-civilization-no-hooks"
            fallback.mkdir(parents=True, exist_ok=True)
            hooks_dir = fallback
        except OSError:
            hooks_dir = None

    args = ["-c", "core.fsmonitor=false"]
    if hooks_dir is not None:
        args = ["-c", f"core.hooksPath={hooks_dir.as_posix()}", *args]
    return args


def resolve_base_branch(repo_dir, explicit: str | None = None) -> str:
    """Resolve the base branch, auto-detecting origin/HEAD when *explicit* is empty or 'auto'."""
    if explicit and explicit != "auto":
        return explicit
    repo_dir = Path(repo_dir)
    res = run_command(
        ["git", "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
        cwd=repo_dir,
        timeout=30,
    )
    if res["exit_code"] == 0 and res["stdout"].strip():
        return res["stdout"].strip().split("/", 1)[-1]
    for candidate in ("main", "master", "trunk"):
        check = run_command(
            ["git", "rev-parse", "--verify", "--quiet", f"refs/heads/{candidate}"],
            cwd=repo_dir,
            timeout=30,
        )
        if check["exit_code"] == 0:
            return candidate
    return "main"


def parse_github_repo(url: str | None) -> str | None:
    """Return owner/repo for a GitHub URL (https or ssh) or None."""
    match = re.search(r"github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$", (url or "").strip())
    if not match:
        return None
    return f"{match.group(1)}/{match.group(2)}"


class Logger:
    """Small human/JSON logger; JSON logs go to stderr so stdout stays machine-readable."""

    def __init__(
        self,
        prefix: str = "",
        json_mode: bool = False,
        verbose: bool = False,
        stream=None,
        log_format: str | None = None,
        run_id: str | None = None,
    ):
        self.prefix = prefix
        self.json_mode = json_mode
        self.verbose = verbose
        self.log_format = log_format or os.environ.get("CLOUD_CIVILIZATION_LOG_FORMAT", "text")
        self.run_id = run_id or new_run_id()
        structured = self.json_mode or self.log_format == "json"
        self.stream = stream or (sys.stderr if structured else sys.stdout)

    def _emit(self, level: str, message: str, **fields: Any) -> None:
        if level == "debug" and not self.verbose:
            return
        if self.json_mode or self.log_format == "json":
            payload = {
                "timestamp": now(),
                "level": level,
                "component": self.prefix or "civilization",
                "message": message,
                "run_id": self.run_id,
            }
            payload.update(fields)
            self.stream.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
        else:
            prefix = f"[{self.prefix}] " if self.prefix else ""
            self.stream.write(f"{prefix}{message}\n")
        self.stream.flush()

    def info(self, message: str, **fields: Any) -> None:
        self._emit("info", message, **fields)

    def warn(self, message: str, **fields: Any) -> None:
        self._emit("warning", message, **fields)

    def error(self, message: str, **fields: Any) -> None:
        self._emit("error", message, **fields)

    def debug(self, message: str, **fields: Any) -> None:
        self._emit("debug", message, **fields)


def emit_json(data: Any) -> None:
    """Print *data* as pretty-printed JSON to stdout."""
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))

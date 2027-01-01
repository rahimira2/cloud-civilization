"""Sandbox policy and environment scrubbing for untrusted build/test commands."""

from __future__ import annotations

import contextlib
import contextvars
import os
import re
import shutil
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from .common import CivilizationError, run_command

DEFAULT_CONTAINER_IMAGE = "python:3.12-slim"
CONTAINER_ENGINES = ("docker", "podman")
CONTAINER_NETWORK = "none"
CONTAINER_HARDENING = (
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--read-only",
    "--pids-limit=256",
)
EXECUTION_POLICIES = ("default", "require-sandbox", "strict")
SECURITY_POLICY_ENV = "CLOUD_CIVILIZATION_SECURITY_POLICY"
LEGACY_HOST_ENV = "CLOUD_CIVILIZATION_ACKNOWLEDGE_LEGACY_HOST"


class SandboxError(CivilizationError):
    """Raised when a command violates the sandbox or execution isolation policy."""


DEFAULT_SECURITY_POLICY: dict[str, Any] = {
    "execution_policy": "default",
    "require_sandbox": False,
    "allow_external_templates": False,
    "plugins_enabled": False,
    "plugin_allowlist": [],
    "legacy_host_acknowledged": False,
    "allow_unverified_signatures": False,
}

_ACTIVE_SECURITY_POLICY: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "civilization_security_policy", default=None
)


def default_security_policy() -> dict[str, Any]:
    """Return a fresh copy of the default execution security policy."""
    return {
        "execution_policy": "default",
        "require_sandbox": False,
        "allow_external_templates": False,
        "plugins_enabled": False,
        "plugin_allowlist": [],
        "legacy_host_acknowledged": False,
        "allow_unverified_signatures": False,
    }


def normalize_security_policy(policy: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Validate and merge *policy* over safe defaults."""
    result = default_security_policy()
    if policy is None:
        return result
    if not isinstance(policy, Mapping):
        raise SandboxError("security policy must be a mapping")
    for key, value in policy.items():
        if key not in result:
            raise SandboxError(f"unknown security policy key: {key!r}")
        if key == "execution_policy":
            if not isinstance(value, str) or value not in EXECUTION_POLICIES:
                raise SandboxError(
                    "security policy 'execution_policy' must be one of: "
                    + ", ".join(EXECUTION_POLICIES)
                )
            result[key] = value
        elif key in (
            "require_sandbox",
            "allow_external_templates",
            "plugins_enabled",
            "legacy_host_acknowledged",
            "allow_unverified_signatures",
        ):
            if not isinstance(value, bool):
                raise SandboxError(f"security policy '{key}' must be a boolean")
            result[key] = value
        elif key == "plugin_allowlist":
            if not isinstance(value, (list, tuple)) or any(
                not isinstance(item, str) or not item.strip() for item in value
            ):
                raise SandboxError(
                    "security policy 'plugin_allowlist' must be a list of non-empty strings"
                )
            result[key] = [item.strip() for item in value]
    return result


def policy_from_env(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Return the execution security policy derived from environment variables."""
    env = os.environ if environ is None else environ
    policy = default_security_policy()
    raw_policy = str(env.get(SECURITY_POLICY_ENV, "") or "").strip().lower()
    if raw_policy:
        policy["execution_policy"] = raw_policy
    ack = str(env.get(LEGACY_HOST_ENV, "") or "").strip().lower()
    if ack in ("1", "true", "yes", "on"):
        policy["legacy_host_acknowledged"] = True
    return normalize_security_policy(policy)


def security_policy_from_config(
    section: Mapping[str, Any] | None = None,
    *,
    execution_policy: str | None = None,
    require_sandbox: bool | None = None,
    allow_external_templates: bool | None = None,
    plugins_enabled: bool | None = None,
    plugin_allowlist: Iterable[str] | None = None,
    legacy_host_acknowledged: bool | None = None,
    allow_unverified_signatures: bool | None = None,
) -> dict[str, Any]:
    """Build an effective security policy from config ``[security]`` and CLI overrides."""
    base = policy_from_env()
    if isinstance(section, Mapping):
        for key in base:
            if key in section:
                base[key] = section[key]
    overrides: dict[str, Any] = {
        "execution_policy": execution_policy,
        "require_sandbox": require_sandbox,
        "allow_external_templates": allow_external_templates,
        "plugins_enabled": plugins_enabled,
        "plugin_allowlist": list(plugin_allowlist) if plugin_allowlist is not None else None,
        "legacy_host_acknowledged": legacy_host_acknowledged,
        "allow_unverified_signatures": allow_unverified_signatures,
    }
    for key, value in overrides.items():
        if value is not None:
            base[key] = value
    return normalize_security_policy(base)


def current_security_policy() -> dict[str, Any]:
    """Return the active execution security policy (or env-derived defaults)."""
    active = _ACTIVE_SECURITY_POLICY.get()
    return normalize_security_policy(active) if active is not None else policy_from_env()


@contextlib.contextmanager
def security_scope(policy: Mapping[str, Any] | None) -> Iterator[dict[str, Any]]:
    """Activate *policy* for the duration of the ``with`` block."""
    normalized = normalize_security_policy(policy)
    token = _ACTIVE_SECURITY_POLICY.set(normalized)
    try:
        yield normalized
    finally:
        _ACTIVE_SECURITY_POLICY.reset(token)


def effective_execution_policy(policy: Mapping[str, Any] | None = None) -> str:
    """Resolve the effective execution policy name (``require_sandbox`` alias)."""
    pol = normalize_security_policy(policy if policy is not None else current_security_policy())
    name = pol["execution_policy"]
    if name == "default" and pol["require_sandbox"]:
        return "require-sandbox"
    return name


def resolve_execution_isolation(
    *,
    sandbox: bool = False,
    container_sandbox: bool = False,
    order: Mapping[str, Any] | None = None,
    has_commands: bool = True,
    policy: Mapping[str, Any] | None = None,
    logger: Any = None,
) -> tuple[bool, bool, dict[str, Any]]:
    """Resolve and enforce execution isolation for a Builder/Reviewer run.

    Returns ``(sandbox, container_sandbox, info)`` where *info* is suitable for inclusion
    in reports (``execution_policy``, ``isolation``, ``legacy_host_execution``,
    ``legacy_host_acknowledged``, ``warnings``). Raises :class:`SandboxError` when the
    active policy requires isolation that was not requested.
    """
    pol = normalize_security_policy(policy if policy is not None else current_security_policy())
    order = order if isinstance(order, Mapping) else {}
    want_container = bool(container_sandbox or order.get("container_sandbox", False))
    want_sandbox = bool(sandbox or order.get("sandbox", False))
    if want_container:
        want_sandbox = False
    policy_name = effective_execution_policy(pol)
    warnings: list[str] = []
    legacy = False

    if not has_commands:
        info = {
            "execution_policy": policy_name,
            "isolation": "none" if not (want_container or want_sandbox) else (
                "container" if want_container else "sandbox"
            ),
            "legacy_host_execution": False,
            "legacy_host_acknowledged": bool(pol["legacy_host_acknowledged"]),
            "warnings": [],
        }
        return want_sandbox, want_container, info

    isolated = want_container or want_sandbox
    if policy_name == "strict" and not want_container:
        raise SandboxError(
            "security policy 'strict' requires the container sandbox for command execution; "
            "pass --container-sandbox (and a container engine/image) or lower the policy"
        )
    if policy_name == "require-sandbox" and not isolated:
        if pol["legacy_host_acknowledged"]:
            legacy = True
            warnings.append(
                "execution_policy=require-sandbox run without isolation via explicit "
                "legacy_host_acknowledged opt-in; repository commands run on the host with "
                "network access and user privileges"
            )
        else:
            raise SandboxError(
                "security policy 'require-sandbox' requires isolated command execution; "
                "pass --sandbox or --container-sandbox, or explicitly acknowledge the risk "
                "with --acknowledge-legacy-host / [security] legacy_host_acknowledged=true"
            )
    elif policy_name == "default" and not isolated:
        legacy = True
        warnings.append(
            "executing repository commands on the host without isolation (network access and "
            "user privileges); use --sandbox or --container-sandbox, and set "
            "[security] execution_policy='require-sandbox' to fail closed"
        )
    for warning in warnings:
        if logger is not None:
            logger.warn(warning)
    info = {
        "execution_policy": policy_name,
        "isolation": "container" if want_container else ("sandbox" if want_sandbox else "host"),
        "legacy_host_execution": legacy,
        "legacy_host_acknowledged": bool(pol["legacy_host_acknowledged"]),
        "warnings": warnings,
    }
    return want_sandbox, want_container, info


# Environment variables whose names indicate credentials. Values are dropped before
# running Work Order commands so a cloned repository cannot read the caller's tokens.
SENSITIVE_EXACT = {
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "CLOUDFLARE_API_TOKEN",
    "DOCKER_AUTH_CONFIG",
    "GEMINI_API_KEY",
    "GH_TOKEN",
    "GIT_ASKPASS",
    "GITHUB_ENTERPRISE_TOKEN",
    "GITHUB_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "HF_TOKEN",
    "KUBECONFIG",
    "NETRC",
    "NODE_AUTH_TOKEN",
    "NPM_TOKEN",
    "OPENAI_API_KEY",
    "PYPI_TOKEN",
    "SSH_ASKPASS",
    "SSH_AUTH_SOCK",
    "TWINE_PASSWORD",
    "TWINE_USERNAME",
}

SENSITIVE_TOKEN_RE = re.compile(
    r"(?:^|_)(?:"
    r"TOKEN|SECRET|SECRETS|PASSWORD|PASSWD|CREDENTIAL|CREDENTIALS|"
    r"API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH|AUTH_?TOKEN|SESSION_?TOKEN"
    r")(?:_|$)"
)

# Tools that are normally needed to build and test a repository. Work Orders can extend
# this list with "allowed_commands" or the CLI can extend it with --allow-command.
DEFAULT_ALLOWED_COMMANDS = frozenset(
    {
        "black",
        "bun",
        "bundle",
        "cargo",
        "cmake",
        "composer",
        "coverage",
        "corepack",
        "dart",
        "deno",
        "dotnet",
        "echo",
        "eslint",
        "flake8",
        "flutter",
        "gem",
        "go",
        "gofmt",
        "gradle",
        "gradlew",
        "isort",
        "java",
        "javac",
        "jest",
        "make",
        "mocha",
        "msbuild",
        "mvn",
        "mvnw",
        "mypy",
        "ninja",
        "node",
        "npm",
        "npx",
        "nox",
        "php",
        "pip",
        "pip3",
        "pipenv",
        "pnpm",
        "poetry",
        "prettier",
        "py",
        "pytest",
        "python",
        "python3",
        "pythonw",
        "rake",
        "ruby",
        "ruff",
        "rustc",
        "rustup",
        "swift",
        "tox",
        "tsc",
        "uv",
        "vitest",
        "yarn",
    }
)

_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_EXECUTABLE_SUFFIXES = (".exe", ".cmd", ".bat", ".com")


def _split_shell(command: str) -> tuple[list[str], list[str]]:
    """Split *command* on unquoted ``&&`` and flag forbidden shell operators."""
    violations: list[str] = []
    segments: list[str] = []
    buffer: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(command):
        char = command[index]
        if char == "`":
            violations.append(f"forbidden backtick in command: {command!r}")
            index += 1
            continue
        if char == "$" and index + 1 < len(command) and command[index + 1] == "(":
            violations.append(f"forbidden command substitution in command: {command!r}")
            index += 2
            continue
        if quote is not None:
            buffer.append(char)
            if char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            buffer.append(char)
            index += 1
            continue
        if char in ("\n", "\r"):
            violations.append(f"forbidden newline in command: {command!r}")
            index += 1
            continue
        if char in (">", "<", "|", ";"):
            label = {
                ">": "redirection",
                "<": "redirection",
                "|": "pipe",
                ";": "command separator",
            }[char]
            violations.append(f"forbidden {label} in command: {command!r}")
            index += 1
            continue
        if char == "&":
            if index + 1 < len(command) and command[index + 1] == "&":
                segments.append("".join(buffer))
                buffer = []
                index += 2
                continue
            violations.append(f"forbidden background operator in command: {command!r}")
            index += 1
            continue
        buffer.append(char)
        index += 1
    if quote is not None:
        violations.append(f"unterminated quote in command: {command!r}")
    segments.append("".join(buffer))
    return segments, violations


def is_sensitive_env_name(name: str) -> bool:
    """Return True when *name* looks like a credential environment variable."""
    upper = (name or "").upper()
    if upper in SENSITIVE_EXACT:
        return True
    return bool(SENSITIVE_TOKEN_RE.search(upper))


def sanitize_env(
    base: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
    isolate_home: str | os.PathLike[str] | None = None,
) -> dict[str, str]:
    """Return a copy of the environment with credential variables removed.

    When *isolate_home* is provided, HOME/USERPROFILE and temporary/cache directories are
    redirected beneath that directory so commands do not touch the user's profile.
    """
    source = os.environ if base is None else base
    env = {str(key): str(value) for key, value in source.items() if not is_sensitive_env_name(str(key))}

    if isolate_home is not None:
        root = Path(isolate_home).expanduser().resolve()
        home = root / "home"
        tmp = root / "tmp"
        cache = root / "cache"
        for directory in (home, tmp, cache):
            directory.mkdir(parents=True, exist_ok=True)
        env["HOME"] = str(home)
        env["USERPROFILE"] = str(home)
        env["TMP"] = str(tmp)
        env["TEMP"] = str(tmp)
        env["XDG_CONFIG_HOME"] = str(home / ".config")
        env["XDG_CACHE_HOME"] = str(cache)
        env["npm_config_cache"] = str(cache / "npm")
        env["PIP_CACHE_DIR"] = str(cache / "pip")
        env["GOCACHE"] = str(cache / "go-build")
        env["GOPATH"] = str(root / "gopath")

    if extra:
        for key, value in extra.items():
            if not is_sensitive_env_name(key):
                env[str(key)] = str(value)
    return env


def normalize_command_name(name: str) -> str:
    """Normalize an executable token or allowlist entry to a bare lowercase name."""
    candidate = str(name or "").strip().strip("\"'")
    base = re.split(r"[\\/]", candidate)[-1].lower()
    for suffix in _EXECUTABLE_SUFFIXES:
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return base


def allowed_command_names(extra: Iterable[str] | None = None) -> set[str]:
    """Return the default allowlist merged with *extra* command names."""
    allowed = set(DEFAULT_ALLOWED_COMMANDS)
    for item in extra or []:
        normalized = normalize_command_name(item)
        if normalized:
            allowed.add(normalized)
    return allowed


def _tokenize(segment: str) -> list[str]:
    tokens: list[str] = []
    buffer: list[str] = []
    quote: str | None = None
    for char in segment:
        if quote is not None:
            if char == quote:
                quote = None
            else:
                buffer.append(char)
        elif char in ("'", '"'):
            quote = char
        elif char.isspace():
            if buffer:
                tokens.append("".join(buffer))
                buffer = []
        else:
            buffer.append(char)
    if quote is not None:
        raise SandboxError(f"unterminated quote in command segment: {segment!r}")
    if buffer:
        tokens.append("".join(buffer))
    return tokens


def _strip_env_prefixes(tokens: list[str]) -> list[str]:
    """Remove safe environment assignments (POSIX prefix or Windows `set NAME=VALUE`)."""
    tokens = list(tokens)
    while tokens:
        match = _ASSIGNMENT_RE.match(tokens[0])
        if not match:
            break
        name = match.group(1)
        if is_sensitive_env_name(name):
            raise SandboxError(f"command tries to set sensitive environment variable: {name}")
        tokens.pop(0)

    if tokens and tokens[0].lower() == "set":
        if len(tokens) < 2:
            raise SandboxError("bare 'set' is not allowed in sandbox mode")
        match = _ASSIGNMENT_RE.match(tokens[1])
        if not match:
            raise SandboxError(f"unsupported 'set' usage in sandbox mode: {' '.join(tokens[:2])!r}")
        name = match.group(1)
        if is_sensitive_env_name(name):
            raise SandboxError(f"command tries to set sensitive environment variable: {name}")
        tokens = tokens[2:]
    return tokens


def command_violations(command: str, allowed: Iterable[str] | None = None) -> list[str]:
    """Return sandbox policy violations for one shell command string."""
    if not isinstance(command, str) or not command.strip():
        return ["empty command"]

    segments, violations = _split_shell(command)
    if violations:
        return violations

    allowed_set = allowed_command_names(allowed) if allowed is not None else set(DEFAULT_ALLOWED_COMMANDS)
    for index, raw_segment in enumerate(segments):
        segment = raw_segment.strip()
        if not segment:
            violations.append(f"empty command segment in: {command!r}")
            continue
        try:
            tokens = _tokenize(segment)
            tokens = _strip_env_prefixes(tokens)
        except SandboxError as exc:
            violations.append(str(exc))
            continue
        if not tokens:
            if index == len(segments) - 1:
                violations.append(f"command segment has no executable: {segment!r}")
            continue
        executable = normalize_command_name(tokens[0])
        if executable not in allowed_set:
            violations.append(
                f"command '{executable}' is not in the sandbox allowlist "
                f"(segment: {segment!r}); add it to allowed_commands or pass --allow-command"
            )
    return violations


def validate_commands(commands: Iterable[str], allowed: Iterable[str] | None = None) -> None:
    """Raise SandboxError if any command violates the sandbox policy."""
    violations: list[str] = []
    for command in commands or []:
        violations.extend(command_violations(command, allowed=allowed))
    if violations:
        raise SandboxError("Sandbox policy rejected commands: " + "; ".join(violations))


def resolve_container_engine(engine: str | None = None, which=None) -> str:
    """Return an available container engine ('docker' or 'podman') or raise."""
    which = which or shutil.which
    preference = (
        engine or os.environ.get("CLOUD_CIVILIZATION_CONTAINER_ENGINE") or "auto"
    ).strip().lower()
    if preference in ("", "auto"):
        candidates = CONTAINER_ENGINES
    elif preference in CONTAINER_ENGINES:
        candidates = (preference,)
    else:
        raise SandboxError(
            "container_engine must be one of: auto, docker, podman "
            f"(got {preference!r})"
        )
    for candidate in candidates:
        if which(candidate):
            return candidate
    wanted = " or ".join(candidates)
    raise SandboxError(
        f"container sandbox requested but no container engine was found ({wanted}); "
        "install Docker/Podman and pull the image, or run without container sandbox"
    )


def container_run_command(
    engine: str,
    image: str,
    repo_dir,
    command: str,
    run_as_user: bool = True,
    *,
    cap_drop_all: bool = True,
    no_new_privileges: bool = True,
    read_only_rootfs: bool = True,
    pids_limit: int | None = 256,
    memory_limit: str | None = "2g",
    cpu_limit: str | None = "2",
    pull_policy: str | None = "never",
) -> list[str]:
    """Build the engine command that runs *command* in an isolated, hardened container.

    SEC-05 isolation flags are applied by default: drop all capabilities, refuse privilege
    escalation, mount the container root filesystem read-only (writable bind stays available
    for the repo), cap the number of child processes, cap memory and CPUs, and refuse to
    pull mutable images implicitly (``--pull=never``; pull/verify the image beforehand).
    All flags are applied before the image so the command tail (``image sh -lc ...``) is
    stable for callers and tests.
    """
    repo = Path(repo_dir).resolve()
    cmd = [
        engine,
        "run",
        "--rm",
        f"--network={CONTAINER_NETWORK}",
        "--mount",
        f"type=bind,source={repo},target=/work",
        "-w",
        "/work",
        "-e",
        "HOME=/tmp",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "CI=true",
        "--tmpfs",
        "/tmp",
    ]
    if cap_drop_all:
        cmd.append("--cap-drop=ALL")
    if no_new_privileges:
        cmd.append("--security-opt=no-new-privileges")
    if read_only_rootfs:
        cmd.append("--read-only")
    if pids_limit:
        cmd.append(f"--pids-limit={pids_limit}")
    if memory_limit:
        cmd.append(f"--memory={memory_limit}")
    if cpu_limit:
        cmd.append(f"--cpus={cpu_limit}")
    if pull_policy:
        cmd.append(f"--pull={pull_policy}")
    if run_as_user and hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
    cmd += [image, "sh", "-lc", command]
    return cmd


def run_container_command(
    engine: str,
    image: str,
    repo_dir,
    command: str,
    timeout: int = 600,
    runner=None,
) -> dict:
    """Execute one shell command inside a network-isolated container."""
    runner = runner or run_command
    resolved_engine = resolve_container_engine(engine)
    cmd = container_run_command(resolved_engine, image, repo_dir, command)
    result = runner(cmd, cwd=repo_dir, timeout=timeout)
    enriched = dict(result)
    enriched["container"] = resolved_engine
    enriched["container_image"] = image
    enriched["container_network"] = CONTAINER_NETWORK
    return enriched

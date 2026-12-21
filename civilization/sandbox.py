"""Sandbox policy and environment scrubbing for untrusted build/test commands."""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterable, Mapping
from pathlib import Path

from .common import CivilizationError, run_command

DEFAULT_CONTAINER_IMAGE = "python:3.12-slim"
CONTAINER_ENGINES = ("docker", "podman")
CONTAINER_NETWORK = "none"


class SandboxError(CivilizationError):
    """Raised when a command violates the sandbox policy."""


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
) -> list[str]:
    """Build the engine command that runs *command* in an isolated container."""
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

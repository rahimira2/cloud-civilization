"""Reviewer: audit a Builder branch against its base branch."""

from __future__ import annotations

import re
from pathlib import Path

from . import attestations, contracts, governance, identity, ledger, memory, plugins, pqc_policy
from .common import (
    ROOT,
    CivilizationError,
    Logger,
    hooks_disabled_args,
    load_json_bounded,
    now,
    read_json,
    relpath,
    resolve_base_branch,
    resolve_workspace,
    run_command,
    write_json,
)
from .sandbox import (
    DEFAULT_CONTAINER_IMAGE,
    current_security_policy,
    resolve_container_engine,
    resolve_execution_isolation,
    run_container_command,
    sanitize_env,
    validate_commands,
)
from .workorder import WorkOrderError, safe_target, workorder_digest

SECRET_PATTERNS = [
    ("critical", "private key material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("critical", "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("critical", "GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("critical", "AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("high", "OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("high", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "high",
        "hardcoded credential",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
]

CODE_PATTERNS = [
    ("high", "eval / new Function execution", re.compile(r"\b(?:eval|new Function)\s*\(")),
    ("high", "child_process usage", re.compile(r"require\(\s*['\"]child_process['\"]\s*\)")),
    ("high", "execSync execution", re.compile(r"\bexecSync\s*\(")),
    ("high", "shell=True execution", re.compile(r"\bshell\s*=\s*True\b")),
    ("high", "TLS verification disabled", re.compile(r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False)", re.I)),
    ("medium", "HTML injection sink", re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(")),
    ("medium", "deprecated Buffer constructor", re.compile(r"\bnew Buffer\s*\(")),
    ("low", "insecure http:// URL", re.compile(r"['\"]http://(?!localhost|127\.0\.0\.1)")),
]

HYGIENE_PATTERNS = [
    ("low", "debug statement", re.compile(r"(?:console\.log\(|\bdebugger\b|\balert\()")),
    ("low", "new TODO/FIXME marker", re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b")),
]

SENSITIVE_FILE_PATTERNS = [
    ("critical", ".env file", re.compile(r"(?:^|/)\.env(?:\.|$)")),
    ("critical", "private key file", re.compile(r"(?:^|/)(?:id_rsa|id_ed25519)$|\.(?:pem|key|p12|pfx)$")),
    ("high", "committed node_modules", re.compile(r"(?:^|/)node_modules/")),
]

TEST_FILE_RE = re.compile(r"(?:^|/)(?:tests?|spec|__tests__)/|[._-](?:test|spec)\.[A-Za-z0-9]+$")
MAX_FULL_SCAN_BYTES = 512 * 1024


class ReviewerError(CivilizationError):
    """Raised when the review cannot run."""


def git(repo_dir, *args: str, timeout: int = 300, env: dict | None = None) -> dict:
    return run_command(
        ["git", *hooks_disabled_args(repo_dir), *args],
        cwd=repo_dir,
        timeout=timeout,
        env=sanitize_env() if env is None else env,
    )


def parse_added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Return list of (file, new_line_number, text) for added lines."""
    added = []
    current_file = None
    new_line = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_file = None
            new_line = None
        elif line.startswith("+++ "):
            path = line[4:].strip()
            if path == "/dev/null":
                current_file = None
            else:
                current_file = path[2:] if path.startswith("b/") else path
        elif line.startswith("@@ "):
            match = re.search(r"\+(\d+)", line)
            new_line = int(match.group(1)) if match else None
        elif line.startswith("+"):
            if current_file and new_line is not None:
                added.append((current_file, new_line, line[1:]))
                new_line += 1
        elif line.startswith(" ") and current_file and new_line is not None:
            new_line += 1
    return added


def _read_json_object(path: Path):
    try:
        data = load_json_bounded(path, max_bytes=2 * 1024 * 1024, max_depth=32)
    except (ValueError, OSError, UnicodeDecodeError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def detect_test_command(repo_dir) -> str | None:
    repo_dir = Path(repo_dir)
    if (repo_dir / "package.json").exists():
        pkg = _read_json_object(repo_dir / "package.json")
        scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
        script = scripts.get("test", "") if isinstance(scripts, dict) else ""
        if isinstance(script, str) and script and "no test specified" not in script:
            if (repo_dir / "pnpm-lock.yaml").exists():
                return "pnpm test"
            if (repo_dir / "yarn.lock").exists():
                return "yarn test"
            if (repo_dir / "bun.lockb").exists() or (repo_dir / "bun.lock").exists():
                return "bun test"
            return "npm test"
    if (repo_dir / "go.mod").exists():
        return "go test ./..."
    if (repo_dir / "pytest.ini").exists():
        return "pytest -q"
    tests_dir = repo_dir / "tests"
    if tests_dir.is_dir() and any(tests_dir.glob("test_*.py")):
        return "python -m unittest discover -s tests -q"
    if (repo_dir / "pyproject.toml").exists():
        return "pytest -q"
    if any(repo_dir.glob("test_*.py")):
        return "python -m unittest discover -q"
    if (repo_dir / "Cargo.toml").exists():
        return "cargo test"
    if (repo_dir / "pom.xml").exists():
        return "mvn -q test"
    if (repo_dir / "gradlew").exists():
        return "./gradlew test"
    if (repo_dir / "gradlew.bat").exists():
        return "gradlew.bat test"
    if (repo_dir / "build.gradle").exists() or (repo_dir / "build.gradle.kts").exists():
        return "gradle test"
    if (repo_dir / "composer.json").exists():
        composer = _read_json_object(repo_dir / "composer.json")
        scripts = composer.get("scripts") if isinstance(composer, dict) else None
        test_script = scripts.get("test") if isinstance(scripts, dict) else None
        if isinstance(test_script, str) and test_script.strip():
            return "composer test"
    if (repo_dir / "mix.exs").exists():
        return "mix test"
    if any(repo_dir.glob("*.sln")) or any(repo_dir.glob("*.csproj")):
        return "dotnet test"
    return None


def review(
    repo_name: str,
    base: str = "auto",
    test_commands: list[str] | None = None,
    timeout: int = 600,
    sandbox: bool = False,
    allowed_commands: list[str] | None = None,
    container_sandbox: bool = False,
    container_image: str | None = None,
    container_engine: str | None = None,
    workorder: str | None = None,
    workspace=None,
    logger: Logger | None = None,
    actor_id: str | None = None,
    signing_key: str | Path | None = None,
    scheme: str | None = None,
    state_dir: str | Path | None = None,
) -> tuple[int, dict]:
    """Audit the current branch and write a review report; return (exit_code, report)."""
    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="REVIEWER")
    repo_dir = workspace / repo_name
    if not (repo_dir / ".git").exists():
        raise ReviewerError(f"{relpath(repo_dir)} is not a git repository")

    branch_result = git(repo_dir, "branch", "--show-current")
    branch = branch_result["stdout"].strip()
    if branch_result["exit_code"] != 0:
        raise ReviewerError(f"could not read current branch: {branch_result['stderr'].strip()}")

    security_policy = current_security_policy()
    commands = [command for command in (test_commands or []) if command]
    if not commands:
        detected = detect_test_command(repo_dir)
        if detected:
            commands = [detected]
    effective_sandbox, effective_container, isolation = resolve_execution_isolation(
        sandbox=sandbox,
        container_sandbox=container_sandbox,
        has_commands=bool(commands),
        policy=security_policy,
        logger=logger,
    )

    resolved_engine = None
    if effective_container:
        resolved_engine = resolve_container_engine(container_engine)
    image = (container_image or DEFAULT_CONTAINER_IMAGE).strip()

    resolved_base = resolve_base_branch(repo_dir, base)
    base_ref = git(repo_dir, "rev-parse", "--verify", resolved_base)
    if base_ref["exit_code"] != 0:
        raise ReviewerError(f"base branch '{resolved_base}' not found")
    base_commit = base_ref["stdout"].strip()

    head_ref = git(repo_dir, "rev-parse", "--verify", "HEAD")
    if head_ref["exit_code"] != 0:
        raise ReviewerError(f"could not resolve HEAD: {head_ref['stderr'].strip()}")
    head_commit = head_ref["stdout"].strip()

    workorder_ref = (
        Path(workorder).expanduser()
        if workorder
        else ROOT / "workorders" / repo_name / "workorder.json"
    )
    workorder_sha256 = None
    workorder_signature_status = "unsigned"
    workorder_signature_summary = pqc_policy.signature_summary(None)
    if workorder_ref.exists():
        try:
            workorder_sha256 = workorder_digest(
                workorder_ref,
                allow_external_templates=bool(security_policy["allow_external_templates"]),
            )
        except WorkOrderError as exc:
            raise ReviewerError(
                f"could not compute Work Order digest for approval binding: {exc}"
            ) from exc
        try:
            order_data = load_json_bounded(workorder_ref)
        except (ValueError, OSError, RecursionError):
            order_data = None
        if isinstance(order_data, dict) and isinstance(order_data.get("signature"), dict):
            workorder_signature_status = "unverified"
            workorder_signature_summary = pqc_policy.signature_summary(
                {
                    "status": "unverified",
                    "reason": "Reviewer does not hold trusted Work Order keys; Publisher verifies",
                }
            )

    diff_result = git(repo_dir, "diff", "--no-ext-diff", "--unified=0", f"{resolved_base}..HEAD")
    if diff_result["exit_code"] != 0:
        raise ReviewerError(f"git diff failed: {diff_result['stderr'].strip()}")
    diff_text = diff_result["stdout"]

    name_status = git(repo_dir, "diff", "--no-ext-diff", "--name-status", f"{resolved_base}..HEAD")["stdout"]
    changed_files = []
    added_files = []
    for line in name_status.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            status, path = parts[0], parts[-1]
            changed_files.append((status, path))
            if status.startswith("A"):
                added_files.append(path)

    added_lines = parse_added_lines(diff_text)
    findings = []
    seen_findings: set[tuple] = set()
    plugin_rules = plugins.load_reviewer_rules(logger=logger)
    plugin_metadata = plugins.plugin_load_report()
    if plugin_rules:
        logger.info(
            "Plugin rules loaded: "
            + ", ".join(
                f"{item['distribution']}@{item.get('version') or '?'}"
                for item in plugin_metadata.get("plugins", [])
            )
        )

    def add_finding(severity, category, file, line, message):
        key = (severity, category, file, line, message)
        if key in seen_findings:
            return
        seen_findings.add(key)
        findings.append(
            {
                "severity": severity,
                "category": category,
                "file": file,
                "line": line,
                "message": message,
            }
        )

    def scan_line(file, lineno, text):
        for severity, label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                add_finding(severity, "security", file, lineno, f"Possible secret detected: {label}")
        for severity, label, pattern in CODE_PATTERNS:
            if pattern.search(text):
                add_finding(severity, "security", file, lineno, f"{label}")
        if not TEST_FILE_RE.search(file):
            for severity, label, pattern in HYGIENE_PATTERNS:
                if pattern.search(text):
                    add_finding(severity, "hygiene", file, lineno, f"{label}: {text.strip()[:120]}")
        for rule in plugin_rules:
            if rule.path_pattern is not None and not rule.path_pattern.search(file):
                continue
            if rule.pattern.search(text):
                add_finding(
                    rule.severity,
                    rule.category,
                    file,
                    lineno,
                    f"{rule.message} (plugin rule {rule.id})",
                )

    # 1) Sensitive files
    for path in added_files:
        for severity, label, pattern in SENSITIVE_FILE_PATTERNS:
            if pattern.search(path):
                add_finding(severity, "security", path, None, f"Sensitive file added: {label}")

    # 2) Content scan on added lines
    for file, lineno, text in added_lines:
        scan_line(file, lineno, text)

    # 2b) Full-content scan on every existing changed file (catches patterns outside diff hunks)
    full_scan_files: list[str] = []
    scanned_paths: set[str] = set()
    for _, path in changed_files:
        if path in scanned_paths:
            continue
        scanned_paths.add(path)
        try:
            target = safe_target(repo_dir, path)
        except ValueError:
            continue
        if not target.is_file():
            continue
        try:
            raw = target.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        if len(raw) > MAX_FULL_SCAN_BYTES:
            raw = raw[:MAX_FULL_SCAN_BYTES]
        full_scan_files.append(path)
        content = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(content.splitlines(), 1):
            scan_line(path, lineno, line)

    # 3) Scope checks
    total_added = len(added_lines)
    if len(changed_files) > 15:
        add_finding("low", "scope", None, None, f"Large change set: {len(changed_files)} files")
    if total_added > 500:
        add_finding("low", "scope", None, None, f"Large diff: {total_added} added lines")

    source_changed = any(not TEST_FILE_RE.search(path) for _, path in changed_files)
    tests_changed = any(TEST_FILE_RE.search(path) for _, path in changed_files)
    if source_changed and not tests_changed:
        add_finding(
            "medium",
            "correctness",
            None,
            None,
            "Source files changed but no test files were added or updated",
        )

    # 4) Commit message
    subject = git(repo_dir, "log", "-1", "--pretty=%s")["stdout"].strip()
    if len(subject) > 72:
        add_finding("low", "metadata", None, None, f"Commit subject too long ({len(subject)} chars)")

    # 5) Repo metadata in HEAD
    tree = git(repo_dir, "ls-tree", "-r", "--name-only", "HEAD")["stdout"]
    tracked = set(tree.splitlines())
    has_ci = any(path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")) for path in tracked)
    has_license = any(path.upper().startswith("LICENSE") for path in tracked)
    if not has_ci:
        add_finding("medium", "infrastructure", None, None, "No CI workflow present")
    if not has_license:
        add_finding("medium", "metadata", None, None, "No LICENSE file present")

    # 6) Run the verification/test commands
    if effective_container or effective_sandbox:
        # SEC-05: allowlist applies in container mode too (defense in depth).
        validate_commands(commands, allowed=allowed_commands)
    sandbox_home = (
        (workspace / ".sandbox" / repo_name)
        if (effective_sandbox or effective_container)
        else None
    )
    command_env = sanitize_env(isolate_home=sandbox_home)

    test_results: list[dict] = []
    for command in commands:
        if effective_container:
            result = run_container_command(
                resolved_engine,
                image,
                repo_dir,
                command,
                timeout=timeout,
            )
        else:
            result = run_command(command, cwd=repo_dir, timeout=timeout, env=command_env)
        entry = {
            "command": command,
            "ran": True,
            "exit_code": result["exit_code"],
            "stdout": result["stdout"][-3000:],
            "stderr": result["stderr"][-3000:],
        }
        if result.get("container"):
            entry["container"] = result["container"]
            entry["container_image"] = result.get("container_image")
            entry["container_network"] = result.get("container_network")
        test_results.append(entry)
        if result["exit_code"] != 0:
            add_finding("high", "correctness", None, None, f"Test suite failed: {command}")

    if len(test_results) == 1:
        test_result = test_results[0]
    elif test_results:
        first_failure = next((entry["exit_code"] for entry in test_results if entry["exit_code"] != 0), 0)
        test_result = {
            "command": "; ".join(commands),
            "ran": True,
            "exit_code": first_failure,
            "commands": [entry["command"] for entry in test_results],
        }
    else:
        test_result = {"command": None, "ran": False, "exit_code": None}

    # 7) Cross-cutting context: relevant lessons and PR feedback (advisory)
    feedback_path = workspace / f"{repo_name}-pr-feedback.json"
    pr_feedback = read_json(feedback_path)
    if not isinstance(pr_feedback, dict):
        pr_feedback = None

    changed_languages = []
    for _, path in changed_files:
        language = memory.language_from_path(path)
        if language and language not in changed_languages:
            changed_languages.append(language)
    lesson_categories = []
    finding_categories = {finding["category"] for finding in findings}
    if "security" in finding_categories:
        lesson_categories.append("security")
    if any(finding["message"].startswith("Test suite failed") for finding in findings):
        lesson_categories.append("tests")
    if any(finding["category"] == "infrastructure" for finding in findings):
        lesson_categories.append("ci")
    lesson_text = " ".join(
        [subject, *(finding["message"] for finding in findings), *(path for _, path in changed_files)]
    )
    try:
        relevant_lessons = memory.relevant_lessons(
            repo_name,
            text=lesson_text,
            languages=changed_languages,
            categories=lesson_categories,
            limit=5,
        )
    except Exception:  # noqa: BLE001
        relevant_lessons = []

    # 8) Verdict
    blocking = [finding for finding in findings if finding["severity"] in ("critical", "high")]
    verdict = "REQUEST_CHANGES" if blocking else "APPROVE"

    untracked = [
        line[3:].strip()
        for line in git(repo_dir, "status", "--porcelain", "--untracked-files=all")["stdout"].splitlines()
        if line.startswith("?? ")
    ]
    if untracked:
        logger.warn(
            f"Repository contains {len(untracked)} untracked file(s) not covered by review "
            "(see report 'untracked_files')"
        )

    report = {
        "target_repo": repo_name,
        "branch": branch,
        "base": resolved_base,
        "head_commit": head_commit,
        "base_commit": base_commit,
        "workorder_sha256": workorder_sha256,
        "workorder_signature_status": workorder_signature_status,
        "workorder_signature_summary": workorder_signature_summary,
        "pqc_policy": pqc_policy.policy_summary(),
        "reviewed_at": now(),
        "changed_files": [{"status": status, "path": path} for status, path in changed_files],
        "stats": {"files_changed": len(changed_files), "lines_added": total_added},
        "commit_subject": subject,
        "test_result": test_result,
        "test_results": test_results,
        "sandbox": effective_sandbox,
        "container_sandbox": effective_container,
        "container_image": image if effective_container else None,
        "container_engine": resolved_engine if effective_container else None,
        "execution_policy": isolation["execution_policy"],
        "isolation": isolation["isolation"],
        "legacy_host_execution": isolation["legacy_host_execution"],
        "legacy_host_acknowledged": isolation["legacy_host_acknowledged"],
        "isolation_warnings": isolation["warnings"],
        "security_policy": security_policy,
        "env_scrubbed": True,
        "full_scan_files": full_scan_files,
        "untracked_files": untracked,
        "findings": findings,
        "blocking_count": len(blocking),
        "relevant_lessons": relevant_lessons,
        "pr_feedback": pr_feedback,
        "plugin_rules": [rule.id for rule in plugin_rules],
        "plugins": plugin_metadata,
        "verdict": verdict,
    }

    policy = governance.current_policy()
    governed = governance.requires_attestations(policy)
    if governed and (not actor_id or not signing_key):
        raise ReviewerError(
            "governance mode '{}' requires a registered reviewer actor and signing key "
            "(--actor and --signing-key)".format(policy["mode"])
        )
    if bool(actor_id) != bool(signing_key):
        raise ReviewerError("--actor and --signing-key must be provided together")

    out_path = workspace / f"{repo_name}-review-report.json"
    write_json(out_path, report)

    review_attestation = None
    if actor_id and signing_key:
        review_attestation = attestations.create_review_attestation(
            report,
            actor_id=actor_id,
            signing_key=signing_key,
            scheme=scheme,
            policy=policy,
            state_dir=state_dir,
        )
        logger.info(
            f"Review attestation recorded: {review_attestation['attestation_id']} "
            f"(actor={actor_id}, policy={review_attestation['policy_version']})"
        )

    event_actor = actor_id or "system:reviewer"
    event_kind = "system"
    if actor_id:
        try:
            event_kind = identity.require_actor(actor_id, state_dir)["kind"]
        except Exception:  # noqa: BLE001 - ledger event remains attributed conservatively
            event_kind = "agent"
    ledger.record_event(
        "review.completed",
        actor_id=event_actor,
        actor_kind=event_kind,
        subject_ids=[repo_name],
        payload={
            "repo_name": repo_name,
            "branch": branch,
            "head_commit": head_commit,
            "base_commit": base_commit,
            "workorder_sha256": workorder_sha256,
            "verdict": verdict,
            "blocking_count": len(blocking),
            "report_sha256": contracts.record_digest(report),
            "attestation_id": review_attestation.get("attestation_id") if review_attestation else None,
            "governance_mode": policy["mode"],
        },
        logger=logger,
    )

    if test_result.get("ran"):
        test_status = "PASS" if test_result.get("exit_code") == 0 else "FAIL"
    else:
        test_status = "SKIPPED"
    logger.info("================ REVIEW ================")
    logger.info(f"Repo    : {repo_name} ({branch} vs {resolved_base})")
    logger.info(f"Files   : {len(changed_files)} changed, {total_added} lines added")
    logger.info(f"Tests   : {test_result.get('command') or 'not detected'} -> {test_status}")
    logger.info(f"Findings: {len(findings)}")
    if full_scan_files:
        logger.info(f"Full-file scan: {len(full_scan_files)} added file(s)")
    for finding in findings:
        loc = f"{finding['file']}:{finding['line']}" if finding.get("file") else "-"
        logger.info(f"  [{finding['severity']}] {finding['category']} @ {loc}: {finding['message']}")
    logger.info(f"VERDICT: {verdict}")
    logger.info(f"Report saved to: {relpath(out_path)}")
    logger.info("========================================")

    return (0 if verdict == "APPROVE" else 2), report

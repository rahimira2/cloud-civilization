"""
REVIEWER PROTOTYPE - Cloud Civilization
=======================================
Audits a Builder branch against its base branch and issues a verdict.

Usage:
    python reviewer_prototype.py <repo-name> [--base master]

Exit codes:
    0 -> APPROVE
    2 -> REQUEST_CHANGES
    1 -> error
"""

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[2] / "workspace"

SECRET_PATTERNS = [
    ("critical", "private key material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("critical", "GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("critical", "GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("critical", "AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("high", "OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("high", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("high", "hardcoded credential", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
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


def run(cmd, cwd, timeout=300):
    try:
        result = subprocess.run(
            cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace", shell=isinstance(cmd, str),
        )
        return result.returncode, result.stdout or "", result.stderr or ""
    except Exception as exc:  # noqa: BLE001
        return -1, "", str(exc)


def parse_added_lines(diff_text):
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
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file and new_line is not None:
                added.append((current_file, new_line, line[1:]))
                new_line += 1
    return added


def detect_test_command(repo_dir):
    if (repo_dir / "package.json").exists():
        try:
            pkg = json.loads((repo_dir / "package.json").read_text(encoding="utf-8"))
            script = (pkg.get("scripts") or {}).get("test", "")
            if script and "no test specified" not in script:
                return "npm test"
        except (json.JSONDecodeError, OSError):
            pass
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
    return None


def main():
    parser = argparse.ArgumentParser(description="Reviewer prototype of the Cloud Civilization")
    parser.add_argument("repo_name", help="Workspace directory name of the target repo")
    parser.add_argument("--base", default="master", help="Base branch to diff against (default: master)")
    parser.add_argument("--test-command",
                        help="Explicit test command to run (bypasses auto-detection). "
                             "Useful when auto-detection picks an unmanageably large suite "
                             "and the Work Order declares a scoped command.")
    args = parser.parse_args()

    repo_dir = WORKSPACE / args.repo_name
    if not (repo_dir / ".git").exists():
        print(f"[REVIEWER] FATAL: {repo_dir} is not a git repository")
        sys.exit(1)

    code, branch, _ = run(["git", "branch", "--show-current"], repo_dir)
    branch = branch.strip()
    code, base_ref, _ = run(["git", "rev-parse", "--verify", args.base], repo_dir)
    if code != 0:
        print(f"[REVIEWER] FATAL: base branch '{args.base}' not found")
        sys.exit(1)

    code, diff_text, err = run(["git", "diff", "--unified=0", f"{args.base}..HEAD"], repo_dir)
    if code != 0:
        print(f"[REVIEWER] FATAL: git diff failed: {err}")
        sys.exit(1)

    code, name_status, _ = run(["git", "diff", "--name-status", f"{args.base}..HEAD"], repo_dir)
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

    def add_finding(severity, category, file, line, message):
        findings.append({
            "severity": severity,
            "category": category,
            "file": file,
            "line": line,
            "message": message,
        })

    # 1) Sensitive files
    for path in added_files:
        for severity, label, pattern in SENSITIVE_FILE_PATTERNS:
            if pattern.search(path):
                add_finding(severity, "security", path, None, f"Sensitive file added: {label}")

    # 2) Content scan on added lines
    for file, lineno, text in added_lines:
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

    # 3) Scope checks
    total_added = len(added_lines)
    if len(changed_files) > 15:
        add_finding("low", "scope", None, None, f"Large change set: {len(changed_files)} files")
    if total_added > 500:
        add_finding("low", "scope", None, None, f"Large diff: {total_added} added lines")

    source_changed = any(not TEST_FILE_RE.search(p) for s, p in changed_files)
    tests_changed = any(TEST_FILE_RE.search(p) for s, p in changed_files)
    if source_changed and not tests_changed:
        add_finding("medium", "correctness", None, None,
                    "Source files changed but no test files were added or updated")

    # 4) Commit message
    code, subject, _ = run(["git", "log", "-1", "--pretty=%s"], repo_dir)
    subject = subject.strip()
    if len(subject) > 72:
        add_finding("low", "metadata", None, None, f"Commit subject too long ({len(subject)} chars)")

    # 5) Repo metadata in HEAD
    code, tree, _ = run(["git", "ls-tree", "-r", "--name-only", "HEAD"], repo_dir)
    tracked = set(tree.splitlines())
    has_ci = any(p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")) for p in tracked)
    has_license = any(p.upper().startswith("LICENSE") for p in tracked)
    if not has_ci:
        add_finding("medium", "infrastructure", None, None, "No CI workflow present")
    if not has_license:
        add_finding("medium", "metadata", None, None, "No LICENSE file present")

    # 6) Run the test suite
    test_command = args.test_command or detect_test_command(repo_dir)
    test_result = {"command": test_command, "ran": False, "exit_code": None}
    if test_command:
        code, out, err = run(test_command, repo_dir, timeout=600)
        test_result = {
            "command": test_command,
            "ran": True,
            "exit_code": code,
            "stdout": out[-3000:],
            "stderr": err[-3000:],
        }
        if code != 0:
            add_finding("high", "correctness", None, None, f"Test suite failed: {test_command}")

    # 7) Verdict
    blocking = [f for f in findings if f["severity"] in ("critical", "high")]
    verdict = "REQUEST_CHANGES" if blocking else "APPROVE"

    report = {
        "target_repo": args.repo_name,
        "branch": branch,
        "base": args.base,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "changed_files": [{"status": s, "path": p} for s, p in changed_files],
        "stats": {"files_changed": len(changed_files), "lines_added": total_added},
        "commit_subject": subject,
        "test_result": test_result,
        "findings": findings,
        "blocking_count": len(blocking),
        "verdict": verdict,
    }

    out_path = WORKSPACE / f"{args.repo_name}-review-report.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n================ REVIEW ================")
    print(f"Repo    : {args.repo_name} ({branch} vs {args.base})")
    print(f"Files   : {len(changed_files)} changed, {total_added} lines added")
    print(f"Tests   : {test_command or 'not detected'} -> "
          f"{'PASS' if test_result.get('exit_code') == 0 else ('FAIL' if test_result['ran'] else 'SKIPPED')}")
    print(f"Findings: {len(findings)}")
    for f in findings:
        loc = f"{f['file']}:{f['line']}" if f.get("file") else "-"
        print(f"  [{f['severity']}] {f['category']} @ {loc}: {f['message']}")
    print(f"\nVERDICT: {verdict}")
    print(f"Report saved to: {out_path}")
    print("========================================\n")

    sys.exit(0 if verdict == "APPROVE" else 2)


if __name__ == "__main__":
    main()

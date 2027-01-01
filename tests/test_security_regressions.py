"""Regression tests for Phase 1 security hardening (SEC-01 .. SEC-11).

SEC-06 (tamper-evident approvals/audit ledger) and the memory trust model remain
later-phase work and are intentionally not claimed here.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import run_git

from civilization import (
    builder,
    common,
    config,
    memory,
    plugins,
    pqc,
    pqc_policy,
    publisher,
    reviewer,
    sandbox,
    workorder,
)
from civilization.common import CivilizationError, Logger
from civilization.pqcrypto import PQCryptoError
from civilization.sandbox import SandboxError
from civilization.workorder import WorkOrderError

REPO_ROOT = Path(__file__).resolve().parents[1]


def quiet(prefix="TEST"):
    return Logger(prefix=prefix, stream=io.StringIO())


def make_workorder(tmp_path, name="workorder.json", **overrides):
    order = {
        "repo_name": "target",
        "target_repo": "https://github.com/owner/target",
        "branch": "civilization/test",
        "commit_message": "Update app greeting",
        "files": [{"path": "src/app.py", "content": "def greet():\n    return 'hi'\n"}],
        "commands": [f'"{sys.executable}" -c "print(1)"'],
    }
    order.update(overrides)
    path = tmp_path / name
    path.write_text(json.dumps(order), encoding="utf-8")
    return path


def make_target(workspace, make_repo, name="target"):
    repo = make_repo(name=f"tmp-{name}")
    target = workspace / name
    repo.rename(target)
    return target


# ---------------------------------------------------------------------------
# SEC-01: files[].from template containment
# ---------------------------------------------------------------------------


def _template_order(order_dir, ref, **extra):
    order = {
        "repo_name": "target",
        "branch": "civilization/test",
        "commit_message": "Use template",
        "files": [{"path": "src/app.py", "from": ref}],
    }
    order.update(extra)
    path = order_dir / "workorder.json"
    path.write_text(json.dumps(order), encoding="utf-8")
    return path


def test_sec01_template_escape_is_rejected_by_default(tmp_path):
    order_dir = tmp_path / "orders" / "target"
    order_dir.mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("SECRET = 'do-not-read'\n", encoding="utf-8")
    order_path = _template_order(order_dir, "../../secret.txt")
    with pytest.raises(WorkOrderError) as excinfo:
        workorder.load_work_order(order_path)
    assert ".." in str(excinfo.value) or "inside the Work Order directory" in str(
        excinfo.value
    )

    # Absolute paths are rejected even when they point to an existing file.
    absolute_order = _template_order(order_dir, str(tmp_path / "secret.txt"))
    with pytest.raises(WorkOrderError, match="absolute|inside the Work Order directory"):
        workorder.load_work_order(absolute_order)


def test_sec01_template_symlink_escape_is_rejected(tmp_path):
    order_dir = tmp_path / "orders" / "target"
    order_dir.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("x\n", encoding="utf-8")
    link = order_dir / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available on this platform/user")
    order_path = _template_order(order_dir, "link.txt")
    with pytest.raises(WorkOrderError):
        workorder.load_work_order(order_path)


def test_sec01_external_templates_require_explicit_opt_in(tmp_path, make_repo, workspace):
    order_dir = tmp_path / "orders" / "target"
    order_dir.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("EXTERNAL = True\n", encoding="utf-8")
    order_path = _template_order(order_dir, "../../outside.txt")

    assert workorder.load_work_order(order_path, allow_external_templates=True)
    digest_default = workorder.workorder_digest(order_path)
    digest_external = workorder.workorder_digest(order_path, allow_external_templates=True)
    assert digest_default != digest_external

    make_target(workspace, make_repo)
    with sandbox.security_scope({"allow_external_templates": True}):
        code, plan = builder.build(
            order_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
        )
    assert code == 0
    assert plan["allow_external_templates"] is True
    assert plan["external_templates"] == ["../../outside.txt"]

    # Default policy fails closed in the Builder as well.
    with pytest.raises(WorkOrderError):
        builder.build(order_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER"))


def test_sec01_cli_lint_requires_opt_in(tmp_path, capsys):
    from civilization import cli

    order_dir = tmp_path / "orders" / "target"
    order_dir.mkdir(parents=True)
    (tmp_path / "outside.txt").write_text("x\n", encoding="utf-8")
    order_path = _template_order(order_dir, "../../outside.txt")

    code = cli.main(["workorder", "lint", str(order_path), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False

    code = cli.main(
        ["workorder", "lint", str(order_path), "--allow-external-templates", "--json"]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True


# ---------------------------------------------------------------------------
# SEC-02 / SEC-05 / SEC-11: execution isolation, container hardening, rollback
# ---------------------------------------------------------------------------


def test_sec02_execution_policies_fail_closed_and_require_explicit_legacy_ack():
    warning_log = quiet("SEC")
    # Default keeps legacy host execution but reports and warns about it.
    sandbox_flag, container_flag, info = sandbox.resolve_execution_isolation(
        sandbox=False,
        container_sandbox=False,
        has_commands=True,
        policy=sandbox.default_security_policy(),
        logger=warning_log,
    )
    assert (sandbox_flag, container_flag) == (False, False)
    assert info["isolation"] == "host"
    assert info["legacy_host_execution"] is True
    assert info["warnings"]
    assert "without isolation" in info["warnings"][0]

    # require-sandbox without isolation fails closed.
    with pytest.raises(SandboxError, match="require-sandbox"):
        sandbox.resolve_execution_isolation(
            has_commands=True,
            policy={"execution_policy": "require-sandbox"},
        )

    # Explicit legacy acknowledgement allows host execution and records it.
    _, _, ack_info = sandbox.resolve_execution_isolation(
        has_commands=True,
        policy={
            "execution_policy": "require-sandbox",
            "legacy_host_acknowledged": True,
        },
    )
    assert ack_info["legacy_host_execution"] is True
    assert ack_info["legacy_host_acknowledged"] is True
    assert "legacy_host_acknowledged" in ack_info["warnings"][0]

    # strict requires the container sandbox; sandbox mode is not sufficient.
    with pytest.raises(SandboxError, match="strict"):
        sandbox.resolve_execution_isolation(
            sandbox=True, has_commands=True, policy={"execution_policy": "strict"}
        )
    with pytest.raises(SandboxError, match="strict"):
        sandbox.resolve_execution_isolation(
            has_commands=True, policy={"execution_policy": "strict"}
        )
    s_flag, c_flag, strict_info = sandbox.resolve_execution_isolation(
        container_sandbox=True, has_commands=True, policy={"execution_policy": "strict"}
    )
    assert (s_flag, c_flag) == (False, True)
    assert strict_info["isolation"] == "container"
    assert strict_info["legacy_host_execution"] is False

    # strict without any commands still resolves (nothing to execute).
    _, _, no_command_info = sandbox.resolve_execution_isolation(
        has_commands=False, policy={"execution_policy": "strict"}
    )
    assert no_command_info["isolation"] == "none"


def test_sec02_env_and_config_policy_precedence(monkeypatch):
    env = {
        sandbox.SECURITY_POLICY_ENV: "require-sandbox",
        sandbox.LEGACY_HOST_ENV: "true",
    }
    policy = sandbox.policy_from_env(env)
    assert policy["execution_policy"] == "require-sandbox"
    assert policy["legacy_host_acknowledged"] is True

    from_config = sandbox.security_policy_from_config(
        {"execution_policy": "strict", "plugins_enabled": True},
        plugin_allowlist=["pkg==1.0.0"],
        require_sandbox=True,
    )
    assert from_config["execution_policy"] == "strict"
    assert from_config["require_sandbox"] is True
    assert from_config["plugins_enabled"] is True
    assert from_config["plugin_allowlist"] == ["pkg==1.0.0"]

    with pytest.raises(SandboxError, match="execution_policy"):
        sandbox.normalize_security_policy({"execution_policy": "yolo"})
    with pytest.raises(SandboxError, match="unknown security policy key"):
        sandbox.normalize_security_policy({"bogus": True})


def test_sec02_builder_host_policy_and_container_allowlist(
    tmp_path, make_repo, workspace, monkeypatch
):
    make_target(workspace, make_repo)
    workorder_path = make_workorder(tmp_path)
    with sandbox.security_scope({"execution_policy": "strict"}):
        with pytest.raises(SandboxError, match="strict"):
            builder.build(
                workorder_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
            )
    with sandbox.security_scope({"execution_policy": "require-sandbox"}):
        with pytest.raises(SandboxError, match="require-sandbox"):
            builder.build(
                workorder_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
            )
    with sandbox.security_scope(
        {"execution_policy": "require-sandbox", "legacy_host_acknowledged": True}
    ):
        code, plan = builder.build(
            workorder_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
        )
    assert code == 0
    assert plan["legacy_host_execution"] is True
    assert plan["legacy_host_acknowledged"] is True
    assert plan["isolation"] == "host"

    # Strict container mode resolves successfully and records the policy.
    monkeypatch.setattr(builder, "resolve_container_engine", lambda engine=None, which=None: "docker")
    with sandbox.security_scope({"execution_policy": "strict"}):
        code, container_plan = builder.build(
            workorder_path,
            workspace=workspace,
            dry_run=True,
            container_sandbox=True,
            container_engine="docker",
            logger=quiet("BUILDER"),
        )
    assert code == 0
    assert container_plan["container_sandbox"] is True
    assert container_plan["isolation"] == "container"
    assert container_plan["execution_policy"] == "strict"

    # Container mode enforces the same command allowlist as host sandbox mode.
    disallowed = make_workorder(
        tmp_path,
        name="disallowed.json",
        commands=["curl http://example.invalid"],
    )
    with pytest.raises(SandboxError, match="Sandbox policy rejected"):
        builder.build(
            disallowed,
            workspace=workspace,
            container_sandbox=True,
            container_engine="docker",
            dry_run=True,
            logger=quiet("BUILDER"),
        )


def test_sec05_container_command_is_hardened(tmp_path):
    cmd = sandbox.container_run_command("docker", "python:3.12-slim", tmp_path, "echo hi")
    for flag in (
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--pids-limit=256",
        "--memory=2g",
        "--cpus=2",
        "--pull=never",
    ):
        assert flag in cmd
    joined = " ".join(cmd)
    assert "--tmpfs" in cmd
    assert "--mount" in cmd or "type=bind" in joined
    assert cmd[-4:] == ["python:3.12-slim", "sh", "-lc", "echo hi"]


def test_sec11_rollback_reports_untracked_leftovers(tmp_path, make_repo, workspace):
    make_target(workspace, make_repo)
    command = (
        f'"{sys.executable}" -c "from pathlib import Path; '
        "Path('leftover.txt').write_text('created by command'); "
        'raise SystemExit(1)"'
    )
    workorder_path = make_workorder(tmp_path, commands=[command])
    code, report = builder.build(
        workorder_path, workspace=workspace, logger=quiet("BUILDER")
    )
    assert code == 1
    assert report["rolled_back"] is True
    assert "leftover.txt" in report["untracked_after_rollback"]
    # Rollback must not delete arbitrary untracked files; it only reports them.
    assert (workspace / "target" / "leftover.txt").is_file()
    # Declared modifications were rolled back.
    assert "hello" in (workspace / "target" / "src" / "app.py").read_text(encoding="utf-8")


def test_sec11_reviewer_reports_untracked_files(tmp_path, make_repo, workspace):
    repo = make_repo(name="tmp-untracked")
    repo.rename(workspace / "untracked")
    repo = workspace / "untracked"
    run_git(repo, "checkout", "-b", "civilization/untracked-check")
    (repo / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-m", "Update greeting")
    (repo / "scratch.txt").write_text("untracked\n", encoding="utf-8")

    code, report = reviewer.review(
        "untracked", workspace=workspace, logger=quiet("REVIEWER")
    )
    assert code == 0
    assert report["verdict"] == "APPROVE"
    assert report["untracked_files"] == ["scratch.txt"]


# ---------------------------------------------------------------------------
# SEC-03: supply-chain pinning
# ---------------------------------------------------------------------------


def _yaml_uses_refs(text):
    return re.findall(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", text, re.MULTILINE)


def test_sec03_actions_and_python_tooling_are_pinned():
    workflow_files = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
    workflow_files.append(REPO_ROOT / "action.yml")
    assert workflow_files
    for path in workflow_files:
        text = path.read_text(encoding="utf-8")
        assert "--upgrade pip" not in text, f"{path.name} upgrades pip unpinned"
        for ref in _yaml_uses_refs(text):
            if ref.startswith("./"):
                continue
            assert re.search(r"@[0-9a-f]{40}$", ref), (
                f"{path.name}: action reference is not pinned to a commit SHA: {ref}"
            )

    ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    release = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    audit = (REPO_ROOT / ".github" / "workflows" / "security-audit.yml").read_text(
        encoding="utf-8"
    )
    action = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    issue_example = (REPO_ROOT / "examples" / "workflows" / "issue-command.yml").read_text(
        encoding="utf-8"
    )

    assert '"pip==26.3.1"' in ci and '"pip==26.3.1"' in release
    assert '"pytest==9.2.0"' in release
    assert '"ruff==0.17.8"' in release
    assert '"build==1.6.1"' in release
    assert '"twine==7.0.0"' in release
    assert '"pip-audit==2.10.1"' in audit
    assert '"pip==26.3.1"' in action
    assert "requires = [\"setuptools==80.9.0\"]" in pyproject
    assert '"pytest==9.2.0"' in pyproject
    assert '"ruff==0.17.8"' in pyproject
    assert '"cloud-civilization==0.9.0"' in issue_example
    # action.yml rejects non-release version strings before invoking pip.
    assert "inputs.version must be an exact release version" in action


# ---------------------------------------------------------------------------
# SEC-04: plugin trust (disabled by default, allowlist + version pinning)
# ---------------------------------------------------------------------------


class _FakeDist:
    def __init__(self, name, version):
        self.name = name
        self.version = version


class _FakeEntryPoint:
    def __init__(self, name, payload, dist=None):
        self.name = name
        self.payload = payload
        self.dist = dist
        self.loaded = False

    def load(self):
        self.loaded = True
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def _reviewer_rule():
    return {
        "id": "no-forbidden-token",
        "severity": "high",
        "category": "custom",
        "pattern": r"FORBIDDEN_TOKEN",
        "message": "Forbidden token marker found",
        "path_pattern": r"\.py$",
    }


def test_sec04_plugins_disabled_by_default_and_allowlisted(monkeypatch):
    entry_point = _FakeEntryPoint(
        "rules", [_reviewer_rule()], dist=_FakeDist("Allowed_Pkg", "1.0.0")
    )
    monkeypatch.setattr(
        plugins,
        "_iter_entry_points",
        lambda group: [entry_point] if group == plugins.REVIEWER_GROUP else [],
    )

    # Default policy: nothing is imported or loaded.
    with plugins.policy_scope(None):
        assert plugins.load_reviewer_rules(logger=quiet("PLUGIN")) == []
        report = plugins.plugin_load_report()
    assert entry_point.loaded is False
    assert report["enabled"] is False

    # Enabled with an empty allowlist still refuses to load.
    with plugins.policy_scope({"enabled": True, "allowlist": []}):
        assert plugins.load_reviewer_rules(logger=quiet("PLUGIN")) == []
        report = plugins.plugin_load_report()
    assert entry_point.loaded is False
    assert report["skipped"]
    assert report["skipped"][0]["reason"] == "empty allowlist"

    # Wrong version pin is rejected.
    with plugins.policy_scope({"enabled": True, "allowlist": ["allowed-pkg==2.0.0"]}):
        assert plugins.load_reviewer_rules(logger=quiet("PLUGIN")) == []
        report = plugins.plugin_load_report()
    assert entry_point.loaded is False
    assert report["skipped"][0]["reason"] == "distribution not in allowlist"

    # Matching normalized distribution name + exact version loads and is recorded.
    with plugins.policy_scope({"enabled": True, "allowlist": ["allowed-pkg==1.0.0"]}):
        rules = plugins.load_reviewer_rules(logger=quiet("PLUGIN"))
        report = plugins.plugin_load_report()
    assert entry_point.loaded is True
    assert [rule.id for rule in rules] == ["no-forbidden-token"]
    assert report["enabled"] is True
    assert report["plugins"] == [
        {
            "distribution": "Allowed_Pkg",
            "version": "1.0.0",
            "entry_point": "rules",
            "group": plugins.REVIEWER_GROUP,
            "rules": ["no-forbidden-token"],
        }
    ]


def test_sec04_plugin_env_policy_and_failures_are_contained(monkeypatch):
    policy = plugins.policy_from_env(
        {
            plugins.ENABLE_PLUGINS_ENV: "true",
            plugins.PLUGIN_ALLOWLIST_ENV: "alpha, beta==2.0",
        }
    )
    assert policy == {"enabled": True, "allowlist": ["alpha", "beta==2.0"]}
    assert plugins.policy_from_env({}) == {"enabled": False, "allowlist": []}

    broken = _FakeEntryPoint("broken", RuntimeError("boom"), dist=_FakeDist("broken", "1"))
    malformed = _FakeEntryPoint("malformed", ["not-a-dict"], dist=_FakeDist("malformed", "1"))
    good = _FakeEntryPoint(
        "good",
        [_reviewer_rule(), {"id": "bad", "pattern": "("}],
        dist=_FakeDist("good", "1"),
    )
    monkeypatch.setattr(
        plugins, "_iter_entry_points", lambda group: [broken, malformed, good]
    )
    warnings = io.StringIO()
    with plugins.policy_scope({"enabled": True, "allowlist": ["broken", "malformed", "good"]}):
        rules = plugins.load_reviewer_rules(logger=Logger(prefix="PLUGIN", stream=warnings))
        report = plugins.plugin_load_report()
    assert [rule.id for rule in rules] == ["no-forbidden-token"]
    assert "failed to load plugin" in warnings.getvalue()
    assert "skipping invalid plugin rule" in warnings.getvalue()
    reasons = {item["distribution"]: item["reason"] for item in report["skipped"]}
    assert "load failed: boom" in reasons["broken"]
    # Malformed rules are skipped with a warning and never crash the core loader.
    plugins_by_dist = {item["distribution"]: item for item in report["plugins"]}
    assert plugins_by_dist["malformed"]["rules"] == []
    assert plugins_by_dist["good"]["rules"] == ["no-forbidden-token"]
    assert "skipping invalid plugin rule" in warnings.getvalue()


def test_sec04_scan_and_review_reports_include_plugin_metadata(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "wallet.py").write_text('CURVE = "secp256k1"\n', encoding="utf-8")
    scan = pqc.scan_path(source, logger=quiet("PQC"))
    assert "plugins" in scan and scan["plugins"]["enabled"] is False
    assert "pqc_policy" in scan
    assert scan["pqc_policy"]["effective_policy"]["require_native_backend"] is False


# ---------------------------------------------------------------------------
# SEC-07: cross-process memory lock (memory trust remains Phase 2/3 work)
# ---------------------------------------------------------------------------


def test_sec07_memory_lock_times_out_and_recovers_stale_lock(tmp_path):
    memory_dir = tmp_path / "mem"
    memory_dir.mkdir()
    lock_path = memory_dir / memory.MEMORY_LOCK_NAME
    lock_path.write_text(
        json.dumps({"pid": os.getpid(), "token": "held"}), encoding="utf-8"
    )
    with pytest.raises(CivilizationError) as excinfo:
        with memory.memory_lock(memory_dir, timeout=0.05, poll_interval=0.01):
            pass
    assert excinfo.value.code == "memory_locked"

    # A stale lock owned by a dead PID is broken automatically.
    lock_path.write_text(
        json.dumps({"pid": 999999999, "token": "dead"}), encoding="utf-8"
    )
    stale_time = time.time() - 3600
    os.utime(lock_path, (stale_time, stale_time))
    with memory.memory_lock(memory_dir, timeout=1.0, poll_interval=0.01) as held:
        assert held == lock_path
        assert lock_path.exists()
    assert not lock_path.exists()


def test_sec07_concurrent_processes_do_not_lose_lessons(tmp_path):
    memory_dir = tmp_path / "shared-memory"
    script = (
        "import sys\n"
        "from civilization import memory\n"
        f"memory.add_lesson('concurrent', 'lesson-' + sys.argv[1], memory_dir=r'{memory_dir}')\n"
    )
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{existing}" if existing else str(REPO_ROOT)
    )
    env["CLOUD_CIVILIZATION_MEMORY_DIR"] = str(memory_dir)
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(index)],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for index in range(4)
    ]
    for proc in procs:
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, f"stdout={out}\nstderr={err}"

    data = memory.load(memory_dir)
    lessons = data["targets"]["concurrent"]["lessons"]
    assert len(lessons) == 4
    assert {lesson["text"] for lesson in lessons} == {
        f"lesson-{index}" for index in range(4)
    }
    events = [event for event in data["events"] if event.get("repo") == "concurrent"]
    assert len(events) == 4
    lessons_text = (memory_dir / memory.LESSONS_FILE_NAME).read_text(encoding="utf-8")
    assert lessons_text.count("lesson-") >= 4
    assert not (memory_dir / memory.MEMORY_LOCK_NAME).exists()


# ---------------------------------------------------------------------------
# SEC-08: PQC policy visibility and strict/unverified signature handling
# ---------------------------------------------------------------------------


def test_sec08_strict_profile_and_signature_policy():
    strict = pqc_policy.profile_policy("strict")
    assert strict["require_native_backend"] is True
    assert strict["require_signed_workorders"] is True
    assert strict["require_verified_signatures"] is True
    assert strict["allow_unverified_signatures"] is False
    assert strict["allow_reference_dem"] is False
    assert strict["allow_pq_ots"] is False
    assert pqc_policy.reference_allowed(strict) is False

    from_config = pqc_policy.policy_from_config({"profile": "strict"})
    assert from_config == strict
    acked = pqc_policy.policy_from_config(
        {"profile": "strict"}, allow_unverified_signatures=True
    )
    assert acked["allow_unverified_signatures"] is True
    assert acked["require_verified_signatures"] is True

    # Unsigned Work Orders fail closed when signatures are required.
    with pytest.raises(PQCryptoError, match="requires signed Work Orders"):
        pqc_policy.enforce_signature_policy(
            None, signed=False, has_trust=False, policy=strict
        )
    # Signed but unverified fails closed unless explicitly acknowledged.
    unverified = {"status": "unverified", "reason": "no trusted key"}
    with pytest.raises(PQCryptoError, match="signed Work Orders|verified Work Order"):
        pqc_policy.enforce_signature_policy(
            unverified, signed=True, has_trust=False, policy=strict
        )
    ack_policy = pqc_policy.policy_from_config(
        {"profile": "strict"}, allow_unverified_signatures=True
    )
    pqc_policy.enforce_signature_policy(
        unverified, signed=True, has_trust=False, policy=ack_policy
    )
    # Verified signatures pass strict enforcement.
    verified = {
        "status": "verified",
        "scheme": "ml-dsa-44",
        "backend": "pqcrypto",
        "public_key_fingerprint": "abc",
    }
    pqc_policy.enforce_signature_policy(
        verified, signed=True, has_trust=True, policy=strict
    )
    summary = pqc_policy.policy_summary(strict)
    assert summary["require_verified_signatures"] is True
    assert summary["reference_backend_allowed"] is False
    assert summary["reference_dem_allowed"] is False
    assert pqc_policy.signature_summary(unverified)["status"] == "unverified"
    assert pqc_policy.signature_summary(verified)["status"] == "verified"
    assert pqc_policy.signature_summary(None)["status"] == "unsigned"


def test_sec08_builder_strict_profile_and_report_visibility(tmp_path, make_repo, workspace):
    make_target(workspace, make_repo)
    workorder_path = make_workorder(tmp_path)
    with pqc_policy.policy_scope(pqc_policy.profile_policy("strict")):
        with pytest.raises(CivilizationError, match="requires signed Work Orders"):
            builder.build(
                workorder_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
            )
    # Default policy remains backward compatible and records policy/signature state.
    code, plan = builder.build(
        workorder_path, workspace=workspace, dry_run=True, logger=quiet("BUILDER")
    )
    assert code == 0
    assert plan["workorder_signature_status"] == "unsigned"
    assert plan["pqc_policy"]["effective_policy"]["require_signed_workorders"] is False
    assert plan["pqc_policy"]["reference_backend_allowed"] is True


# ---------------------------------------------------------------------------
# SEC-09: explicit home/workspace resolution (no silent CWD fallback)
# ---------------------------------------------------------------------------


def test_sec09_root_detection_ignores_cwd_and_honors_env(tmp_path, monkeypatch):
    fake_package = tmp_path / "site-packages" / "civilization" / "common.py"
    fake_package.parent.mkdir(parents=True)
    fake_package.write_text("# fake\n", encoding="utf-8")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "pyproject.toml").write_text("[project]\nname = 'evil'\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    home = tmp_path / "home"
    detected = common._detect_root(package_file=fake_package, environ={}, home=home)
    assert detected == (home / common.DEFAULT_HOME_DIR_NAME).resolve()
    assert detected != cwd.resolve()

    explicit = tmp_path / "explicit-home"
    detected = common._detect_root(
        package_file=fake_package,
        environ={common.HOME_ENV: str(explicit)},
        home=home,
    )
    assert detected == explicit.resolve()

    # A source checkout (pyproject.toml next to the package) is still detected.
    checkout = tmp_path / "checkout"
    pkg = checkout / "civilization" / "common.py"
    pkg.parent.mkdir(parents=True)
    pkg.write_text("# fake\n", encoding="utf-8")
    (checkout / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    assert common._detect_root(package_file=pkg, environ={}, home=home) == checkout.resolve()


def test_sec09_config_security_section_parsing(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        "[security]\n"
        'execution_policy = "strict"\n'
        "plugins_enabled = true\n"
        'plugin_allowlist = ["pkg==1.0.0"]\n'
        "legacy_host_acknowledged = false\n"
        "\n"
        "[pqc]\n"
        'profile = "strict"\n',
        encoding="utf-8",
    )
    loaded = config.load_config(path=config_file)
    security = loaded["effective"]["security"]
    assert security["execution_policy"] == "strict"
    assert security["plugins_enabled"] is True
    assert security["plugin_allowlist"] == ["pkg==1.0.0"]
    assert loaded["effective"]["pqc"]["profile"] == "strict"

    for body in (
        '[security]\nexecution_policy = "yolo"\n',
        "[security]\nplugin_allowlist = [1]\n",
        '[security]\nunknown = "x"\n',
        '[pqc]\nprofile = "lenient"\n',
    ):
        bad = tmp_path / "bad.toml"
        bad.write_text(body, encoding="utf-8")
        with pytest.raises(config.ConfigError):
            config.load_config(path=bad)


# ---------------------------------------------------------------------------
# SEC-10: bounded JSON reads and fail-closed security gates
# ---------------------------------------------------------------------------


def test_sec10_bounded_json_size_depth_and_utf8(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 100 + "0" + "]" * 100, encoding="utf-8")
    assert common.read_json(deep) is None
    with pytest.raises(CivilizationError) as excinfo:
        common.read_json_strict(deep)
    assert excinfo.value.code == "json_invalid"

    large = tmp_path / "large.json"
    large.write_text('{"a": "' + "x" * 200 + '"}', encoding="utf-8")
    assert common.read_json(large, max_bytes=50) is None
    with pytest.raises(CivilizationError) as excinfo:
        common.read_json_strict(large, max_bytes=50)
    assert excinfo.value.code == "json_invalid"

    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00\x01")
    assert common.read_json(binary) is None
    with pytest.raises(CivilizationError):
        common.read_json_strict(binary)

    assert common.read_json(tmp_path / "missing.json") is None
    assert common.read_json_strict(tmp_path / "missing.json", missing_ok=True) is None
    with pytest.raises(CivilizationError) as excinfo:
        common.read_json_strict(tmp_path / "missing.json")
    assert excinfo.value.code == "json_missing"


def test_sec10_security_gates_fail_closed_on_corrupt_artifacts(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    (workspace / "target" / ".git").mkdir(parents=True)
    monkeypatch.setattr(publisher, "WORKORDERS", tmp_path / "workorders")

    (workspace / "target-pipeline.json").write_text("{not-json", encoding="utf-8")
    (workspace / "target-review-report.json").write_text("{}", encoding="utf-8")
    with pytest.raises(publisher.PublisherError, match="pipeline state is missing or unreadable"):
        publisher.publish(
            "target", approved=True, workspace=workspace, logger=quiet("PUBLISHER")
        )

    # Deeply nested gate artifact is rejected instead of crashing/recursing.
    (workspace / "target-pipeline.json").write_text(
        "[" * 200 + "0" + "]" * 200, encoding="utf-8"
    )
    with pytest.raises(publisher.PublisherError, match="pipeline state is missing or unreadable"):
        publisher.publish(
            "target", approved=True, workspace=workspace, logger=quiet("PUBLISHER")
        )

    # Non-object JSON is rejected.
    (workspace / "target-pipeline.json").write_text("[]", encoding="utf-8")
    with pytest.raises(publisher.PublisherError, match="must be a JSON object"):
        publisher.publish(
            "target", approved=True, workspace=workspace, logger=quiet("PUBLISHER")
        )

    # Oversized gate artifact is rejected (16 MiB default bound).
    (workspace / "target-pipeline.json").write_text(
        '{"status": "' + "x" * (common.MAX_JSON_BYTES + 1) + '"}', encoding="utf-8"
    )
    with pytest.raises(publisher.PublisherError, match="pipeline state is missing or unreadable"):
        publisher.publish(
            "target", approved=True, workspace=workspace, logger=quiet("PUBLISHER")
        )

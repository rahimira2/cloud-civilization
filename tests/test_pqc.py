from __future__ import annotations

import importlib.util
import io
import json

import pytest
from conftest import run_git

from civilization import builder, cli, drafter, memory, pqc, report, status
from civilization.common import CivilizationError, Logger, write_json
from civilization.workorder import load_work_order

FIXTURE_TEXT_FILES = {
    "wallet.py": "\n".join(
        [
            'CURVE = "secp256k1"',
            'SIGNATURE = "ecdsa"',
            'SEED = "mnemonic"',
            'DERIVATION = "bip32"',
            'VAULT = "aws_kms"',
        ]
    )
    + "\n",
    "keys.py": 'RSA = "rsa"\nAGREEMENT = "ecdh"\nED = "ed25519"\n',
    "contracts/Vault.sol": (
        "// ecrecover precompile\n// ecadd precompile\n// ecmul precompile\n"
    ),
    "web/auth.js": 'const alg = "RS256";\n',
    "infra/transport.go": "// TLS 1.3 configuration\n",
    "node_modules/ignored.js": 'const CURVE = "secp256k1";\n',
    "dist/bundle.js": 'const CURVE = "secp256k1";\n',
    "target/generated.rs": "// ed25519\n",
    "vendor/lib.go": "// rsa\n",
    "logo.png": "secp256k1\n",
}

EXPECTED_SEVERITY = {
    "secp256k1": "critical",
    "ecdsa": "critical",
    "ed25519": "critical",
    "rsa": "high",
    "ecdh": "high",
    "bip32": "high",
    "bip39": "high",
    "ecrecover": "high",
    "custodial_kms": "high",
    "ecadd": "medium",
    "ecmul": "medium",
    "jwt": "medium",
    "tls": "low",
}

EXPECTED_SCHEMES = sorted(
    {
        "secp256k1",
        "ecdsa",
        "ed25519",
        "rsa",
        "ecdh",
        "bip32",
        "bip39",
        "ecrecover",
        "ecadd",
        "ecmul",
        "custodial",
        "jwt",
        "tls",
    }
)


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def write_fixture(path) -> None:
    for rel, content in FIXTURE_TEXT_FILES.items():
        file_path = path / rel
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8", newline="\n")
    (path / "blob.txt").write_bytes(b"secp256k1\x00binary")


def git_fixture_repo(make_repo, workspace, name="demo"):
    repo = make_repo(name="tmp-target", files=FIXTURE_TEXT_FILES)
    target = workspace / name
    repo.rename(target)
    return target


def test_scan_finds_all_rules_categories_and_skips_noise(tmp_path):
    target = tmp_path / "demo"
    write_fixture(target)

    scan = pqc.scan_path(target, logger=quiet_logger("PQC"))

    assert scan["status"] == "ok"
    assert scan["scanned"] == str(target.resolve())
    assert scan["files_scanned"] == 5
    assert scan["finding_count"] == 13
    assert len(scan["findings"]) == 13
    assert scan["schemes_detected"] == EXPECTED_SCHEMES
    assert scan["categories_detected"] == [
        "blockchain",
        "custodial_wallet",
        "general",
        "smart_contract",
        "wallet",
    ]
    assert scan["quantum_risk"] == "critical"
    assert scan["quantum_broken_count"] == 13
    assert scan["summary"]["by_scheme"] == {scheme: 1 for scheme in EXPECTED_SCHEMES}
    assert scan["summary"]["by_category"] == {
        "blockchain": 3,
        "custodial_wallet": 1,
        "general": 4,
        "smart_contract": 3,
        "wallet": 2,
    }
    assert scan["summary"]["by_severity"] == {
        "critical": 3,
        "high": 6,
        "medium": 3,
        "low": 1,
    }

    rules = {finding["rule"]: finding for finding in scan["findings"]}
    assert set(rules) == set(EXPECTED_SEVERITY)
    for rule, finding in rules.items():
        assert finding["severity"] == EXPECTED_SEVERITY[rule]
        assert finding["migration_target"] == pqc.SCHEME_TO_REPLACEMENT[finding["scheme"]]
        assert finding["quantum_broken"] is True
        assert finding["recommendation"]
        assert finding["message"].startswith(rule)
        assert finding["line"] >= 1
        assert finding["code"]

    files = {finding["file"] for finding in scan["findings"]}
    assert files == {
        "wallet.py",
        "keys.py",
        "contracts/Vault.sol",
        "web/auth.js",
        "infra/transport.go",
    }
    assert not any(
        file.startswith(("node_modules/", "dist/", "target/", "vendor/"))
        for file in files
    )
    assert "logo.png" not in files
    assert "blob.txt" not in files


def test_scan_overall_risk_empty_single_file_and_errors(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    scan = pqc.scan_path(empty, logger=quiet_logger())
    assert scan["files_scanned"] == 0
    assert scan["finding_count"] == 0
    assert scan["quantum_risk"] == "none"
    assert scan["quantum_broken_count"] == 0
    assert scan["schemes_detected"] == []
    assert scan["summary"]["by_severity"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    cases = {
        "tls": ("TLS 1.3", "low"),
        "jwt": ("JWT token", "medium"),
        "rsa": ("RSA key", "high"),
        "ecdsa": ("ECDSA signature", "critical"),
    }
    for name, (content, expected_risk) in cases.items():
        directory = tmp_path / name
        directory.mkdir()
        (directory / "sample.txt").write_text(content + "\n", encoding="utf-8")
        result = pqc.scan_path(directory, logger=quiet_logger())
        assert result["quantum_risk"] == expected_risk
        assert result["finding_count"] == 1
        assert result["quantum_broken_count"] == 1

    single = tmp_path / "single.py"
    single.write_text('CURVE = "secp256k1"\n', encoding="utf-8")
    single_scan = pqc.scan_path(single, logger=quiet_logger())
    assert single_scan["files_scanned"] == 1
    assert single_scan["findings"][0]["file"] == "single.py"
    assert single_scan["quantum_risk"] == "critical"

    binary_dir = tmp_path / "binary"
    binary_dir.mkdir()
    (binary_dir / "blob.txt").write_bytes(b"secp256k1\x00binary")
    binary_scan = pqc.scan_path(binary_dir, logger=quiet_logger())
    assert binary_scan["files_scanned"] == 0
    assert binary_scan["finding_count"] == 0

    with pytest.raises(CivilizationError):
        pqc.scan_path(tmp_path / "missing", logger=quiet_logger())


def test_plan_migration_orders_priorities_and_maps_replacements(tmp_path):
    target = tmp_path / "demo"
    write_fixture(target)
    scan = pqc.scan_path(target, logger=quiet_logger())
    plan = pqc.plan_migration(scan)

    assert plan["status"] == "ok"
    assert plan["quantum_risk"] == "critical"
    assert plan["quantum_broken_count"] == 13
    assert plan["total_findings"] == 13
    assert plan["schemes_detected"] == EXPECTED_SCHEMES
    assert plan["recommended_address_scheme"] == "ml-dsa-65"
    assert plan["recommended_kem"] == "hybrid-kem"

    migrations = plan["migrations"]
    assert len(migrations) == 13
    priorities = [migration["priority"] for migration in migrations]
    assert priorities == ["critical"] * 3 + ["high"] * 6 + ["medium"] * 3 + ["low"]
    for migration in migrations:
        scheme = migration["scheme"]
        assert migration["replacement"] == pqc.SCHEME_TO_REPLACEMENT[scheme]
        assert migration["priority"] == pqc.DEFAULT_PRIORITY[scheme]
        assert migration["finding_count"] == 1
        assert migration["quantum_broken"] is True
        assert migration["categories"]
        assert scheme in migration["description"]
        assert migration["example"]

    steps = plan["steps"]
    assert len(steps) == 6
    joined_steps = " ".join(steps).lower()
    assert "hybrid" in joined_steps
    assert "derive_address" in joined_steps
    assert "custodial" in joined_steps

    empty_plan = pqc.plan_migration(
        {
            "quantum_risk": "none",
            "quantum_broken_count": 0,
            "finding_count": 0,
            "schemes_detected": [],
            "findings": [],
        }
    )
    assert empty_plan["migrations"] == []
    assert len(empty_plan["steps"]) == 1
    assert "No quantum-vulnerable schemes detected" in empty_plan["steps"][0]

    combined = pqc.scan_and_plan(target, logger=quiet_logger())
    assert combined["scan"]["finding_count"] == 13
    assert combined["plan"]["quantum_risk"] == "critical"


def test_draft_work_order_scaffold_context_and_dry_run(
    tmp_path, workspace, make_repo
):
    target = git_fixture_repo(make_repo, workspace)

    result = pqc.draft_work_order(target, workspace=workspace, logger=quiet_logger("PQC"))

    assert result["status"] == "draft"
    assert result["repo_name"] == "demo"
    assert result["draft"] is True
    assert result["files_written"] == ["pqc/pqc_bridge.py", "pqc/PQC_MIGRATION.md"]
    assert result["scan"]["finding_count"] == 13
    assert result["plan"]["quantum_risk"] == "critical"

    draft_dir = workspace / "demo-pqc"
    workorder_path = draft_dir / "workorder.json"
    bridge_path = draft_dir / "pqc_bridge.py"
    migration_path = draft_dir / "PQC_MIGRATION.md"
    context_path = draft_dir / "context-pack.md"
    for path in (workorder_path, bridge_path, migration_path, context_path):
        assert path.exists()
    assert (workspace / "demo-pqc-report.json").exists()
    assert (workspace / "demo-pqc-plan.json").exists()

    order = load_work_order(workorder_path)
    assert order["repo_name"] == "demo"
    assert order["branch"] == "civilization/pqc-migration-demo"
    assert order["draft"] is True
    assert order["pr_draft"] is True
    assert order["files"] == [
        {"path": "pqc/pqc_bridge.py", "from": "pqc_bridge.py"},
        {"path": "pqc/PQC_MIGRATION.md", "from": "PQC_MIGRATION.md"},
    ]
    assert len(order["commands"]) == 1
    assert "civilization.pqcrypto" in order["commands"][0]
    assert order["context"]["scan"]["finding_count"] == 13
    assert order["context"]["plan"]["quantum_risk"] == "critical"
    assert order["context"]["plan"]["migrations"]

    bridge_source = bridge_path.read_text(encoding="utf-8")
    compile(bridge_source, str(bridge_path), "exec")
    spec = importlib.util.spec_from_file_location("pqc_bridge_fixture", bridge_path)
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    address = bridge.derive_pqc_address(bytes(32), "pq-ots")
    assert address.startswith("pqc1")
    envelope = bridge.wrap_custodial_key(b"x" * 32, b"secret key material")
    assert bridge.unwrap_custodial_key(b"x" * 32, envelope) == b"secret key material"

    migration_text = migration_path.read_text(encoding="utf-8")
    assert "ML-DSA-65" in migration_text
    assert "secp256k1" in migration_text
    assert "not constant-time" in migration_text

    context_text = context_path.read_text(encoding="utf-8")
    assert "PQC Context Pack: demo" in context_text
    assert "secp256k1" in context_text
    assert "Honest limitations" in context_text
    assert "not audited" in context_text

    code, plan = builder.build(
        workorder_path,
        workspace=workspace,
        dry_run=True,
        logger=quiet_logger("BUILDER"),
    )
    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["files"] == ["pqc/pqc_bridge.py", "pqc/PQC_MIGRATION.md"]
    assert plan["commands"] == order["commands"]
    assert plan["branch"] == order["branch"]


def test_draft_output_override_and_errors(tmp_path, workspace):
    target = tmp_path / "target"
    target.mkdir()
    (target / "wallet.py").write_text('CURVE = "secp256k1"\n', encoding="utf-8")

    output = tmp_path / "custom" / "wo.json"
    result = pqc.draft_work_order(
        target, output=output, workspace=workspace, logger=quiet_logger()
    )
    assert result["status"] == "draft"
    assert output.exists()
    assert (output.parent / "pqc_bridge.py").exists()
    assert (output.parent / "PQC_MIGRATION.md").exists()
    assert (output.parent / "context-pack.md").exists()
    assert (workspace / "target-pqc-report.json").exists()
    assert (workspace / "target-pqc-plan.json").exists()
    order = load_work_order(output)
    assert order["repo_name"] == "target"

    clean = tmp_path / "clean"
    clean.mkdir()
    clean_result = pqc.draft_work_order(clean, workspace=workspace, logger=quiet_logger())
    assert clean_result["scan"]["quantum_risk"] == "none"
    assert clean_result["plan"]["migrations"] == []
    clean_order = load_work_order(workspace / "clean-pqc" / "workorder.json")
    assert clean_order["files"]

    with pytest.raises(CivilizationError):
        pqc.draft_work_order(target / "wallet.py", workspace=workspace)
    with pytest.raises(CivilizationError):
        pqc.draft_work_order(tmp_path / "missing", workspace=workspace)


def test_full_build_applies_pqc_scaffold_and_commits(
    tmp_path, workspace, make_repo, monkeypatch
):
    target = git_fixture_repo(make_repo, workspace)
    pqc.draft_work_order(target, workspace=workspace, logger=quiet_logger())
    workorder_path = workspace / "demo-pqc" / "workorder.json"
    order = load_work_order(workorder_path)

    calls = []
    original_run_command = builder.run_command

    def fake_run_command(cmd, *args, **kwargs):
        if isinstance(cmd, str):
            calls.append(cmd)
            return {"exit_code": 0, "stdout": "ok\n", "stderr": ""}
        return original_run_command(cmd, *args, **kwargs)

    monkeypatch.setattr(builder, "run_command", fake_run_command)

    code, build_report = builder.build(
        workorder_path, workspace=workspace, logger=quiet_logger("BUILDER")
    )
    assert code == 0
    assert build_report["status"] == "committed"
    assert calls == order["commands"]
    assert build_report["files_written"] == ["pqc/pqc_bridge.py", "pqc/PQC_MIGRATION.md"]
    assert (target / "pqc" / "pqc_bridge.py").exists()
    assert (target / "pqc" / "PQC_MIGRATION.md").exists()
    assert (target / "pqc" / "pqc_bridge.py").read_text(encoding="utf-8") == (
        workspace / "demo-pqc" / "pqc_bridge.py"
    ).read_text(encoding="utf-8")
    assert (
        run_git(target, "branch", "--show-current").stdout.strip() == order["branch"]
    )
    assert (
        run_git(target, "log", "-1", "--pretty=%s").stdout.strip()
        == order["commit_message"]
    )
    assert build_report["patch"]


def test_cli_pqc_commands_json_and_outputs(tmp_path, workspace, capsys):
    target = workspace / "demo"
    write_fixture(target)

    code = cli.main(["--workspace", str(workspace), "pqc", "scan", str(target), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["finding_count"] == 13
    assert payload["quantum_risk"] == "critical"
    assert "secp256k1" in payload["schemes_detected"]

    scan_out = tmp_path / "scan.json"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "scan",
            str(target),
            "--output",
            str(scan_out),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["output"].endswith("scan.json")
    saved_scan = json.loads(scan_out.read_text(encoding="utf-8"))
    assert saved_scan["finding_count"] == 13

    plan_out = tmp_path / "plan.json"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "plan",
            str(target),
            "--output",
            str(plan_out),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["scan"]["finding_count"] == 13
    assert payload["plan"]["quantum_risk"] == "critical"
    assert payload["output"].endswith("plan.json")
    saved_plan = json.loads(plan_out.read_text(encoding="utf-8"))
    assert len(saved_plan["migrations"]) == 13

    code = cli.main(["--workspace", str(workspace), "pqc", "draft", str(target), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "draft"
    assert payload["repo_name"] == "demo"
    assert (workspace / "demo-pqc" / "workorder.json").exists()
    assert (workspace / "demo-pqc-report.json").exists()
    assert (workspace / "demo-pqc-plan.json").exists()

    fix_out = tmp_path / "fix" / "workorder.json"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "fix",
            str(target),
            "--output",
            str(fix_out),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "draft"
    assert fix_out.exists()
    assert (fix_out.parent / "pqc_bridge.py").exists()
    assert (fix_out.parent / "PQC_MIGRATION.md").exists()

    code = cli.main(["pqc", "selftest", "--quick", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["quick"] is True
    assert payload["failed"] == []

    code = cli.main(["pqc", "selftest", "--quick"])
    assert code == 0
    assert "PQC self-test: ok" in capsys.readouterr().out

    code = cli.main(
        ["--workspace", str(workspace), "pqc", "scan", str(tmp_path / "missing"), "--json"]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "Path does not exist" in payload["error"]

    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "draft",
            str(target / "wallet.py"),
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "requires a directory" in payload["error"]


def test_cli_pqc_parser_flags():
    parser = cli.build_parser()

    args = parser.parse_args(["pqc", "scan", "src", "--output", "out.json", "--json"])
    assert args.command == "pqc"
    assert args.pqc_command == "scan"
    assert args.path == "src"
    assert args.output == "out.json"
    assert args.json is True

    args = parser.parse_args(["pqc", "plan", "src"])
    assert args.pqc_command == "plan"
    assert args.output is None

    args = parser.parse_args(["pqc", "draft", "src", "--output", "wo.json"])
    assert args.pqc_command == "draft"
    assert args.output == "wo.json"

    args = parser.parse_args(["pqc", "fix", "src"])
    assert args.pqc_command == "fix"
    assert args.path == "src"

    args = parser.parse_args(["pqc", "selftest", "--quick"])
    assert args.pqc_command == "selftest"
    assert args.quick is True


def test_report_status_memory_and_drafter_integration(tmp_path, workspace):
    target = workspace / "demo"
    write_fixture(target)
    pqc.draft_work_order(target, workspace=workspace, logger=quiet_logger())

    html = report.render_target_report("demo", workspace=workspace)
    assert "Post-quantum cryptography" in html
    assert "critical" in html
    assert "secp256k1" in html
    assert "ml-dsa-65" in html
    assert "hybrid-kem" in html
    assert "Inventory every quantum-vulnerable" in html

    dashboard = report.render_dashboard(workspace=workspace)
    assert 'href="demo-report.html"' in dashboard
    assert "PQC" in dashboard
    assert "critical" in dashboard

    write_json(
        workspace / "clean-pqc-report.json",
        {
            "quantum_risk": "none",
            "finding_count": 0,
            "quantum_broken_count": 0,
            "schemes_detected": [],
        },
    )
    clean_html = report.render_target_report("clean", workspace=workspace)
    assert 'class="badge ok">none' in clean_html

    status_data = status.collect_status(workspace=workspace)
    targets = {item["name"]: item for item in status_data["targets"]}
    assert targets["demo"]["pqc_risk"] == "critical"
    assert targets["demo"]["pqc_findings"] == 13
    assert "secp256k1" in targets["demo"]["pqc_schemes"]
    assert "pqc draft" in targets["demo"]["pqc_next_action"]
    assert targets["demo"]["artifacts"]["pqc_scan"] is True
    assert targets["demo"]["artifacts"]["pqc_plan"] is True
    assert targets["clean"]["pqc_risk"] == "none"
    assert targets["clean"]["pqc_findings"] == 0
    assert targets["clean"]["pqc_next_action"] == "-"

    write_json(
        workspace / "scanonly-pqc-report.json",
        {
            "quantum_risk": "high",
            "finding_count": 2,
            "quantum_broken_count": 2,
            "schemes_detected": ["rsa"],
        },
    )
    scan_only = status.collect_status(workspace=workspace, repo_name="scanonly")
    assert scan_only["targets"][0]["pqc_next_action"] == "run: civilization pqc plan <path>"

    stream = io.StringIO()
    code, report_data = status.run_status(
        workspace=workspace, logger=Logger(prefix="STATUS", stream=stream)
    )
    assert code == 0
    assert report_data["count"] >= 2
    output = stream.getvalue()
    assert "PQC" in output
    assert "critical" in output
    assert "[PQC]" in output
    assert "review the PQC migration plan" in output

    mem_dir = tmp_path / "memory-one"
    entry = memory.sync_target("demo", workspace=workspace, memory_dir=mem_dir)
    assert entry["pqc"]["quantum_risk"] == "critical"
    assert entry["pqc"]["findings"] == 13
    assert entry["pqc"]["quantum_broken_count"] == 13
    assert "secp256k1" in entry["pqc"]["schemes"]
    assert entry["pqc"]["migrations"] == 13
    summary = memory.summary(memory_dir=mem_dir)
    summary_target = {item["name"]: item for item in summary["targets"]}["demo"]
    assert summary_target["pqc_risk"] == "critical"

    mem_dir_all = tmp_path / "memory-all"
    synced = memory.sync_all(workspace=workspace, memory_dir=mem_dir_all)
    assert "demo" in synced
    loaded = memory.load(mem_dir_all)
    assert loaded["targets"]["demo"]["pqc"]["quantum_risk"] == "critical"
    assert (
        memory.classify_lesson(
            "Migrate secp256k1 to ML-DSA-65 post-quantum signatures"
        )
        == "security"
    )

    write_json(
        workspace / "demo-blueprint.json",
        {
            "target_repo": "https://github.com/owner/demo",
            "analysis_summary": "Demo wallet repository.",
            "identified_gaps": [
                {"type": "security", "description": "Migrate wallet signing"}
            ],
            "proposed_steps": ["Add ML-DSA-65 signing"],
        },
    )
    code, draft_report = drafter.create_draft(
        "demo", workspace=workspace, logger=quiet_logger("DRAFT")
    )
    assert code == 0
    draft = draft_report["draft"]
    assert draft["context"]["pqc"]["scan"]["finding_count"] == 13
    assert draft["context"]["pqc"]["plan"]["quantum_risk"] == "critical"
    context_text = (workspace / "demo-context-pack.md").read_text(encoding="utf-8")
    assert "Post-quantum cryptography" in context_text
    assert "secp256k1" in context_text
    assert "Migration candidates" in context_text

    write_json(
        workspace / "plain-blueprint.json",
        {
            "target_repo": "https://github.com/owner/plain",
            "analysis_summary": "Plain repository.",
            "identified_gaps": [],
            "proposed_steps": ["Do a small fix"],
        },
    )
    code, plain_report = drafter.create_draft(
        "plain", workspace=workspace, logger=quiet_logger("DRAFT")
    )
    assert code == 0
    assert "pqc" not in plain_report["draft"]["context"]
    plain_context = (workspace / "plain-context-pack.md").read_text(encoding="utf-8")
    assert "Post-quantum cryptography" not in plain_context


def test_memory_sync_all_discovers_pqc_plan_only(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir()
    write_json(
        workspace / "planonly-pqc-plan.json",
        {
            "quantum_risk": "high",
            "quantum_broken_count": 1,
            "total_findings": 1,
            "schemes_detected": ["rsa"],
            "migrations": [{"scheme": "rsa"}],
        },
    )
    mem_dir = tmp_path / "mem"
    synced = memory.sync_all(workspace=workspace, memory_dir=mem_dir)
    assert synced == ["planonly"]
    entry = memory.load(mem_dir)["targets"]["planonly"]
    assert entry["pqc"]["quantum_risk"] == "high"
    assert entry["pqc"]["migrations"] == 1
    assert entry["pqc"]["schemes"] == ["rsa"]

"""Phase 4 tests: scanner detectors, CBOM/SARIF, CI gating, bench, fingerprints."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from civilization import __version__, cli, pqc, pqc_backend, pqc_ops, pqc_policy
from civilization.common import CivilizationError, Logger
from civilization.pqcrypto import PQCryptoError

ED25519_AVAILABLE = pqc_backend.ed25519_available()


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def write_detector_fixture(root: Path) -> None:
    files = {
        "package.json": (
            '{"dependencies": {"elliptic": "^6.5.4", "jsonwebtoken": "^9.0.2"}}\n'
        ),
        "requirements.txt": (
            "pyjwt==2.8.0\n"
            "cryptography>=41\n"
            "rsa==4.9\n"
        ),
        "go.mod": "module example.test/x\nrequire golang.org/x/crypto v0.20.0\n",
        "Cargo.toml": '[dependencies]\ned25519-dalek = "2"\n',
        "nginx.conf": "ssl_protocols TLSv1 TLSv1.1;\n",
        "auth.json": '{"alg": "PS256"}\n',
        "sshd_config": (
            "HostKey /etc/ssh/ssh_host_rsa_key\n"
            "KexAlgorithms diffie-hellman-group14-sha256\n"
            "PubkeyAcceptedAlgorithms +ssh-rsa\n"
        ),
        "tls.go": (
            'const draftGroup = "X25519Kyber768Draft00"\n'
            'const oldKem = "Kyber768"\n'
            'const oldSig = "Dilithium3"\n'
        ),
    }
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")


def write_simple_fixture(root: Path) -> None:
    """Small fixture with a critical, high, medium and low finding."""
    (root / "wallet.py").write_text(
        'CURVE = "secp256k1"\nRSA = "rsa"\nALG = "RS256"\nTLS = "TLS 1.3"\n',
        encoding="utf-8",
        newline="\n",
    )


def test_scan_manifest_config_ssh_tls_and_obsolete_detectors(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    write_detector_fixture(target)

    scan = pqc.scan_path(target, logger=quiet_logger("PQC"))

    by_file: dict[str, list[dict]] = {}
    for finding in scan["findings"]:
        by_file.setdefault(finding["file"], []).append(finding)

    # Dependency manifests are detected per package without double counting.
    assert scan["manifest_packages"] == [
        "cryptography",
        "ed25519-dalek",
        "elliptic",
        "golang.org/x/crypto",
        "jsonwebtoken",
        "pyjwt",
        "rsa",
    ]
    package_json = by_file["package.json"]
    assert len(package_json) == 2
    assert {f["scheme"] for f in package_json} == {"ecdsa", "jwt"}
    assert all(f["rule"] == "manifest_dependency" for f in package_json)
    assert all(f["category"] == "dependency" for f in package_json)
    assert {f["detail"] for f in package_json} == {"elliptic", "jsonwebtoken"}
    for finding in package_json:
        assert finding["migration_target"] == pqc.SCHEME_TO_REPLACEMENT[finding["scheme"]]

    requirements = by_file["requirements.txt"]
    assert len(requirements) == 3
    assert {(f["line"], f["scheme"], f["rule"]) for f in requirements} == {
        (1, "jwt", "manifest_dependency"),
        (2, "crypto-dependency", "manifest_dependency"),
        (3, "rsa", "manifest_dependency"),
    }
    assert [f["detail"] for f in requirements] == ["pyjwt", "cryptography", "rsa"]
    assert all(f["category"] == "dependency" for f in requirements)
    assert {f["scheme"]: f["quantum_broken"] for f in requirements} == {
        "jwt": True,
        "crypto-dependency": False,
        "rsa": True,
    }

    cargo = by_file["Cargo.toml"]
    assert len(cargo) == 1
    assert cargo[0]["scheme"] == "ed25519"
    assert cargo[0]["detail"] == "ed25519-dalek"
    assert cargo[0]["rule"] == "manifest_dependency"

    go_mod = by_file["go.mod"]
    assert len(go_mod) == 1
    assert go_mod[0]["scheme"] == "crypto-dependency"
    assert go_mod[0]["detail"] == "golang.org/x/crypto"
    assert go_mod[0]["quantum_broken"] is False

    # Legacy TLS configuration and JWT algorithms (one finding per line).
    nginx = by_file["nginx.conf"]
    assert len(nginx) == 1
    assert nginx[0]["rule"] == "tls_legacy_config"
    assert nginx[0]["scheme"] == "tls-legacy"
    assert nginx[0]["severity"] == "high"
    assert nginx[0]["detail"] == "TLSv1"

    auth = by_file["auth.json"]
    assert len(auth) == 1
    assert auth[0]["rule"] == "jwt_config"
    assert auth[0]["scheme"] == "jwt"
    assert auth[0]["detail"] == "PS256"

    # SSH config lines (including ssh-rsa) are classified as SSH, not RSA.
    sshd = by_file["sshd_config"]
    assert [f["rule"] for f in sshd] == ["ssh_config", "ssh_config", "ssh_config"]
    assert [f["scheme"] for f in sshd] == ["ssh", "ssh", "ssh"]
    assert [f["detail"] for f in sshd] == [
        "ssh_host_rsa_key",
        "diffie-hellman-group14-sha256",
        "ssh-rsa",
    ]
    assert all(f["category"] == "protocol" for f in sshd)

    # Obsolete draft names: one finding per line, classified with low quantum risk.
    obsolete = by_file["tls.go"]
    assert [(f["rule"], f["scheme"], f["detail"]) for f in obsolete] == [
        ("obsolete_hybrid_draft", "obsolete-hybrid", "X25519Kyber768Draft00"),
        ("kyber_draft", "kyber-draft", "Kyber768"),
        ("dilithium_draft", "dilithium-draft", "Dilithium3"),
    ]
    for finding in obsolete:
        assert finding["severity"] == "medium"
        assert finding["quantum_risk"] == "low"
        assert finding["quantum_broken"] is False
        assert finding["migration_target"] == pqc.SCHEME_TO_REPLACEMENT[finding["scheme"]]

    # Overall scan bookkeeping remains consistent.
    assert scan["finding_count"] == len(scan["findings"])
    assert scan["quantum_broken_count"] == sum(
        1 for f in scan["findings"] if f["scheme"] in pqc.QUANTUM_BROKEN
    )
    assert scan["summary"]["by_scheme"] == {
        scheme: sum(1 for f in scan["findings"] if f["scheme"] == scheme)
        for scheme in scan["schemes_detected"]
    }

    plan = pqc.plan_migration(scan)
    schemes = {migration["scheme"] for migration in plan["migrations"]}
    assert {"obsolete-hybrid", "tls-legacy", "ssh", "crypto-dependency", "jwt"} <= schemes
    assert plan["recommended_tls_group"] == "X25519MLKEM768"
    assert plan["manifest_packages"] == scan["manifest_packages"]
    examples = {m["scheme"]: m["example"] for m in plan["migrations"]}
    assert "X25519MLKEM768" in examples["tls-legacy"]
    assert "X25519MLKEM768" in examples["obsolete-hybrid"]
    assert "ssh" in examples["ssh"] or "KexAlgorithms" in examples["ssh"]
    assert "ml-dsa-65" in examples["ecdsa"]
    assert "X25519Kyber768Draft00" not in pqc.SCHEME_TO_REPLACEMENT["tls"]
    assert "X25519MLKEM768" in pqc.SCHEME_TO_REPLACEMENT["tls"]


def test_scan_existing_fixture_not_double_counted(tmp_path):
    target = tmp_path / "fixture"
    target.mkdir()
    write_simple_fixture(target)

    scan = pqc.scan_path(target, logger=quiet_logger("PQC"))
    assert scan["finding_count"] == 4
    assert scan["schemes_detected"] == ["jwt", "rsa", "secp256k1", "tls"]
    assert [(f["scheme"], f["rule"]) for f in scan["findings"]] == [
        ("secp256k1", "secp256k1"),
        ("rsa", "rsa"),
        ("jwt", "jwt"),
        ("tls", "tls"),
    ]
    assert scan["quantum_risk"] == "critical"
    assert scan["manifest_packages"] == []


def test_build_and_write_cbom(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    write_detector_fixture(target)
    scan = pqc.scan_path(target, logger=quiet_logger("PQC"))

    cbom = pqc.build_cbom(scan)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["version"] == 1
    metadata = cbom["metadata"]
    assert metadata["timestamp"] == scan["scanned_at"]
    tools = metadata["tools"]["components"]
    assert tools == [
        {"type": "application", "name": "cloud-civilization", "version": __version__}
    ]
    assert metadata["component"]["bom-ref"] == "target"
    assert metadata["component"]["name"] == "app"
    meta_props = {p["name"]: p["value"] for p in metadata["properties"]}
    assert meta_props["cloud-civilization:quantumRisk"] == scan["quantum_risk"]
    assert meta_props["cloud-civilization:findingCount"] == str(scan["finding_count"])
    assert meta_props["cloud-civilization:filesScanned"] == str(scan["files_scanned"])

    components = cbom["components"]
    asset_components = [c for c in components if c["type"] == "cryptographic-asset"]
    library_components = [c for c in components if c["type"] == "library"]
    assert {c["name"] for c in asset_components} == set(scan["schemes_detected"])
    assert {c["name"] for c in library_components} == set(scan["manifest_packages"])
    assert len({c["bom-ref"] for c in components}) == len(components)

    refs = {c["bom-ref"] for c in components}
    for component in asset_components:
        assert component["bom-ref"] == f"crypto:{component['name']}"
        assert component["description"]
        crypto_properties = component["cryptoProperties"]
        assert crypto_properties["assetType"] in ("algorithm", "protocol")
        if crypto_properties["assetType"] == "algorithm":
            algorithm = crypto_properties["algorithmProperties"]
            assert algorithm["parameterSetIdentifier"] == component["name"]
            assert algorithm["cryptoFunctions"]
            assert algorithm["primitive"]
        else:
            assert crypto_properties["protocolProperties"]["type"] in ("tls", "ssh")
        props = {p["name"]: p["value"] for p in component["properties"]}
        assert props["cloud-civilization:scheme"] == component["name"]
        assert props["cloud-civilization:severity"] in (
            "critical",
            "high",
            "medium",
            "low",
        )
        assert props["cloud-civilization:quantumBroken"] in ("true", "false")
        assert props["cloud-civilization:migrationTarget"]
        assert int(props["cloud-civilization:findingCount"]) >= 1
        occurrences = component["evidence"]["occurrences"]
        assert occurrences
        assert all(o["location"] and o["line"] >= 1 for o in occurrences)

    for component in library_components:
        assert component["bom-ref"] == f"library:{component['name']}"
        props = {p["name"]: p["value"] for p in component["properties"]}
        assert props["cloud-civilization:origin"] == "dependency-manifest"
        assert props["cloud-civilization:migrationTarget"]

    vulnerabilities = cbom["vulnerabilities"]
    assert len(vulnerabilities) == scan["finding_count"]
    for index, (vuln, finding) in enumerate(zip(vulnerabilities, scan["findings"], strict=True), 1):
        assert vuln["id"] == f"CC-PQC-{index:04d}"
        assert vuln["affects"]
        for affect in vuln["affects"]:
            assert affect["ref"] in refs
        assert vuln["ratings"][0]["severity"] in (
            "critical",
            "high",
            "medium",
            "low",
        )
        props = {p["name"]: p["value"] for p in vuln["properties"]}
        assert props["cloud-civilization:file"] == finding["file"]
        assert props["cloud-civilization:line"] == str(finding["line"])
        assert props["cloud-civilization:scheme"] == finding["scheme"]
        assert props["cloud-civilization:rule"] == finding["rule"]
        assert (
            props["cloud-civilization:migrationTarget"] == finding["migration_target"]
        )

    out_path = tmp_path / "out" / "cbom.json"
    summary = pqc.write_cbom(scan, out_path)
    assert summary == {
        "path": str(out_path.resolve()),
        "components": len(components),
        "vulnerabilities": len(vulnerabilities),
    }
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written == cbom


def test_build_and_write_sarif(tmp_path):
    target = tmp_path / "fixture"
    target.mkdir()
    write_simple_fixture(target)
    scan = pqc.scan_path(target, logger=quiet_logger("PQC"))

    sarif = pqc.build_sarif(scan)
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "cloud-civilization-pqc"
    assert driver["version"] == __version__
    assert driver["informationUri"] == "https://github.com/rahimira2/cloud-civilization"
    assert len(run["results"]) == scan["finding_count"] == 4

    expected_rules = {f["rule"] for f in scan["findings"]}
    rules = {rule["id"]: rule for rule in driver["rules"]}
    assert set(rules) == expected_rules
    expected_levels = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    rule_severity = {
        finding["rule"]: finding["severity"] for finding in scan["findings"]
    }
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert (
            rule["defaultConfiguration"]["level"]
            == expected_levels[rule_severity[rule["id"]]]
        )
        assert rule["properties"]["tags"] == [
            "security",
            "post-quantum",
            "cryptography",
        ]

    for result, finding in zip(run["results"], scan["findings"], strict=True):
        assert result["ruleId"] == finding["rule"]
        assert result["ruleIndex"] == [r["id"] for r in driver["rules"]].index(
            finding["rule"]
        )
        assert result["level"] == expected_levels[finding["severity"]]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == finding["file"].replace("\\", "/")
        assert location["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert location["region"]["startLine"] == finding["line"]
        assert location["region"]["snippet"]["text"] == finding["code"]
        fingerprint = result["partialFingerprints"]["cloudCivilizationFindingV1"]
        assert len(fingerprint) == 64
        assert result["properties"]["scheme"] == finding["scheme"]
        assert result["properties"]["category"] == finding["category"]
        assert result["properties"]["severity"] == finding["severity"]
        assert result["properties"]["quantum_broken"] is finding["quantum_broken"]
        assert (
            result["properties"]["migration_target"] == finding["migration_target"]
        )

    props = run["properties"]
    assert props["quantumRisk"] == scan["quantum_risk"]
    assert props["findingCount"] == str(scan["finding_count"])
    assert props["filesScanned"] == str(scan["files_scanned"])

    out_path = tmp_path / "out" / "results.sarif"
    summary = pqc.write_sarif(scan, out_path)
    assert summary == {
        "path": str(out_path.resolve()),
        "results": 4,
        "rules": len(expected_rules),
    }
    written = json.loads(out_path.read_text(encoding="utf-8"))
    assert written == sarif

    # Empty scans produce valid empty SARIF documents and CBOMs.
    empty = tmp_path / "empty"
    empty.mkdir()
    empty_scan = pqc.scan_path(empty, logger=quiet_logger("PQC"))
    empty_sarif = pqc.build_sarif(empty_scan)
    assert empty_sarif["runs"][0]["results"] == []
    assert empty_sarif["runs"][0]["tool"]["driver"]["rules"] == []
    empty_cbom = pqc.build_cbom(empty_scan)
    assert empty_cbom["components"] == []
    assert empty_cbom["vulnerabilities"] == []


def test_fail_on_levels_and_validation():
    report = {
        "findings": [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
        ]
    }
    assert pqc.fail_on_triggered(report, "never") is False
    assert pqc.fail_on_triggered(report, "none") is False
    assert pqc.fail_on_triggered(report, "low") is True
    assert pqc.fail_on_triggered(report, "medium") is True
    assert pqc.fail_on_triggered(report, "high") is True
    assert pqc.fail_on_triggered(report, "critical") is True
    assert pqc.fail_on_triggered(report, "any") is True

    low_only = {"findings": [{"severity": "low"}]}
    assert pqc.fail_on_triggered(low_only, "low") is True
    assert pqc.fail_on_triggered(low_only, "medium") is False
    assert pqc.fail_on_triggered(low_only, "high") is False
    assert pqc.fail_on_triggered(low_only, "critical") is False
    assert pqc.fail_on_triggered({"findings": []}, "any") is False
    assert pqc.fail_on_triggered({"findings": []}, "low") is False

    with pytest.raises(CivilizationError, match="invalid --fail-on level"):
        pqc.fail_on_triggered(report, "bogus")


def test_cli_scan_and_plan_cbom_sarif_and_fail_on(tmp_path, workspace, capsys):
    target = tmp_path / "fixture"
    target.mkdir()
    write_simple_fixture(target)
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "README.md").write_text("# Nothing to see\n", encoding="utf-8")

    cbom_path = tmp_path / "out" / "cbom.json"
    sarif_path = tmp_path / "out" / "scan.sarif"
    scan_out = tmp_path / "out" / "scan.json"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "scan",
            str(target),
            "--output",
            str(scan_out),
            "--cbom",
            str(cbom_path),
            "--sarif",
            str(sarif_path),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["finding_count"] == 4
    assert payload["cbom"].endswith("cbom.json")
    assert payload["sarif"].endswith("scan.sarif")
    assert payload["sarif_rules"] == 4
    assert payload["sarif_results"] == 4
    assert payload["fail_on"] == "never"
    assert payload["failed_on"] is False
    assert cbom_path.exists() and sarif_path.exists() and scan_out.exists()
    saved_scan = json.loads(scan_out.read_text(encoding="utf-8"))
    assert saved_scan["failed_on"] is False
    assert saved_scan["cbom"].endswith("cbom.json")
    assert saved_scan["sarif"].endswith("scan.sarif")
    saved_cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    assert saved_cbom["bomFormat"] == "CycloneDX"
    saved_sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert saved_sarif["version"] == "2.1.0"

    # Findings meet the threshold -> exit code 1 while still writing outputs.
    gate_sarif = tmp_path / "out" / "gate.sarif"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "scan",
            str(target),
            "--fail-on",
            "critical",
            "--sarif",
            str(gate_sarif),
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["failed_on"] is True
    assert payload["fail_on"] == "critical"
    assert gate_sarif.exists()

    # Clean scans never fail, even at the lowest threshold.
    for level in ("any", "low", "critical"):
        code = cli.main(
            [
                "--workspace",
                str(workspace),
                "pqc",
                "scan",
                str(clean),
                "--fail-on",
                level,
                "--json",
            ]
        )
        assert code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["finding_count"] == 0
        assert payload["failed_on"] is False

    # Threshold above the highest finding passes.
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "scan",
            str(clean),
            "--fail-on",
            "high",
            "--json",
        ]
    )
    assert code == 0
    capsys.readouterr()
    medium_only = tmp_path / "medium"
    medium_only.mkdir()
    (medium_only / "notes.txt").write_text("Use JWT tokens here\n", encoding="utf-8")
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "scan",
            str(medium_only),
            "--fail-on",
            "high",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["quantum_risk"] == "medium"
    assert payload["failed_on"] is False

    # plan supports the same CBOM/SARIF/gating options.
    plan_out = tmp_path / "out" / "plan.json"
    plan_cbom = tmp_path / "out" / "plan-cbom.json"
    plan_sarif = tmp_path / "out" / "plan.sarif"
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "plan",
            str(target),
            "--output",
            str(plan_out),
            "--cbom",
            str(plan_cbom),
            "--sarif",
            str(plan_sarif),
            "--fail-on",
            "high",
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["failed_on"] is True
    assert payload["fail_on"] == "high"
    assert payload["cbom"].endswith("plan-cbom.json")
    assert payload["sarif"].endswith("plan.sarif")
    assert payload["scan"]["finding_count"] == 4
    assert payload["plan"]["migrations"]
    assert plan_cbom.exists() and plan_sarif.exists() and plan_out.exists()
    saved_plan = json.loads(plan_out.read_text(encoding="utf-8"))
    assert saved_plan["status"] == "ok"
    assert saved_plan["recommended_tls_group"] == "X25519MLKEM768"
    assert len(saved_plan["migrations"]) == len(payload["plan"]["migrations"])


def test_benchmark_reference_operations_and_options():
    result = pqc_backend.benchmark(
        "reference",
        schemes=["ml-kem-768", "hybrid-kem-v2"],
        iterations=1,
    )
    assert result["status"] == "ok"
    assert result["action"] == "bench"
    assert result["requested_backend"] == "reference"
    assert result["iterations"] == 1
    assert result["quick"] is False
    assert "constant-time" in result["note"]
    assert "reference backend" in result["note"]
    assert [item["scheme"] for item in result["results"]] == [
        "ml-kem-768",
        "hybrid-kem-v2",
    ]
    for entry in result["results"]:
        assert entry["kind"] == "kem"
        assert entry["backend"] == "reference"
        assert entry["iterations"] == 1
        assert [op["operation"] for op in entry["operations"]] == [
            "keygen",
            "encapsulate",
            "decapsulate",
        ]
        for op in entry["operations"]:
            assert op["iterations"] == 1
            assert op["total_ms"] >= 0
            assert op["mean_ms"] == pytest.approx(op["total_ms"], abs=1e-3)
            assert op["ops_per_second"] >= 0

    signature = pqc_backend.benchmark(
        "reference", schemes=["ml-dsa-44"], iterations=1, quick=True
    )
    assert signature["iterations"] == 1
    assert signature["quick"] is True
    entry = signature["results"][0]
    assert entry["kind"] == "signature"
    assert entry["hedged"] is False
    assert [op["operation"] for op in entry["operations"]] == [
        "keygen",
        "sign",
        "verify",
    ]

    with pytest.raises(PQCryptoError, match="iterations must be between 1 and 100"):
        pqc_backend.benchmark("reference", schemes=["ml-kem-768"], iterations=0)
    with pytest.raises(PQCryptoError, match="iterations must be between 1 and 100"):
        pqc_backend.benchmark("reference", schemes=["ml-kem-768"], iterations=101)
    with pytest.raises(PQCryptoError, match="iterations must be an integer"):
        pqc_backend.benchmark("reference", schemes=["ml-kem-768"], iterations=True)
    with pytest.raises(PQCryptoError, match="Unknown scheme"):
        pqc_backend.benchmark("reference", schemes=["not-a-scheme"])
    with pytest.raises(PQCryptoError, match="one-time signature"):
        pqc_backend.benchmark("reference", schemes=["pq-ots"])

    # Benchmarks respect the backend policy (fail closed when reference is banned).
    with pqc_policy.policy_scope({"require_native_backend": True}):
        with pytest.raises(PQCryptoError, match="not allowed|disabled|require_native"):
            pqc_backend.benchmark("reference", schemes=["ml-kem-768"], iterations=1)
    with pqc_policy.policy_scope({"allowed_backends": ["pqcrypto"]}):
        with pytest.raises(PQCryptoError, match="not allowed|disabled|excluded"):
            pqc_backend.benchmark("reference", schemes=["ml-kem-768"], iterations=1)


def test_cli_pqc_bench_json_and_errors(workspace, capsys):
    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "bench",
            "--backend",
            "reference",
            "--scheme",
            "ml-kem-768",
            "--quick",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["action"] == "bench"
    assert payload["quick"] is True
    assert payload["iterations"] == 1
    assert len(payload["results"]) == 1
    assert payload["results"][0]["scheme"] == "ml-kem-768"
    assert payload["results"][0]["backend"] == "reference"
    assert "constant-time" in payload["note"]

    code = cli.main(
        [
            "--workspace",
            str(workspace),
            "pqc",
            "bench",
            "--backend",
            "reference",
            "--scheme",
            "ml-kem-768",
            "--iterations",
            "0",
        ]
    )
    assert code == 1
    capsys.readouterr()


def _make_ml_dsa_key(tmp_path: Path, name: str, seed_byte: int = 0):
    seed = bytes((seed_byte + i) % 256 for i in range(32))
    return pqc_ops.write_keypair(
        tmp_path / "ml-keys",
        "ml-dsa-44",
        backend="reference",
        seed=seed,
        name=name,
    )


def _make_ed25519_key(tmp_path: Path, name: str, seed_byte: int = 10):
    seed = bytes((seed_byte + i) % 256 for i in range(32))
    return pqc_ops.write_ed25519_keypair(
        tmp_path / "ed-keys", name=name, seed=seed
    )


def _write_order(tmp_path: Path, name: str) -> Path:
    order = {
        "repo_name": "fingerprint-target",
        "target_repo": "https://github.com/owner/fingerprint-target",
        "branch": "civilization/fingerprints",
        "commit_message": "test trusted fingerprints",
        "files": [{"path": "a.txt", "content": "a\n"}],
        "commands": [],
    }
    path = tmp_path / name
    path.write_text(json.dumps(order, indent=2) + "\n", encoding="utf-8")
    return path


def test_workorder_verification_reports_v1_trusted_key_fingerprints(tmp_path, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = _make_ml_dsa_key(tmp_path, "ml1", 0)
    ml2 = _make_ml_dsa_key(tmp_path, "ml2", 64)

    # Legacy v1 ML-DSA-only signature.
    v1_order = _write_order(tmp_path, "v1.json")
    signed_v1 = pqc_ops.sign_workorder_file(
        v1_order, ml1["secret_key_path"], backend="reference"
    )
    assert signed_v1["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    verified_v1 = pqc_ops.verify_workorder_file(
        v1_order,
        [ml1["public_key_path"], ml2["public_key_path"]],
        backend="reference",
    )
    assert verified_v1["status"] == "verified"
    assert verified_v1["public_key_fingerprint"] == ml1["fingerprint"]
    assert verified_v1["trusted_key_fingerprints"] == sorted(
        [ml1["fingerprint"], ml2["fingerprint"]]
    )
    assert verified_v1["trusted_ed25519_key_fingerprints"] == []

    # The lower-level verifier exposes the same fingerprint data for v1.
    loaded_order = json.loads(v1_order.read_text(encoding="utf-8"))
    ml_keys = [
        pqc_ops.load_key(ml2["public_key_path"], expect="public"),
        pqc_ops.load_key(ml1["public_key_path"], expect="public"),
    ]
    direct = pqc_ops.verify_workorder_order_multi(
        loaded_order, ml_keys, base_dir=tmp_path, backend="reference"
    )
    assert direct["trusted_key_fingerprints"] == sorted(
        [ml1["fingerprint"], ml2["fingerprint"]]
    )
    assert direct["trusted_ed25519_key_fingerprints"] == []


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_workorder_verification_reports_hybrid_trusted_key_fingerprints(tmp_path, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = _make_ml_dsa_key(tmp_path, "ml1", 0)
    ml2 = _make_ml_dsa_key(tmp_path, "ml2", 64)
    ed1 = _make_ed25519_key(tmp_path, "ed1", 10)
    ed2 = _make_ed25519_key(tmp_path, "ed2", 80)

    # Hybrid v2 with two trusted keys on each side (key rotation).
    v2_order = _write_order(tmp_path, "v2.json")
    signed_v2 = pqc_ops.sign_workorder_file(
        v2_order,
        ml1["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed1["secret_key_path"],
    )
    assert signed_v2["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    verified_v2 = pqc_ops.verify_workorder_file(
        v2_order,
        [ml2["public_key_path"], ml1["public_key_path"]],
        ed25519_key_path=[ed2["public_key_path"], ed1["public_key_path"]],
        backend="reference",
    )
    assert verified_v2["status"] == "verified"
    assert verified_v2["hybrid"] is True
    assert verified_v2["public_key_fingerprint"] == ml1["fingerprint"]
    assert verified_v2["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert verified_v2["trusted_key_fingerprints"] == sorted(
        [ml1["fingerprint"], ml2["fingerprint"]]
    )
    assert verified_v2["trusted_ed25519_key_fingerprints"] == sorted(
        [ed1["fingerprint"], ed2["fingerprint"]]
    )

    # Ed25519 key files passed via key_path are auto-routed.
    auto_order = _write_order(tmp_path, "auto.json")
    pqc_ops.sign_workorder_file(
        auto_order,
        ml1["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed1["secret_key_path"],
    )
    verified_auto = pqc_ops.verify_workorder_file(
        auto_order,
        [
            ml2["public_key_path"],
            ml1["public_key_path"],
            ed1["public_key_path"],
            ed2["public_key_path"],
        ],
        backend="reference",
    )
    assert verified_auto["status"] == "verified"
    assert verified_auto["public_key_fingerprint"] == ml1["fingerprint"]
    assert verified_auto["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert verified_auto["trusted_ed25519_key_fingerprints"] == sorted(
        [ed1["fingerprint"], ed2["fingerprint"]]
    )

    # The lower-level multi-key verifier exposes the same fingerprint data.
    loaded_order = json.loads(v2_order.read_text(encoding="utf-8"))
    ml_keys = [
        pqc_ops.load_key(ml2["public_key_path"], expect="public"),
        pqc_ops.load_key(ml1["public_key_path"], expect="public"),
    ]
    ed_keys = [
        pqc_ops.load_ed25519_key(ed1["public_key_path"], expect="public"),
        pqc_ops.load_ed25519_key(ed2["public_key_path"], expect="public"),
    ]
    direct = pqc_ops.verify_workorder_order_multi(
        loaded_order,
        ml_keys,
        ed25519_keys=[key["public_key"] for key in ed_keys],
        base_dir=tmp_path,
        backend="reference",
    )
    assert direct["trusted_key_fingerprints"] == sorted(
        [ml1["fingerprint"], ml2["fingerprint"]]
    )
    assert direct["trusted_ed25519_key_fingerprints"] == sorted(
        [ed1["fingerprint"], ed2["fingerprint"]]
    )


def test_verify_file_reports_signer_fingerprint(tmp_path):
    key = _make_ml_dsa_key(tmp_path, "signer", 3)
    message = tmp_path / "message.bin"
    message.write_bytes(b"verify file fingerprint\n")
    signature = tmp_path / "message.sig"
    signed = pqc_ops.sign_file(
        message,
        signature,
        key["secret_key_path"],
        backend="reference",
    )
    assert signed["public_key_fingerprint"] == key["fingerprint"]
    verified = pqc_ops.verify_file(
        message, signature, key["public_key_path"], backend="reference"
    )
    assert verified["valid"] is True
    assert verified["public_key_fingerprint"] == key["fingerprint"]

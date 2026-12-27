"""Phase 5 tests: X.509/PEM/OpenSSH detectors, plan reports, CBOM graph, rekeying."""

from __future__ import annotations

import copy
import io
import json
import re
from html import escape as html_escape

import pytest

from civilization import cli, pqc, pqc_backend, pqc_ops
from civilization.common import Logger, write_json
from civilization.pqcrypto import PQCryptoError

ED25519_AVAILABLE = pqc_backend.ed25519_available()


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def write_files(root, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def make_order(
    path,
    *,
    files=None,
    branch: str = "civilization/rekey",
    repo_name: str = "rekey-target",
):
    order = {
        "repo_name": repo_name,
        "target_repo": f"https://github.com/owner/{repo_name}",
        "branch": branch,
        "commit_message": "test rekey workorder",
        "files": files if files is not None else [{"path": "a.txt", "content": "a\n"}],
        "commands": [],
    }
    write_json(path, order)
    return path, order


def read_signature(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["signature"]


@pytest.fixture(scope="module")
def workorder_keys(tmp_path_factory):
    root = tmp_path_factory.mktemp("rekey-keys")
    keys = {}
    for name, seed_byte in (("ml1", 0), ("ml2", 64), ("ml3", 128)):
        seed = bytes((seed_byte + i) % 256 for i in range(32))
        keys[name] = pqc_ops.write_keypair(
            root / "ml", "ml-dsa-44", backend="reference", seed=seed, name=name
        )
    if ED25519_AVAILABLE:
        for name, seed_byte in (("ed1", 10), ("ed2", 80)):
            seed = bytes((seed_byte + i) % 256 for i in range(32))
            keys[name] = pqc_ops.write_ed25519_keypair(
                root / "ed", name=name, seed=seed
            )
    return keys


def test_scan_x509_pem_and_openssh_key_material(tmp_path):
    write_files(
        tmp_path,
        {
            "certs/server.pem": (
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBszCCAVmgAwIBAgIUY2VydGlmaWNhdGUtYm9keQ==\n"
                "-----END CERTIFICATE-----\n"
            ),
            "certs/trusted.crt": (
                "-----BEGIN TRUSTED CERTIFICATE-----\n"
                "MIIBszCCAVmgAwIBAgIUdHJ1c3RlZC1ib2R5\n"
                "-----END TRUSTED CERTIFICATE-----\n"
            ),
            "certs/server.csr": (
                "-----BEGIN CERTIFICATE REQUEST-----\n"
                "MIICWjCCAUICAQAwFTETMBEGA1UEAwwKY2l2aWxpemF0aW9u\n"
                "-----END CERTIFICATE REQUEST-----\n"
            ),
            "certs/revoked.crl": (
                "-----BEGIN X509 CRL-----\n"
                "MIIBYTCBvwIBATANBgkqhkiG9w0BAQsFADAS\n"
                "-----END X509 CRL-----\n"
            ),
            "keys/rsa.key": (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEpAIBAAKCAQEAexamplebase64body\n"
                "-----END RSA PRIVATE KEY-----\n"
            ),
            "keys/ec.key": (
                "-----BEGIN EC PRIVATE KEY-----\n"
                "MHcCAQEEIexamplekeybody\n"
                "-----END EC PRIVATE KEY-----\n"
            ),
            "keys/pkcs8.key": (
                "-----BEGIN PRIVATE KEY-----\n"
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n"
                "-----END PRIVATE KEY-----\n"
            ),
            "keys/encrypted.key": (
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                "MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQI\n"
                "-----END ENCRYPTED PRIVATE KEY-----\n"
            ),
            "keys/id_ed25519": (
                "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n"
                "-----END OPENSSH PRIVATE KEY-----\n"
            ),
            "keys/id_ed25519.pub": (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL7examplekeymaterial0123456789 "
                "user@example\n"
            ),
            "keys/authorized_keys": (
                "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7examplekeymaterial0123456789 "
                "alice@example\n"
                "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIexamplekeymaterial0123456789 "
                "bob@example\n"
            ),
            "deploy/app.py": (
                'PEM_HEADER = "-----BEGIN CERTIFICATE-----"\n'
                'LEGACY = "rsa"\n'
            ),
            "deploy/notes.md": (
                "Example key in a fenced block:\n"
                "  -----BEGIN PRIVATE KEY-----\n"
                "  c2VjcmV0LWJvZHktbXVzdC1ub3QtYmUtc2Nhbm5lZA==\n"
                "  -----END PRIVATE KEY-----\n"
                "GREP = 'rsa'\n"
            ),
        },
    )

    scan = pqc.scan_path(tmp_path, logger=quiet_logger("PQC"))
    by_file: dict[str, list[dict]] = {}
    for finding in scan["findings"]:
        by_file.setdefault(finding["file"], []).append(finding)

    expected = {
        "certs/server.pem": [
            ("x509_certificate", "x509", "certificate", "-----BEGIN CERTIFICATE-----", 1)
        ],
        "certs/trusted.crt": [
            (
                "x509_certificate",
                "x509",
                "certificate",
                "-----BEGIN TRUSTED CERTIFICATE-----",
                1,
            )
        ],
        "certs/server.csr": [
            (
                "x509_certificate",
                "x509",
                "certificate",
                "-----BEGIN CERTIFICATE REQUEST-----",
                1,
            )
        ],
        "certs/revoked.crl": [
            ("x509_certificate", "x509", "certificate", "-----BEGIN X509 CRL-----", 1)
        ],
        "keys/rsa.key": [
            ("x509_key_material", "x509", "key_material", "-----BEGIN RSA PRIVATE KEY-----", 1)
        ],
        "keys/ec.key": [
            ("x509_key_material", "x509", "key_material", "-----BEGIN EC PRIVATE KEY-----", 1)
        ],
        "keys/pkcs8.key": [
            ("x509_key_material", "x509", "key_material", "-----BEGIN PRIVATE KEY-----", 1)
        ],
        "keys/encrypted.key": [
            (
                "x509_key_material",
                "x509",
                "key_material",
                "-----BEGIN ENCRYPTED PRIVATE KEY-----",
                1,
            )
        ],
        "keys/id_ed25519": [
            (
                "ssh_key_material",
                "ssh",
                "key_material",
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                1,
            )
        ],
        "keys/id_ed25519.pub": [
            ("ssh_key_material", "ssh", "key_material", "ssh-ed25519", 1)
        ],
        "keys/authorized_keys": [
            ("ssh_key_material", "ssh", "key_material", "ssh-rsa", 1),
            ("ssh_key_material", "ssh", "key_material", "ecdsa-sha2-nistp256", 2),
        ],
        "deploy/app.py": [
            (
                "x509_certificate",
                "x509",
                "certificate",
                "-----BEGIN CERTIFICATE-----",
                1,
            ),
            ("rsa", "rsa", "general", "", 2),
        ],
        "deploy/notes.md": [
            ("x509_key_material", "x509", "key_material", "-----BEGIN PRIVATE KEY-----", 2),
            ("rsa", "rsa", "general", "", 5),
        ],
    }
    assert scan["files_scanned"] == 13
    assert set(by_file) == set(expected)
    for rel, items in expected.items():
        findings = by_file[rel]
        assert [
            (f["rule"], f["scheme"], f["category"], f["detail"], f["line"])
            for f in findings
        ] == items, rel
        for finding in findings:
            assert finding["severity"] == "high"
            assert finding["quantum_risk"] == "high"
            assert finding["quantum_broken"] is True
            assert finding["message"].startswith(finding["rule"])
            assert finding["migration_target"] == pqc.SCHEME_TO_REPLACEMENT[finding["scheme"]]
            assert finding["recommendation"]

    # PEM/OpenSSH body lines are not scanned: the base64 payload in
    # deploy/notes.md produced no finding, while the line after END (line 5)
    # was scanned normally.
    assert [f["rule"] for f in by_file["deploy/notes.md"]] == ["x509_key_material", "rsa"]
    assert [f["line"] for f in by_file["deploy/notes.md"]] == [2, 5]

    # The BEGIN line with a leading indent only triggered the x509 finding, not rsa.
    rsa_findings = [f for f in scan["findings"] if f["rule"] == "rsa"]
    assert [(f["file"], f["line"]) for f in rsa_findings] == [
        ("deploy/app.py", 2),
        ("deploy/notes.md", 5),
    ]

    assert {"x509", "ssh", "rsa"} <= set(scan["schemes_detected"])
    assert scan["finding_count"] == sum(len(items) for items in by_file.values()) == 16
    assert scan["quantum_broken_count"] == scan["finding_count"]
    assert scan["summary"]["by_category"]["certificate"] == 5
    assert scan["summary"]["by_category"]["key_material"] == 9
    assert scan["summary"]["by_category"]["general"] == 2

    # The new x509 scheme has a migration target and priority in the planner.
    assert "x509" in pqc.QUANTUM_BROKEN
    assert pqc.DEFAULT_PRIORITY["x509"] == "high"
    assert "ML-DSA-65" in pqc.SCHEME_TO_REPLACEMENT["x509"]
    plan = pqc.plan_migration(scan)
    x509 = [m for m in plan["migrations"] if m["scheme"] == "x509"]
    assert len(x509) == 1
    assert x509[0]["priority"] == "high"
    assert x509[0]["quantum_broken"] is True
    assert x509[0]["finding_count"] == 10
    assert "trust anchors" in x509[0]["replacement"]
    assert "Reissue X.509" in x509[0]["example"] or "X.509" in x509[0]["example"]

    # CycloneDX represents x509 findings as certificate assets.
    cbom = pqc.build_cbom(scan)
    x509_component = next(c for c in cbom["components"] if c["name"] == "x509")
    assert x509_component["cryptoProperties"]["assetType"] == "certificate"
    assert (
        x509_component["cryptoProperties"]["certificateProperties"]["certificateFormat"]
        == "X.509"
    )


def test_plan_effort_estimates_and_markdown_html_renderers(tmp_path):
    write_files(
        tmp_path,
        {
            "app.py": 'CURVE = "secp256k1"\nKEY = "rsa"\n',
            "requirements.txt": "pyjwt==2.8.0\n",
        },
    )
    scan = pqc.scan_path(tmp_path, logger=quiet_logger("PQC"))
    plan = pqc.plan_migration(scan)
    migrations = plan["migrations"]
    assert [m["scheme"] for m in migrations] == ["secp256k1", "rsa", "jwt"]
    assert [m["priority"] for m in migrations] == ["critical", "high", "medium"]

    efforts = [m["effort"] for m in migrations]
    assert [e["estimated_hours"] for e in efforts] == [60, 24, 6]
    assert [e["range_hours"] for e in efforts] == [[42, 90], [17, 36], [4, 9]]
    assert [e["size"] for e in efforts] == ["large", "medium", "small"]
    assert efforts[0]["basis"] == "priority=critical, categories=blockchain, findings=1"
    assert efforts[1]["basis"] == "priority=high, categories=general, findings=1"
    assert efforts[2]["basis"] == "priority=medium, categories=dependency, findings=1"
    for effort in efforts:
        assert effort["range_hours"][0] <= effort["estimated_hours"] <= effort["range_hours"][1]

    summary = plan["effort_summary"]
    assert summary["total_hours"] == 90
    assert summary["range_hours"] == [63, 135]
    assert summary["by_priority"] == {"critical": 60, "high": 24, "medium": 6}
    assert summary["by_scheme"] == {"secp256k1": 60, "rsa": 24, "jwt": 6}
    assert "Rough planning estimate" in summary["note"]
    assert "Not a delivery commitment" in summary["note"]

    markdown = pqc.render_plan_markdown(plan)
    assert markdown.startswith("# Post-Quantum Migration Plan\n")
    assert markdown.endswith("\n")
    assert "- **Quantum risk:** `critical`" in markdown
    assert "- **Findings:** 3 (3 quantum-broken)" in markdown
    assert "**Estimated effort:** ~90 h (range 63-135 h)" in markdown
    assert "| Priority | Scheme | Findings | Replacement | Effort (h) |" in markdown
    assert "| critical | `secp256k1` | 1 |" in markdown
    assert "| high | `rsa` | 1 |" in markdown
    assert "| medium | `jwt` | 1 |" in markdown
    assert "## Migration details" in markdown
    assert "### 1. `secp256k1` (critical)" in markdown
    assert "- **Estimate basis:** priority=critical, categories=blockchain, findings=1" in markdown
    assert "### Effort by priority" in markdown
    assert "## Migration steps" in markdown
    assert "## Manifest dependencies" in markdown
    assert "- `pyjwt`" in markdown
    assert "## Notes and limitations" in markdown
    assert "Not a delivery commitment" in markdown
    assert "```python" in markdown
    for step in plan["steps"]:
        expected_step = re.sub(r"^\s*\d+\.\s*", "", step).strip()
        assert f"- {expected_step}" in markdown
        assert "- 1. " not in markdown

    html = pqc.render_plan_html(plan)
    assert html.startswith("<!DOCTYPE html>\n")
    assert '<html lang="en">' in html
    assert '<meta charset="utf-8">' in html
    assert "<title>Post-Quantum Migration Plan — critical risk</title>" in html
    assert "<h1>Post-Quantum Migration Plan</h1>" in html
    assert "<h2>Migrations</h2>" in html
    assert "<h2>Migration details</h2>" in html
    assert "<h2>Migration steps</h2>" in html
    assert "<table>" in html and "</table>" in html
    assert "<code>secp256k1</code>" in html
    assert "<li>`pyjwt`</li>" not in html
    assert "<li><code>pyjwt</code></li>" in html
    assert html.rstrip().endswith("</html>")
    for step in plan["steps"]:
        expected_step = re.sub(r"^\s*\d+\.\s*", "", step).strip()
        assert f"<li>{html_escape(expected_step, quote=True)}</li>" in html

    # Markdown table cells escape pipes/newlines; HTML escapes untrusted text.
    hostile = copy.deepcopy(plan)
    hostile["migrations"][0]["replacement"] = "a|b\nc"
    hostile["migrations"][0]["description"] = "<script>alert(1)</script>"
    hostile["note"] = "<img src=x onerror=alert(1)>"
    hostile["steps"] = ["1. Do <b>this</b> & that"]
    hostile_md = pqc.render_plan_markdown(hostile)
    assert "| critical | `secp256k1` | 1 | a\\|b c |" in hostile_md
    hostile_html = pqc.render_plan_html(hostile)
    assert "<script>alert(1)</script>" not in hostile_html
    assert "<img src=x" not in hostile_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in hostile_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in hostile_html
    assert "<li>Do &lt;b&gt;this&lt;/b&gt; &amp; that</li>" in hostile_html

    md_path = tmp_path / "reports" / "nested" / "plan.md"
    md_info = pqc.write_plan_markdown(plan, md_path)
    assert md_info == {
        "path": str(md_path.resolve()),
        "bytes": len(pqc.render_plan_markdown(plan).encode("utf-8")),
    }
    assert md_path.read_text(encoding="utf-8") == pqc.render_plan_markdown(plan)

    html_path = tmp_path / "reports" / "nested" / "plan.html"
    html_info = pqc.write_plan_html(plan, html_path)
    assert html_info == {
        "path": str(html_path.resolve()),
        "bytes": len(pqc.render_plan_html(plan).encode("utf-8")),
    }
    assert html_path.read_text(encoding="utf-8") == pqc.render_plan_html(plan)

    # Empty plans render cleanly and state that no migration is required.
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    empty_scan = pqc.scan_path(empty_dir, logger=quiet_logger("PQC"))
    empty_plan = pqc.plan_migration(empty_scan)
    assert empty_plan["migrations"] == []
    assert empty_plan["effort_summary"]["total_hours"] == 0
    assert empty_plan["effort_summary"]["range_hours"] == [0, 0]
    empty_md = pqc.render_plan_markdown(empty_plan)
    empty_html = pqc.render_plan_html(empty_plan)
    assert "No quantum-vulnerable schemes were detected; no migration is required." in empty_md
    assert "No quantum-vulnerable schemes were detected; no migration is required." in empty_html
    assert "| Priority | Scheme |" not in empty_md
    assert "<table>" not in empty_html


def test_cli_pqc_plan_reports_and_fail_on(tmp_path, capsys):
    target = tmp_path / "target"
    write_files(target, {"app.py": 'CURVE = "secp256k1"\n'})
    out = tmp_path / "out"
    plan_json = out / "plan.json"
    markdown_path = out / "plan.md"
    html_path = out / "plan.html"
    cbom_path = out / "cbom.json"
    sarif_path = out / "results.sarif"

    code = cli.main(
        [
            "pqc",
            "plan",
            str(target),
            "--output",
            str(plan_json),
            "--markdown",
            str(markdown_path),
            "--html",
            str(html_path),
            "--cbom",
            str(cbom_path),
            "--sarif",
            str(sarif_path),
            "--fail-on",
            "critical",
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["fail_on"] == "critical"
    assert payload["failed_on"] is True
    assert payload["markdown"].endswith("plan.md")
    assert payload["html"].endswith("plan.html")
    assert payload["cbom"].endswith("cbom.json")
    assert payload["sarif"].endswith("results.sarif")
    assert payload["sarif_rules"] == 1
    assert payload["sarif_results"] == 1

    plan = payload["plan"]
    assert plan["effort_summary"]["total_hours"] == 60
    assert plan_json.exists()
    assert json.loads(plan_json.read_text(encoding="utf-8")) == plan
    assert markdown_path.read_text(encoding="utf-8") == pqc.render_plan_markdown(plan)
    assert html_path.read_text(encoding="utf-8") == pqc.render_plan_html(plan)

    cbom = json.loads(cbom_path.read_text(encoding="utf-8"))
    target_dep = next(d for d in cbom["dependencies"] if d["ref"] == "target")
    assert target_dep["dependsOn"] == ["crypto:secp256k1"]
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    result = sarif["runs"][0]["results"][0]
    assert result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"][
        "physicalLocation"
    ] == result["locations"][0]["physicalLocation"]

    # Clean directory: exit 0, no findings, renderers still work.
    clean = tmp_path / "clean"
    write_files(clean, {"app.py": "print('hello')\n"})
    clean_md = tmp_path / "clean.md"
    clean_html = tmp_path / "clean.html"
    code = cli.main(
        [
            "pqc",
            "plan",
            str(clean),
            "--markdown",
            str(clean_md),
            "--html",
            str(clean_html),
            "--fail-on",
            "critical",
            "--json",
        ]
    )
    assert code == 0
    clean_payload = json.loads(capsys.readouterr().out)
    assert clean_payload["failed_on"] is False
    assert clean_payload["plan"]["migrations"] == []
    assert "no migration is required" in clean_md.read_text(encoding="utf-8")
    assert "no migration is required" in clean_html.read_text(encoding="utf-8")


def test_cbom_dependency_graph_and_sarif_codeflows(tmp_path):
    write_files(
        tmp_path,
        {
            "package.json": (
                '{"dependencies": {"elliptic": "^6.5.4", "jsonwebtoken": "^9.0.2"}}\n'
            ),
            "requirements.txt": "pyjwt==2.8.0\ncryptography>=41\nrsa==4.9\n",
            "Cargo.toml": '[dependencies]\ned25519-dalek = "2"\n',
            "app.py": 'KEY = "rsa"\n',
        },
    )
    scan = pqc.scan_path(tmp_path, logger=quiet_logger("PQC"))
    cbom = pqc.build_cbom(scan)

    refs = {component["bom-ref"] for component in cbom["components"]}
    dependencies = cbom["dependencies"]
    assert dependencies[0]["ref"] == "target"
    assert dependencies[0]["dependsOn"] == sorted(refs)
    assert len({entry["ref"] for entry in dependencies}) == len(dependencies)

    by_ref = {entry["ref"]: entry["dependsOn"] for entry in dependencies}
    assert set(by_ref) <= refs | {"target"}
    for depends_on in by_ref.values():
        assert depends_on == sorted(set(depends_on))
        assert set(depends_on) <= refs
    for ref in refs:
        assert ref in dependencies[0]["dependsOn"]
    library_refs = {ref for ref in refs if ref.startswith("library:")}
    assert set(by_ref) == library_refs | {"target"}
    assert {ref for ref in refs if ref.startswith("crypto:")} <= set(
        dependencies[0]["dependsOn"]
    )

    assert by_ref["library:elliptic"] == ["crypto:ecdsa"]
    assert by_ref["library:jsonwebtoken"] == ["crypto:jwt"]
    assert by_ref["library:pyjwt"] == ["crypto:jwt"]
    assert by_ref["library:cryptography"] == ["crypto:crypto-dependency"]
    assert by_ref["library:rsa"] == ["crypto:rsa"]
    assert by_ref["library:ed25519-dalek"] == ["crypto:ed25519"]

    empty_cbom = pqc.build_cbom(
        {"findings": [], "scanned": str(tmp_path), "quantum_risk": "none"}
    )
    assert empty_cbom["components"] == []
    assert empty_cbom["dependencies"] == []
    assert empty_cbom["vulnerabilities"] == []
    json.dumps(cbom)

    sarif = pqc.build_sarif(scan)
    results = sarif["runs"][0]["results"]
    assert len(results) == scan["finding_count"]
    for result, finding in zip(results, scan["findings"], strict=True):
        flows = result["codeFlows"]
        assert len(flows) == 1
        locations = flows[0]["threadFlows"][0]["locations"]
        assert len(locations) == 1
        location = locations[0]["location"]
        assert location["physicalLocation"] == result["locations"][0]["physicalLocation"]
        message = location["message"]["text"]
        assert result["ruleId"] in message
        assert finding["message"] in message
        assert location["physicalLocation"]["artifactLocation"]["uri"] == finding["file"]
    json.dumps(sarif)


def test_rekey_workorder_v1_rotation_force_and_output(tmp_path, workorder_keys, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = workorder_keys["ml1"]
    ml2 = workorder_keys["ml2"]
    ml3 = workorder_keys["ml3"]

    order = tmp_path / "workorder.json"
    make_order(order)

    # Unsigned Work Order can be signed with the rekey helper (equivalent to sign).
    first = pqc_ops.rekey_workorder_file(
        order, ml1["secret_key_path"], backend="reference"
    )
    assert first["status"] == "ok"
    assert first["action"] == "rekey-workorder"
    assert first["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    assert first["hybrid"] is False
    assert first["old_signature_verified"] is False
    assert first["old_verification"] is None
    assert first["force"] is False
    assert first["in_place"] is True
    assert first["previous_signature"] == {"present": False}
    assert first["public_key_fingerprint"] == ml1["fingerprint"]
    assert first["workorder"] == str(order.resolve())
    assert first["output"] == str(order.resolve())
    verified = pqc_ops.verify_workorder_file(
        order, ml1["public_key_path"], backend="reference"
    )
    assert verified["status"] == "verified"

    # An already signed Work Order requires the old key or --force.
    with pytest.raises(PQCryptoError, match="already signed"):
        pqc_ops.rekey_workorder_file(
            order, ml2["secret_key_path"], backend="reference"
        )
    with pytest.raises(PQCryptoError):
        pqc_ops.rekey_workorder_file(
            order,
            ml2["secret_key_path"],
            backend="reference",
            old_key_paths=[ml2["public_key_path"]],
        )
    # The failed attempts must leave the original signature intact.
    assert read_signature(order)["public_key_fingerprint"] == ml1["fingerprint"]

    rotated = pqc_ops.rekey_workorder_file(
        order,
        ml2["secret_key_path"],
        backend="reference",
        old_key_paths=[ml1["public_key_path"]],
    )
    assert rotated["old_signature_verified"] is True
    assert rotated["old_verification"]["public_key_fingerprint"] == ml1["fingerprint"]
    assert rotated["public_key_fingerprint"] == ml2["fingerprint"]
    assert rotated["previous_signature"]["present"] is True
    assert rotated["previous_signature"]["public_key_fingerprint"] == ml1["fingerprint"]
    assert rotated["previous_signature"]["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    assert rotated["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    assert (
        pqc_ops.verify_workorder_file(order, ml2["public_key_path"], backend="reference")[
            "status"
        ]
        == "verified"
    )
    with pytest.raises(PQCryptoError):
        pqc_ops.verify_workorder_file(
            order, ml1["public_key_path"], backend="reference"
        )

    # --force replaces a signature without verifying it.
    forced = pqc_ops.rekey_workorder_file(
        order, ml3["secret_key_path"], backend="reference", force=True
    )
    assert forced["force"] is True
    assert forced["old_signature_verified"] is False
    assert forced["previous_signature"]["public_key_fingerprint"] == ml2["fingerprint"]
    assert forced["public_key_fingerprint"] == ml3["fingerprint"]

    # Passing --old-key for an unsigned Work Order is rejected.
    unsigned = tmp_path / "unsigned.json"
    make_order(unsigned, branch="civilization/unsigned")
    with pytest.raises(PQCryptoError, match="not signed"):
        pqc_ops.rekey_workorder_file(
            unsigned,
            ml1["secret_key_path"],
            backend="reference",
            old_key_paths=[ml1["public_key_path"]],
        )

    # --output writes a rekeyed copy and leaves the original untouched.
    copy_path = tmp_path / "rekeyed.json"
    copied = pqc_ops.rekey_workorder_file(
        unsigned,
        ml1["secret_key_path"],
        backend="reference",
        output=copy_path,
    )
    assert copied["in_place"] is False
    assert copied["output"] == str(copy_path.resolve())
    assert "signature" not in json.loads(unsigned.read_text(encoding="utf-8"))
    assert read_signature(copy_path)["public_key_fingerprint"] == ml1["fingerprint"]

    # In-place rekey of the copy verifies the old signature and preserves the original.
    rotated_copy = pqc_ops.rekey_workorder_file(
        copy_path,
        ml2["secret_key_path"],
        backend="reference",
        old_key_paths=[ml1["public_key_path"]],
    )
    assert rotated_copy["old_signature_verified"] is True
    assert read_signature(copy_path)["public_key_fingerprint"] == ml2["fingerprint"]
    assert "signature" not in json.loads(unsigned.read_text(encoding="utf-8"))
    assert pqc_ops.verify_workorder_file(
        copy_path, ml2["public_key_path"], backend="reference"
    )["status"] == "verified"
    with pytest.raises(PQCryptoError):
        pqc_ops.rekey_workorder_file(
            copy_path,
            ml3["secret_key_path"],
            backend="reference",
            old_key_paths=[ml1["public_key_path"]],
        )

    # Tampering with a signed Work Order breaks old-signature verification.
    tampered = tmp_path / "tampered.json"
    make_order(tampered, branch="civilization/tampered")
    pqc_ops.sign_workorder_file(
        tampered, ml1["secret_key_path"], backend="reference"
    )
    data = json.loads(tampered.read_text(encoding="utf-8"))
    data["branch"] = "civilization/evil"
    write_json(tampered, data)
    with pytest.raises(PQCryptoError):
        pqc_ops.rekey_workorder_file(
            tampered,
            ml2["secret_key_path"],
            backend="reference",
            old_key_paths=[ml1["public_key_path"]],
        )
    forced_tampered = pqc_ops.rekey_workorder_file(
        tampered, ml2["secret_key_path"], backend="reference", force=True
    )
    assert forced_tampered["old_signature_verified"] is False


def test_rekey_workorder_templates_and_output_guard(tmp_path, workorder_keys):
    ml1 = workorder_keys["ml1"]
    template = tmp_path / "template.txt"
    template.write_text("v1\n", encoding="utf-8")
    order = tmp_path / "workorder.json"
    make_order(order, files=[{"path": "a.txt", "from": "template.txt"}])

    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    with pytest.raises(PQCryptoError, match="same directory"):
        pqc_ops.rekey_workorder_file(
            order,
            ml1["secret_key_path"],
            backend="reference",
            output=other_dir / "workorder.json",
        )
    assert not (other_dir / "workorder.json").exists()

    signed = pqc_ops.rekey_workorder_file(
        order, ml1["secret_key_path"], backend="reference"
    )
    assert signed["in_place"] is True
    verified = pqc_ops.verify_workorder_file(
        order, ml1["public_key_path"], backend="reference"
    )
    assert verified["status"] == "verified"

    # The signature binds template contents: editing the template invalidates it.
    template.write_text("v2\n", encoding="utf-8")
    with pytest.raises(PQCryptoError):
        pqc_ops.verify_workorder_file(
            order, ml1["public_key_path"], backend="reference"
        )


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_rekey_workorder_hybrid_v2_rotation(tmp_path, workorder_keys, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = workorder_keys["ml1"]
    ml2 = workorder_keys["ml2"]
    ml3 = workorder_keys["ml3"]
    ed1 = workorder_keys["ed1"]
    ed2 = workorder_keys["ed2"]

    order = tmp_path / "workorder.json"
    make_order(order)
    pqc_ops.sign_workorder_file(order, ml1["secret_key_path"], backend="reference")

    # Rekey v1 -> hybrid v2 (Ed25519 component added).
    upgraded = pqc_ops.rekey_workorder_file(
        order,
        ml2["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed1["secret_key_path"],
        old_key_paths=[ml1["public_key_path"]],
    )
    assert upgraded["old_signature_verified"] is True
    assert upgraded["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert upgraded["hybrid"] is True
    assert upgraded["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert upgraded["ed25519_signature_size"] == 64
    assert upgraded["public_key_fingerprint"] == ml2["fingerprint"]
    stored = read_signature(order)
    assert stored["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert stored["ed25519"]["public_key_fingerprint"] == ed1["fingerprint"]

    verified = pqc_ops.verify_workorder_file(
        order,
        ml2["public_key_path"],
        backend="reference",
        ed25519_key_path=ed1["public_key_path"],
    )
    assert verified["status"] == "verified"
    assert verified["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert verified["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    with pytest.raises(PQCryptoError):
        pqc_ops.verify_workorder_file(
            order, ml2["public_key_path"], backend="reference"
        )

    # Rotating a hybrid v2 signature requires both old trust keys.
    with pytest.raises(PQCryptoError):
        pqc_ops.rekey_workorder_file(
            order,
            ml3["secret_key_path"],
            backend="reference",
            ed25519_key_path=ed2["secret_key_path"],
            old_key_paths=[ml2["public_key_path"]],
        )
    with pytest.raises(PQCryptoError):
        pqc_ops.rekey_workorder_file(
            order,
            ml3["secret_key_path"],
            backend="reference",
            ed25519_key_path=ed2["secret_key_path"],
            old_key_paths=[ml2["public_key_path"]],
            old_ed25519_key_paths=[ed2["public_key_path"]],
        )
    rotated = pqc_ops.rekey_workorder_file(
        order,
        ml3["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed2["secret_key_path"],
        old_key_paths=[ml2["public_key_path"]],
        old_ed25519_key_paths=[ed1["public_key_path"]],
    )
    assert rotated["old_signature_verified"] is True
    assert rotated["old_verification"]["public_key_fingerprint"] == ml2["fingerprint"]
    assert rotated["old_verification"]["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert rotated["ed25519_public_key_fingerprint"] == ed2["fingerprint"]
    assert rotated["previous_signature"]["hybrid"] is True
    assert (
        rotated["previous_signature"]["ed25519_public_key_fingerprint"]
        == ed1["fingerprint"]
    )
    verified = pqc_ops.verify_workorder_file(
        order,
        ml3["public_key_path"],
        backend="reference",
        ed25519_key_path=ed2["public_key_path"],
    )
    assert verified["status"] == "verified"
    assert verified["ed25519_public_key_fingerprint"] == ed2["fingerprint"]


def test_cli_pqc_rekey_workorder(tmp_path, capsys, workorder_keys, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = workorder_keys["ml1"]
    ml2 = workorder_keys["ml2"]
    order = tmp_path / "workorder.json"
    make_order(order)

    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml1["secret_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["action"] == "rekey-workorder"
    assert payload["old_signature_verified"] is False
    assert payload["public_key_fingerprint"] == ml1["fingerprint"]

    # Missing --old-key fails with a structured error and leaves the signature intact.
    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml2["secret_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"
    assert error["error_code"]
    assert "already signed" in error["error"]
    assert read_signature(order)["public_key_fingerprint"] == ml1["fingerprint"]

    # Rotate with --old-key and write the result to --output.
    copy_path = tmp_path / "rotated.json"
    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml2["secret_key_path"],
            "--old-key",
            ml1["public_key_path"],
            "--backend",
            "reference",
            "--output",
            str(copy_path),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["old_signature_verified"] is True
    assert payload["in_place"] is False
    assert payload["output"] == str(copy_path.resolve())
    assert read_signature(order)["public_key_fingerprint"] == ml1["fingerprint"]
    assert read_signature(copy_path)["public_key_fingerprint"] == ml2["fingerprint"]

    # Tampered old key fails closed through the CLI as well.
    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml2["secret_key_path"],
            "--old-key",
            ml2["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"
    assert error["error_code"]


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_cli_pqc_rekey_workorder_hybrid_flags(tmp_path, capsys, workorder_keys, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml1 = workorder_keys["ml1"]
    ed1 = workorder_keys["ed1"]
    ed2 = workorder_keys["ed2"]
    order = tmp_path / "workorder.json"
    make_order(order)

    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml1["secret_key_path"],
            "--ed25519-key",
            ed1["secret_key_path"],
            "--backend",
            "reference",
            "--hedged",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert payload["hybrid"] is True
    assert payload["hedged"] is True
    assert payload["deterministic"] is False
    assert payload["ed25519_public_key_fingerprint"] == ed1["fingerprint"]

    # Hybrid rotation can be verified and re-signed through the CLI flags.
    code = cli.main(
        [
            "pqc",
            "rekey-workorder",
            str(order),
            "--key",
            ml1["secret_key_path"],
            "--ed25519-key",
            ed2["secret_key_path"],
            "--old-key",
            ml1["public_key_path"],
            "--old-ed25519-key",
            ed1["public_key_path"],
            "--backend",
            "reference",
            "--force",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["old_signature_verified"] is True
    assert payload["force"] is True
    assert payload["ed25519_public_key_fingerprint"] == ed2["fingerprint"]
    assert payload["previous_signature"]["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    verified = pqc_ops.verify_workorder_file(
        order,
        ml1["public_key_path"],
        backend="reference",
        ed25519_key_path=ed2["public_key_path"],
    )
    assert verified["status"] == "verified"

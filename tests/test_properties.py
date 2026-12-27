"""Property-based tests for scanner, planner, artifacts, addresses and Work Orders.

``hypothesis`` is a dev-only dependency; when it is not installed these tests
are skipped rather than failing (the deterministic fuzz suite in
``test_fuzz_deterministic.py`` always runs).
"""

from __future__ import annotations

import json

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from civilization import pqc, pqc_ops, pqcrypto, workorder  # noqa: E402
from civilization.pqcrypto import PQCryptoError  # noqa: E402

SETTINGS = settings(
    max_examples=25,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

SAFE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs", "Cc")),
    max_size=40,
)

SCAN_FRAGMENTS = (
    "import rsa",
    "secp256k1.SigningKey.generate()",
    "ecdsa",
    "ed25519",
    "ecdh",
    "bip32",
    "bip39 mnemonic",
    "ecrecover",
    "ecadd",
    "ecmul",
    "kms key_vault",
    "jwt",
    "tls",
    "TLSv1.0",
    "SSLv3",
    'algorithm: "PS256"',
    "ssh-rsa",
    "rsa-sha2-512",
    "X25519Kyber768Draft00",
    "Kyber768",
    "Dilithium3",
    "-----BEGIN CERTIFICATE-----",
    "-----END CERTIFICATE-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----END RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----END OPENSSH PRIVATE KEY-----",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnop user@host",
    "QUJDREVGRw==",
    "<script>alert(1)</script>",
    "|<>\"'&",
    "پست کوانتومی",
)


def _assert_report_invariants(report: dict, text: str) -> None:
    findings = report["findings"]
    line_count = max(1, len(text.splitlines()))
    assert report["status"] == "ok"
    assert report["finding_count"] == len(findings)
    assert report["schemes_detected"] == sorted({f["scheme"] for f in findings})
    assert report["categories_detected"] == sorted({f["category"] for f in findings})
    assert report["quantum_broken_count"] == sum(
        1 for f in findings if f["scheme"] in pqc.QUANTUM_BROKEN
    )
    assert report["summary"]["by_severity"] == {
        severity: sum(1 for f in findings if f["severity"] == severity)
        for severity in ("critical", "high", "medium", "low")
    }
    assert sum(report["summary"]["by_scheme"].values()) == len(findings)
    assert sum(report["summary"]["by_category"].values()) == len(findings)
    for finding in findings:
        assert 1 <= finding["line"] <= line_count
        assert isinstance(finding["file"], str) and finding["file"]
        assert isinstance(finding["code"], str)
        assert finding["quantum_broken"] is (finding["scheme"] in pqc.QUANTUM_BROKEN)
        assert finding["severity"] in pqc._SEVERITY_RANK
    expected_risk = max(
        (f["severity"] for f in findings),
        key=lambda severity: pqc._SEVERITY_RANK.get(severity, 0),
        default="none",
    )
    assert report["quantum_risk"] == expected_risk


def _assert_artifacts_deterministic(report: dict) -> None:
    first_plan = pqc.plan_migration(report)
    second_plan = pqc.plan_migration(report)
    first_plan.pop("planned_at", None)
    second_plan.pop("planned_at", None)
    assert first_plan == second_plan

    # Every migration effort is bounded and the summary adds up.
    total = 0
    for migration in first_plan["migrations"]:
        effort = migration["effort"]
        assert effort["estimated_hours"] >= 1
        low, high = effort["range_hours"]
        assert 0 < low <= effort["estimated_hours"] <= high
        assert effort["size"] in ("small", "medium", "large", "very-large")
        assert migration["scheme"] in pqc.SCHEME_TO_REPLACEMENT
        total += effort["estimated_hours"]
    assert first_plan["effort_summary"]["total_hours"] == total

    cbom = pqc.build_cbom(report)
    assert cbom == pqc.build_cbom(report)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    refs = {component["bom-ref"] for component in cbom["components"]}
    assert len(refs) == len(cbom["components"])
    if cbom["components"]:
        target = next(dep for dep in cbom["dependencies"] if dep["ref"] == "target")
        assert target["dependsOn"] == sorted(refs)
    for dependency in cbom["dependencies"]:
        assert dependency["ref"] in refs or dependency["ref"] == "target"
        assert dependency["dependsOn"] == sorted(set(dependency["dependsOn"]))
        assert set(dependency["dependsOn"]) <= refs
    for vulnerability in cbom["vulnerabilities"]:
        assert vulnerability["affects"]
        for affect in vulnerability["affects"]:
            assert affect["ref"] in refs

    sarif = pqc.build_sarif(report)
    assert sarif == pqc.build_sarif(report)
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    assert len(run["results"]) == len(report["findings"])
    for result in run["results"]:
        assert 0 <= result["ruleIndex"] < len(rules)
        assert result["ruleId"] == rules[result["ruleIndex"]]["id"]
        assert result["level"] in ("error", "warning", "note")
        location = result["locations"][0]["physicalLocation"]
        flow_location = result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
        assert flow_location["physicalLocation"] == location
        assert result["ruleId"] in flow_location["message"]["text"]
        assert len(result["partialFingerprints"]["cloudCivilizationFindingV1"]) == 64

    markdown = pqc.render_plan_markdown(first_plan)
    html = pqc.render_plan_html(first_plan)
    assert markdown == pqc.render_plan_markdown(first_plan)
    assert html == pqc.render_plan_html(first_plan)
    json.dumps(cbom)
    json.dumps(sarif)
    json.dumps(first_plan)


@SETTINGS
@given(st.lists(SAFE_TEXT, max_size=8).map("\n".join))
def test_scanner_arbitrary_text_invariants(tmp_path, text):
    sample = tmp_path / "sample.py"
    sample.write_text(text, encoding="utf-8", newline="\n")
    report = pqc.scan_path(sample)
    _assert_report_invariants(report, text)
    again = pqc.scan_path(sample)
    assert report["findings"] == again["findings"]


@SETTINGS
@given(st.lists(st.sampled_from(SCAN_FRAGMENTS), max_size=8).map("\n".join))
def test_scanner_pipeline_deterministic(tmp_path, text):
    sample = tmp_path / "sample.py"
    sample.write_text(text + "\n", encoding="utf-8", newline="\n")
    report = pqc.scan_path(sample)
    _assert_report_invariants(report, text + "\n")
    _assert_artifacts_deterministic(report)


@SETTINGS
@given(
    st.lists(
        SAFE_TEXT.filter(lambda line: "-----END" not in line),
        min_size=1,
        max_size=5,
    )
)
def test_pem_body_is_skipped(tmp_path, body_lines):
    content = "\n".join(
        [
            "-----BEGIN CERTIFICATE-----",
            *body_lines,
            "-----END CERTIFICATE-----",
            "import rsa",
        ]
    )
    sample = tmp_path / "sample.py"
    sample.write_text(content + "\n", encoding="utf-8", newline="\n")
    report = pqc.scan_path(sample)
    rules = [(f["rule"], f["line"]) for f in report["findings"]]
    assert rules == [
        ("x509_certificate", 1),
        ("rsa", len(body_lines) + 3),
    ]


@SETTINGS
@given(
    st.recursive(
        st.none()
        | st.booleans()
        | st.integers()
        | st.floats(allow_nan=False, allow_infinity=False)
        | st.text(max_size=20),
        lambda children: st.lists(children, max_size=3)
        | st.dictionaries(st.text(max_size=8), children, max_size=4),
        max_leaves=12,
    )
)
def test_validate_work_order_never_crashes(value):
    errors = workorder.validate_work_order(value)
    assert isinstance(errors, list)
    assert all(isinstance(error, str) for error in errors)
    if not isinstance(value, dict):
        assert errors == ["Work Order must be a JSON object"]


@SETTINGS
@given(st.text(alphabet="abAB01._-/\\ \x00", max_size=20))
def test_safe_target_never_escapes(tmp_path, rel_path):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    if workorder.is_safe_relpath(rel_path):
        try:
            target = workorder.safe_target(repo, rel_path)
        except ValueError:
            # Platform path resolution can collapse names such as "..." onto the
            # repository root; safe_target must refuse rather than return it.
            pass
        else:
            assert repo.resolve() in target.parents
    else:
        with pytest.raises(ValueError):
            workorder.safe_target(repo, rel_path)


def test_safe_target_rejects_traversal_examples(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    unsafe = [
        "",
        " ",
        ".",
        "..",
        "../x",
        "..\\x",
        "a/../../b",
        "a/./b",
        "a/b/..",
        "/etc/passwd",
        "\\windows\\system32",
        "C:\\temp\\x",
        "C:/temp/x",
        "a\x00b",
        None,
        123,
    ]
    for rel_path in unsafe:
        assert workorder.is_safe_relpath(rel_path) is False
        with pytest.raises(ValueError):
            workorder.safe_target(repo, rel_path)


@SETTINGS
@given(st.binary(max_size=256), st.integers(min_value=0, max_value=300))
def test_base64_roundtrip_and_size_bound(data, max_bytes):
    encoded = pqc_ops._b64encode(data)
    assert pqc_ops._b64decode(encoded, "field") == data
    if len(data) <= max_bytes:
        assert pqc_ops._b64decode(encoded, "field", max_bytes=max_bytes) == data
    else:
        with pytest.raises(PQCryptoError):
            pqc_ops._b64decode(encoded, "field", max_bytes=max_bytes)


@SETTINGS
@given(st.text(max_size=80))
def test_base64_decode_accepts_only_valid_base64_or_raises(value):
    try:
        raw = pqc_ops._b64decode(value, "field")
    except PQCryptoError:
        return
    assert isinstance(raw, bytes)
    assert pqc_ops._b64decode(pqc_ops._b64encode(raw), "field") == raw


@SETTINGS
@given(
    scheme=st.sampled_from(sorted(pqcrypto._ADDRESS_VERSIONS)),
    seed=st.binary(min_size=1, max_size=64),
    hrp=st.sampled_from(["pqc", "cc", "x"]),
)
def test_address_roundtrip_and_tamper(scheme, seed, hrp):
    size = pqcrypto.SCHEME_INFO[scheme]["public_key_size"]
    public_key = (seed * ((size // len(seed)) + 1))[:size]
    address = pqcrypto.derive_address(public_key, scheme, hrp=hrp)
    decoded = pqcrypto.decode_address(address, hrp=hrp)
    assert decoded["scheme"] == scheme
    assert decoded["hrp"] == hrp
    assert decoded["version"] == pqcrypto._ADDRESS_VERSIONS[scheme]
    assert len(decoded["hash"]) == 40
    assert pqcrypto.verify_address(public_key, address, scheme, hrp=hrp)

    position = len(hrp) + 1 + 2  # first hex digit of the hash payload
    replacement = "0" if address[position] != "0" else "1"
    tampered = address[:position] + replacement + address[position + 1 :]
    assert tampered != address
    assert pqcrypto.verify_address(public_key, tampered, scheme, hrp=hrp) is False
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(tampered, hrp=hrp)


@SETTINGS
@given(SAFE_TEXT)
def test_plan_html_escapes_arbitrary_text(text):
    payload = f"<script>{text}</script>"
    migration = {
        "scheme": payload,
        "replacement": payload,
        "priority": payload,
        "quantum_broken": True,
        "finding_count": 1,
        "categories": [payload],
        "description": payload,
        "example": payload,
        "effort": {
            "size": payload,
            "estimated_hours": 1,
            "range_hours": [1, 2],
            "basis": payload,
        },
    }
    plan = {
        "quantum_risk": payload,
        "total_findings": 1,
        "quantum_broken_count": 1,
        "schemes_detected": [payload],
        "planned_at": payload,
        "migrations": [migration],
        "effort_summary": {
            "total_hours": 1,
            "range_hours": [1, 2],
            "by_priority": {payload: 1},
            "note": payload,
        },
        "steps": [payload],
        "manifest_packages": [payload],
        "note": payload,
    }
    html = pqc.render_plan_html(plan)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    markdown = pqc.render_plan_markdown(plan)
    assert "<script>" in markdown  # Markdown is text, not HTML; escapes only table cells.


@SETTINGS
@given(
    st.text(
        alphabet=st.characters(blacklist_categories=("Cs", "Cc"), blacklist_characters="|\\"),
        max_size=40,
    )
)
def test_plan_markdown_escapes_table_pipes_and_newlines(text):
    cell = f"a|b\n{text}\rc"
    plan = {
        "migrations": [
            {
                "scheme": cell,
                "replacement": cell,
                "priority": "critical",
                "finding_count": 1,
                "categories": ["general"],
                "description": "d",
                "example": "e",
                "effort": {"estimated_hours": 1, "range_hours": [1, 2], "size": "small", "basis": "b"},
            }
        ],
        "effort_summary": {"total_hours": 1, "range_hours": [1, 2], "by_priority": {"critical": 1}},
        "steps": [],
        "manifest_packages": [],
        "note": "n",
    }
    markdown = pqc.render_plan_markdown(plan)
    table_rows = [line for line in markdown.splitlines() if line.startswith("| critical |")]
    assert len(table_rows) == 1
    assert "a\\|b" in table_rows[0]
    assert table_rows[0].replace("\\|", "").count("|") == 6  # 6 real column separators
    assert "a|b" not in table_rows[0].replace("a\\|b", "")

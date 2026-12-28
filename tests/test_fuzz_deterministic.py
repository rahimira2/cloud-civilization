"""Deterministic fuzz/regression tests that do not require Hypothesis.

Each test uses a fixed RNG seed so failures are reproducible. The tests cover
parser boundaries for the PQC scanner, plan/CBOM/SARIF builders, reviewer diff
parsing, strict JSON helpers and Work Order validation/digests.
"""

from __future__ import annotations

import json
import random

import pytest

from civilization import pqc, pqc_ops, reviewer, workorder
from civilization.pqc_ops import PQCryptoError
from civilization.workorder import WorkOrderError

FRAGMENTS = [
    "rsa",
    "secp256k1",
    "ecdsa",
    "ed25519",
    "ecdh",
    "bip32",
    "bip39",
    "ecrecover",
    "ecadd",
    "ecmul",
    "kms",
    "jwt",
    "tls",
    '{"alg": "PS256"}',
    "TLSv1.0",
    "SSLv2",
    "ssh-rsa",
    "id_rsa",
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
    "<script>alert('x')</script>",
    "a|b\nc",
    "\"quotes\" & <tags>",
    "پست کوانتومی",
    "\x00",
]

ALPHABET = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    "_-=+/\\|<>\"'&.:;()[]{} \t"
)


def _random_text(rng: random.Random, max_lines: int = 8) -> str:
    lines = []
    for _ in range(rng.randint(1, max_lines)):
        if rng.random() < 0.6:
            lines.append(rng.choice(FRAGMENTS))
        else:
            lines.append("".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 60))))
    return "\n".join(lines) + "\n"


def _scan_sample(tmp_path, text: str) -> dict:
    sample = tmp_path / "sample.py"
    sample.write_text(text, encoding="utf-8", newline="\n")
    return pqc.scan_path(sample)


def test_scanner_random_inputs_are_deterministic_and_json_safe(tmp_path):
    for seed in range(16):
        rng = random.Random(0xC0FFEE + seed)
        text = _random_text(rng)
        report = _scan_sample(tmp_path, text)
        again = _scan_sample(tmp_path, text)
        assert report["findings"] == again["findings"]
        assert report["finding_count"] == len(report["findings"])
        assert report["schemes_detected"] == sorted({f["scheme"] for f in report["findings"]})
        json.dumps(report)

        plan = pqc.plan_migration(report)
        plan.pop("planned_at", None)
        cbom = pqc.build_cbom(report)
        sarif = pqc.build_sarif(report)
        assert json.loads(json.dumps(cbom)) == cbom
        assert json.loads(json.dumps(sarif)) == sarif
        assert json.loads(json.dumps(plan)) == plan

        run = sarif["runs"][0]
        assert len(run["results"]) == len(report["findings"])
        for result in run["results"]:
            flow = result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
            assert flow["physicalLocation"] == result["locations"][0]["physicalLocation"]

        refs = {component["bom-ref"] for component in cbom["components"]}
        for dependency in cbom["dependencies"]:
            assert dependency["ref"] == "target" or dependency["ref"] in refs
            assert set(dependency["dependsOn"]) <= refs
        for vulnerability in cbom["vulnerabilities"]:
            for affect in vulnerability["affects"]:
                assert affect["ref"] in refs

        html = pqc.render_plan_html(plan)
        if report["findings"]:
            assert "<script>" not in html
        assert pqc.render_plan_html(plan) == html
        assert pqc.render_plan_markdown(plan) == pqc.render_plan_markdown(plan)


def test_scanner_pem_marker_fuzz_never_raises(tmp_path):
    rng = random.Random(0x5EED)
    markers = [
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "  -----END PRIVATE KEY-----",
        "-----BEGIN CERTIFICATE----- rsa",
        "rsa -----BEGIN CERTIFICATE-----",
    ]
    for _ in range(40):
        lines = [rng.choice(markers + FRAGMENTS) for _ in range(rng.randint(1, 10))]
        text = "\n".join(lines) + "\n"
        report = _scan_sample(tmp_path, text)
        _scan_sample(tmp_path, text)
        assert report["finding_count"] == len(report["findings"])
        assert all(1 <= finding["line"] <= len(text.splitlines()) for finding in report["findings"])


def test_reviewer_parse_added_lines_fuzz():
    rng = random.Random(0xD1FF)
    prefixes = ["diff --git a/x b/x", "--- a/x", "+++ b/x", "+++ /dev/null", "@@ -1,2 +1,3 @@"]
    for _ in range(40):
        lines = []
        for _ in range(rng.randint(1, 12)):
            roll = rng.random()
            if roll < 0.25:
                lines.append(rng.choice(prefixes))
            elif roll < 0.5:
                lines.append("+" + _random_text(rng, max_lines=1).rstrip("\n"))
            elif roll < 0.65:
                lines.append(" " + _random_text(rng, max_lines=1).rstrip("\n"))
            elif roll < 0.8:
                lines.append("-" + _random_text(rng, max_lines=1).rstrip("\n"))
            else:
                lines.append(_random_text(rng, max_lines=1).rstrip("\n"))
        diff = "\n".join(lines) + "\n"
        parsed = reviewer.parse_added_lines(diff)
        assert parsed == reviewer.parse_added_lines(diff)
        assert len(parsed) <= len(lines)
        for file, line, text in parsed:
            assert isinstance(file, str) and file
            assert isinstance(line, int) and line >= 1
            assert isinstance(text, str)


def test_strict_json_helper_rejects_hostile_inputs():
    for hostile in [
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        "{",
        "",
        "[" * 2000 + "]" * 2000,
    ]:
        with pytest.raises(PQCryptoError):
            pqc_ops._strict_json_loads(hostile, "test")
    assert pqc_ops._strict_json_loads("[]", "test") == []
    assert pqc_ops._strict_json_loads('{"a": 1, "b": [true, null, "x"]}', "test") == {
        "a": 1,
        "b": [True, None, "x"],
    }


def test_strict_json_helper_enforces_deterministic_nesting_bound():
    depth = pqc_ops._MAX_JSON_DEPTH
    nested = pqc_ops._strict_json_loads("[" * depth + "]" * depth, "test")
    assert isinstance(nested, list)
    with pytest.raises(PQCryptoError, match="nesting"):
        pqc_ops._strict_json_loads("[" * (depth + 1) + "]" * (depth + 1), "test")
    # Brackets inside strings (including escaped quotes) do not count as nesting.
    text = '{"s": "' + "[" * 200 + '\\"still-string' + "]" * 200 + '"}'
    parsed = pqc_ops._strict_json_loads(text, "test")
    assert parsed["s"] == "[" * 200 + '"still-string' + "]" * 200


def test_workorder_malformed_inputs_raise_domain_errors(tmp_path):
    order_path = tmp_path / "workorder.json"
    malformed = [
        b"\xff\xfe\x00invalid utf-8",
        b'{"repo_name": "demo", ',
        b"[]",
        b'"just a string"',
        b"[" * 2000 + b"]" * 2000,
        b'{"a":' * 100 + b"0" + b"}" * 100,
    ]
    for payload in malformed:
        order_path.write_bytes(payload)
        with pytest.raises(WorkOrderError):
            workorder.load_work_order(order_path)
        with pytest.raises(WorkOrderError):
            workorder.workorder_digest(order_path)
        with pytest.raises(WorkOrderError):
            workorder._read_order_object(order_path)
        lint = workorder.lint_work_order(order_path)
        assert lint["ok"] is False
        assert lint["valid"] is False
        assert lint["errors"]
        assert json.dumps(lint)


def test_workorder_random_byte_mutations_never_escape_domain_errors(tmp_path):
    base = {
        "repo_name": "demo",
        "branch": "civilization/fix",
        "commit_message": "Fix demo",
        "files": [{"path": "src/app.py", "content": "print('hi')\n"}],
        "commands": [],
    }
    base_text = json.dumps(base, indent=2)
    order_path = tmp_path / "workorder.json"
    rng = random.Random(0xBEEF)
    for _ in range(40):
        chars = list(base_text)
        for _ in range(rng.randint(1, 4)):
            action = rng.choice(["delete", "insert", "replace"])
            if action == "delete" and chars:
                del chars[rng.randrange(len(chars))]
            elif action == "insert":
                chars.insert(rng.randrange(len(chars) + 1), rng.choice(ALPHABET))
            elif chars:
                chars[rng.randrange(len(chars))] = rng.choice(ALPHABET)
        mutated = "".join(chars)
        order_path.write_text(mutated, encoding="utf-8", newline="\n")
        try:
            order = workorder.load_work_order(order_path)
        except WorkOrderError:
            pass
        else:
            assert isinstance(order, dict)
        try:
            digest = workorder.workorder_digest(order_path)
        except WorkOrderError:
            pass
        else:
            assert isinstance(digest, str) and len(digest) == 64
        lint = workorder.lint_work_order(order_path)
        assert isinstance(lint, dict)
        assert isinstance(lint["ok"], bool)
        assert isinstance(lint["errors"], list)


def test_workorder_digest_changes_on_content_and_template_tamper(tmp_path):
    order = {
        "repo_name": "demo",
        "branch": "civilization/fix",
        "commit_message": "Fix demo",
        "files": [
            {"path": "src/app.py", "content": "print('hi')\n"},
            {"path": "src/template.py", "from": "templates/app.py"},
        ],
        "commands": [],
    }
    (tmp_path / "templates").mkdir()
    template = tmp_path / "templates" / "app.py"
    template.write_text("value = 1\n", encoding="utf-8", newline="\n")
    order_path = tmp_path / "workorder.json"
    order_path.write_text(json.dumps(order), encoding="utf-8", newline="\n")
    baseline = workorder.workorder_digest(order_path)
    assert baseline == workorder.workorder_digest(order_path)

    # Formatting-only changes to the Work Order JSON must not change the digest.
    order_path.write_text(json.dumps(order, indent=4, sort_keys=True), encoding="utf-8", newline="\n")
    assert workorder.workorder_digest(order_path) == baseline

    # Template bytes are bound into the digest.
    template.write_text("value = 2\n", encoding="utf-8", newline="\n")
    template_changed = workorder.workorder_digest(order_path)
    assert template_changed != baseline

    # Inline content changes the digest too.
    order["files"][0]["content"] = "print('bye')\n"
    order_path.write_text(json.dumps(order), encoding="utf-8", newline="\n")
    assert workorder.workorder_digest(order_path) != template_changed

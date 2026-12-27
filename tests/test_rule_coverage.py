"""Rule-coverage tests for built-in PQC scanner and Reviewer rules.

Every built-in pattern must have at least one positive sample and a shared
benign negative sample, so new rules cannot be added without test coverage.
"""

from __future__ import annotations

import io
import sys

import pytest
from conftest import run_git

from civilization import pqc, reviewer
from civilization.common import Logger

# (rule, filename, content, scheme, category, severity)
SCANNER_SAMPLES = [
    ("secp256k1", "sample.py", "key = secp256k1.generate()\n", "secp256k1", "blockchain", "critical"),
    ("ecdsa", "sample.py", "sig = ecdsa.verify(data)\n", "ecdsa", "blockchain", "critical"),
    ("ed25519", "sample.py", "ed25519.verify(pk, msg, sig)\n", "ed25519", "blockchain", "critical"),
    ("rsa", "sample.py", "Cipher.getInstance('rsa')\n", "rsa", "general", "high"),
    ("ecdh", "sample.py", "shared = ecdh(peer_key)\n", "ecdh", "general", "high"),
    ("bip32", "sample.py", "path = bip32(seed)\n", "bip32", "wallet", "high"),
    ("bip39", "sample.py", "words = mnemonic.generate()\n", "bip39", "wallet", "high"),
    ("ecrecover", "sample.py", "signer = ecrecover(hash)\n", "ecrecover", "smart_contract", "high"),
    ("ecadd", "sample.py", "point = ecadd(a, b)\n", "ecadd", "smart_contract", "medium"),
    ("ecmul", "sample.py", "point = ecmul(a, n)\n", "ecmul", "smart_contract", "medium"),
    ("custodial_kms", "sample.py", "client = kms.get_client()\n", "custodial", "custodial_wallet", "high"),
    ("jwt", "sample.py", "claims = jwt.decode(token)\n", "jwt", "general", "medium"),
    ("tls", "sample.py", "context = ssl.create_default_context()\n", "tls", "general", "low"),
    (
        "manifest_dependency",
        "requirements.txt",
        "pyjwt==2.8.0\n",
        "jwt",
        "dependency",
        "medium",
    ),
    ("ssh_config", "ssh_config", "PubkeyAcceptedAlgorithms ssh-rsa\n", "ssh", "protocol", "high"),
    (
        "x509_certificate",
        "cert.pem",
        "-----BEGIN CERTIFICATE-----\nQUJDREVGRw==\n-----END CERTIFICATE-----\n",
        "x509",
        "certificate",
        "high",
    ),
    (
        "x509_key_material",
        "key.pem",
        "-----BEGIN RSA PRIVATE KEY-----\nQUJDREVGRw==\n-----END RSA PRIVATE KEY-----\n",
        "x509",
        "key_material",
        "high",
    ),
    (
        "ssh_key_material",
        "id_openssh",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nQUJDREVGRw==\n-----END OPENSSH PRIVATE KEY-----\n",
        "ssh",
        "key_material",
        "high",
    ),
    (
        "ssh_key_material",
        "authorized_keys",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnop user@host\n",
        "ssh",
        "key_material",
        "high",
    ),
    (
        "obsolete_hybrid_draft",
        "sample.py",
        "GROUP = 'X25519Kyber768Draft00'\n",
        "obsolete-hybrid",
        "general",
        "medium",
    ),
    ("kyber_draft", "sample.py", "KEM = 'Kyber768'\n", "kyber-draft", "general", "medium"),
    ("dilithium_draft", "sample.py", "SIG = 'Dilithium3'\n", "dilithium-draft", "general", "medium"),
    ("tls_legacy_config", "sample.py", "minimum_version = 'TLSv1.0'\n", "tls-legacy", "protocol", "high"),
    (
        "jwt_config",
        "sample.py",
        'header = {"alg": "PS256"}\n',
        "jwt",
        "general",
        "medium",
    ),
]

EXPECTED_SCANNER_RULES = (
    {rule[0] for rule in pqc._RULES}
    | {rule[0] for rule in pqc._OBSOLETE_RULES}
    | {
        "manifest_dependency",
        "ssh_config",
        "tls_legacy_config",
        "jwt_config",
        "x509_certificate",
        "x509_key_material",
        "ssh_key_material",
    }
)


def test_scanner_rule_samples_cover_all_builtin_rules():
    assert {sample[0] for sample in SCANNER_SAMPLES} == EXPECTED_SCANNER_RULES
    assert len({rule[0] for rule in pqc._RULES}) == len(pqc._RULES)
    assert len({rule[0] for rule in pqc._OBSOLETE_RULES}) == len(pqc._OBSOLETE_RULES)


@pytest.mark.parametrize(
    "rule,filename,content,scheme,category,severity",
    SCANNER_SAMPLES,
    ids=[f"{sample[0]}-{index}" for index, sample in enumerate(SCANNER_SAMPLES)],
)
def test_scanner_rule_positive_sample(tmp_path, rule, filename, content, scheme, category, severity):
    case_dir = tmp_path / "case"
    case_dir.mkdir(exist_ok=True)
    target = case_dir / filename
    target.write_text(content, encoding="utf-8", newline="\n")
    report = pqc.scan_path(case_dir)
    matched = [finding for finding in report["findings"] if finding["rule"] == rule]
    assert matched, f"sample did not trigger {rule}: {report['findings']}"
    for finding in matched:
        assert finding["scheme"] == scheme
        assert finding["category"] == category
        assert finding["severity"] == severity
        assert finding["quantum_risk"] in pqc._SEVERITY_RANK
        assert finding["quantum_broken"] is (scheme in pqc.QUANTUM_BROKEN)
        assert finding["migration_target"] == pqc.SCHEME_TO_REPLACEMENT[scheme]
        assert finding["recommendation"]
    assert scheme in report["schemes_detected"]
    assert category in report["categories_detected"]
    if rule == "manifest_dependency":
        assert "pyjwt" in report["manifest_packages"]
        assert matched[0]["detail"] == "pyjwt"


def test_scanner_metadata_tables_are_consistent():
    categories = {
        "blockchain",
        "wallet",
        "smart_contract",
        "custodial_wallet",
        "general",
        "protocol",
        "dependency",
        "certificate",
        "key_material",
    }
    for name, _pattern, category, scheme, severity, risk, recommendation, migration in pqc._RULES:
        assert name
        assert category in categories
        assert scheme in pqc.SCHEME_TO_REPLACEMENT
        assert severity in pqc._SEVERITY_RANK
        assert risk in pqc._SEVERITY_RANK
        assert migration == pqc.SCHEME_TO_REPLACEMENT[scheme]
        assert recommendation.strip()
    for name, _pattern, scheme, recommendation, migration in pqc._OBSOLETE_RULES:
        assert name
        assert scheme in pqc.SCHEME_TO_REPLACEMENT
        assert migration == pqc.SCHEME_TO_REPLACEMENT[scheme]
        assert recommendation.strip()
    assert set(pqc.DEFAULT_PRIORITY) == set(pqc.SCHEME_TO_REPLACEMENT)
    assert pqc.QUANTUM_BROKEN <= set(pqc.SCHEME_TO_REPLACEMENT)
    for token, pattern, scheme in pqc._MANIFEST_PACKAGES:
        assert token and pattern.pattern
        assert scheme in pqc._MANIFEST_RECOMMENDATIONS
        assert scheme in pqc._MANIFEST_SEVERITY
        assert scheme in pqc.SCHEME_TO_REPLACEMENT
        assert pqc._MANIFEST_SEVERITY[scheme] in pqc._SEVERITY_RANK
    assert len({spec[0] for spec in pqc._MANIFEST_PACKAGE_SPECS}) == len(pqc._MANIFEST_PACKAGE_SPECS)


def test_scanner_clean_file_has_no_findings(tmp_path):
    sample = tmp_path / "clean.py"
    sample.write_text("def add(a, b):\n    return a + b\n\nprint(add(2, 3))\n", encoding="utf-8", newline="\n")
    report = pqc.scan_path(sample)
    assert report["findings"] == []
    assert report["finding_count"] == 0
    assert report["quantum_risk"] == "none"
    assert report["schemes_detected"] == []
    assert report["categories_detected"] == []


SECRET_SAMPLES = {
    "private key material": "-----BEGIN RSA PRIVATE KEY-----",
    "GitHub token": "ghp_" + "a" * 36,
    "GitHub fine-grained PAT": "github_pat_" + "A" * 22,
    "AWS access key": "AKIA" + "A" * 16,
    "OpenAI-style API key": "sk-" + "a" * 20,
    "Slack token": "xoxb-" + "A" * 10,
    "hardcoded credential": 'password = "supersecret"',
}

CODE_SAMPLES = {
    "eval / new Function execution": "eval('1+1')",
    "child_process usage": 'require("child_process")',
    "execSync execution": "execSync('ls')",
    "shell=True execution": "subprocess.run(cmd, shell=True)",
    "TLS verification disabled": "verify=False",
    "HTML injection sink": "el.innerHTML = data",
    "deprecated Buffer constructor": "new Buffer(10)",
    "insecure http:// URL": "'http://example.com'",
}

HYGIENE_SAMPLES = {
    "debug statement": "console.log('x')",
    "new TODO/FIXME marker": "// TODO: fix",
}

SENSITIVE_FILE_SAMPLES = {
    ".env file": [".env", ".env.production", "config/.env"],
    "private key file": ["id_rsa", "keys/server.pem", "tls/cert.key", "bundle.p12", "app.pfx", "id_ed25519"],
    "committed node_modules": ["node_modules/pkg/index.js", "web/node_modules/a.js"],
}

BENIGN_LINES = [
    "def add(a, b):",
    "    return a + b",
    "url = 'https://example.com/api'",
    "public_url = 'http://localhost:8000'",
    "password = load_secret_from_vault()",
    "print('done')",
    "// normal comment",
]


@pytest.mark.parametrize("severity,label,pattern", reviewer.SECRET_PATTERNS)
def test_reviewer_secret_pattern_positive(severity, label, pattern):
    sample = SECRET_SAMPLES[label]
    assert pattern.search(sample)
    assert severity in pqc._SEVERITY_RANK


@pytest.mark.parametrize("severity,label,pattern", reviewer.CODE_PATTERNS)
def test_reviewer_code_pattern_positive(severity, label, pattern):
    sample = CODE_SAMPLES[label]
    assert pattern.search(sample)
    assert severity in pqc._SEVERITY_RANK


@pytest.mark.parametrize("severity,label,pattern", reviewer.HYGIENE_PATTERNS)
def test_reviewer_hygiene_pattern_positive(severity, label, pattern):
    sample = HYGIENE_SAMPLES[label]
    assert pattern.search(sample)
    assert severity in pqc._SEVERITY_RANK


@pytest.mark.parametrize("severity,label,pattern", reviewer.SENSITIVE_FILE_PATTERNS)
def test_reviewer_sensitive_file_pattern_positive(severity, label, pattern):
    samples = SENSITIVE_FILE_SAMPLES[label]
    assert samples
    for sample in samples:
        assert pattern.search(sample), f"{label} did not match {sample!r}"
    assert severity in pqc._SEVERITY_RANK


def test_reviewer_pattern_tables_have_complete_samples():
    assert {label for _, label, _ in reviewer.SECRET_PATTERNS} == set(SECRET_SAMPLES)
    assert {label for _, label, _ in reviewer.CODE_PATTERNS} == set(CODE_SAMPLES)
    assert {label for _, label, _ in reviewer.HYGIENE_PATTERNS} == set(HYGIENE_SAMPLES)
    assert {label for _, label, _ in reviewer.SENSITIVE_FILE_PATTERNS} == set(SENSITIVE_FILE_SAMPLES)
    for patterns in (
        reviewer.SECRET_PATTERNS,
        reviewer.CODE_PATTERNS,
        reviewer.HYGIENE_PATTERNS,
        reviewer.SENSITIVE_FILE_PATTERNS,
    ):
        for _severity, label, pattern in patterns:
            assert label
            for line in BENIGN_LINES:
                assert pattern.search(line) is None, f"{label} matched benign line {line!r}"


@pytest.mark.parametrize(
    "path,expected",
    [
        ("tests/test_app.py", True),
        ("src/app_test.py", True),
        ("src/app.spec.js", True),
        ("__tests__/app.js", True),
        ("src/app.py", False),
        ("tests/helpers.py", True),
        ("latest.py", False),
    ],
)
def test_reviewer_test_file_detection(path, expected):
    assert bool(reviewer.TEST_FILE_RE.search(path)) is expected


def test_reviewer_reports_every_builtin_pattern_family(tmp_path, make_repo, workspace):
    target = make_repo(name="rules")
    target.rename(workspace / "rules")
    target = workspace / "rules"
    run_git(target, "checkout", "-b", "civilization/rules")

    risky_lines = []
    risky_lines.extend(SECRET_SAMPLES.values())
    risky_lines.extend(CODE_SAMPLES.values())
    risky_lines.extend(HYGIENE_SAMPLES.values())
    (target / "src" / "rules.py").write_text("\n".join(risky_lines) + "\n", encoding="utf-8", newline="\n")
    (target / "tests").mkdir(exist_ok=True)
    test_token = "ghp_" + "b" * 36
    (target / "tests" / "test_leak.py").write_text(
        "\n".join(
            [
                "# TODO: hygiene is ignored in test files",
                "console.log('ignored hygiene')",
                f"TOKEN = '{test_token}'",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    (target / ".env").write_text("APP_MODE=production\n", encoding="utf-8", newline="\n")
    (target / "keys").mkdir()
    (target / "keys" / "server.pem").write_text("not actually a key\n", encoding="utf-8", newline="\n")
    (target / "node_modules" / "pkg").mkdir(parents=True)
    (target / "node_modules" / "pkg" / "index.js").write_text(
        "module.exports = 1;\n", encoding="utf-8", newline="\n"
    )
    run_git(target, "add", "-A")
    run_git(target, "commit", "-m", "Add risky samples")

    code, report = reviewer.review(
        "rules",
        test_commands=[f'"{sys.executable}" -c "print(1)"'],
        workspace=workspace,
        logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
    )
    assert code == 2
    assert report["verdict"] == "REQUEST_CHANGES"
    messages = {(finding["category"], finding["severity"], finding["message"]) for finding in report["findings"]}

    def has_message(category, severity, message):
        return any(
            finding_category == category
            and finding_severity == severity
            and finding_message == message
            for finding_category, finding_severity, finding_message in messages
        )

    for severity, label, _ in reviewer.SECRET_PATTERNS:
        assert has_message("security", severity, f"Possible secret detected: {label}"), label
    for severity, label, _ in reviewer.CODE_PATTERNS:
        assert has_message("security", severity, label), label
    for _severity, label, _ in reviewer.HYGIENE_PATTERNS:
        assert any(
            category == "hygiene" and message.startswith(f"{label}:")
            for category, _severity, message in messages
        ), label
    for severity, label, _ in reviewer.SENSITIVE_FILE_PATTERNS:
        assert has_message("security", severity, f"Sensitive file added: {label}"), label

    test_file_findings = [finding for finding in report["findings"] if finding["file"] == "tests/test_leak.py"]
    assert any(finding["message"] == "Possible secret detected: GitHub token" for finding in test_file_findings)
    assert not any(finding["category"] == "hygiene" for finding in test_file_findings)

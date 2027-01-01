"""Post-quantum cryptography scanner, planner, and Work Order generator.

This module scans a repository (a blockchain, custodial / non-custodial wallet,
or smart-contract project) for quantum-vulnerable classical cryptography, plans a
post-quantum migration, and generates a buildable Work Order plus context pack
that introduces post-quantum replacements (ML-KEM-768 / FIPS 203, ML-DSA-44/65/87 /
FIPS 204, hybrid X25519 + ML-KEM-768, hash-based one-time signatures).

All scanning is read-only and dependency-free. The primitives themselves live in
:mod:`civilization.pqcrypto`; this module only orchestrates detection, planning,
and scaffold generation.

Security notice
---------------
The scanner classifies *risk based on source patterns*; it cannot prove a key is
actually exposed on-chain or off-chain. Treat every finding as a migration
candidate to review with the project maintainers, and prefer audited libraries
(liboqs / OpenSSL 3.5+ / vendor HSM/KMS) for production funds.
"""

from __future__ import annotations

import hashlib
import html
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__, plugins, pqc_policy
from .common import CivilizationError, Logger, now, relpath, resolve_workspace, write_json

SKIP_DIRS = {
    ".git", ".svn", ".hg",
    "node_modules", "vendor", "dist", "build", ".venv", "venv",
    "__pycache__", ".tox", "target", "bin", "obj", "graphify-out",
    "site-packages",
}
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf",
    ".eot", ".pdf", ".zip", ".tar", ".gz", ".bin", ".o", ".so", ".dylib", ".dll",
    ".exe", ".class", ".pyc", ".pdb", ".dat",
}

# A finding is classified as quantum-vulnerable when the classical scheme or
# protocol it relies on is broken by Shor's algorithm (integer factorization /
# discrete log). Grover's algorithm only halves symmetric/hash security and is
# mitigated by larger parameters, so future hash-only rules can stay out of
# this set.
QUANTUM_BROKEN = {
    "rsa", "ecdsa", "ed25519", "secp256k1", "ecdh", "dh",
    "bip32", "bip39", "ecrecover", "ecadd", "ecmul", "jwt", "tls", "tls-legacy",
    "ssh", "custodial", "x509",
}

SCHEME_TO_REPLACEMENT = {
    "secp256k1": "ml-dsa-65",
    "ecdsa": "ml-dsa-65",
    "ed25519": "ml-dsa-65",
    "rsa": "ml-dsa-65",
    "ecdh": "hybrid-kem",
    "dh": "hybrid-kem",
    "bip32": "derive_address (ml-dsa-65)",
    "bip39": "derive_address (ml-dsa-65)",
    "ecrecover": "ml-dsa-65 (verify off-chain / precompile migration)",
    "ecadd": "ml-dsa-65",
    "ecmul": "ml-dsa-65",
    "jwt": "ml-dsa-65 (post-quantum JWT or hybrid JOSE)",
    "tls": "hybrid-kem-v2 (TLS 1.3 hybrid KEM, e.g. X25519MLKEM768)",
    "tls-legacy": "TLS 1.3 with X25519MLKEM768 hybrid key exchange",
    "ssh": "ML-DSA-65 host keys + mlkem768x25519-sha256 KEX",
    "obsolete-hybrid": "X25519MLKEM768",
    "kyber-draft": "ML-KEM-768 (FIPS 203) / hybrid-kem-v2",
    "dilithium-draft": "ML-DSA-65 (FIPS 204)",
    "crypto-dependency": "review/upgrade dependency for PQC support (ML-KEM-768, ML-DSA-65, X25519MLKEM768)",
    "custodial": "hybrid-kem key wrap + HSM/KMS with PQC support",
    "x509": "reissue certificates/PKI keys with ML-DSA-65 (or hybrid) and migrate trust anchors",
}

DEFAULT_PRIORITY = {
    "secp256k1": "critical",
    "ecdsa": "critical",
    "ed25519": "critical",
    "rsa": "high",
    "ecdh": "high",
    "dh": "high",
    "bip32": "high",
    "bip39": "high",
    "ecrecover": "high",
    "tls-legacy": "high",
    "ssh": "high",
    "ecadd": "medium",
    "ecmul": "medium",
    "jwt": "medium",
    "tls": "low",
    "obsolete-hybrid": "medium",
    "kyber-draft": "medium",
    "dilithium-draft": "medium",
    "crypto-dependency": "medium",
    "custodial": "high",
    "x509": "high",
}

# ---------------------------------------------------------------------------
# Scanner rules: (name, compiled regex, category, scheme, severity, risk,
#                 recommendation, migration_target)
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_RULES: list[tuple[str, re.Pattern[str], str, str, str, str, str, str]] = [
    (
        "secp256k1",
        re.compile(r"\bsecp256k1\b", re.IGNORECASE),
        "blockchain",
        "secp256k1",
        "critical",
        "high",
        "Replace secp256k1 ECDSA signing/verification with ML-DSA-65 (FIPS 204); "
        "keep a hybrid dual-signature transition period.",
        "ml-dsa-65",
    ),
    (
        "ecdsa",
        re.compile(r"\becds[a-z]*\b", re.IGNORECASE),
        "blockchain",
        "ecdsa",
        "critical",
        "high",
        "Replace ECDSA with ML-DSA-65 (FIPS 204); consider ECDSA + ML-DSA hybrid "
        "signatures during migration.",
        "ml-dsa-65",
    ),
    (
        "ed25519",
        re.compile(r"\bed25519\b", re.IGNORECASE),
        "blockchain",
        "ed25519",
        "critical",
        "high",
        "Replace Ed25519 with ML-DSA-65 (FIPS 204).",
        "ml-dsa-65",
    ),
    (
        "rsa",
        re.compile(r"\brsa\b", re.IGNORECASE),
        "general",
        "rsa",
        "high",
        "high",
        "Replace RSA signatures with ML-DSA-65 and RSA encryption/KEM with "
        "ML-KEM-768 (FIPS 203) or hybrid X25519 + ML-KEM-768.",
        "ml-dsa-65",
    ),
    (
        "ecdh",
        re.compile(r"\becdh\b|\belliptic curve diffie.?hellman\b", re.IGNORECASE),
        "general",
        "ecdh",
        "high",
        "high",
        "Replace ECDH key agreement with hybrid X25519 + ML-KEM-768.",
        "hybrid-kem",
    ),
    (
        "bip32",
        re.compile(r"\bbip ?32\b|\bhd wallet\b|\bhierarchical deterministic\b", re.IGNORECASE),
        "wallet",
        "bip32",
        "high",
        "high",
        "Migrate HD wallet key derivation (BIP32/secp256k1) to PQC address "
        "derivation (derive_address with ml-dsa-65) or hybrid KEM wrapping.",
        "derive_address (ml-dsa-65)",
    ),
    (
        "bip39",
        re.compile(r"\bbip ?39\b|\bmnemonic\b|\bseed phrase\b|\brecovery phrase\b", re.IGNORECASE),
        "wallet",
        "bip39",
        "high",
        "high",
        "Bind BIP39 mnemonics to PQC-derived addresses; do not expose secp256k1 "
        "derived addresses on-chain after migration.",
        "derive_address (ml-dsa-65)",
    ),
    (
        "ecrecover",
        re.compile(r"\becrecover\b", re.IGNORECASE),
        "smart_contract",
        "ecrecover",
        "high",
        "high",
        "Ethereum ecrecover precompile uses secp256k1 ECDSA; plan migration to "
        "off-chain ML-DSA-65 verification or a PQC-compatible signature precompile.",
        "ml-dsa-65 (verify off-chain / precompile migration)",
    ),
    (
        "ecadd",
        re.compile(r"\becadd\b", re.IGNORECASE),
        "smart_contract",
        "ecadd",
        "medium",
        "high",
        "ecadd precompute is secp256k1-based; prefer off-chain ML-DSA-65.",
        "ml-dsa-65",
    ),
    (
        "ecmul",
        re.compile(r"\becmul\b", re.IGNORECASE),
        "smart_contract",
        "ecmul",
        "medium",
        "high",
        "ecmul precompile is secp256k1-based; prefer off-chain ML-DSA-65.",
        "ml-dsa-65",
    ),
    (
        "custodial_kms",
        re.compile(
            r"\bkms\b|\bkey_vault\b|\bkeyvault\b|\bcustodial\b|\bcustody\b|\baws_kms\b"
            r"|\bazure_key_vault\b|\bhosted wallet\b",
            re.IGNORECASE,
        ),
        "custodial_wallet",
        "custodial",
        "high",
        "high",
        "Custodial key management must wrap keys with a post-quantum KEM "
        "(hybrid X25519 + ML-KEM-768) and use an HSM/KMS with PQC support.",
        "hybrid-kem key wrap + HSM/KMS with PQC support",
    ),
    (
        "jwt",
        re.compile(r"\bjwt\b|\bjson web token\b|RS256|ES256", re.IGNORECASE),
        "general",
        "jwt",
        "medium",
        "high",
        "Switch JWT signing to post-quantum signatures (ML-DSA-65) or a hybrid "
        "JOSE construction.",
        "ml-dsa-65 (post-quantum JWT or hybrid JOSE)",
    ),
    (
        "tls",
        re.compile(r"\btls\b|\bssl\b", re.IGNORECASE),
        "general",
        "tls",
        "low",
        "medium",
        "Use TLS 1.3 with the standardized X25519MLKEM768 hybrid key exchange "
        "(retire draft groups such as X25519Kyber768Draft00); TLS protects "
        "transport only, not on-chain or application signatures.",
        "hybrid-kem-v2 (TLS 1.3 hybrid KEM, e.g. X25519MLKEM768)",
    ),
]


# ---------------------------------------------------------------------------
# File/context-aware detectors: dependency manifests, TLS/JWT/SSH configs and
# obsolete draft PQC names. These complement the line regex rules above.
# ---------------------------------------------------------------------------

_MANIFEST_FILES = {
    "package.json", "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "setup.py", "setup.cfg", "pipfile", "cargo.toml", "go.mod", "gemfile",
    "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "pubspec.yaml",
    "vcpkg.json", "conanfile.txt", "conanfile.py",
}


def _package_pattern(name: str) -> re.Pattern[str]:
    escaped = re.escape(name)
    return re.compile(rf"(?i)(?<![A-Za-z0-9_.@/-]){escaped}(?![A-Za-z0-9_-])")


_MANIFEST_PACKAGE_SPECS: list[tuple[str, str]] = [
    ("golang.org/x/crypto", "crypto-dependency"),
    ("pycryptodomex", "crypto-dependency"),
    ("pycryptodome", "crypto-dependency"),
    ("nimbus-jose-jwt", "jwt"),
    ("python-jose", "jwt"),
    ("jsonwebtoken", "jwt"),
    ("ed25519-dalek", "ed25519"),
    ("bouncycastle", "crypto-dependency"),
    ("cryptography", "crypto-dependency"),
    ("pyopenssl", "crypto-dependency"),
    ("node-forge", "crypto-dependency"),
    ("crypto-js", "crypto-dependency"),
    ("native-tls", "crypto-dependency"),
    ("secp256k1", "secp256k1"),
    ("jwcrypto", "jwt"),
    ("joserfc", "jwt"),
    ("authlib", "jwt"),
    ("libsodium", "ed25519"),
    ("tweetnacl", "ed25519"),
    ("pynacl", "ed25519"),
    ("elliptic", "ecdsa"),
    ("ed25519", "ed25519"),
    ("pyjwt", "jwt"),
    ("openssl", "crypto-dependency"),
    ("rustls", "crypto-dependency"),
    ("bcprov", "crypto-dependency"),
    ("ring", "crypto-dependency"),
    ("jose", "jwt"),
    ("rsa", "rsa"),
    ("ecdsa", "ecdsa"),
]

_MANIFEST_PACKAGES: list[tuple[str, re.Pattern[str], str]] = [
    (token, _package_pattern(token), scheme)
    for token, scheme in _MANIFEST_PACKAGE_SPECS
]

_MANIFEST_RECOMMENDATIONS = {
    "rsa": "Replace RSA dependency usage with ML-DSA-65 (FIPS 204) signatures and ML-KEM-768 (FIPS 203) key establishment.",
    "ecdsa": "Migrate elliptic-curve signing from this dependency to ML-DSA-65; keep hybrid signatures during transition.",
    "secp256k1": "Migrate secp256k1 dependency usage to ML-DSA-65 addresses/signatures or a hybrid scheme.",
    "ed25519": "Migrate Ed25519 dependency usage to ML-DSA-65 (FIPS 204) or hybrid signatures.",
    "jwt": "Migrate JWT/JOSE signing to ML-DSA-65 or a hybrid construction; audit dependency PQC support.",
    "crypto-dependency": "Inventory this crypto dependency and plan upgrades to versions/APIs with ML-KEM-768, ML-DSA-65 or hybrid TLS support.",
}

_MANIFEST_SEVERITY = {
    "rsa": "high",
    "ecdsa": "critical",
    "secp256k1": "critical",
    "ed25519": "critical",
    "jwt": "medium",
    "crypto-dependency": "medium",
}

_TLS_LEGACY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:TLSv?1\.[01]\b|TLS[ _-]?1\.[01]\b|TLSv1(?![._0-9])|SSLv[23]\b"
    r"|PROTOCOL_TLSv1(?:_1)?\b)"
)

_JWT_CONFIG_RE = re.compile(
    r"""(?i)["']?(?:alg|algorithm)["']?\s*[:=]\s*["']?"""
    r"""(RS(?:256|384|512)|ES(?:256|384|512)|PS(?:256|384|512)|EdDSA)\b"""
)

_SSH_RE = re.compile(
    r"(?i)(?:ssh-dss|ssh_host_dsa_key|ssh_host_rsa_key|id_dsa|id_rsa"
    r"|diffie-hellman-group\S*|curve25519-sha256|ssh-rsa-cert\S*|ssh-dss-cert\S*"
    r"|ssh-rsa\b|rsa-sha2-\d+)"
)

# X.509 / PEM / OpenSSH key-material detectors. These are intentionally
# conservative: a matching PEM block or OpenSSH key line is flagged as
# classical key material, without attempting to parse ASN.1 or attest the
# actual public-key algorithm inside the file.
_PEM_CERTIFICATE_RE = re.compile(
    r"-----BEGIN (?:TRUSTED |X509 )?(?:CERTIFICATE|CERTIFICATE REQUEST|X509 CRL)-----"
)
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----"
)
_OPENSSH_PUBLIC_KEY_RE = re.compile(
    r"""(?:^|[\s"'])(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519)"""
    r"""\s+[A-Za-z0-9+/]{20,}={0,2}(?=$|[\s"'])""",
    re.IGNORECASE,
)

_OBSOLETE_RULES: list[tuple[str, re.Pattern[str], str, str, str]] = [
    (
        "obsolete_hybrid_draft",
        re.compile(r"(?i)(?<![A-Za-z0-9])X25519Kyber768(?:Draft00)?\b"),
        "obsolete-hybrid",
        "Replace the obsolete X25519Kyber768Draft00 group with the standardized X25519MLKEM768 hybrid TLS 1.3 group.",
        "X25519MLKEM768",
    ),
    (
        "kyber_draft",
        re.compile(r"(?i)(?<![A-Za-z0-9])Kyber(?:512|768|1024)\b"),
        "kyber-draft",
        "Replace draft Kyber naming/usage with standardized ML-KEM-768 (FIPS 203) or hybrid-kem-v2.",
        "ML-KEM-768 (FIPS 203) / hybrid-kem-v2",
    ),
    (
        "dilithium_draft",
        re.compile(r"(?i)(?<![A-Za-z0-9])Dilithium[2345]?\b"),
        "dilithium-draft",
        "Replace draft Dilithium naming/usage with standardized ML-DSA-65 (FIPS 204).",
        "ML-DSA-65 (FIPS 204)",
    ),
]


@dataclass
class PQCFinding:
    file: str
    line: int
    scheme: str
    category: str
    severity: str
    quantum_risk: str
    message: str
    recommendation: str
    migration_target: str
    code: str
    rule: str
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "scheme": self.scheme,
            "category": self.category,
            "severity": self.severity,
            "quantum_risk": self.quantum_risk,
            "message": self.message,
            "recommendation": self.recommendation,
            "migration_target": self.migration_target,
            "code": self.code,
            "rule": self.rule,
            "detail": self.detail,
            "quantum_broken": self.scheme in QUANTUM_BROKEN,
        }


def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def _iter_code_files(root: Path):
    """Yield (path, rel_posix, text) for scannable text files under *root*."""
    root = Path(root)
    if root.is_file():
        if root.suffix.lower() in SKIP_EXT:
            return
        try:
            data = root.read_bytes()
        except OSError:
            return
        if _looks_binary(data):
            return
        yield root, root.name, data.decode("utf-8", errors="replace")
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.suffix.lower() in SKIP_EXT:
                continue
            try:
                data = file_path.read_bytes()
            except OSError:
                continue
            if _looks_binary(data):
                continue
            yield (
                file_path,
                file_path.relative_to(root).as_posix(),
                data.decode("utf-8", errors="replace"),
            )


def scan_path(path: str | Path, logger: Logger | None = None) -> dict[str, Any]:
    """Scan *path* for quantum-vulnerable cryptography; return a report dict."""
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise CivilizationError(f"Path does not exist: {root}")

    logger = logger or Logger(prefix="PQC")
    findings: list[PQCFinding] = []
    files_scanned = 0
    manifest_packages: set[str] = set()
    plugin_rules = plugins.load_scanner_rules(logger=logger)
    plugin_metadata = plugins.plugin_load_report()

    for file_path, rel, text in _iter_code_files(root):
        files_scanned += 1
        is_manifest = file_path.name.lower() in _MANIFEST_FILES
        in_pem_block = False
        for lineno, line in enumerate(text.splitlines(), 1):
            code = line.strip()
            line_schemes: set[str] = set()
            key_material_line = False

            # Skip PEM/OpenSSH private key body lines (base64 payload): they
            # are not code and could otherwise match token rules by accident.
            if in_pem_block:
                if line.lstrip().startswith("-----END "):
                    in_pem_block = False
                continue

            # X.509 / PEM / OpenSSH key material takes precedence over the
            # generic token and SSH-config rules on the same line (for example
            # "BEGIN RSA PRIVATE KEY" must not also count as an RSA token).
            pem_cert = _PEM_CERTIFICATE_RE.search(line)
            pem_key = _PEM_PRIVATE_KEY_RE.search(line)
            openssh_pub = _OPENSSH_PUBLIC_KEY_RE.search(line)
            if pem_cert or pem_key:
                if (
                    code.startswith("-----BEGIN ")
                    and code.endswith("-----")
                    and "-----END " not in code
                ):
                    in_pem_block = True
            if pem_cert:
                key_material_line = True
                line_schemes.add("x509")
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme="x509",
                        category="certificate",
                        severity="high",
                        quantum_risk="high",
                        message=f"x509_certificate detected on line {lineno}: {code[:120]}",
                        recommendation=(
                            "Inventory this X.509 certificate or CSR and reissue it with "
                            "ML-DSA-65 (or hybrid) signatures; migrate trust anchors and CRLs."
                        ),
                        migration_target=SCHEME_TO_REPLACEMENT["x509"],
                        code=code,
                        rule="x509_certificate",
                        detail=pem_cert.group(0),
                    )
                )
            elif pem_key:
                key_material_line = True
                detail = pem_key.group(0)
                if "OPENSSH" in detail:
                    scheme = "ssh"
                    rule = "ssh_key_material"
                    category = "key_material"
                    recommendation = (
                        "Rotate this OpenSSH private key to ML-DSA-65 and prefer "
                        "mlkem768x25519-sha256 key exchange where supported."
                    )
                else:
                    scheme = "x509"
                    rule = "x509_key_material"
                    category = "key_material"
                    recommendation = (
                        "Replace this PEM/PKCS#8 private key with ML-DSA-65 (signing) or "
                        "ML-KEM-768 / hybrid-kem-v2 (key agreement) key material; rotate keys "
                        "that may have been exposed."
                    )
                line_schemes.add(scheme)
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme=scheme,
                        category=category,
                        severity="high",
                        quantum_risk="high",
                        message=f"{rule} detected on line {lineno}: {code[:120]}",
                        recommendation=recommendation,
                        migration_target=SCHEME_TO_REPLACEMENT[scheme],
                        code=code,
                        rule=rule,
                        detail=detail,
                    )
                )
            elif openssh_pub:
                key_material_line = True
                key_type = openssh_pub.group(1).lower()
                line_schemes.add("ssh")
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme="ssh",
                        category="key_material",
                        severity="high",
                        quantum_risk="high",
                        message=f"ssh_key_material detected on line {lineno}: {code[:120]}",
                        recommendation=(
                            "Rotate this OpenSSH public key to ML-DSA-65 and remove "
                            "ssh-rsa/ssh-dss/ecdsa-* authorized keys after migration."
                        ),
                        migration_target=SCHEME_TO_REPLACEMENT["ssh"],
                        code=code,
                        rule="ssh_key_material",
                        detail=key_type,
                    )
                )

            # SSH config/key algorithm references take precedence over generic
            # token rules on the same span (e.g. "ssh-rsa" is an SSH finding).
            ssh_match = None if key_material_line else _SSH_RE.search(line)
            if ssh_match:
                line_schemes.add("ssh")
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme="ssh",
                        category="protocol",
                        severity="high",
                        quantum_risk="high",
                        message=f"ssh_config detected on line {lineno}: {code[:120]}",
                        recommendation=(
                            "Migrate SSH host/user keys to ML-DSA-65 and key exchange to "
                            "mlkem768x25519-sha256; remove ssh-rsa/ssh-dss/id_rsa and "
                            "diffie-hellman-group*."
                        ),
                        migration_target=SCHEME_TO_REPLACEMENT["ssh"],
                        code=code,
                        rule="ssh_config",
                        detail=ssh_match.group(0),
                    )
                )

            # Dependency manifests: inventory crypto libraries and classical
            # algorithms. Manifest findings take precedence over generic token
            # rules for the same scheme on the same line (no double counting).
            if is_manifest:
                for _token, pkg_pattern, pkg_scheme in _MANIFEST_PACKAGES:
                    match = pkg_pattern.search(line)
                    if not match:
                        continue
                    package = match.group(0).lower()
                    manifest_packages.add(package)
                    if pkg_scheme in line_schemes:
                        continue
                    line_schemes.add(pkg_scheme)
                    findings.append(
                        PQCFinding(
                            file=rel,
                            line=lineno,
                            scheme=pkg_scheme,
                            category="dependency",
                            severity=_MANIFEST_SEVERITY[pkg_scheme],
                            quantum_risk="high" if pkg_scheme in QUANTUM_BROKEN else "medium",
                            message=(
                                f"manifest_dependency detected on line {lineno}: "
                                f"{code[:120]}"
                            ),
                            recommendation=f"{_MANIFEST_RECOMMENDATIONS[pkg_scheme]} Dependency: {package}.",
                            migration_target=SCHEME_TO_REPLACEMENT[pkg_scheme],
                            code=code,
                            rule="manifest_dependency",
                            detail=package,
                        )
                    )

            for rule_name, pattern, category, scheme, severity, risk, recommendation, migration in _RULES:
                if key_material_line:
                    break
                match = pattern.search(line)
                if not match:
                    continue
                if (
                    ssh_match
                    and ssh_match.start() <= match.start()
                    and match.end() <= ssh_match.end()
                ):
                    continue
                if is_manifest and scheme in line_schemes:
                    continue
                line_schemes.add(scheme)
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme=scheme,
                        category=category,
                        severity=severity,
                        quantum_risk=risk,
                        message=f"{rule_name} detected on line {lineno}: {code[:120]}",
                        recommendation=recommendation,
                        migration_target=migration,
                        code=code,
                        rule=rule_name,
                    )
                )

            # Optional entry-point plugin rules (after core rules, before draft names).
            for plugin_rule in plugin_rules:
                if plugin_rule.path_pattern is not None and not plugin_rule.path_pattern.search(rel):
                    continue
                match = plugin_rule.pattern.search(line)
                if not match or plugin_rule.scheme in line_schemes:
                    continue
                line_schemes.add(plugin_rule.scheme)
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme=plugin_rule.scheme,
                        category=plugin_rule.category,
                        severity=plugin_rule.severity,
                        quantum_risk=plugin_rule.quantum_risk,
                        message=f"{plugin_rule.rule} detected on line {lineno}: {code[:120]}",
                        recommendation=plugin_rule.recommendation,
                        migration_target=plugin_rule.migration_target,
                        code=code,
                        rule=plugin_rule.rule,
                        detail=match.group(0),
                    )
                )

            # Obsolete draft PQC names (first matching family only).
            for rule_name, pattern, scheme, recommendation, migration in _OBSOLETE_RULES:
                match = pattern.search(line)
                if match:
                    line_schemes.add(scheme)
                    findings.append(
                        PQCFinding(
                            file=rel,
                            line=lineno,
                            scheme=scheme,
                            category="general",
                            severity="medium",
                            quantum_risk="low",
                            message=f"{rule_name} detected on line {lineno}: {code[:120]}",
                            recommendation=recommendation,
                            migration_target=migration,
                            code=code,
                            rule=rule_name,
                            detail=match.group(0),
                        )
                    )
                    break

            # Legacy TLS versions in configuration/source.
            match = _TLS_LEGACY_RE.search(line)
            if match and "tls-legacy" not in line_schemes:
                line_schemes.add("tls-legacy")
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme="tls-legacy",
                        category="protocol",
                        severity="high",
                        quantum_risk="high",
                        message=f"tls_legacy_config detected on line {lineno}: {code[:120]}",
                        recommendation=(
                            "Disable TLS 1.0/1.1/SSLv2/SSLv3 and require TLS 1.3 with "
                            "X25519MLKEM768 hybrid key exchange."
                        ),
                        migration_target=SCHEME_TO_REPLACEMENT["tls-legacy"],
                        code=code,
                        rule="tls_legacy_config",
                        detail=match.group(0),
                    )
                )

            # Classical asymmetric algorithms in JWT configuration.
            match = _JWT_CONFIG_RE.search(line)
            if match and "jwt" not in line_schemes:
                line_schemes.add("jwt")
                findings.append(
                    PQCFinding(
                        file=rel,
                        line=lineno,
                        scheme="jwt",
                        category="general",
                        severity="medium",
                        quantum_risk="high",
                        message=f"jwt_config detected on line {lineno}: {code[:120]}",
                        recommendation=(
                            "Replace classical asymmetric JWT algorithms (RS*/ES*/PS*/EdDSA) "
                            "with ML-DSA-65 or a hybrid JOSE construction."
                        ),
                        migration_target=SCHEME_TO_REPLACEMENT["jwt"],
                        code=code,
                        rule="jwt_config",
                        detail=match.group(1),
                    )
                )

    schemes = sorted({f.scheme for f in findings})
    categories = sorted({f.category for f in findings})
    overall_risk = max(
        (f.severity for f in findings),
        key=lambda severity: _SEVERITY_RANK.get(severity, 0),
        default="none",
    )
    quantum_broken_count = sum(1 for f in findings if f.scheme in QUANTUM_BROKEN)

    report = {
        "status": "ok",
        "scanned": str(root),
        "scanned_at": now(),
        "files_scanned": files_scanned,
        "findings": [f.as_dict() for f in findings],
        "schemes_detected": schemes,
        "categories_detected": categories,
        "quantum_risk": overall_risk,
        "quantum_broken_count": quantum_broken_count,
        "finding_count": len(findings),
        "manifest_packages": sorted(manifest_packages),
        "plugin_rules": [rule.rule for rule in plugin_rules],
        "plugins": plugin_metadata,
        "pqc_policy": pqc_policy.policy_summary(),
        "summary": {
            "by_scheme": {s: sum(1 for f in findings if f.scheme == s) for s in schemes},
            "by_category": {c: sum(1 for f in findings if f.category == c) for c in categories},
            "by_severity": {
                sev: sum(1 for f in findings if f.severity == sev) for sev in ("critical", "high", "medium", "low")
            },
        },
        "note": "Pattern-based risk classification; review each finding with maintainers.",
    }
    logger.info(
        f"PQC scan: {files_scanned} file(s), {len(findings)} finding(s), "
        f"quantum risk={overall_risk}, schemes={', '.join(schemes) or 'none'}"
    )
    return report


# ---------------------------------------------------------------------------
# Migration planner
# ---------------------------------------------------------------------------

# Rough effort model for migration planning. These numbers are planning aids
# (hours of engineering work), not delivery commitments; they scale priority
# and category impact and add a small increment per additional finding.
_EFFORT_BASE_HOURS = {"critical": 40, "high": 24, "medium": 12, "low": 4}
_EFFORT_CATEGORY_MULTIPLIER = {
    "blockchain": 1.5,
    "custodial_wallet": 2.0,
    "smart_contract": 2.0,
    "wallet": 1.5,
    "protocol": 1.5,
    "certificate": 1.0,
    "key_material": 1.0,
    "general": 1.0,
    "dependency": 0.5,
}


def _estimate_effort(priority: str, categories: list[str], finding_count: int) -> dict[str, Any]:
    base = _EFFORT_BASE_HOURS.get(priority, 12)
    multiplier = max(
        (_EFFORT_CATEGORY_MULTIPLIER.get(category, 1.0) for category in categories),
        default=1.0,
    )
    extra = min(max(int(finding_count) - 1, 0), 10) * 1.0
    hours = max(1, int(round(base * multiplier + extra)))
    low = max(1, int(round(hours * 0.7)))
    high = max(low, int(round(hours * 1.5)))
    if hours <= 8:
        size = "small"
    elif hours <= 24:
        size = "medium"
    elif hours <= 60:
        size = "large"
    else:
        size = "very-large"
    return {
        "size": size,
        "estimated_hours": hours,
        "range_hours": [low, high],
        "basis": (
            f"priority={priority}, categories={','.join(sorted(categories)) or 'general'}, "
            f"findings={finding_count}"
        ),
    }


def _build_effort_summary(migrations: list[dict[str, Any]]) -> dict[str, Any]:
    by_priority: dict[str, int] = {}
    by_scheme: dict[str, int] = {}
    total_low = 0
    total_high = 0
    for migration in migrations:
        effort = migration.get("effort") or {}
        hours = int(effort.get("estimated_hours", 0))
        low, high = effort.get("range_hours") or [hours, hours]
        total_low += int(low)
        total_high += int(high)
        priority = str(migration.get("priority") or "medium")
        by_priority[priority] = by_priority.get(priority, 0) + hours
        by_scheme[str(migration.get("scheme") or "unknown")] = hours
    return {
        "total_hours": sum(by_scheme.values()),
        "range_hours": [total_low, total_high],
        "by_priority": by_priority,
        "by_scheme": by_scheme,
        "note": (
            "Rough planning estimate in engineering hours based on priority, category impact, "
            "and finding count. Not a delivery commitment; validate with maintainers."
        ),
    }


def plan_migration(scan_report: dict[str, Any]) -> dict[str, Any]:
    """Turn a scan report into an ordered post-quantum migration plan."""
    findings = scan_report.get("findings") or []
    schemes = scan_report.get("schemes_detected") or []
    migrations: list[dict[str, Any]] = []
    seen: set[str] = set()

    # Order migrations by quantum impact and priority.
    for scheme in schemes:
        if scheme in seen:
            continue
        seen.add(scheme)
        replacement = SCHEME_TO_REPLACEMENT.get(scheme, "review manually")
        priority = DEFAULT_PRIORITY.get(scheme, "medium")
        scheme_findings = [f for f in findings if f["scheme"] == scheme]
        categories = sorted({f["category"] for f in scheme_findings})
        migrations.append(
            {
                "scheme": scheme,
                "replacement": replacement,
                "priority": priority,
                "quantum_broken": scheme in QUANTUM_BROKEN,
                "finding_count": len(scheme_findings),
                "categories": categories,
                "description": (
                    f"Replace {scheme} usage ({len(scheme_findings)} hit(s)) with "
                    f"{replacement}."
                ),
                "example": _migration_example(scheme, replacement),
                "effort": _estimate_effort(priority, categories, len(scheme_findings)),
            }
        )

    migrations.sort(key=lambda m: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(m["priority"], 9))

    return {
        "status": "ok",
        "planned_at": now(),
        "quantum_risk": scan_report.get("quantum_risk", "none"),
        "quantum_broken_count": scan_report.get("quantum_broken_count", 0),
        "total_findings": scan_report.get("finding_count", 0),
        "schemes_detected": schemes,
        "manifest_packages": scan_report.get("manifest_packages", []),
        "migrations": migrations,
        "effort_summary": _build_effort_summary(migrations),
        "recommended_address_scheme": "ml-dsa-65",
        "recommended_kem": "hybrid-kem",
        "recommended_kem_v2": "hybrid-kem-v2",
        "recommended_tls_group": "X25519MLKEM768",
        "steps": _plan_steps(migrations),
        "note": "Production migration should use audited PQC libraries and HSM/KMS.",
    }


def _migration_example(scheme: str, replacement: str) -> str:
    examples = {
        "secp256k1": (
            "from civilization.pqc_backend import generate_keypair, sign, verify\n"
            "pk, sk = generate_keypair('ml-dsa-65')\n"
            "sig = sign('ml-dsa-65', sk, message, ctx=b'wallet')\n"
            "assert verify('ml-dsa-65', pk, message, sig, ctx=b'wallet')"
        ),
        "ecdsa": (
            "from civilization.pqc_backend import generate_keypair, sign, verify\n"
            "pk, sk = generate_keypair('ml-dsa-65')\n"
            "# Replace ecdsa.sign/verify with sign/verify using ctx for domain separation"
        ),
        "ed25519": (
            "from civilization.pqc_backend import generate_keypair, sign, verify\n"
            "pk, sk = generate_keypair('ml-dsa-65')\n"
            "# Keep both Ed25519 and ML-DSA-65 signatures during hybrid transition"
        ),
        "ecdh": (
            "from civilization.pqc_backend import generate_keypair, encapsulate, decapsulate\n"
            "pk, sk = generate_keypair('hybrid-kem-v2')\n"
            "shared_sender, ct = encapsulate('hybrid-kem-v2', pk)\n"
            "assert decapsulate('hybrid-kem-v2', sk, ct) == shared_sender"
        ),
        "dh": (
            "from civilization.pqc_backend import generate_keypair, encapsulate, decapsulate\n"
            "pk, sk = generate_keypair('hybrid-kem-v2')\n"
            "shared_sender, ct = encapsulate('hybrid-kem-v2', pk)\n"
            "assert decapsulate('hybrid-kem-v2', sk, ct) == shared_sender"
        ),
        "rsa": (
            "from civilization.pqc_backend import generate_keypair, sign, verify\n"
            "pk, sk = generate_keypair('ml-dsa-65')  # signatures\n"
            "# Use ml-kem-768 or hybrid-kem-v2 for encryption/KEM (do not reuse signing keys)"
        ),
        "bip32": (
            "from civilization.pqcrypto import derive_address\n"
            "addr = derive_address(public_key, 'ml-dsa-65')"
        ),
        "bip39": (
            "from civilization.pqcrypto import derive_address\n"
            "# Derive a post-quantum address from restored seed material with domain separation\n"
            "addr = derive_address(public_key, 'ml-dsa-65')"
        ),
        "ecrecover": (
            "# Move signature verification off-chain to ML-DSA-65, or gate a\n"
            "# PQC-compatible verifier behind a new precompile / contract; audit replay domains"
        ),
        "ecadd": (
            "# Replace on-chain secp256k1 point addition with off-chain ML-DSA-65 verification"
        ),
        "ecmul": (
            "# Replace on-chain secp256k1 scalar multiplication with off-chain ML-DSA-65 verification"
        ),
        "custodial": (
            "from civilization.pqc_backend import generate_keypair, encrypt, decrypt\n"
            "pk, sk = generate_keypair('hybrid-kem-v2')\n"
            "envelope = encrypt(key_material, pk, scheme='hybrid-kem-v2', aad=b'custodial-vault')\n"
            "assert decrypt(envelope, sk, aad=b'custodial-vault') == key_material"
        ),
        "jwt": (
            "from civilization.pqc_backend import generate_keypair, sign, verify\n"
            "pk, sk = generate_keypair('ml-dsa-65')\n"
            "# Replace RS256/ES256 JWT signatures with ML-DSA-65 or hybrid JOSE"
        ),
        "tls": (
            "# Require TLS 1.3 and the standardized X25519MLKEM768 hybrid group\n"
            "# nginx: ssl_protocols TLSv1.3;\n"
            "# OpenSSL: -groups X25519MLKEM768 (retire X25519Kyber768Draft00)"
        ),
        "tls-legacy": (
            "# Disable TLS 1.0/1.1/SSLv3 and require TLS 1.3\n"
            "# Enable hybrid key exchange: X25519MLKEM768 (OpenSSL 3.5+)"
        ),
        "ssh": (
            "# sshd_config: replace rsa-sha2/ssh-rsa host and user keys with ML-DSA-65\n"
            "# Prefer hybrid KEX: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"
        ),
        "obsolete-hybrid": (
            "# Replace draft X25519Kyber768Draft00 with the standardized X25519MLKEM768 group\n"
            "# OpenSSL: -groups X25519MLKEM768; verify client/server support before rollout"
        ),
        "kyber-draft": (
            "# Replace draft Kyber naming/APIs with ML-KEM-768 (FIPS 203) or hybrid-kem-v2\n"
            "from civilization.pqc_backend import generate_keypair, encapsulate, decapsulate"
        ),
        "dilithium-draft": (
            "# Replace draft Dilithium naming/APIs with ML-DSA-65 (FIPS 204)\n"
            "from civilization.pqc_backend import generate_keypair, sign, verify"
        ),
        "crypto-dependency": (
            "# Inventory crypto dependency usage and upgrade to versions exposing\n"
            "# ML-KEM-768, ML-DSA-65, X25519MLKEM768 and hybrid APIs; re-scan after upgrade"
        ),
        "x509": (
            "# Reissue X.509 certificates/CSRs with ML-DSA-65 (or hybrid) keys and signatures\n"
            "# Inventory PEM keys, rotate exposed private keys, and update trust anchors/CRLs\n"
            "# Keep classical + PQ trust paths during the transition"
        ),
    }
    return examples.get(scheme, "Review and replace with a post-quantum alternative.")


def _plan_steps(migrations: list[dict[str, Any]]) -> list[str]:
    steps: list[str] = []
    if not migrations:
        steps.append("No quantum-vulnerable schemes detected; no migration required.")
        return steps
    steps.append("1. Inventory every quantum-vulnerable key, address, protocol setting, dependency and custodial vault.")
    steps.append("2. Generate ML-DSA-65 (FIPS 204) signing keys and ML-KEM-768 (FIPS 203) "
                 "encapsulation keys for each migration target.")
    steps.append("3. Run a hybrid transition: keep classical signatures and add "
                 "post-quantum signatures/encapsulation in parallel (e.g. hybrid-kem-v2, "
                 "X25519MLKEM768 for TLS).")
    steps.append("4. Derive post-quantum addresses with derive_address(scheme='ml-dsa-65').")
    steps.append("5. Wrap custodial keys with hybrid-kem-v2 (X25519 + ML-KEM-768) envelopes.")
    steps.append("6. Test round-trip, tamper rejection, and determinism before mainnet.")
    return steps


def _plan_step_text(step: str) -> str:
    return re.sub(r"^\s*\d+\.\s*", "", str(step)).strip()


def _md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_plan_markdown(plan: dict[str, Any]) -> str:
    """Render a migration plan dict as standalone Markdown."""
    migrations = list(plan.get("migrations") or [])
    effort = plan.get("effort_summary") or {}
    range_hours = effort.get("range_hours") or [0, 0]
    schemes = plan.get("schemes_detected") or []
    lines: list[str] = [
        "# Post-Quantum Migration Plan",
        "",
        f"- **Quantum risk:** `{plan.get('quantum_risk', 'none')}`",
        f"- **Findings:** {plan.get('total_findings', 0)} "
        f"({plan.get('quantum_broken_count', 0)} quantum-broken)",
        f"- **Schemes:** {', '.join(f'`{s}`' for s in schemes) if schemes else 'none'}",
        f"- **Estimated effort:** ~{effort.get('total_hours', 0)} h "
        f"(range {range_hours[0]}-{range_hours[1]} h) — rough planning estimate",
        f"- **Planned at:** {plan.get('planned_at', '-')}",
        "",
        "## Migrations",
        "",
    ]
    if not migrations:
        lines += ["No quantum-vulnerable schemes were detected; no migration is required.", ""]
    else:
        lines += [
            "| Priority | Scheme | Findings | Replacement | Effort (h) |",
            "| :--- | :--- | ---: | :--- | ---: |",
        ]
        for migration in migrations:
            item_effort = migration.get("effort") or {}
            lines.append(
                "| {priority} | `{scheme}` | {count} | {replacement} | {hours} |".format(
                    priority=_md_cell(migration.get("priority", "")),
                    scheme=_md_cell(migration.get("scheme", "")),
                    count=migration.get("finding_count", 0),
                    replacement=_md_cell(migration.get("replacement", "")),
                    hours=item_effort.get("estimated_hours", 0),
                )
            )
        lines.append("")
        lines += ["## Migration details", ""]
        for index, migration in enumerate(migrations, 1):
            item_effort = migration.get("effort") or {}
            item_range = item_effort.get("range_hours") or [0, 0]
            categories = ", ".join(migration.get("categories") or []) or "-"
            lines += [
                f"### {index}. `{migration.get('scheme', '')}` ({migration.get('priority', '')})",
                "",
                f"- **Replacement:** {migration.get('replacement', '')}",
                f"- **Categories:** {categories}",
                f"- **Findings:** {migration.get('finding_count', 0)}",
                f"- **Effort:** {item_effort.get('estimated_hours', 0)} h "
                f"(range {item_range[0]}-{item_range[1]} h, size {item_effort.get('size', '-')})",
                f"- **Estimate basis:** {item_effort.get('basis', '-')}",
                f"- **Quantum broken:** {'yes' if migration.get('quantum_broken') else 'no'}",
                "",
                str(migration.get("description") or ""),
                "",
                "```python",
                str(migration.get("example") or "").rstrip(),
                "```",
                "",
            ]
    effort_priority = effort.get("by_priority") or {}
    if migrations and effort_priority:
        lines += ["### Effort by priority", ""]
        for priority, hours in effort_priority.items():
            lines.append(f"- **{priority}:** {hours} h")
        lines.append("")
    lines += ["## Migration steps", ""]
    for step in plan.get("steps") or []:
        lines.append(f"- {_plan_step_text(step)}")
    lines.append("")
    manifest_packages = plan.get("manifest_packages") or []
    if manifest_packages:
        lines += ["## Manifest dependencies", ""]
        for package in manifest_packages:
            lines.append(f"- `{package}`")
        lines.append("")
    lines += [
        "## Notes and limitations",
        "",
        f"- {plan.get('note', '')}",
        f"- {effort.get('note', '')}",
        "- Scanner findings are pattern-based; validate each migration with the project maintainers "
        "and use audited PQC libraries, HSM/KMS, or vendor-supported implementations in production.",
        "",
    ]
    return "\n".join(lines) + "\n"


def render_plan_html(plan: dict[str, Any]) -> str:
    """Render a migration plan dict as a self-contained HTML document."""
    esc = lambda value: html.escape(str(value), quote=True)  # noqa: E731
    migrations = list(plan.get("migrations") or [])
    effort = plan.get("effort_summary") or {}
    range_hours = effort.get("range_hours") or [0, 0]
    schemes = plan.get("schemes_detected") or []
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Post-Quantum Migration Plan — {esc(plan.get('quantum_risk', 'none'))} risk</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;"
        "margin:2rem auto;padding:0 1rem;line-height:1.5;color:#1f2933}",
        "h1,h2,h3{line-height:1.25}table{border-collapse:collapse;width:100%;margin:1rem 0}",
        "th,td{border:1px solid #cbd2d9;padding:.4rem .55rem;text-align:left;vertical-align:top}",
        "th{background:#f0f4f8}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}",
        "pre{background:#f0f4f8;padding:.8rem;overflow:auto;border-radius:6px}",
        ".muted{color:#52606d}.badge{display:inline-block;padding:.1rem .45rem;border-radius:999px;"
        "background:#e4e7eb;font-size:.85em}",
        "</style>",
        "</head>",
        "<body>",
        "<h1>Post-Quantum Migration Plan</h1>",
        '<p class="muted">',
        f"<strong>Quantum risk:</strong> {esc(plan.get('quantum_risk', 'none'))} &middot; "
        f"<strong>Findings:</strong> {esc(plan.get('total_findings', 0))} "
        f"({esc(plan.get('quantum_broken_count', 0))} quantum-broken) &middot; "
        f"<strong>Estimated effort:</strong> ~{esc(effort.get('total_hours', 0))} h "
        f"(range {esc(range_hours[0])}-{esc(range_hours[1])} h, rough estimate) &middot; "
        f"<strong>Planned at:</strong> {esc(plan.get('planned_at', '-'))}",
        "</p>",
        "<p><strong>Schemes:</strong> "
        + (", ".join(f"<code>{esc(scheme)}</code>" for scheme in schemes) if schemes else "none")
        + "</p>",
        "<h2>Migrations</h2>",
    ]
    if not migrations:
        parts.append("<p>No quantum-vulnerable schemes were detected; no migration is required.</p>")
    else:
        parts += [
            "<table>",
            "<thead><tr><th>Priority</th><th>Scheme</th><th>Findings</th>"
            "<th>Replacement</th><th>Effort (h)</th></tr></thead>",
            "<tbody>",
        ]
        for migration in migrations:
            item_effort = migration.get("effort") or {}
            parts.append(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    esc(migration.get("priority", "")),
                    esc(migration.get("scheme", "")),
                    esc(migration.get("finding_count", 0)),
                    esc(migration.get("replacement", "")),
                    esc(item_effort.get("estimated_hours", 0)),
                )
            )
        parts += ["</tbody>", "</table>", "<h2>Migration details</h2>"]
        for index, migration in enumerate(migrations, 1):
            item_effort = migration.get("effort") or {}
            item_range = item_effort.get("range_hours") or [0, 0]
            categories = ", ".join(migration.get("categories") or []) or "-"
            parts += [
                f"<h3>{index}. <code>{esc(migration.get('scheme', ''))}</code> "
                f"<span class=\"badge\">{esc(migration.get('priority', ''))}</span></h3>",
                "<ul>",
                f"<li><strong>Replacement:</strong> {esc(migration.get('replacement', ''))}</li>",
                f"<li><strong>Categories:</strong> {esc(categories)}</li>",
                f"<li><strong>Findings:</strong> {esc(migration.get('finding_count', 0))}</li>",
                f"<li><strong>Effort:</strong> {esc(item_effort.get('estimated_hours', 0))} h "
                f"(range {esc(item_range[0])}-{esc(item_range[1])} h, "
                f"size {esc(item_effort.get('size', '-'))})</li>",
                f"<li><strong>Estimate basis:</strong> {esc(item_effort.get('basis', '-'))}</li>",
                f"<li><strong>Quantum broken:</strong> "
                f"{'yes' if migration.get('quantum_broken') else 'no'}</li>",
                "</ul>",
                f"<p>{esc(migration.get('description', ''))}</p>",
                f"<pre><code>{esc(str(migration.get('example') or '').rstrip())}</code></pre>",
            ]
        effort_priority = effort.get("by_priority") or {}
        if effort_priority:
            parts.append("<h3>Effort by priority</h3>")
            parts.append("<ul>")
            for priority, hours in effort_priority.items():
                parts.append(f"<li><strong>{esc(priority)}:</strong> {esc(hours)} h</li>")
            parts.append("</ul>")
    parts += ["<h2>Migration steps</h2>", "<ol>"]
    for step in plan.get("steps") or []:
        parts.append(f"<li>{esc(_plan_step_text(step))}</li>")
    parts.append("</ol>")
    manifest_packages = plan.get("manifest_packages") or []
    if manifest_packages:
        parts.append("<h2>Manifest dependencies</h2>")
        parts.append("<ul>")
        for package in manifest_packages:
            parts.append(f"<li><code>{esc(package)}</code></li>")
        parts.append("</ul>")
    parts += [
        "<h2>Notes and limitations</h2>",
        "<ul>",
        f"<li>{esc(plan.get('note', ''))}</li>",
        f"<li>{esc(effort.get('note', ''))}</li>",
        "<li>Scanner findings are pattern-based; validate each migration with the project "
        "maintainers and use audited PQC libraries, HSM/KMS, or vendor-supported implementations "
        "in production.</li>",
        "</ul>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts) + "\n"


def write_plan_markdown(plan: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Write a Markdown migration plan report and return a summary."""
    text = render_plan_markdown(plan)
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    return {"path": str(target), "bytes": len(text.encode("utf-8"))}


def write_plan_html(plan: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Write a self-contained HTML migration plan report and return a summary."""
    text = render_plan_html(plan)
    target = Path(path).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")
    return {"path": str(target), "bytes": len(text.encode("utf-8"))}


# ---------------------------------------------------------------------------
# Scaffold / Work Order generation
# ---------------------------------------------------------------------------

_BRIDGE_PY = '''"""Post-quantum migration bridge.

This file is generated by ``civilization pqc draft``. It shows how to replace
quantum-vulnerable classical schemes with post-quantum alternatives:

* Signatures: ML-DSA-65 (FIPS 204)
* Key agreement / encryption: hybrid X25519 + ML-KEM-768 (FIPS 203)
* Addresses: versioned checksummed ``pqc1...`` addresses

Operations go through :mod:`civilization.pqc_backend`, which uses a native
backend (``pqcrypto``/PQClean or ``oqs``/liboqs) when installed and falls back
to the dependency-free pure-Python reference implementation otherwise. The
reference fallback is **not constant-time, not audited, and not FIPS-validated**;
use an audited library or HSM/KMS for production funds.
"""

from __future__ import annotations

from civilization import pqc_backend
from civilization.pqcrypto import derive_address, open_sealed, seal


def generate_signing_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 (FIPS 204) signing keypair to replace ECDSA/Ed25519."""
    return pqc_backend.generate_keypair("ml-dsa-65", seed=seed, backend="auto")


def sign_message(secret_key: bytes, message: bytes, ctx: bytes = b"wallet") -> bytes:
    """Sign *message* with ML-DSA-65 (context-string separated per use)."""
    return pqc_backend.sign(
        "ml-dsa-65", secret_key, message, ctx=ctx, deterministic=True, backend="auto"
    )


def verify_signature(public_key: bytes, message: bytes, signature: bytes, ctx: bytes = b"wallet") -> bool:
    """Verify an ML-DSA-65 signature."""
    return pqc_backend.verify(
        "ml-dsa-65", public_key, message, signature, ctx=ctx, backend="auto"
    )


def generate_kem_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate a hybrid X25519 + ML-KEM-768 keypair to replace ECDH/RSA-KEM."""
    return pqc_backend.generate_keypair("hybrid-kem", seed=seed, backend="auto")


def encapsulate(public_key: bytes, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Encapsulate a shared secret to *public_key*."""
    return pqc_backend.encapsulate("hybrid-kem", public_key, seed=seed, backend="auto")


def decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate *ciphertext* with *secret_key*."""
    return pqc_backend.decapsulate("hybrid-kem", secret_key, ciphertext, backend="auto")


def derive_pqc_address(public_key: bytes, scheme: str = "ml-dsa-65") -> str:
    """Derive a checksummed post-quantum address from a public key."""
    return derive_address(public_key, scheme)


def wrap_custodial_key(shared_secret: bytes, key_material: bytes, aad: bytes = b"custodial-vault") -> bytes:
    """Encrypt *key_material* under a KEM shared secret (reference KEM-DEM envelope)."""
    return seal(shared_secret, key_material, aad=aad)


def unwrap_custodial_key(shared_secret: bytes, envelope: bytes, aad: bytes = b"custodial-vault") -> bytes:
    """Decrypt and authenticate a custodial key envelope."""
    return open_sealed(shared_secret, envelope, aad=aad)


def ml_kem_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an ML-KEM-768 (FIPS 203) encapsulation keypair."""
    return pqc_backend.generate_keypair("ml-kem-768", seed=seed, backend="auto")


def ml_kem_wrap(public_key: bytes, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """ML-KEM-768 encapsulate: returns (shared_secret, ciphertext)."""
    return pqc_backend.encapsulate("ml-kem-768", public_key, seed=seed, backend="auto")


def ml_kem_unwrap(secret_key: bytes, ciphertext: bytes) -> bytes:
    """ML-KEM-768 decapsulate."""
    return pqc_backend.decapsulate("ml-kem-768", secret_key, ciphertext, backend="auto")
'''

_PQC_MIGRATION_MD = """# Post-Quantum Cryptography Migration

Generated by ``civilization pqc draft`` on {generated_at}.

## Quantum risk

{quantum_risk}

## Detected schemes

{schemes}

## Migration plan

{migrations}

## Recommended replacements

- Signatures (secp256k1 / ECDSA / Ed25519 / RSA): **ML-DSA-65** (FIPS 204)
- Key agreement (ECDH / DH): **hybrid X25519 + ML-KEM-768** (FIPS 203)
- Wallet addresses (BIP32 / BIP39): **derive_address(scheme='ml-dsa-65')**
- Custodial key wrap: **hybrid-kem KEM-DEM envelope**

## Scaffold files

- `pqc_bridge.py` -- backend-aware bridge calling ``civilization.pqc_backend`` primitives
  (native ``pqcrypto``/``oqs`` when installed, pure-Python reference fallback otherwise).
- `PQC_MIGRATION.md` -- this document.

## Next steps

1. Review each finding in the PQC scan report with maintainers.
2. Add `pqc_bridge.py` to the repository and wire it into signing / key agreement.
3. Run a hybrid transition (classical + post-quantum in parallel).
4. Derive post-quantum addresses and re-point custodial vaults to hybrid-kem wrap.
5. Test round-trip, tamper rejection, and determinism before mainnet.

## Honest limitations

The pure-Python fallback in ``civilization.pqcrypto`` is **not constant-time, not
audited, and not FIPS-validated**. Do not protect real funds with it. Install the
optional native backend (``pip install -e ".[pqc]"`` for ``pqcrypto``/PQClean, or
``oqs``/liboqs) and use an audited library or vendor HSM/KMS for production.
"""


def record_artifacts(
    workspace,
    repo_name: str,
    scan_report: dict[str, Any],
    plan: dict[str, Any],
) -> dict[str, Path]:
    """Persist standard PQC workspace artifacts for status/report/memory integration."""
    workspace = resolve_workspace(workspace)
    report_path = workspace / f"{repo_name}-pqc-report.json"
    plan_path = workspace / f"{repo_name}-pqc-plan.json"
    write_json(report_path, scan_report)
    write_json(plan_path, plan)
    return {"report": report_path, "plan": plan_path}


def draft_work_order(
    path: str | Path,
    output: str | Path | None = None,
    workspace=None,
    logger: Logger | None = None,
    sign_key: str | Path | None = None,
    sign_backend: str = "auto",
    ed25519_key: str | Path | None = None,
    hedged: bool = False,
) -> dict[str, Any]:
    """Scan *path*, plan migration, and write a buildable Work Order + context pack.

    The Work Order writes `pqc_bridge.py` and `PQC_MIGRATION.md` into the target
    repository (under a `pqc/` subdirectory) and runs the PQC self-test as a
    verification command. When *sign_key* is provided, the generated Work Order
    (including SHA-256 digests of its `from` templates) is signed with ML-DSA and
    can be enforced by Builder/Publisher via a trusted public key.  Supplying
    *ed25519_key* produces a hybrid v2 signature (ML-DSA + Ed25519); *hedged*
    requests hedged ML-DSA signing.
    """
    root = Path(path).expanduser().resolve()
    if not root.exists():
        raise CivilizationError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise CivilizationError(f"pqc draft requires a directory, got: {root}")

    workspace = resolve_workspace(workspace)
    logger = logger or Logger(prefix="PQC")
    repo_name = root.name or "target"

    # The Work Order's `from` templates are resolved relative to the Work Order
    # file's directory, so the scaffold sources and the Work Order live together.
    if output:
        draft_dir = Path(output).expanduser().resolve().parent
        draft_path = Path(output).expanduser().resolve()
    else:
        draft_dir = workspace / f"{repo_name}-pqc"
        draft_path = draft_dir / "workorder.json"
    draft_dir.mkdir(parents=True, exist_ok=True)

    scan_report = scan_path(root, logger=logger)
    plan = plan_migration(scan_report)
    artifacts = record_artifacts(workspace, repo_name, scan_report, plan)

    # Scaffold files live next to the Work Order so relative `from` paths resolve.
    bridge_path = draft_dir / "pqc_bridge.py"
    bridge_path.write_text(_BRIDGE_PY, encoding="utf-8", newline="\n")

    migration_md = _PQC_MIGRATION_MD.format(
        generated_at=now(),
        quantum_risk=plan["quantum_risk"],
        schemes="\n".join(f"- {s}" for s in plan["schemes_detected"]) or "- none detected",
        migrations="\n".join(
            f"- [{m['priority']}] {m['scheme']} -> {m['replacement']} ({m['finding_count']} hit(s))"
            for m in plan["migrations"]
        )
        or "- none",
    )
    md_path = draft_dir / "PQC_MIGRATION.md"
    md_path.write_text(migration_md, encoding="utf-8", newline="\n")

    # Work Order: add the scaffold files to the target repo under pqc/ and
    # verify with the PQC self-test. `from` paths are relative to draft_path.parent
    # (= draft_dir), where pqc_bridge.py and PQC_MIGRATION.md live.
    files = [
        {
            "path": "pqc/pqc_bridge.py",
            "from": bridge_path.name,
        },
        {
            "path": "pqc/PQC_MIGRATION.md",
            "from": md_path.name,
        },
    ]
    commands = [
        "python -c \"from civilization.pqcrypto import self_test; r=self_test(); assert r['status']=='ok', r['failed']\"",
    ]

    work_order = {
        "repo_name": repo_name,
        "branch": f"civilization/pqc-migration-{repo_name}",
        "commit_message": "chore: add post-quantum cryptography migration scaffold",
        "allow_protected_files": False,
        "max_file_size_kb": 1024,
        "command_timeout": 600,
        "files": files,
        "commands": commands,
        "pr_draft": True,
        "draft": True,
        "context": {
            "generated_at": now(),
            "scanned": str(root),
            "scan": {
                "quantum_risk": scan_report["quantum_risk"],
                "finding_count": scan_report["finding_count"],
                "quantum_broken_count": scan_report["quantum_broken_count"],
                "schemes_detected": scan_report["schemes_detected"],
                "categories_detected": scan_report["categories_detected"],
                "summary": scan_report["summary"],
                "report": relpath(artifacts["report"]),
            },
            "plan": plan,
            "plan_artifact": relpath(artifacts["plan"]),
            "bridge": relpath(bridge_path),
            "migration_md": relpath(md_path),
        },
    }

    draft_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(draft_path, work_order)

    context_path = draft_dir / "context-pack.md"
    context_path.write_text(
        render_context_pack(repo_name, scan_report, plan), encoding="utf-8", newline="\n"
    )

    if ed25519_key and not sign_key:
        raise CivilizationError("--ed25519-key requires --sign-key to sign the Work Order")
    signature_info = None
    if sign_key:
        from .pqc_ops import sign_workorder_file

        try:
            signature_info = sign_workorder_file(
                draft_path,
                sign_key,
                backend=sign_backend,
                ed25519_key_path=ed25519_key,
                hedged=hedged,
            )
        except ValueError as exc:
            raise CivilizationError(f"failed to sign PQC Work Order: {exc}") from exc
        logger.info(
            f"PQC Work Order signed with {signature_info['scheme']} "
            f"(backend={signature_info['backend']}, fingerprint={signature_info['public_key_fingerprint']}, "
            f"format={signature_info.get('format')}, hybrid={signature_info.get('hybrid', False)})"
        )

    report = {
        "status": "draft",
        "repo_name": repo_name,
        "work_order": relpath(draft_path),
        "context_pack": relpath(context_path),
        "bridge": relpath(bridge_path),
        "migration_md": relpath(md_path),
        "pqc_report": relpath(artifacts["report"]),
        "pqc_plan": relpath(artifacts["plan"]),
        "scan": scan_report,
        "plan": plan,
        "files_written": [f["path"] for f in files],
        "draft": True,
        "signed": signature_info is not None,
        "signature": signature_info,
    }
    logger.info(
        f"PQC draft: work order -> {relpath(draft_path)} | "
        f"{findings_count(scan_report)} finding(s), risk={plan['quantum_risk']}"
    )
    return report


def findings_count(scan_report: dict[str, Any]) -> int:
    return int(scan_report.get("finding_count", 0))


def render_context_pack(
    repo_name: str,
    scan_report: dict[str, Any],
    plan: dict[str, Any],
) -> str:
    """Render a Markdown context pack for a PQC migration Work Order."""
    findings = scan_report.get("findings") or []
    lines = [
        f"# PQC Context Pack: {repo_name}",
        "",
        f"- Scanned: {scan_report.get('scanned', 'n/a')}",
        f"- Generated: {now()}",
        f"- Files scanned: {scan_report.get('files_scanned', 0)}",
        f"- Findings: {scan_report.get('finding_count', 0)}",
        f"- Quantum risk: {plan.get('quantum_risk', 'n/a')}",
        f"- Quantum-broken schemes: {plan.get('quantum_broken_count', 0)}",
        "",
        "## Detected schemes",
        "",
    ]
    schemes = scan_report.get("schemes_detected") or []
    if schemes:
        for scheme in schemes:
            hits = [f for f in findings if f["scheme"] == scheme]
            replacement = SCHEME_TO_REPLACEMENT.get(scheme, "review manually")
            priority = DEFAULT_PRIORITY.get(scheme, "medium")
            lines.append(
                f"- [{priority}] {scheme} -> {replacement} "
                f"({len(hits)} hit(s), quantum_broken={scheme in QUANTUM_BROKEN})"
            )
    else:
        lines.append("- No quantum-vulnerable schemes detected.")
    lines += ["", "## Migration plan", ""]
    for step in plan.get("steps") or []:
        lines.append(f"- {step}")
    lines += ["", "## Recommended replacements", ""]
    lines.append("- Signatures: ML-DSA-65 (FIPS 204)")
    lines.append("- Key agreement: hybrid X25519 + ML-KEM-768 (FIPS 203)")
    lines.append("- Wallet addresses: derive_address(scheme='ml-dsa-65')")
    lines.append("- Custodial key wrap: hybrid-kem KEM-DEM envelope")
    lines += ["", "## Scaffold", ""]
    lines.append("- `pqc/pqc_bridge.py` -- reference bridge to civilization.pqcrypto")
    lines.append("- `pqc/PQC_MIGRATION.md` -- this migration plan")
    lines += ["", "## Honest limitations", ""]
    lines.append(
        "The primitives are dependency-free pure-Python reference implementations; "
        "they are not constant-time, not audited, and not FIPS-validated. Do not "
        "protect real funds with them. Use liboqs / OpenSSL 3.5+ / vendor HSM-KMS "
        "in production."
    )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Convenience: scan + plan in one call
# ---------------------------------------------------------------------------

def scan_and_plan(path: str | Path, logger: Logger | None = None) -> dict[str, Any]:
    """Scan *path* and return both the scan report and the migration plan."""
    scan_report = scan_path(path, logger=logger)
    plan = plan_migration(scan_report)
    return {"scan": scan_report, "plan": plan}


# ---------------------------------------------------------------------------
# CycloneDX CBOM, SARIF and CI gating
# ---------------------------------------------------------------------------

FAIL_ON_LEVELS = ("never", "any", "low", "medium", "high", "critical")

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

_CBOM_SCHEME_META: dict[str, dict[str, Any]] = {
    "secp256k1": {"assetType": "algorithm", "primitive": "signature", "functions": ["sign", "verify"], "quantum": 0},
    "ecdsa": {"assetType": "algorithm", "primitive": "signature", "functions": ["sign", "verify"], "quantum": 0},
    "ed25519": {"assetType": "algorithm", "primitive": "signature", "functions": ["sign", "verify"], "quantum": 0},
    "rsa": {"assetType": "algorithm", "primitive": "signature", "functions": ["sign", "verify", "encrypt", "decrypt"], "quantum": 0},
    "ecdh": {"assetType": "algorithm", "primitive": "key-agree", "functions": ["keygen", "keyderive"], "quantum": 0},
    "dh": {"assetType": "algorithm", "primitive": "key-agree", "functions": ["keygen", "keyderive"], "quantum": 0},
    "bip32": {"assetType": "algorithm", "primitive": "key-derive", "functions": ["keyderive"], "quantum": 0},
    "bip39": {"assetType": "algorithm", "primitive": "key-derive", "functions": ["keyderive"], "quantum": 0},
    "ecrecover": {"assetType": "algorithm", "primitive": "signature", "functions": ["verify"], "quantum": 0},
    "ecadd": {"assetType": "algorithm", "primitive": "other", "functions": ["other"], "quantum": 0},
    "ecmul": {"assetType": "algorithm", "primitive": "other", "functions": ["other"], "quantum": 0},
    "jwt": {"assetType": "algorithm", "primitive": "signature", "functions": ["sign", "verify"], "quantum": 0},
    "custodial": {"assetType": "algorithm", "primitive": "key-wrap", "functions": ["encrypt", "decrypt"], "quantum": 0},
    "crypto-dependency": {"assetType": "algorithm", "primitive": "other", "functions": ["other"], "quantum": 0},
    "obsolete-hybrid": {"assetType": "algorithm", "primitive": "key-agree", "functions": ["keygen", "keyderive"], "quantum": 1},
    "kyber-draft": {"assetType": "algorithm", "primitive": "key-agree", "functions": ["keygen", "encapsulate", "decapsulate"], "quantum": 1},
    "dilithium-draft": {"assetType": "algorithm", "primitive": "signature", "functions": ["keygen", "sign", "verify"], "quantum": 1},
    "tls": {"assetType": "protocol", "protocolType": "tls", "quantum": 0},
    "tls-legacy": {"assetType": "protocol", "protocolType": "tls", "quantum": 0},
    "ssh": {"assetType": "protocol", "protocolType": "ssh", "quantum": 0},
    "x509": {"assetType": "certificate", "quantum": 0},
}


def _scheme_bom_ref(scheme: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", scheme) or "unknown"
    return f"crypto:{safe}"


def _crypto_properties(scheme: str) -> dict[str, Any]:
    meta = _CBOM_SCHEME_META.get(
        scheme,
        {"assetType": "algorithm", "primitive": "other", "functions": ["other"], "quantum": 0},
    )
    if meta["assetType"] == "protocol":
        return {
            "assetType": "protocol",
            "protocolProperties": {"type": meta.get("protocolType", "other")},
        }
    if meta["assetType"] == "certificate":
        return {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": "x509 certificate/key material",
                "certificateFormat": "X.509",
                "certificateExtension": "pem",
            },
        }
    return {
        "assetType": "algorithm",
        "algorithmProperties": {
            "primitive": meta.get("primitive", "other"),
            "parameterSetIdentifier": scheme,
            "nistQuantumSecurityLevel": int(meta.get("quantum", 0)),
            "cryptoFunctions": list(meta.get("functions", ["other"])),
        },
    }


def build_cbom(scan_report: dict[str, Any]) -> dict[str, Any]:
    """Build a CycloneDX 1.6 Cryptography Bill of Materials from a scan report."""
    findings = list(scan_report.get("findings") or [])
    scanned = str(scan_report.get("scanned") or ".")
    by_scheme: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_scheme.setdefault(str(finding.get("scheme") or "unknown"), []).append(finding)

    components: list[dict[str, Any]] = []
    for scheme in sorted(by_scheme):
        items = by_scheme[scheme]
        severity = max(
            (str(item.get("severity") or "low") for item in items),
            key=lambda value: _SEVERITY_RANK.get(value, 0),
        )
        first = items[0]
        replacement = SCHEME_TO_REPLACEMENT.get(scheme, "review manually")
        occurrences = [
            {
                "location": str(item.get("file") or ""),
                "line": int(item.get("line") or 1),
                "additionalContext": str(item.get("code") or ""),
            }
            for item in items[:200]
        ]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": _scheme_bom_ref(scheme),
                "name": scheme,
                "description": str(first.get("recommendation") or replacement),
                "cryptoProperties": _crypto_properties(scheme),
                "evidence": {"occurrences": occurrences},
                "properties": [
                    {"name": "cloud-civilization:scheme", "value": scheme},
                    {"name": "cloud-civilization:severity", "value": severity},
                    {
                        "name": "cloud-civilization:quantumBroken",
                        "value": "true" if any(item.get("quantum_broken") for item in items) else "false",
                    },
                    {"name": "cloud-civilization:migrationTarget", "value": replacement},
                    {"name": "cloud-civilization:findingCount", "value": str(len(items))},
                ],
            }
        )

    package_occurrences: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        if finding.get("rule") == "manifest_dependency" and finding.get("detail"):
            package_occurrences.setdefault(str(finding["detail"]), []).append(finding)
    manifest_packages = sorted(
        set(str(item) for item in (scan_report.get("manifest_packages") or []))
        | set(package_occurrences)
    )
    for package in manifest_packages:
        library: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"library:{package}",
            "name": package,
            "properties": [
                {"name": "cloud-civilization:origin", "value": "dependency-manifest"},
                {
                    "name": "cloud-civilization:migrationTarget",
                    "value": SCHEME_TO_REPLACEMENT.get("crypto-dependency", "review dependency"),
                },
            ],
        }
        items = package_occurrences.get(package) or []
        if items:
            library["evidence"] = {
                "occurrences": [
                    {
                        "location": str(item.get("file") or ""),
                        "line": int(item.get("line") or 1),
                        "additionalContext": str(item.get("code") or ""),
                    }
                    for item in items[:200]
                ]
            }
        components.append(library)

    vulnerabilities: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, 1):
        scheme = str(finding.get("scheme") or "unknown")
        affects = [{"ref": _scheme_bom_ref(scheme)}]
        if finding.get("rule") == "manifest_dependency" and finding.get("detail"):
            affects.append({"ref": f"library:{finding['detail']}"})
        severity = str(finding.get("severity") or "medium")
        vulnerabilities.append(
            {
                "id": f"CC-PQC-{index:04d}",
                "bom-ref": f"finding:{index}",
                "source": {"name": "cloud-civilization"},
                "description": str(finding.get("message") or scheme),
                "recommendation": str(finding.get("recommendation") or ""),
                "ratings": [
                    {
                        "source": {"name": "cloud-civilization"},
                        "severity": severity if severity in ("critical", "high", "medium", "low") else "unknown",
                        "method": "other",
                    }
                ],
                "affects": affects,
                "properties": [
                    {"name": "cloud-civilization:file", "value": str(finding.get("file") or "")},
                    {"name": "cloud-civilization:line", "value": str(finding.get("line") or 0)},
                    {"name": "cloud-civilization:scheme", "value": scheme},
                    {"name": "cloud-civilization:rule", "value": str(finding.get("rule") or "")},
                    {"name": "cloud-civilization:migrationTarget", "value": str(finding.get("migration_target") or "")},
                ],
            }
        )

    asset_refs = sorted(_scheme_bom_ref(scheme) for scheme in by_scheme)
    library_refs = sorted(f"library:{package}" for package in manifest_packages)
    asset_ref_set = set(asset_refs)
    dependencies: list[dict[str, Any]] = []
    if components:
        dependencies.append(
            {"ref": "target", "dependsOn": sorted(asset_ref_set | set(library_refs))}
        )
        for package in manifest_packages:
            ref = f"library:{package}"
            provides = sorted(
                {
                    _scheme_bom_ref(str(item.get("scheme") or "unknown"))
                    for item in package_occurrences.get(package, [])
                    if item.get("scheme")
                }
                & asset_ref_set
            )
            if provides:
                dependencies.append({"ref": ref, "dependsOn": provides})

    target_name = Path(scanned).name or "target"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": str(scan_report.get("scanned_at") or now()),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cloud-civilization",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "target",
                "name": target_name,
            },
            "properties": [
                {"name": "cloud-civilization:scanned", "value": scanned},
                {"name": "cloud-civilization:quantumRisk", "value": str(scan_report.get("quantum_risk") or "none")},
                {"name": "cloud-civilization:findingCount", "value": str(scan_report.get("finding_count", len(findings)))},
                {"name": "cloud-civilization:filesScanned", "value": str(scan_report.get("files_scanned", 0))},
            ],
        },
        "components": components,
        "dependencies": dependencies,
        "vulnerabilities": vulnerabilities,
    }


def write_cbom(scan_report: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Write a CycloneDX CBOM document to *path* and return a summary."""
    document = build_cbom(scan_report)
    target = Path(path).expanduser().resolve()
    write_json(target, document)
    return {
        "path": str(target),
        "components": len(document.get("components") or []),
        "vulnerabilities": len(document.get("vulnerabilities") or []),
    }


def build_sarif(scan_report: dict[str, Any]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from a scan report."""
    findings = list(scan_report.get("findings") or [])
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get("rule") or finding.get("scheme") or "pqc-finding")
        if rule_id not in rule_indices:
            level = _SARIF_LEVEL.get(str(finding.get("severity") or ""), "warning")
            recommendation = str(finding.get("recommendation") or "")
            migration = str(finding.get("migration_target") or "")
            help_text = recommendation
            if migration:
                help_text = f"{recommendation}\nMigration target: {migration}".strip()
            rule: dict[str, Any] = {
                "id": rule_id,
                "shortDescription": {"text": recommendation or rule_id},
                "fullDescription": {"text": help_text or rule_id},
                "help": {
                    "text": help_text or rule_id,
                    "markdown": (
                        f"**Scheme:** `{finding.get('scheme', '')}`  \n"
                        f"**Migration target:** `{migration}`  \n\n"
                        f"{recommendation}"
                    ),
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "post-quantum", "cryptography"],
                    "scheme": str(finding.get("scheme") or ""),
                    "category": str(finding.get("category") or ""),
                },
            }
            rule_indices[rule_id] = len(rules)
            rules.append(rule)
        file_uri = str(finding.get("file") or "").replace("\\", "/")
        line = max(1, int(finding.get("line") or 1))
        code = str(finding.get("code") or "")
        fingerprint = hashlib.sha256(
            f"{file_uri}:{line}:{rule_id}:{code}".encode("utf-8")
        ).hexdigest()
        physical_location = {
            "artifactLocation": {"uri": file_uri, "uriBaseId": "%SRCROOT%"},
            "region": {
                "startLine": line,
                "startColumn": 1,
                "snippet": {"text": code},
            },
        }
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_indices[rule_id],
                "level": _SARIF_LEVEL.get(str(finding.get("severity") or ""), "warning"),
                "message": {"text": str(finding.get("message") or rule_id)},
                "locations": [{"physicalLocation": physical_location}],
                "codeFlows": [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    {
                                        "location": {
                                            "physicalLocation": physical_location,
                                            "message": {
                                                "text": (
                                                    f"{rule_id}: "
                                                    f"{finding.get('message') or rule_id}"
                                                )
                                            },
                                        }
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "partialFingerprints": {"cloudCivilizationFindingV1": fingerprint},
                "properties": {
                    "scheme": str(finding.get("scheme") or ""),
                    "category": str(finding.get("category") or ""),
                    "severity": str(finding.get("severity") or ""),
                    "quantum_broken": bool(finding.get("quantum_broken")),
                    "migration_target": str(finding.get("migration_target") or ""),
                    "detail": str(finding.get("detail") or ""),
                },
            }
        )
    run = {
        "tool": {
            "driver": {
                "name": "cloud-civilization-pqc",
                "fullName": "Cloud Civilization PQC Scanner",
                "version": __version__,
                "informationUri": "https://github.com/rahimira2/cloud-civilization",
                "rules": rules,
            }
        },
        "results": results,
        "properties": {
            "quantumRisk": str(scan_report.get("quantum_risk") or "none"),
            "findingCount": str(scan_report.get("finding_count", len(findings))),
            "filesScanned": str(scan_report.get("files_scanned", 0)),
        },
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def write_sarif(scan_report: dict[str, Any], path: str | Path) -> dict[str, Any]:
    """Write a SARIF 2.1.0 results file to *path* and return a summary."""
    document = build_sarif(scan_report)
    target = Path(path).expanduser().resolve()
    write_json(target, document)
    run = document["runs"][0]
    return {
        "path": str(target),
        "results": len(run.get("results") or []),
        "rules": len(run["tool"]["driver"].get("rules") or []),
    }


def fail_on_triggered(scan_report: dict[str, Any], fail_on: str = "never") -> bool:
    """Return True when findings meet or exceed the configured --fail-on severity."""
    level = (fail_on or "never").strip().lower()
    if level in ("never", "none"):
        return False
    if level == "any":
        return any(True for _ in (scan_report.get("findings") or []))
    if level not in ("low", "medium", "high", "critical"):
        raise CivilizationError(
            f"invalid --fail-on level: {fail_on!r} "
            f"(choose one of: {', '.join(FAIL_ON_LEVELS)})"
        )
    threshold = _SEVERITY_RANK[level]
    for finding in scan_report.get("findings") or []:
        severity = str(finding.get("severity") or "").lower()
        if _SEVERITY_RANK.get(severity, 0) >= threshold:
            return True
    return False

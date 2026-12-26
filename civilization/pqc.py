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

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    "bip32", "bip39", "ecrecover", "ecadd", "ecmul", "jwt", "tls", "custodial",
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
    "tls": "hybrid-kem (TLS 1.3 hybrid KEM, e.g. X25519Kyber768Draft00)",
    "custodial": "hybrid-kem key wrap + HSM/KMS with PQC support",
}

DEFAULT_PRIORITY = {
    "secp256k1": "critical",
    "ecdsa": "critical",
    "ed25519": "critical",
    "rsa": "high",
    "ecdh": "high",
    "bip32": "high",
    "bip39": "high",
    "ecrecover": "high",
    "ecadd": "medium",
    "ecmul": "medium",
    "jwt": "medium",
    "tls": "low",
    "custodial": "high",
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
        "Use TLS 1.3 with a hybrid KEM (X25519Kyber768Draft00) for transport; "
        "this protects key exchange but not on-chain signatures.",
        "hybrid-kem (TLS 1.3 hybrid KEM, e.g. X25519Kyber768Draft00)",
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

    for _file_path, rel, text in _iter_code_files(root):
        files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, pattern, category, scheme, severity, risk, recommendation, migration in _RULES:
                if pattern.search(line):
                    findings.append(
                        PQCFinding(
                            file=rel,
                            line=lineno,
                            scheme=scheme,
                            category=category,
                            severity=severity,
                            quantum_risk=risk,
                            message=f"{rule_name} detected on line {lineno}: "
                            f"{line.strip()[:120]}",
                            recommendation=recommendation,
                            migration_target=migration,
                            code=line.strip(),
                            rule=rule_name,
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
        migrations.append(
            {
                "scheme": scheme,
                "replacement": replacement,
                "priority": priority,
                "quantum_broken": scheme in QUANTUM_BROKEN,
                "finding_count": len(scheme_findings),
                "categories": sorted({f["category"] for f in scheme_findings}),
                "description": (
                    f"Replace {scheme} usage ({len(scheme_findings)} hit(s)) with "
                    f"{replacement}."
                ),
                "example": _migration_example(scheme, replacement),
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
        "migrations": migrations,
        "recommended_address_scheme": "ml-dsa-65",
        "recommended_kem": "hybrid-kem",
        "steps": _plan_steps(migrations),
        "note": "Production migration should use audited PQC libraries and HSM/KMS.",
    }


def _migration_example(scheme: str, replacement: str) -> str:
    examples = {
        "secp256k1": (
            "from civilization.pqcrypto import ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify\n"
            "pk, sk = ml_dsa_keygen(parameter_set='ml-dsa-65')\n"
            "sig = ml_dsa_sign(sk, message, ctx=b'wallet')\n"
            "assert ml_dsa_verify(pk, message, sig, ctx=b'wallet')"
        ),
        "ecdsa": (
            "from civilization.pqcrypto import ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify\n"
            "# Replace ecdsa.sign/verify with ml_dsa_sign / ml_dsa_verify"
        ),
        "ed25519": (
            "from civilization.pqcrypto import ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify\n"
            "# Replace Ed25519 with ML-DSA-65; keep both signatures during transition"
        ),
        "ecdh": (
            "from civilization.pqcrypto import hybrid_kem_keygen, hybrid_kem_encaps, hybrid_kem_decaps\n"
            "pk, sk = hybrid_kem_keygen()\n"
            "shared, ct = hybrid_kem_encaps(pk)\n"
            "assert hybrid_kem_decaps(sk, ct) == shared"
        ),
        "rsa": (
            "from civilization.pqcrypto import ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify\n"
            "# Replace RSA sign/verify with ml_dsa_sign / ml_dsa_verify"
        ),
        "bip32": (
            "from civilization.pqcrypto import derive_address\n"
            "addr = derive_address(public_key, 'ml-dsa-65')"
        ),
        "bip39": (
            "from civilization.pqcrypto import derive_address\n"
            "# Derive a post-quantum address from the restored seed material\n"
            "addr = derive_address(public_key, 'ml-dsa-65')"
        ),
        "ecrecover": (
            "# Move signature verification off-chain to ML-DSA-65, or gate a\n"
            "# PQC-compatible verifier behind a new precompile / contract"
        ),
        "ecadd": (
            "# Replace on-chain secp256k1 point addition with off-chain ML-DSA-65 verification"
        ),
        "ecmul": (
            "# Replace on-chain secp256k1 scalar multiplication with off-chain ML-DSA-65 verification"
        ),
        "custodial": (
            "from civilization.pqcrypto import hybrid_kem_keygen, hybrid_kem_encaps, seal\n"
            "pk, sk = hybrid_kem_keygen()\n"
            "shared, ct = hybrid_kem_encaps(pk)\n"
            "wrapped = seal(shared, key_material, aad=b'custodial-vault')"
        ),
        "jwt": (
            "# Sign JWTs with ML-DSA-65 or hybrid JOSE instead of RS256/ES256"
        ),
        "tls": "Use TLS 1.3 with X25519Kyber768Draft00 hybrid KEM.",
    }
    return examples.get(scheme, "Review and replace with a post-quantum alternative.")


def _plan_steps(migrations: list[dict[str, Any]]) -> list[str]:
    steps: list[str] = []
    if not migrations:
        steps.append("No quantum-vulnerable schemes detected; no migration required.")
        return steps
    steps.append("1. Inventory every quantum-vulnerable key, address, and custodial vault.")
    steps.append("2. Generate ML-DSA-65 (FIPS 204) signing keys and ML-KEM-768 (FIPS 203) "
                 "encapsulation keys for each migration target.")
    steps.append("3. Run a hybrid transition: keep classical signatures and add "
                 "post-quantum signatures/encapsulation in parallel.")
    steps.append("4. Derive post-quantum addresses with derive_address(scheme='ml-dsa-65').")
    steps.append("5. Wrap custodial keys with hybrid-kem (X25519 + ML-KEM-768).")
    steps.append("6. Test round-trip, tamper rejection, and determinism before mainnet.")
    return steps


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

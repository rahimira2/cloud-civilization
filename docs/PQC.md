# Post-Quantum Cryptography (PQC)

Cloud Civilization includes a deterministic PQC assessment and migration workflow for
blockchains, non-custodial wallets, custodial wallets and smart contracts. It is intentionally
dependency-free (no third-party packages) and runs entirely on the Python standard library.

> **Security notice**
>
> The bundled primitives in `civilization/pqcrypto.py` are **reference/prototype
> implementations** written for auditability, tests, education and migration scaffolding. They
> are **not constant-time**, have **not been independently audited**, and have **not been
> validated against official NIST ACVP vectors**. Do **not** use them to protect real funds.
> Production wallets, custodians and chains must use reviewed libraries (liboqs, OpenSSL 3.5+,
> BoringSSL) or a vendor HSM/KMS with PQC support.

## Quick start

```bash
# 1) Scan a repository, directory or single file
python -m civilization pqc scan <path>
python -m civilization pqc scan <path> --output report.json --json

# 2) Produce an ordered migration plan
python -m civilization pqc plan <path>
python -m civilization pqc plan <path> --output plan.json --json

# 3) Generate a buildable migration Work Order + reference scaffold
python -m civilization pqc draft <path>            # or: pqc fix <path>
python -m civilization pqc draft <path> --output workspace/<name>-pqc/workorder.json

# 4) Validate/build the generated Work Order (normal Builder gates apply)
python -m civilization build workspace/<name>-pqc/workorder.json --dry-run
python -m civilization build workspace/<name>-pqc/workorder.json --sandbox

# 5) Verify the reference toolkit
python -m civilization pqc selftest --quick
python -m civilization pqc selftest            # full check (~3s)
```

`scan`, `plan`, `draft` and `fix` accept `--workspace`, `--json` and `--verbose`. `draft`/`fix`
require a directory; `scan`/`plan` also accept a single file.

## Scanner

`pqc scan` walks code files (single file or recursive directory), skips `SKIP_DIRS` (`.git`,
`node_modules`, `dist`, `target`, `vendor`, virtualenvs, build output, `graphify-out`, etc.),
skips binary files (NUL-byte probe) and binary extensions (`.png`, `.zip`, `.so`, `.exe`, ...).

| Rule | Scheme | Category | Severity | Suggested replacement |
| :--- | :--- | :--- | :--- | :--- |
| `secp256k1` | `secp256k1` | blockchain | critical | `ml-dsa-65` |
| `ecdsa` | `ecdsa` | blockchain | critical | `ml-dsa-65` |
| `ed25519` | `ed25519` | blockchain | critical | `ml-dsa-65` |
| `rsa` | `rsa` | general | high | `ml-dsa-65` |
| `ecdh` | `ecdh` | general | high | `hybrid-kem` |
| `bip32` | `bip32` | wallet | high | `derive_address (ml-dsa-65)` |
| `bip39` | `bip39` | wallet | high | `derive_address (ml-dsa-65)` |
| `ecrecover` | `ecrecover` | smart_contract | high | `ml-dsa-65 (verify off-chain / precompile migration)` |
| `custodial_kms` | `custodial` | custodial_wallet | high | `hybrid-kem key wrap + HSM/KMS with PQC support` |
| `ecadd` | `ecadd` | smart_contract | medium | `ml-dsa-65` |
| `ecmul` | `ecmul` | smart_contract | medium | `ml-dsa-65` |
| `jwt` | `jwt` | general | medium | `ml-dsa-65 (post-quantum JWT or hybrid JOSE)` |
| `tls` | `tls` | general | low | `hybrid-kem (TLS 1.3 hybrid KEM, e.g. X25519Kyber768Draft00)` |

Patterns cover Python, Solidity, JavaScript/TypeScript, Go, Rust and other text files. Rules are
regex-based and heuristic: they can flag comments/docs and can miss custom, obfuscated or
manifest-only crypto.

Each finding contains:

- `rule`, `scheme`, `category`, `severity`, `quantum_broken`
- `file` (repo-relative when scanning a directory), `line`, `code`
- `message`, `recommendation`, `migration_target`

The scan report contains:

- `status`, `scanned`, `scanned_at`, `files_scanned`, `finding_count`
- `quantum_risk` (highest severity or `none`), `quantum_broken_count`
- `findings`, `schemes_detected`, `categories_detected`
- `summary`: `by_scheme`, `by_category`, `by_severity`

## Migration planner

`pqc plan` (and `pqc draft`/`fix`) turns a scan report into a migration plan:

- `migrations`: one entry per detected scheme, sorted critical -> high -> medium -> low, with
  `scheme`, `replacement`, `priority`, `quantum_broken`, `finding_count`, `categories`,
  `description` and a code `example`.
- `recommended_address_scheme`: `ml-dsa-65`.
- `recommended_kem`: `hybrid-kem`.
- `steps`: a six-step hybrid transition checklist (inventory, generate keys, parallel classical
  + PQC transition, derive PQ addresses, wrap custodial keys, test round-trip/tamper/determinism).

## Work Order scaffold

`pqc draft` (alias `pqc fix`) writes:

| Path | Contents |
| :--- | :--- |
| `workspace/<name>-pqc-report.json` | Scan report (`record_artifacts`) |
| `workspace/<name>-pqc-plan.json` | Migration plan (`record_artifacts`) |
| `workspace/<name>-pqc/workorder.json` (or `--output`) | Draft Work Order (`draft: true`, `pr_draft: true`, `allow_protected_files: false`) |
| `workspace/<name>-pqc/pqc_bridge.py` | Reference bridge importing `civilization.pqcrypto` (ML-KEM, ML-DSA, hybrid KEM, addresses, seal) |
| `workspace/<name>-pqc/PQC_MIGRATION.md` | Migration notes for the scanned project |
| `workspace/<name>-pqc/context-pack.md` | Human-readable PQC context pack with detected schemes, plan steps and honest limitations |

The Work Order adds `pqc/pqc_bridge.py` and `pqc/PQC_MIGRATION.md` to the target repository and
runs this verification command:

```bash
python -c "from civilization.pqcrypto import self_test; r=self_test(); assert r['status']=='ok', r['failed']"
```

The target repository must have `civilization` importable in the verification environment (for
example installed via `pip install -e .`, or vendored). With `--output`, all scaffold files are
written next to the output JSON so the Work Order's relative `from` templates resolve. The
generated Work Order is a normal draft: Builder validation, Reviewer and the human approval gate
still apply, and nothing is published automatically.

## Reference toolkit (`civilization/pqcrypto.py`)

| Scheme | Standard | Public key | Secret key | Signature / ciphertext |
| :--- | :--- | ---: | ---: | ---: |
| `ml-kem-768` | FIPS 203 | 1184 B | 2400 B | 1088 B ciphertext, 32 B shared secret |
| `ml-dsa-44` | FIPS 204 | 1312 B | 2560 B | 2420 B signature |
| `ml-dsa-65` | FIPS 204 | 1952 B | 4032 B | 3309 B signature |
| `ml-dsa-87` | FIPS 204 | 2592 B | 4896 B | 4627 B signature |
| `hybrid-kem` | X25519 (RFC 7748) + ML-KEM-768 | 1216 B | 2432 B | 1120 B ciphertext, 32 B shared secret |
| `pq-ots` | WOTS+-style hash-based OTS (Keccak-256) | 32 B | 32 B | 2144 B signature |

API highlights:

```python
from civilization import pqcrypto

# Key encapsulation
ek, dk = pqcrypto.ml_kem_keygen()                  # 64-byte seed optional
shared, ciphertext = pqcrypto.ml_kem_encaps(ek)    # 32-byte seed optional
assert pqcrypto.ml_kem_decaps(dk, ciphertext) == shared

# Hybrid KEM (recommended for key exchange / key wrapping)
pk, sk = pqcrypto.hybrid_kem_keygen()
shared, ct = pqcrypto.hybrid_kem_encaps(pk)
assert pqcrypto.hybrid_kem_decaps(sk, ct) == shared

# Digital signatures (deterministic by default; hedged via deterministic=False + rnd)
pk, sk = pqcrypto.ml_dsa_keygen(parameter_set="ml-dsa-65")
sig = pqcrypto.ml_dsa_sign(sk, b"tx", ctx=b"wallet")
assert pqcrypto.ml_dsa_verify(pk, b"tx", sig, ctx=b"wallet")

# Hash-based one-time signature (NEVER reuse a key for a second message)
ots_pk, ots_sk = pqcrypto.pq_ots_keygen()
ots_sig = pqcrypto.pq_ots_sign(ots_sk, b"message")
assert pqcrypto.pq_ots_verify(ots_pk, b"message", ots_sig)

# Versioned address: <hrp>1<version byte><20-byte SHA3-256(pk)><4-byte checksum>
addr = pqcrypto.derive_address(pk, "ml-dsa-65")     # starts with "pqc1"
info = pqcrypto.decode_address(addr)                # {"scheme", "version", "hrp", "hash"}
assert pqcrypto.verify_address(pk, addr, "ml-dsa-65")

# Reference KEM-DEM envelope (16-byte nonce + ciphertext + 32-byte HMAC-SHA3-256 tag)
envelope = pqcrypto.seal(shared, b"secret key material", aad=b"vault-1")
assert pqcrypto.open_sealed(shared, envelope, aad=b"vault-1") == b"secret key material"

# Generic dispatch
pk, sk = pqcrypto.generate_keypair("ml-dsa-65")
sig = pqcrypto.sign("ml-dsa-65", sk, b"message", ctx=b"ctx")
assert pqcrypto.verify("ml-dsa-65", pk, b"message", sig, ctx=b"ctx")

# Self-test
result = pqcrypto.self_test(quick=False)            # {"status", "checks", "failed", ...}
```

Address scheme versions: `ml-dsa-44`=1, `ml-dsa-65`=2, `ml-dsa-87`=3, `ml-kem-768`=4,
`hybrid-kem`=5, `pq-ots`=6. Custom human-readable prefixes are supported with `hrp=` (e.g.
`hrp="tpx"` -> `tpx1...`).

Hybrid KEM combiner:
`SHA3-256(b"cloud-civilization/hybrid-kem-v1" + x25519_shared_secret + ml_kem_shared_secret)`.

`seal`/`open_sealed` is a reference encrypt-then-MAC construction using a SHAKE256 keystream and
HMAC-SHA3-256 tag derived from the shared secret; it is **not** a standardized AEAD and has not
been audited. Prefer a reviewed AEAD (e.g. AES-256-GCM or ChaCha20-Poly1305 from `cryptography`)
in production.

Errors for invalid keys, lengths, seeds, parameters, addresses or tampered envelopes raise
`PQCryptoError` (a `ValueError` subclass); `ml_dsa_verify` and `pq_ots_verify` return `False` for
malformed signatures. ML-KEM decapsulation uses implicit rejection (tampered ciphertexts yield a
different shared secret) and rejects corrupted secret keys.

## Integrations

- **HTML reports / dashboard**: `<name>-report.html` includes a "Post-quantum cryptography"
  section (risk badge, findings, quantum-broken count, detected schemes, migration targets, plan
  steps); `dashboard.html` includes a PQC risk column.
- **Status**: `status` discovers `*-pqc-report.json` / `*-pqc-plan.json` artifacts, adds
  `pqc_risk`, `pqc_findings`, `pqc_schemes`, `pqc_next_action`, artifact flags, a `PQC` table
  column and a `[PQC]` next-action line.
- **Memory**: `memory sync` records `pqc: {quantum_risk, findings, quantum_broken_count,
  schemes, migrations}`; `memory sync-all` discovers PQC-only targets; `memory summary` exposes
  `pqc_risk`; PQC/quantum keywords classify lessons as `security`.
- **Doctor**: optional `pqc` check runs `pqcrypto.self_test(quick=True)`.
- **Draft assistant**: when PQC artifacts exist, `draft` adds a "Post-quantum cryptography"
  section to the context pack and `context["pqc"]` (`scan`/`plan`) to the draft Work Order.

## Production guidance

1. **Inventory** all classical cryptography with `pqc scan` plus manual review of dependencies,
   HSM/KMS configuration and compiled code.
2. **Transition hybrid**: keep classical signatures/key exchange alongside PQC during migration
   (e.g. dual signatures; TLS 1.3 hybrid KEM such as `X25519Kyber768Draft00`).
3. **Use audited implementations**: liboqs, OpenSSL 3.5+, BoringSSL, or a vendor HSM/KMS with
   FIPS 203/204 support for real funds.
4. **Wallets**: derive versioned PQ addresses from ML-DSA-65 keys; keep seed/backup formats
   versioned and test recovery. Never reuse a `pq-ots` key.
5. **Custodial wallets**: wrap key material with a hybrid KEM and an audited AEAD; store keys in
   an HSM/KMS with PQC support and audit access paths.
6. **Smart contracts**: `ecrecover`/`ecadd`/`ecmul` rely on secp256k1 precompiles; move signature
   verification off-chain to ML-DSA-65 or gate a PQC-compatible verifier behind a new precompile
   or contract.
7. **Test** round-trip, tamper rejection, context separation, determinism/hedging and migration
   rollback before mainnet.

## Honest limitations

- Pure-Python reference code: not constant-time, not audited, not NIST ACVP-validated.
- `pq-ots` is one-time only; reusing a secret key leaks the ability to forge signatures.
- `seal`/`open_sealed` is a reference construction, not a standardized AEAD.
- The scanner is regex-based; it skips binaries/build/vendor directories and can miss custom or
  manifest-only crypto and can flag documentation/comments.
- PQC artifacts are advisory and never bypass the Builder, Reviewer or human approval gates.
- Full `pqc selftest` takes a few seconds because ML-DSA-65/87 and ML-KEM-768 are pure Python;
  `--quick` is used by `doctor` to stay fast.

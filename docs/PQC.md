# Post-Quantum Cryptography (PQC)

Cloud Civilization includes a deterministic PQC assessment and migration workflow for
blockchains, non-custodial wallets, custodial wallets and smart contracts, plus real file-based
key, address, signature and authenticated-encryption operations.

The package stays dependency-free (`dependencies = []`). The pure-Python implementations in
`civilization/pqcrypto.py` are always available as the reference fallback, while optional native
backends (`pqcrypto`/PQClean and `oqs`/liboqs) are used automatically when installed.

> **Security notice**
>
> The bundled primitives in `civilization/pqcrypto.py` are **reference/prototype
> implementations** written for auditability, tests, education and migration scaffolding. They
> are **not constant-time**, have **not been independently audited**, and have **not been
> validated against official NIST ACVP vectors**. Do **not** use them to protect real funds.
> Optional native backends (`pqcrypto`, `oqs`) are not installed by default or in CI and are not
> FIPS-validated merely by being installed. Production wallets, custodians and chains must use
> reviewed libraries (liboqs, OpenSSL 3.5+, BoringSSL) or a vendor HSM/KMS with PQC support.

## Quick start

```bash
# 1) Inspect available backends and run a self-test
python -m civilization pqc backend --json
python -m civilization pqc selftest --quick
python -m civilization pqc selftest --backend pqcrypto     # if installed

# 2) Scan a repository, directory or single file and produce a migration plan
python -m civilization pqc scan <path> [--output report.json] [--json]
python -m civilization pqc plan <path> [--output plan.json] [--json]

# 3) Real key, address, signature and envelope operations
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet --json
python -m civilization pqc address --key keys/wallet.public.json --json
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig --context wallet --json
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig --context wallet --json
python -m civilization pqc keygen --scheme hybrid-kem --out keys --name vault --json
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json --aad vault-1 --json
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin --aad vault-1 --json

# 4) Generate and sign a buildable migration Work Order + context pack
python -m civilization pqc draft <path> --sign-key keys/wallet.secret.json
python -m civilization pqc verify-workorder workspace/<name>-pqc/workorder.json --key keys/wallet.public.json
python -m civilization build workspace/<name>-pqc/workorder.json --dry-run --workorder-pubkey keys/wallet.public.json
```

`scan`, `plan`, `draft`, `fix`, `keygen`, `address`, `sign`, `verify`, `encrypt`, `decrypt`,
`sign-workorder`, `verify-workorder`, `backend` and `selftest` accept `--json`. Errors and invalid
verifications exit `1` and emit `{"status": "error" | "invalid", ...}` in JSON mode.

## Backends (`civilization/pqc_backend.py`)

| Backend | Source | Schemes | Notes |
| :--- | :--- | :--- | :--- |
| `reference` | `civilization/pqcrypto.py` | all (`ml-kem-768`, `hybrid-kem`, `ml-dsa-44/65/87`, `pq-ots`) | Always available; pure Python; not constant-time/audited |
| `pqcrypto` | optional `pqcrypto` package (PQClean C code) | `ml-kem-768`, `hybrid-kem`, `ml-dsa-44/65/87` | Native keygen/encaps/sign; OS randomness |
| `oqs` | optional `oqs` package (liboqs) | `ml-kem-768`, `hybrid-kem`, `ml-dsa-44/65/87` | Native; ML-DSA context requires adapter support |

Selection rules (`resolve_backend`):

- `backend="auto"` tries `pqcrypto`, then `oqs`, then falls back to `reference`.
- `backend="native"` requires `oqs` or `pqcrypto` and fails if neither is installed.
- Explicit backend names must be available; otherwise an error lists the install hint.
- ML-KEM-768 and ML-DSA-44/65/87 keys, ciphertexts and signatures are byte-compatible across
  backends because they implement FIPS 203/204; cross-backend verification and decapsulation are
  covered by tests when `pqcrypto` is installed.
- Deterministic test seeds (`seed=...`), explicit hedged signing randomness (`rnd=...`) and
  `deterministic=False` are reference-only and error if an explicit native backend is requested.
  Native ML-DSA signing uses the library's randomized signing.
- `pq-ots` is reference-only: `auto` resolves to `reference`, while explicit native backends
  error.

Install optional extras when desired (never required for CI):

```bash
python -m pip install -e ".[pqc]"      # pqcrypto (PQClean)
python -m pip install -e ".[crypto]"   # cryptography: AES-256-GCM + native X25519
```

`capabilities()` reports whether `cryptography` (AES-256-GCM and native X25519) and OpenSSL are
available. X25519 uses `cryptography` when present and the reference implementation otherwise.
Hybrid KEM combiner:
`SHA3-256(b"cloud-civilization/hybrid-kem-v1" + x25519_shared_secret + ml_kem_shared_secret)`.

`pqc selftest` checks the selected backend: sizes, round-trips, tamper rejection, context
separation, reference interoperability, envelope round-trip/tamper rejection, and (for reference)
the known-answer checks in `pqcrypto.self_test`. `doctor` runs the backend-aware quick self-test.

## Keys, addresses, signatures and envelopes (`civilization/pqc_ops.py`)

### Key files

`pqc keygen --scheme <scheme> --out <dir> [--name <name>] [--backend auto] [--hrp pqc] [--force]`
writes:

- `<name>.public.json` (`kind: "public"`)
- `<name>.secret.json` (`kind: "secret"`, best-effort mode `0600` on POSIX)

Both use `"format": "cloud-civilization/pqc-key/v1"` with `scheme`, `backend`, base64
`public_key` (and `secret_key` only in the secret file), versioned address, `address_hrp`,
SHA3-256 fingerprint (`sha3-256:<hex>`) and `created_at`. Loading a key validates base64, scheme,
key sizes, fingerprint and address. Raw binary public/secret keys are also accepted when
`--scheme` is supplied; raw keys must match the expected size.

### Addresses

`pqc address --key <public.json>` derives a checksummed address; `pqc address --decode <address>`
validates and decodes one. Address format:
`<hrp>1<version byte><20-byte SHA3-256(public_key)><4-byte checksum>` (hex-encoded body).
Scheme versions: `ml-dsa-44`=1, `ml-dsa-65`=2, `ml-dsa-87`=3, `ml-kem-768`=4, `hybrid-kem`=5,
`pq-ots`=6. Custom human-readable prefixes are supported (`--hrp tpx` -> `tpx1...`).

### Signatures

`pqc sign` writes raw signature bytes over the exact input file (`-` reads stdin); `pqc verify`
checks them with a public key. Supported schemes: `ml-dsa-44/65/87` (with optional `--context`
up to 255 bytes) and single-use `pq-ots` (no context). Verification returns exit `0` with
`{"status": "ok", "valid": true}` on success and exit `1` with `{"status": "invalid",
"valid": false}` for a wrong message/context/key; malformed inputs raise an error and exit `1`.
Reference ML-DSA signing is deterministic by default; native signing uses library randomness.

### Authenticated envelopes

`pqc encrypt` writes a JSON envelope (`version: 1`) to a KEM public key (`hybrid-kem` or
`ml-kem-768`); `pqc decrypt` authenticates and decrypts it with the matching secret key.

- `aead="auto"` (default) chooses `aes-256-gcm` when `cryptography` is available, otherwise
  `reference-dem`.
- `aes-256-gcm`: HKDF-SHA256 derives a 32-byte key from the KEM shared secret; a random 12-byte
  nonce and AES-256-GCM ciphertext are stored (`kdf`, `nonce`, `ciphertext`).
- `reference-dem`: `pqcrypto.seal` (SHAKE256 keystream + HMAC-SHA3-256 tag) stored in `sealed`.
  This is a reference construction, not a standardized AEAD.
- The associated data binds the envelope prefix, `version`, `scheme`, `backend`, `aead`,
  `kem_ciphertext`, and user-supplied `--aad`. Tampering with any field or using the wrong AAD or
  key fails authentication.
- Decryption selects the backend from `--backend`/`auto` (ignoring the untrusted `backend` label
  for crypto selection), while still authenticating that label via AAD. Keys and ciphertexts are
  interoperable across backends.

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

## Work Order scaffold and signing

`pqc draft` (alias `pqc fix`) writes:

| Path | Contents |
| :--- | :--- |
| `workspace/<name>-pqc-report.json` | Scan report (`record_artifacts`) |
| `workspace/<name>-pqc-plan.json` | Migration plan (`record_artifacts`) |
| `workspace/<name>-pqc/workorder.json` (or `--output`) | Draft Work Order (`draft: true`, `pr_draft: true`, `allow_protected_files: false`) |
| `workspace/<name>-pqc/pqc_bridge.py` | Backend-aware bridge calling `civilization.pqc_backend` (ML-KEM, ML-DSA, hybrid KEM, addresses, seal) |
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

### Signing Work Orders

`pqc draft --sign-key <secret-key.json> [--sign-backend auto]`, or later
`pqc sign-workorder <workorder.json> --key <secret-key.json>`, attaches:

```json
"signature": {
  "format": "cloud-civilization/workorder-signature/v1",
  "scheme": "ml-dsa-65",
  "backend": "pqcrypto",
  "context": "cloud-civilization/workorder/v1",
  "public_key_fingerprint": "sha3-256:...",
  "value": "<base64 signature>",
  "signed_at": "..."
}
```

The signature covers `SHA-256` of canonical JSON (sorted keys, compact separators) containing
`format: "cloud-civilization/workorder-signing/v1"`, the Work Order with `signature` removed, and
`from_digests` mapping every `from` template path to the SHA-256 of its current bytes. Signing
therefore binds both the Work Order fields and the template contents. Only ML-DSA-44/65/87 keys
are accepted for Work Orders; `pq-ots` is rejected because it is one-time and reference-only.

Verification:

```bash
python -m civilization pqc verify-workorder workorder.json --key trusted.public.json --json
```

`build`, `orchestrate`, `resume`/`retry` and `publish` accept `--workorder-pubkey <public.json>`
or the environment variable `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`. When a trust anchor is
configured, the Work Order must be signed by that key (matching scheme and fingerprint) and the
signature must verify over the current Work Order and templates; otherwise the command fails
closed before mutating the repository or pushing. Without a trust anchor, signed Work Orders are
accepted but recorded as `unverified` in Builder/Publisher reports; unsigned Work Orders behave
as before. Signing never bypasses Builder, Reviewer or the human approval gate.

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
from civilization import pqcrypto, pqc_backend, pqc_ops

# Generic backend-aware primitives (auto -> native when installed, else reference)
pk, sk = pqc_backend.generate_keypair("ml-dsa-65")
sig = pqc_backend.sign("ml-dsa-65", sk, b"tx", ctx=b"wallet")
assert pqc_backend.verify("ml-dsa-65", pk, b"tx", sig, ctx=b"wallet")

# KEM + authenticated envelope
kem_pk, kem_sk = pqc_backend.generate_keypair("hybrid-kem")
envelope = pqc_backend.encrypt(b"secret", kem_pk, scheme="hybrid-kem", aad=b"vault-1")
assert pqc_backend.decrypt(envelope, kem_sk, aad=b"vault-1") == b"secret"

# File-based key files, signatures and Work Orders
info = pqc_ops.write_keypair("keys", "ml-dsa-65", name="wallet")
pqc_ops.sign_file("tx.bin", "tx.sig", info["secret_key_path"], context="wallet")
assert pqc_ops.verify_file("tx.bin", "tx.sig", info["public_key_path"], context="wallet")["valid"]

# Direct reference primitives remain available
ek, dk = pqcrypto.ml_kem_keygen()                  # 64-byte seed optional
shared, ciphertext = pqcrypto.ml_kem_encaps(ek)    # 32-byte seed optional
assert pqcrypto.ml_kem_decaps(dk, ciphertext) == shared

pk, sk = pqcrypto.ml_dsa_keygen(parameter_set="ml-dsa-65")
sig = pqcrypto.ml_dsa_sign(sk, b"tx", ctx=b"wallet")
assert pqcrypto.ml_dsa_verify(pk, b"tx", sig, ctx=b"wallet")

ots_pk, ots_sk = pqcrypto.pq_ots_keygen()          # NEVER reuse a key
ots_sig = pqcrypto.pq_ots_sign(ots_sk, b"message")
assert pqcrypto.pq_ots_verify(ots_pk, b"message", ots_sig)

addr = pqcrypto.derive_address(pk, "ml-dsa-65")    # starts with "pqc1"
assert pqcrypto.verify_address(pk, addr, "ml-dsa-65")
```

Address format: `<hrp>1<version byte><20-byte SHA3-256(pk)><4-byte checksum>`.

`seal`/`open_sealed` is a reference encrypt-then-MAC construction using a SHAKE256 keystream and
HMAC-SHA3-256 tag derived from the shared secret; it is **not** a standardized AEAD and has not
been audited. Prefer AES-256-GCM (`cryptography`) in production; the envelope layer uses it by
default when available.

Errors for invalid keys, lengths, seeds, parameters, addresses or tampered envelopes raise
`PQCryptoError` (a `ValueError` subclass); `ml_dsa_verify`/`pq_ots_verify` and
`pqc_backend.verify` return `False` for malformed signatures. ML-KEM decapsulation uses implicit
rejection (tampered ciphertexts yield a different shared secret) and rejects corrupted secret
keys.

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
- **Doctor**: optional `pqc` check runs `pqc_backend.self_test("auto", quick=True)` and reports
  the selected backend plus native backend availability.
- **Draft assistant**: when PQC artifacts exist, `draft` adds a "Post-quantum cryptography"
  section to the context pack and `context["pqc"]` (`scan`/`plan`) to the draft Work Order.
- **Builder/Publisher**: optional Work Order ML-DSA signature verification when a trusted public
  key is configured; status is recorded in `workorder_signature` in reports.

## Production guidance

1. **Inventory** all classical cryptography with `pqc scan` plus manual review of dependencies,
   HSM/KMS configuration and compiled code.
2. **Install a reviewed backend** for real operations (`pip install -e ".[pqc,crypto]"` or
   liboqs/oqs-python) and confirm with `pqc backend` / `pqc selftest`. The reference fallback is
   for dependency-free environments and tests.
3. **Transition hybrid**: keep classical signatures/key exchange alongside PQC during migration
   (e.g. dual signatures; TLS 1.3 hybrid KEM such as `X25519Kyber768Draft00`).
4. **Use audited implementations**: liboqs, OpenSSL 3.5+, BoringSSL, or a vendor HSM/KMS with
   FIPS 203/204 support for real funds.
5. **Wallets**: derive versioned PQ addresses from ML-DSA-65 keys; keep seed/backup formats
   versioned and test recovery. Never reuse a `pq-ots` key. Protect secret key files and prefer
   an HSM/KMS for production signing keys.
6. **Custodial wallets**: wrap key material with a hybrid KEM and an audited AEAD; store keys in
   an HSM/KMS with PQC support and audit access paths.
7. **Smart contracts**: `ecrecover`/`ecadd`/`ecmul` rely on secp256k1 precompiles; move signature
   verification off-chain to ML-DSA-65 or gate a PQC-compatible verifier behind a new precompile
   or contract.
8. **Sign Work Orders** in production (`pqc draft --sign-key` / `pqc sign-workorder`) and enforce
   a trust anchor (`--workorder-pubkey` or `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`) on `build`,
   `orchestrate`, `resume`/`retry` and `publish`.
9. **Test** round-trip, tamper rejection, context separation, determinism/hedging and migration
   rollback before mainnet.

## Honest limitations

- Pure-Python reference code: not constant-time, not audited, not NIST ACVP-validated.
- Native backends are optional and absent in CI/default installs; `oqs` is not installed in the
  reference CI environment (its adapter is covered with a fake module in tests). Native libraries
  are not automatically FIPS-validated.
- Native ML-DSA signing is randomized; deterministic signing and test seeds are reference-only.
- `pq-ots` is one-time only and reference-only; reusing a secret key leaks the ability to forge
  signatures. Work Orders reject `pq-ots`.
- `seal`/`open_sealed` and the `reference-dem` envelope are reference constructions, not
  standardized AEADs.
- Key files are plain JSON; file permissions are best-effort and not a substitute for an HSM/KMS
  or OS key store.
- The scanner is regex-based; it skips binaries/build/vendor directories and can miss custom or
  manifest-only crypto and can flag documentation/comments.
- PQC artifacts are advisory and never bypass the Builder, Reviewer or human approval gates.
  Work Order signature enforcement is opt-in via a trust anchor; without one, signatures are
  reported as unverified.
- Full `pqc selftest` on the reference backend takes a few seconds because ML-DSA-65/87 and
  ML-KEM-768 are pure Python; `--quick` is used by `doctor` to stay fast.

# Post-Quantum Cryptography (PQC)

Cloud Civilization includes a deterministic PQC assessment and migration workflow for
blockchains, non-custodial wallets, custodial wallets and smart contracts, plus real file-based
key, address, signature and authenticated-encryption operations.

The package stays dependency-free (`dependencies = []`). The pure-Python implementations in
`civilization/pqcrypto.py` are always available as the reference fallback, while optional native
backends (`pqcrypto`/PQClean and `oqs`/liboqs) are used automatically when installed. Optional
`cryptography` enables AES-256-GCM, native X25519, encrypted key files (and Argon2id) and Ed25519
hybrid Work Order signatures.

> **Security notice**
>
> The bundled primitives in `civilization/pqcrypto.py` are **reference/prototype
> implementations** written for auditability, tests, education and migration scaffolding. They
> are **not constant-time**, have **not been independently audited**, and are **not FIPS
> validated or ACVP-certified**. The test suite runs a subset of NIST ACVP FIPS 203/204
> known-answer vectors as regression checks (`tests/vectors/acvp_kat.json`) plus locally
> generated Wycheproof-style edge-case tests (`tests/test_pqc_edges.py`); this is **not** full
> ACVP/CAVP validation. Do **not** use the reference implementation to protect real funds.
> Optional native backends (`pqcrypto`, `oqs`) are not FIPS-validated merely by being installed.
> Production wallets, custodians and chains must use reviewed libraries (liboqs,
> OpenSSL 3.5+, BoringSSL) or a vendor HSM/KMS with PQC support.

## Quick start

```bash
# 1) Inspect available backends and run a self-test
python -m civilization pqc backend --json
python -m civilization pqc selftest --quick
python -m civilization pqc selftest --backend pqcrypto     # if installed

# 2) Scan a repository, directory or single file and produce a plan/artifacts
python -m civilization pqc scan <path> [--output report.json] [--cbom cbom.json] \
  [--sarif results.sarif] [--fail-on never|any|low|medium|high|critical] [--json]
python -m civilization pqc plan <path> [--output plan.json] [--markdown plan.md] \
  [--html plan.html] [--cbom cbom.json] [--sarif results.sarif] \
  [--fail-on never|any|low|medium|high|critical] [--json]
python -m civilization pqc bench [--backend auto|native|reference|pqcrypto|oqs] \
  [--scheme ml-kem-768 ...] [--iterations 3] [--quick] [--json]

# 3) Real key, address, signature and envelope operations
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet --json
python -m civilization pqc address --key keys/wallet.public.json --json
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig --context wallet [--hedged] --json
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig --context wallet --json
python -m civilization pqc keygen --scheme hybrid-kem-v2 --out keys --name vault --json
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json --aad vault-1 --json
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin --aad vault-1 --json

# 3b) Optional hardening: encrypted key files, Ed25519 keys, hybrid Work Orders
set CLOUD_CIVILIZATION_KEY_PASSPHRASE=...        # POSIX: export ...
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet --encrypt --kdf scrypt --json
python -m civilization pqc keygen-ed25519 --out keys --name signer-ed --encrypt --json

# 4) Generate and sign a buildable migration Work Order + context pack
python -m civilization pqc draft <path> --sign-key keys/wallet.secret.json --ed25519-key keys/signer-ed.secret.json --hedged
python -m civilization pqc verify-workorder workspace/<name>-pqc/workorder.json --key keys/wallet.public.json --ed25519-key keys/signer-ed.public.json
python -m civilization pqc rekey-workorder workspace/<name>-pqc/workorder.json --key keys/new-wallet.secret.json --old-key keys/wallet.public.json --json
python -m civilization build workspace/<name>-pqc/workorder.json --dry-run --workorder-pubkey keys/wallet.public.json --workorder-ed25519-pubkey keys/signer-ed.public.json
```

`scan`, `plan`, `draft`, `fix`, `keygen`, `keygen-ed25519`, `address`, `sign`, `verify`, `encrypt`,
`decrypt`, `sign-workorder`, `rekey-workorder`, `verify-workorder`, `backend`, `selftest` and `bench`
accept `--json`.
Errors and invalid verifications exit `1` and emit `{"status": "error" | "invalid", ...}` in JSON
mode. `scan` and `plan` also exit `1` when `--fail-on` is triggered (see
[CBOM, SARIF and CI gating](#cbom-sarif-and-ci-gating)).
Global flags `--require-native`, `--allow-reference`, `--pqc-profile default|strict`,
`--require-signed-workorders`, `--require-verified-signatures`, and
`--allow-unverified-signatures` override the `[pqc]` policy for a single invocation (see
[PQC policy](#pqc-policy-and-hardening)).

## Backends (`civilization/pqc_backend.py`)

| Backend | Source | Schemes | Notes |
| :--- | :--- | :--- | :--- |
| `reference` | `civilization/pqcrypto.py` | all (`ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87`, `pq-ots`) | Always available; pure Python; not constant-time/audited |
| `pqcrypto` | optional `pqcrypto` package (PQClean C code) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native keygen/encaps/sign; OS randomness; ML-DSA signing is hedged |
| `oqs` | optional `oqs` package (liboqs) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native; ML-DSA context requires adapter support |

Ed25519 is not a selectable backend scheme: the optional `cryptography` package provides
`pqc_backend.ed25519_*` helpers used for hybrid Work Order signatures.

Selection rules (`resolve_backend`):

- `backend="auto"` tries permitted native backends (`pqcrypto`, then `oqs`), then falls back to
  `reference` when policy allows it.
- `backend="native"` requires a permitted installed native backend and fails otherwise.
- Explicit backend names must be available and allowed by policy; otherwise an error lists the
  install hint or policy reason.
- ML-KEM-768 and ML-DSA-44/65/87 keys, ciphertexts and signatures are byte-compatible across
  backends because they implement FIPS 203/204; `hybrid-kem` and `hybrid-kem-v2` share the same
  key/ciphertext sizes and combine reference X25519 with the backend's ML-KEM-768.
- Deterministic test seeds (`seed=...`) and explicit hedged signing randomness (`rnd=...`) are
  reference-only and error if an explicit native backend is requested. Native ML-DSA signing is
  always hedged with fresh randomness; the reference backend signs deterministically by default
  and can be asked to hedge with `deterministic=False` (CLI `--hedged`). Reports record the actual
  behavior (`hedged`, `deterministic`, `hedging_note`).
- `pq-ots` is reference-only: `auto` resolves to `reference`, while explicit native backends
  error. It can be disabled with policy `allow_pq_ots = false`.

Install optional extras when desired (never required for CI):

```bash
python -m pip install -e ".[pqc]"      # pqcrypto (PQClean)
python -m pip install -e ".[crypto]"   # cryptography: AES-256-GCM, X25519/Ed25519, encrypted keys
```

The default CI test job remains dependency-free; a separate `native-pqc` CI job installs
`.[dev,pqc,crypto]`, runs the ACVP KAT/differential tests and tolerates skipped optional-backend
tests when packages are unavailable.

`capabilities()` reports whether `cryptography` (AES-256-GCM, native X25519, Ed25519) and
OpenSSL are available. X25519 uses `cryptography` when present and the reference implementation
otherwise. Hybrid KEM combiners:

- `hybrid-kem` (v1): `SHA3-256(b"cloud-civilization/hybrid-kem-v1" + x25519_shared_secret + ml_kem_shared_secret)`.
- `hybrid-kem-v2`: `SHA3-256(b"cloud-civilization/hybrid-kem-v2" + x_shared + kem_shared + ephemeral_pub + mlkem_ct + recipient_x_pub + recipient_mlkem_pk)`, an X-Wing-style transcript-binding combiner. Both legs reject all-zero/weak X25519 shared secrets. Address version 7. ML-KEM decapsulation key layout follows FIPS 203: `dk_pke(1152) || ek(1184) || H(ek)(32) || z(32)`.

`pqc selftest` checks the selected backend: sizes, round-trips, tamper rejection, context
separation, reference interoperability, hybrid-kem-v2 and envelope v2 round-trip/tamper rejection,
hedged-signing sanity, and (for reference) the known-answer checks in `pqcrypto.self_test`.
`doctor` runs the backend-aware quick self-test.

## PQC policy and hardening

`[pqc]` in `.civilization.toml` sets a fail-closed policy for PQC operations:

```toml
[pqc]
profile = "strict"                  # "default" or "strict" preset (see below)
require_native_backend = true       # never fall back to the pure-Python reference backend
allowed_backends = ["pqcrypto"]     # subset of reference/pqcrypto/oqs (empty = all)
require_signed_workorders = true    # Builder/Publisher require a trusted Work Order key
require_verified_signatures = true  # reject signed-but-unverified Work Orders
allow_unverified_signatures = false # explicit acknowledgment for unverified signatures
allow_reference_dem = false         # require aes-256-gcm envelopes
allow_pq_ots = false                # disable the one-time reference-only signature scheme
```

**Profiles.** `profile = "default"` keeps the backward-compatible permissive defaults:
`require_native_backend=false`, `allowed_backends=[]`, `require_signed_workorders=false`,
`require_verified_signatures=false`, `allow_unverified_signatures=false`,
`allow_reference_dem=true`, `allow_pq_ots=true`. `profile = "strict"` (or
`--pqc-profile strict`) sets `require_native_backend=true` (with `allowed_backends=[]`, so only
native `pqcrypto`/`oqs` backends satisfy it), `require_signed_workorders=true`,
`require_verified_signatures=true`, `allow_unverified_signatures=false`,
`allow_reference_dem=false`, and `allow_pq_ots=false`.
Explicit per-key config values and CLI flags override the profile baseline. With
`require_verified_signatures = true`, a Work Order signed without a configured trust anchor is
rejected before mutation/push unless `allow_unverified_signatures = true` (or
`--allow-unverified-signatures`) is explicitly set; the acknowledgment is recorded in reports.

`--require-native` and `--allow-reference` override the config for one invocation
(`--allow-reference` re-enables reference even when the config disables it). Conflicting config
(for example `require_native_backend = true` with no native backend in `allowed_backends`) is
rejected when loading config. Library callers can use `pqc_policy.policy_scope({...})`; without
an active scope the permissive defaults apply.

**Visibility.** `pqc scan` reports include `pqc_policy` (effective policy plus
`reference_backend_allowed`, `reference_dem_allowed`, and signature-policy flags) and `plugins`
(plugin load report). File-operation reports (keygen/sign/verify/encrypt/decrypt/Work Order
signing/verification) include the resolved `backend`. Builder, Reviewer, and Publisher reports
record `pqc_policy`, `workorder_signature_status`, and `workorder_signature_summary` (for
example `unsigned`, `unverified`, or `verified`).

Additional hardening in `pqc_ops`:

- Strict bounded JSON parsing (duplicate keys, `NaN`/`Infinity` rejected; maximum nesting depth
  64; key/Work Order/envelope file size limits) and strict base64/field validation with size
  limits.
- Atomic writes via temporary file + replace; symlinks are rejected for key and signature file
  writes, and existing key files are not overwritten unless `--force` is passed.
- Secret key files may be encrypted (v2) with AES-256-GCM and a KDF-derived key. The passphrase
  is read from `CLOUD_CIVILIZATION_KEY_PASSPHRASE` (or passed by library callers); never place it
  on the command line. Windows ACL tightening and DPAPI helpers are best-effort; derived keys
  and temporary secret buffers are zeroized best-effort only (Python cannot guarantee secure
  memory wiping).

## Keys, addresses, signatures and envelopes (`civilization/pqc_ops.py`)

### Key files

`pqc keygen --scheme <scheme> --out <dir> [--name <name>] [--backend auto] [--hrp pqc] [--force] [--encrypt] [--kdf scrypt|argon2id]`
writes:

- `<name>.public.json` (`kind: "public"`)
- `<name>.secret.json` (`kind: "secret"`, best-effort mode `0600` on POSIX)

Unencrypted files use `"format": "cloud-civilization/pqc-key/v1"` with `scheme`, `backend`,
base64 `public_key` (and `secret_key` only in the secret file), versioned address, `address_hrp`,
SHA3-256 fingerprint (`sha3-256:<hex>`) and `created_at`. Loading a key validates base64, scheme,
key sizes, fingerprint and address. Raw binary public/secret keys are also accepted when
`--scheme` is supplied; raw keys must match the expected size.

With `--encrypt` (or a library `passphrase`), the secret key file is written as
`"format": "cloud-civilization/pqc-key/v2"`: there is no plaintext `secret_key` field; instead an
`encryption` object stores `algorithm: "aes-256-gcm"`, `kdf` (`scrypt` or `argon2id`), `salt`,
`nonce`, `params` and base64 `ciphertext`. The key is derived from the passphrase in
`CLOUD_CIVILIZATION_KEY_PASSPHRASE` (never pass secrets on the command line) and the whole key
metadata is authenticated as AAD. `scrypt` uses the standard library; `argon2id` requires a
`cryptography`/`argon2-cffi` build that provides it. Wrong passphrases and tampered files fail
closed with a single generic authentication error.

`pqc keygen-ed25519 --out <dir> [--name ed25519] [--force] [--encrypt] [--kdf ...]` writes
`cloud-civilization/ed25519-key/v1` (or encrypted `/v2`) key files with `scheme: "ed25519"`,
`backend: "cryptography"` and base64 raw 32-byte keys. It requires the optional `cryptography`
package and fails closed when unavailable. Ed25519 keys are used only for hybrid Work Order
signatures.

Public key files are always plain JSON. Writes are atomic (temporary file + replace, with `O_EXCL`
for new files); symlink targets are rejected; existing key files are not overwritten without
`--force`. This is local file protection, not a substitute for an HSM/KMS.

### Addresses

`pqc address --key <public.json>` derives a checksummed address; `pqc address --decode <address>`
validates and decodes one. Address format:
`<hrp>1<version byte><20-byte SHA3-256(public_key)><4-byte checksum>` (hex-encoded body).
Scheme versions: `ml-dsa-44`=1, `ml-dsa-65`=2, `ml-dsa-87`=3, `ml-kem-768`=4, `hybrid-kem`=5,
`pq-ots`=6, `hybrid-kem-v2`=7. Custom human-readable prefixes are supported (`--hrp tpx` -> `tpx1...`).

### Signatures

`pqc sign` writes raw signature bytes over the exact input file (`-` reads stdin); `pqc verify`
checks them with a public key. Supported schemes: `ml-dsa-44/65/87` (with optional `--context`
up to 255 bytes) and single-use `pq-ots` (no context). The optional `pqcrypto` 1.0.0 binding
rejects ML-DSA contexts longer than 253 bytes (signing raises `PQCryptoError`; verification
returns false), while the reference backend accepts up to 255 bytes and `oqs` depends on the
installed adapter. Verification returns exit `0` with
`{"status": "ok", "valid": true}` on success and exit `1` with `{"status": "invalid",
"valid": false}` for a wrong message/context/key; malformed inputs raise an error and exit `1`.

Reference ML-DSA signing is deterministic by default; pass `--hedged` (library `hedged=True` /
`deterministic=False`) to request randomized hedged signing. Native ML-DSA signing is always
hedged; reports honestly record `hedged`, `deterministic` and `hedging_note`, together with the
signer `public_key_fingerprint` (`verify` reports include the verified key's
`public_key_fingerprint` as well). `--hedged` is also accepted by `pqc sign-workorder`,
`pqc draft` and `pqc fix`.

### Authenticated envelopes

`pqc encrypt` writes a JSON envelope to a KEM public key (`hybrid-kem-v2`, `hybrid-kem` or
`ml-kem-768`); `pqc decrypt` authenticates and decrypts it with the matching secret key.
Envelope v1 remains supported for backward compatibility; envelope v2 adds transcript binding.

- `--envelope-version auto` (default) chooses **v2 for `hybrid-kem-v2`** and **v1 otherwise**.
  `--envelope-version 1|2` forces a version (library `envelope_version=1|2`).
- `aead="auto"` (default) chooses `aes-256-gcm` when `cryptography` is available, otherwise
  `reference-dem` (subject to policy `allow_reference_dem`).
- `aes-256-gcm`: HKDF-SHA256 derives a 32-byte key; a random 12-byte nonce and AES-256-GCM
  ciphertext are stored (`kdf`, `nonce`, `ciphertext`).
- `reference-dem`: `pqcrypto.seal` (SHAKE256 keystream + HMAC-SHA3-256 tag) stored in `sealed`.
  This is a reference construction, not a standardized AEAD.

**Envelope v1** stores `version: 1`, `scheme`, `backend`, `aead`, `kem_ciphertext` and either
AES-GCM fields or `sealed`. AAD binds the envelope prefix, `version`, `scheme`, `backend`, `aead`,
`kem_ciphertext`, and user-supplied `--aad`; decryption derives the key via HKDF-SHA256 with info
`cloud-civilization/pqc-envelope-v1` (AES-GCM) or uses the KEM shared secret directly
(`reference-dem`).

**Envelope v2** stores `version: 2`, `scheme`, `backend`, `aead`, `kdf` (`hkdf-sha256` or
`reference-dem`), `kem_ciphertext`, `ephemeral_public_key` (present for hybrid schemes and
required to equal the first 32 bytes of `kem_ciphertext`), `recipient_key_fingerprint`
(`sha3-256:...` of the recipient public key) and `transcript_hash` (base64 SHA3-256 of the
length-prefixed v2 transcript: version, scheme, backend, aead, kdf, fingerprint, ephemeral public
key and KEM ciphertext). Encryption derives an envelope secret
`SHA3-256(b"cloud-civilization/pqc-envelope-v2/key" + shared_secret + transcript_hash)` and
seals that secret for `reference-dem`, or uses HKDF-SHA256 with `salt = transcript_hash` and
info `cloud-civilization/pqc-envelope-v2/kdf` for AES-256-GCM. AAD is
`b"cloud-civilization/pqc-envelope-v2/aad\0" + transcript_hash + b"\0" + user_aad`.
Decryption recomputes and validates the transcript hash, checks the recipient fingerprint by
deriving the public key from the secret key, and rejects mismatched/omitted `ephemeral_public_key`
or metadata before decryption.

- Decryption selects the backend from `--backend`/`auto` (ignoring the untrusted `backend` label
  for crypto selection) while still authenticating that label via the transcript/AAD. Keys and
  ciphertexts are interoperable across backends.
- Tampering with any field, using the wrong AAD/key or a tampered ciphertext fails
  authentication; `--envelope-version` only affects encryption, decryption auto-detects
  `version`.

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
| `tls` | `tls` | general | low | `hybrid-kem-v2 (TLS 1.3 hybrid KEM, e.g. X25519MLKEM768)` |
| `tls_legacy_config` | `tls-legacy` | protocol | high | `TLS 1.3 with X25519MLKEM768 hybrid key exchange` |
| `jwt_config` | `jwt` | general | medium | `ml-dsa-65 (post-quantum JWT or hybrid JOSE)` |
| `ssh_config` | `ssh` | protocol | high | `ML-DSA-65 host keys + mlkem768x25519-sha256 KEX` |
| `x509_certificate` | `x509` | certificate | high | `reissue certificates/PKI keys with ML-DSA-65 (or hybrid) and migrate trust anchors` |
| `x509_key_material` | `x509` | key_material | high | `ML-DSA-65 signing or ML-KEM-768 / hybrid-kem-v2 key material` |
| `ssh_key_material` | `ssh` | key_material | high | `ML-DSA-65 host/user keys + mlkem768x25519-sha256 KEX` |
| `manifest_dependency` | mapped per package (`rsa`, `ecdsa`, `secp256k1`, `ed25519`, `jwt`, `crypto-dependency`) | dependency | high/medium | per-scheme replacement (see below) |
| `obsolete_hybrid_draft` | `obsolete-hybrid` | general | medium | `X25519MLKEM768` |
| `kyber_draft` | `kyber-draft` | general | medium | `ML-KEM-768 (FIPS 203) / hybrid-kem-v2` |
| `dilithium_draft` | `dilithium-draft` | general | medium | `ML-DSA-65 (FIPS 204)` |

Patterns cover Python, Solidity, JavaScript/TypeScript, Go, Rust and other text files. On top of
the line regexes, context-aware detectors inspect:

- **Dependency manifests** (`package.json`, `requirements*.txt`, `pyproject.toml`, `setup.py`,
  `setup.cfg`, `Pipfile`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `pom.xml`,
  `build.gradle*`, `pubspec.yaml`, `vcpkg.json`, `conanfile.*`): crypto packages (`rsa`, `ecdsa`,
  `elliptic`, `secp256k1`, `ed25519`/`ed25519-dalek`/`libsodium`/`tweetnacl`/`pynacl`,
  `pyjwt`/`jsonwebtoken`/`joserfc`/`authlib`/`python-jose`/`jwcrypto`/`jose`, `cryptography`,
  `pycryptodome*`, `pyopenssl`, `openssl`/`ring`/`rustls`/`native-tls`/`node-forge`/`crypto-js`/
  `bouncycastle`/`bcprov`, `golang.org/x/crypto`, ...) are inventoried into `manifest_packages`
  and reported as `manifest_dependency` with `category: "dependency"` and `detail: <package>`.
  Schemes not in `QUANTUM_BROKEN` (`crypto-dependency`, `kyber-draft`, `dilithium-draft`,
  `obsolete-hybrid`) report `quantum_broken: false` while still carrying a severity.
- **SSH configuration/keys**: `ssh-rsa`, `ssh-dss`, `ssh_host_dsa_key`, `ssh_host_rsa_key`,
  `id_dsa`, `id_rsa`, `diffie-hellman-group*`, `curve25519-sha256`, `rsa-sha2-*` and cert variants
  are reported as `ssh_config`/`ssh`.
- **X.509/PEM/OpenSSH key material**: PEM `-----BEGIN CERTIFICATE-----`,
  `TRUSTED CERTIFICATE`, `CERTIFICATE REQUEST` and `X509 CRL` headers are reported as
  `x509_certificate`; PEM private-key headers (PKCS#8 `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`,
  `RSA`, `EC`, `DSA`, `OPENSSH PRIVATE KEY`) as `x509_key_material` (or `ssh_key_material` for
  `OPENSSH PRIVATE KEY`); OpenSSH public-key lines (`ssh-rsa`, `ssh-dss`,
  `ecdsa-sha2-nistp256/384/521`, `ssh-ed25519` with a base64 key blob) as `ssh_key_material` with
  the key type in `detail`. The base64 body lines between a single-line `-----BEGIN ...-----`
  header and a closing `-----END ...-----` line are skipped so payload text is not scanned as
  code; scanning resumes after the `END` line. Key-material lines suppress generic token and
  SSH-config rules on the same line, so `-----BEGIN RSA PRIVATE KEY-----` is not also counted as
  an `rsa` token.
- **Legacy TLS/SSL**: `TLSv1`, `TLS 1.0`, `TLS 1.1`, `SSLv2`, `SSLv3`, `PROTOCOL_TLSv1*` are
  reported as `tls_legacy_config`/`tls-legacy` (TLS 1.3 is not flagged as legacy).
- **JWT configuration**: `alg`/`algorithm` set to `RS*`, `ES*`, `PS*` or `EdDSA` is reported as
  `jwt_config` when a generic `jwt` rule did not already match the line.
- **Obsolete draft PQC names**: `X25519Kyber768Draft00`/`X25519Kyber768` (`obsolete-hybrid`),
  draft `Kyber512/768/1024` (`kyber-draft`) and draft `Dilithium2..5` (`dilithium-draft`).

Rules do not double-count the same scheme on one line: SSH spans win over generic algorithm
tokens (so `ssh-rsa` is an `ssh` finding), PEM/OpenSSH key-material lines win over generic tokens
and `ssh_config`, manifest dependencies take precedence over generic tokens in the same manifest
line, and context rules skip schemes already matched by a generic rule on that line. Rules are
still heuristic: they can flag comments/docs and can miss custom, obfuscated or compiled crypto.

Each finding contains:

- `rule`, `scheme`, `category`, `severity`, `quantum_broken`, `detail`
- `file` (repo-relative when scanning a directory), `line`, `code`
- `message`, `recommendation`, `migration_target`

The scan report contains:

- `status`, `scanned`, `scanned_at`, `files_scanned`, `finding_count`
- `quantum_risk` (highest severity or `none`), `quantum_broken_count`
- `findings`, `schemes_detected`, `categories_detected`, `manifest_packages`
- `summary`: `by_scheme`, `by_category`, `by_severity`
- `pqc_policy`: effective policy summary, and `plugins`: current plugin load report
  (`enabled`, `plugins`, `skipped`)

## CBOM, SARIF and CI gating

`pqc scan` and `pqc plan` accept optional machine-readable integration flags; `pqc plan` also
renders the migration plan itself:

```bash
python -m civilization pqc scan . --output report.json \
  --cbom cbom.json --sarif results.sarif --fail-on high --json
python -m civilization pqc plan . --output plan.json \
  --markdown plan.md --html plan.html \
  --cbom cbom.json --sarif results.sarif --fail-on critical --json
```

- `--cbom <path>` writes a **CycloneDX 1.6 Cryptography Bill of Materials**:
  `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `metadata` (timestamp, tool component
  `cloud-civilization` with the package version, target component, scan properties),
  `components` containing one `cryptographic-asset` per detected scheme (with `cryptoProperties`
  algorithm/protocol details — or `assetType: "certificate"` with `certificateProperties`
  (`certificateFormat: "X.509"`) for the `x509` scheme — evidence occurrences and custom
  properties for severity, `quantumBroken`, migration target and finding count) plus one
  `library` component per `manifest_packages` entry, `vulnerabilities` (`CC-PQC-0001`, ...) with
  severity ratings, `affects` references and file/line/scheme/rule properties, and a
  `dependencies` graph: `target` `dependsOn` every cryptographic-asset and library reference, and
  each `library:<package>` `dependsOn` the scheme assets it was inventoried for (empty `[]` when
  no components were found).
- `--sarif <path>` writes **SARIF 2.1.0**: one rule per rule id (`shortDescription`,
  `fullDescription`, markdown `help`, `defaultConfiguration.level`, scheme/category properties)
  and one result per finding with level mapping (`critical`/`high` -> `error`,
  `medium` -> `warning`, `low` -> `note`), `locations` (`uri` with forward slashes and
  `%SRCROOT%`, `startLine`, snippet), a single-location `codeFlows` trace referencing the same
  physical location plus the rule id and finding message, `partialFingerprints.cloudCivilizationFindingV1`
  and PQC properties.
- `--markdown <path>` / `--html <path>` (on `pqc plan`) write the rendered migration plan
  reports (see [Migration planner](#migration-planner)); the
  JSON report adds `markdown` and `html` paths. HTML output is a self-contained document with
  escaped user-controlled text.
- `--fail-on {never,any,low,medium,high,critical}` (default `never`) exits `1` when any finding
  meets or exceeds the threshold (`any` = at least one finding). Outputs are still written and
  the JSON report includes `fail_on`, `failed_on`, `cbom`/`sarif` paths, `sarif_rules` and
  `sarif_results` (plus `markdown`/`html` when requested); the gate is advisory automation, not a
  substitute for human review.

## Migration planner

`pqc plan` (and `pqc draft`/`fix`) turns a scan report into a migration plan:

- `migrations`: one entry per detected scheme, sorted critical -> high -> medium -> low, with
  `scheme`, `replacement`, `priority`, `quantum_broken`, `finding_count`, `categories`,
  `description`, a backend-aware code `example`, and an `effort` estimate:
  - `size` (`small` <=8 h, `medium` <=24 h, `large` <=60 h, `very-large` otherwise),
  - `estimated_hours`, `range_hours` (`[0.7x, 1.5x]` rounded, at least 1) and a
    human-readable `basis` (`priority=..., categories=..., findings=...`);
  - hours are a rough planning model: base hours by priority (`critical` 40, `high` 24,
    `medium` 12, `low` 4), multiplied by the highest category impact (blockchain / wallet /
    protocol 1.5, custodial_wallet / smart_contract 2.0, dependency 0.5, others 1.0) plus one
    hour per additional finding (capped at +10). They are **not** delivery commitments.
- `effort_summary`: `total_hours`, `range_hours` (sum of per-migration ranges), `by_priority`,
  `by_scheme` and a `note` explaining that the estimate is rough and must be validated with
  maintainers.
- `recommended_address_scheme`: `ml-dsa-65`.
- `recommended_kem`: `hybrid-kem` (kept for backward compatibility);
  `recommended_kem_v2`: `hybrid-kem-v2`; `recommended_tls_group`: `X25519MLKEM768`.
- `manifest_packages`: dependency packages inventoried from manifests.
- `steps`: a six-step hybrid transition checklist (inventory, generate keys, parallel classical
  + PQC transition, derive PQ addresses, wrap custodial keys, test round-trip/tamper/determinism);
  an empty plan states "No quantum-vulnerable schemes were detected; no migration is required."

Plan reports are available both from the API (`pqc.render_plan_markdown(plan)`,
`pqc.render_plan_html(plan)`, `pqc.write_plan_markdown(plan, path)`,
`pqc.write_plan_html(plan, path)`) and from the CLI via
`pqc plan <path> --markdown plan.md --html plan.html`. Markdown renders a summary header, a
migration table, per-migration details with effort/basis and code example, effort by priority,
steps, manifest dependencies and notes/limitations; HTML renders the same content as a
self-contained page with inline CSS and HTML-escaped values. Both state explicitly that the
scanner is pattern-based and the estimate is not a delivery commitment. CLI JSON reports add
`markdown`/`html` paths when those flags are used.

Newer scheme mappings include `tls` -> `hybrid-kem-v2 (TLS 1.3 hybrid KEM, e.g.
X25519MLKEM768)`, `tls-legacy` -> `TLS 1.3 with X25519MLKEM768 hybrid key exchange`, `ssh` ->
`ML-DSA-65 host keys + mlkem768x25519-sha256 KEX`, `x509` -> `reissue certificates/PKI keys with
ML-DSA-65 (or hybrid) and migrate trust anchors`, `obsolete-hybrid` -> `X25519MLKEM768`,
`kyber-draft` -> `ML-KEM-768 (FIPS 203) / hybrid-kem-v2`, `dilithium-draft` -> `ML-DSA-65
(FIPS 204)` and `crypto-dependency` -> review/upgrade the dependency for PQC support.

## Benchmarks (`pqc bench`)

`pqc bench` runs a small wall-clock microbenchmark of key generation and sign/verify or
encapsulate/decapsulate operations:

```bash
python -m civilization pqc bench --quick --json
python -m civilization pqc bench --backend reference --scheme ml-dsa-65 \
  --scheme hybrid-kem-v2 --iterations 5 --json
```

- `--scheme` is repeatable (default: `ml-dsa-65`, `ml-kem-768`, `hybrid-kem-v2`); `pq-ots` is
  rejected because it is single-use.
- `--iterations` must be between `1` and `100` (default `3`); `--quick` forces a single
  iteration. `--backend` follows the same backend policy as other commands.
- The report contains `status`, `action: "bench"`, `benchmarked_at`, `requested_backend`,
  `iterations`, `quick`, `note` and `results`: one entry per scheme with `scheme`, `kind`,
  resolved `backend`, `iterations`, `hedged` (signature schemes) and `operations` (`keygen`,
  `sign`/`verify` or `encapsulate`/`decapsulate`), each with `total_ms`, `mean_ms` and
  `ops_per_second`.
- Benchmarks are wall-clock measurements in Python only: they are noisy, are **not** a
  side-channel or constant-time evaluation, and the reference backend is not constant-time or
  audited. Do not use these numbers as security evidence.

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

`pqc draft --sign-key <secret-key.json> [--sign-backend auto] [--hedged]`, or later
`pqc sign-workorder <workorder.json> --key <secret-key.json> [--hedged]`, attaches a legacy
ML-DSA-only signature:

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

For hybrid post-quantum + classical signatures, generate an Ed25519 key with
`pqc keygen-ed25519` and pass `--ed25519-key <ed25519-secret.json>` to `pqc draft`,
`pqc fix` or `pqc sign-workorder` (requires optional `cryptography`). The stored signature uses
`format: "cloud-civilization/workorder-signature/v2"`: the top-level fields stay the same as v1
(ML-DSA component) and a nested `ed25519` object is added:

```json
"ed25519": {
  "algorithm": "ed25519",
  "backend": "cryptography",
  "context": "cloud-civilization/workorder/ed25519/v1",
  "public_key_fingerprint": "sha3-256:...",
  "value": "<base64 signature>"
}
```

The signature covers `SHA-256` of canonical JSON (sorted keys, compact separators) containing
`format: "cloud-civilization/workorder-signing/v1"`, the Work Order with `signature` removed, and
`from_digests` mapping every `from` template path to the SHA-256 of its current bytes. Signing
therefore binds both the Work Order fields and the template contents. Only ML-DSA-44/65/87 keys
are accepted for Work Orders; `pq-ots` is rejected because it is one-time and reference-only. The
ML-DSA component signs the digest with context `cloud-civilization/workorder/v1`; the Ed25519
component signs `cloud-civilization/workorder/ed25519/v1 + b"\0" + digest`. Without
`--ed25519-key`, signing keeps producing the backward-compatible v1 format. Passing a passphrase-
encrypted Ed25519 key uses `CLOUD_CIVILIZATION_KEY_PASSPHRASE`.

Verification:

```bash
# ML-DSA only (v1) or auto-detect Ed25519 public key files passed via --key
python -m civilization pqc verify-workorder workorder.json --key trusted.public.json --json

# Hybrid v2: repeatable ML-DSA and Ed25519 keys support key rotation
python -m civilization pqc verify-workorder workorder.json \
  --key old-ml-dsa.public.json --key new-ml-dsa.public.json \
  --ed25519-key old-ed.public.json --ed25519-key new-ed.public.json --json
```

`--key` and `--ed25519-key` are repeatable; Ed25519 public key files are also auto-detected when
passed to `--key`. A v2 signature fails closed unless at least one trusted ML-DSA key and one
trusted Ed25519 key are configured; both components must verify over the same digest (rotation
succeeds when any trusted ML-DSA key and any trusted Ed25519 key validate). v1 signatures are
rejected when Ed25519 trust keys are configured (`require_hybrid` is inferred from their presence)
so a downgrade to ML-DSA-only cannot silently bypass hybrid verification. v1 error messages are
preserved for existing automation.

Verification reports include `public_key_fingerprint` (the key that verified the ML-DSA
component), `ed25519_public_key_fingerprint` for v2, `trusted_key_fingerprints` (all configured
ML-DSA trust keys) and `trusted_ed25519_key_fingerprints` (all configured Ed25519 trust keys, or
`[]` for v1). Raw-file `pqc verify` reports the signer `public_key_fingerprint` as well.

### Rotating Work Order keys (`pqc rekey-workorder`)

`pqc rekey-workorder <workorder.json> --key <new-secret-key.json>` rotates the signing key of a Work Order. For an unsigned Work Order it simply attaches the new signature. If the Work Order is already signed, the existing signature is verified **fail-closed against the current Work Order and template contents** before anything is replaced:

```bash
# v1 -> v1 rotation: verify the old ML-DSA signature, then sign with the new key
python -m civilization pqc rekey-workorder workorder.json \
  --key new-ml-dsa.secret.json --old-key old-ml-dsa.public.json --json

# v1 -> hybrid v2 (add Ed25519) or hybrid v2 -> hybrid v2 rotation
python -m civilization pqc rekey-workorder workorder.json \
  --key new-ml-dsa.secret.json --ed25519-key new-ed.secret.json \
  --old-key old-ml-dsa.public.json --old-ed25519-key old-ed.public.json --json
```

- `--old-key` and `--old-ed25519-key` are repeatable trust-anchor lists for the previous signature (a hybrid v2 signature requires both an old ML-DSA and an old Ed25519 trust key). Missing, wrong, tampered or template-mismatched old signatures fail and leave the file unchanged.
- `--force` allows replacing an existing signature without supplying `--old-key`. It is recorded as `force: true`; `old_signature_verified` is `false` unless old keys are also supplied, in which case they are still verified fail-closed. Passing `--old-key`/`--old-ed25519-key` for an unsigned Work Order is rejected because there is no previous signature to verify.
- In-place rotation updates the Work Order atomically. `--output <path>` writes the rekeyed copy elsewhere and leaves the original untouched. When any `files[].from` entry uses a relative path, `--output` must be in the same directory as the Work Order because the signature binds template digests relative to the Work Order; different directories are rejected.
- `--scheme`, `--backend`, `--hedged` behave as for `pqc sign-workorder`. Passphrase-encrypted keys use `CLOUD_CIVILIZATION_KEY_PASSPHRASE`.
- The CLI JSON report (and `pqc_ops.rekey_workorder_file`) includes `action: "rekey-workorder"`, `workorder`, `output`, `in_place`, `previous_signature` (the replaced signature metadata; `{"present": false}` when unsigned), `old_signature_verified`, `old_verification` (the prior verification result when verified, else `null`), `force`, and the new signature fields (`scheme`, `backend`, `public_key_fingerprint`, `signature_size`, `signed_at`, `format`, `hybrid`, `hedged`, `deterministic`, and `ed25519_*` for hybrid v2).

`build`, `orchestrate`, `resume`/`retry` and `publish` accept repeatable
`--workorder-pubkey <public.json>` and `--workorder-ed25519-pubkey <public.json>` flags, or the
environment variables `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` and
`CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY` (multiple paths separated by the platform path
separator, `os.pathsep`; explicit flags take precedence). When a trust anchor is configured, the
Work Order must be signed by a trusted key and the signature must verify over the current Work
Order and templates; otherwise the command fails closed before mutating the repository or
pushing. Without a trust anchor, signed Work Orders are accepted but recorded as `unverified` in
Builder/Publisher reports; unsigned Work Orders behave as before. Policy
`[pqc] require_signed_workorders = true` makes a trust anchor mandatory in Builder/Publisher even
when no key flag is passed. `require_verified_signatures = true` also rejects a signed but
unverified Work Order unless `allow_unverified_signatures = true` / `--allow-unverified-signatures`
is explicitly set (warned and recorded), and `profile = "strict"` enables those requirements plus
native-only backends and disabled `reference-dem`/`pq-ots`. Signing never bypasses Builder,
Reviewer or the human approval gate.

## Reference toolkit (`civilization/pqcrypto.py`)

| Scheme | Standard | Public key | Secret key | Signature / ciphertext |
| :--- | :--- | ---: | ---: | ---: |
| `ml-kem-768` | FIPS 203 | 1184 B | 2400 B | 1088 B ciphertext, 32 B shared secret |
| `ml-dsa-44` | FIPS 204 | 1312 B | 2560 B | 2420 B signature |
| `ml-dsa-65` | FIPS 204 | 1952 B | 4032 B | 3309 B signature |
| `ml-dsa-87` | FIPS 204 | 2592 B | 4896 B | 4627 B signature |
| `hybrid-kem` | X25519 (RFC 7748) + ML-KEM-768 | 1216 B | 2432 B | 1120 B ciphertext, 32 B shared secret |
| `hybrid-kem-v2` | X25519 + ML-KEM-768 (X-Wing-style transcript combiner) | 1216 B | 2432 B | 1120 B ciphertext, 32 B shared secret |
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
- **Builder/Reviewer/Publisher**: optional Work Order ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2)
  signature verification with single or rotated trust anchors, enforced fail-closed when
  configured (`--workorder-pubkey` / `--workorder-ed25519-pubkey`, env vars, policy
  `require_signed_workorders`/`require_verified_signatures`, or `pqc.profile = "strict"`);
  status is recorded in `workorder_signature`, `workorder_signature_status`, and
  `workorder_signature_summary`, together with the effective `pqc_policy` in reports.

## Production guidance

1. **Inventory** all classical cryptography with `pqc scan` plus manual review of dependencies,
   HSM/KMS configuration and compiled code.
2. **Install a reviewed backend** for real operations (`pip install -e ".[pqc,crypto]"` or
   liboqs/oqs-python) and confirm with `pqc backend` / `pqc selftest`. The reference fallback is
   for dependency-free environments and tests.
3. **Transition hybrid**: keep classical signatures/key exchange alongside PQC during migration
   (e.g. hybrid ML-DSA + Ed25519 Work Order signatures, `hybrid-kem-v2` envelopes; TLS 1.3 hybrid
   KEM such as `X25519MLKEM768`, retiring older `X25519Kyber768Draft00`).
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
8. **Sign Work Orders** in production (`pqc draft --sign-key` / `pqc sign-workorder`, preferably
   hybrid `--ed25519-key` + `--hedged`), rotate keys with `pqc rekey-workorder --old-key ...`
   while overlapping trust anchors, and enforce trust anchor(s)
   (`--workorder-pubkey` / `--workorder-ed25519-pubkey` or
   `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` / `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY`, or
   `[pqc] require_signed_workorders = true`) on `build`, `orchestrate`, `resume`/`retry` and
   `publish`.
9. **Test** round-trip, tamper rejection, context separation, determinism/hedging and migration
   rollback before mainnet.

## Honest limitations

- Pure-Python reference code: not constant-time, not audited, not FIPS or ACVP certified. The
  repository runs an expanded ACVP FIPS 203/204 known-answer vector subset plus locally generated
  Wycheproof-style edge tests for regression testing;
  that is not full ACVP/CAVP validation.
- Native backends are optional and absent from the default dependency-free CI job; a separate
  `native-pqc` CI job installs them and runs interoperability tests when available. `oqs` is not
  installed in the reference CI environment (its adapter is covered with a fake module in tests).
  Native libraries are not automatically FIPS-validated. The optional `pqcrypto` 1.0.0 binding
  rejects ML-DSA contexts longer than 253 bytes (signing raises `PQCryptoError`, verification
  returns false); the reference backend accepts the full 255-byte FIPS 204 range.
- Native ML-DSA signing is always hedged (randomized); reference signing is deterministic by
  default and hedged only when requested. Test seeds and explicit signing randomness are
  reference-only.
- `pq-ots` is one-time only and reference-only; reusing a secret key leaks the ability to forge
  signatures. Work Orders reject `pq-ots`.
- `seal`/`open_sealed` and the `reference-dem` envelope are reference constructions, not
  standardized AEADs. Encrypted key files rely on optional `cryptography` and on passphrase
  quality; best-effort zeroization and OS ACL/DPAPI helpers cannot guarantee memory or disk
  secrecy. Prefer an HSM/KMS or OS key store.
- Default policy is backward compatible and permissive; production deployments should use the
  `strict` profile (or enable `require_native_backend`, `require_signed_workorders`,
  `require_verified_signatures`, `allow_reference_dem = false`, `allow_pq_ots = false`, and an
  `allowed_backends` restriction) explicitly. The reference backend remains non-production even
  under `strict`; `strict` only prevents silent fallback and unverified-signature acceptance.
- The scanner combines line regexes with manifest/config/SSH/PEM/x509/TLS/obsolete-draft
  detectors; it still skips binaries/build/vendor directories, can miss custom, obfuscated or
  compiled crypto, and can flag documentation/comments. PEM/OpenSSH body lines are skipped, but
  the scanner does not parse certificate chains, key sizes or usage, and any PEM-looking header
  (even in a comment or test fixture) is reported. Manifest package matching is name-based
  inventory, not a dependency vulnerability or version audit. CBOM/SARIF outputs (including the
  dependency graph and `codeFlows`) inherit these heuristic limits.
- Migration effort estimates (`effort`, `effort_summary`) are rough planning heuristics derived
  from priority, category impact and finding count, not delivery commitments or project-specific
  estimates. `pqc rekey-workorder --force` can deliberately replace a signature without verifying
  the old one when no old keys are supplied; without `--force`, verification is only as
  trustworthy as the old public key(s) you supply, and old keys supplied alongside `--force` are
  still verified fail-closed.
- `tests/test_pqc_edges.py` adds locally generated Wycheproof-style negative/boundary cases
  (length mutations, bit flips, wrong contexts/keys, low-order X25519 inputs). Like the ACVP KAT
  subset, these are regression tests only, not a conformance suite or proof of side-channel
  resistance.
- `pqc bench` is a wall-clock Python microbenchmark only; results are noisy, not a side-channel
  evaluation, and say nothing about constant-time behavior or production throughput of native
  libraries.
- PQC artifacts are advisory and never bypass the Builder, Reviewer or human approval gates.
  Work Order signature enforcement is opt-in via a trust anchor or policy; without either,
  signatures are reported as `unverified` (signed) or `unsigned`, and `require_verified_signatures`
  / the `strict` profile reject unverified signatures unless explicitly acknowledged.
- Full `pqc selftest` on the reference backend takes a few seconds because ML-DSA-65/87 and
  ML-KEM-768 are pure Python; `--quick` is used by `doctor` to stay fast.

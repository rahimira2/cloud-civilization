# Compatibility and deprecation policy

Cloud Civilization follows [Semantic Versioning](https://semver.org/) with pre-1.0 adjustments:
minor releases may introduce breaking changes, and they are always documented in
[`CHANGELOG.md`](../CHANGELOG.md) and [`docs/UPGRADE.md`](UPGRADE.md).

## Supported Python and platforms

- Python **3.10+** (CI covers 3.10, 3.12, 3.13, and 3.14 on Ubuntu, Windows, and macOS for the
  dependency-free test job).
- Optional native PQC job covers Ubuntu and Windows on Python 3.12.
- POSIX `0600` key permissions and Windows ACL/DPAPI helpers are platform-specific and
  best-effort; Windows ACL/DPAPI APIs are not available on POSIX.

## Stable contracts (v0.9.x)

The following are treated as stable within the 0.9.x line; additive fields are allowed:

- **CLI commands and flags** documented in the README (unknown commands/flags are errors).
- **Exit codes** (0 success, 1 error, 2 `REQUEST_CHANGES` from `review`) and the structured JSON
  error envelope (`status`, `ok`, `error`, `error_type`, `hint`, `next_action`, `command`,
  `run_id`, plus additive fields such as `error_code`).
- **Work Order schema** `cloud-civilization/workorder/v1` and its validation rules
  ([`docs/WORK_ORDER.md`](WORK_ORDER.md), [`schema/workorder.schema.json`](../schema/workorder.schema.json)).
- **Configuration file** `.civilization.toml` keys and defaults. Unknown keys are rejected
  loudly; secrets are rejected.
- **PQC formats:**
  - key files `cloud-civilization/pqc-key/v1` and encrypted `/v2`;
  - Ed25519 key files `cloud-civilization/ed25519-key/v1` and `/v2`;
  - envelopes `version: 1` and `version: 2` (v1 decryption remains supported);
  - Work Order signatures `cloud-civilization/workorder-signature/v1` and hybrid `/v2`;
  - address layout and scheme versions (version 7 = `hybrid-kem-v2`);
  - `pqc` scanner rule ids and categories, plan `effort`/`effort_summary`, CBOM `dependencies`
    and SARIF `codeFlows` are additive; the optional `x509` scheme uses CBOM
    `assetType: "certificate"`.
- **Workspace artifact names** (`<name>-blueprint.json`, `<name>-build-report.json`, etc.).

## Additive changes

New optional JSON fields, new scanner rules, new pqc subcommands, and new docs links may be
added in minor releases. Consumers should ignore unknown JSON fields and avoid parsing
human-readable log text.

## Deprecation process

1. Announce deprecation in `CHANGELOG.md` under `[Unreleased]` and in the relevant docs.
2. Keep the old behavior working for at least one minor release with a warning or documented
   migration path.
3. Remove it in the next minor (pre-1.0) or major (post-1.0) release, with an entry in
   `docs/UPGRADE.md`.

## PQC backend compatibility

- ML-KEM-768 and ML-DSA-44/65/87 keys, ciphertexts, and signatures are byte-compatible across
  the `reference`, `pqcrypto` (PQClean), and `oqs` (liboqs) backends, subject to adapter support.
- Deterministic test seeds (`seed=...`) and deterministic reference signing are reference-only;
  native ML-DSA signing is always hedged.
- `pq-ots` is reference-only and single-use; `reference-dem` is a reference construction, not a
  standardized AEAD.

## Version checks

`python -m civilization version [--json]` and `python -m civilization --version` report the
package version. `python -m civilization doccheck` verifies that `pyproject.toml`,
`civilization/__init__.py`, documentation links, and documented top-level commands stay in sync.

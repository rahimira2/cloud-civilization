# Upgrade Guide

This guide covers upgrade notes between Cloud Civilization versions. For the full history see
[`CHANGELOG.md`](../CHANGELOG.md).

## Unreleased

Additive PQC depth, workflow and testing improvements; existing commands, formats and
dependency-free behavior are unchanged.

1. **New `pqc` commands and flags**: `pqc rekey-workorder` rotates a Work Order signing key
   (verifying the previous signature via repeatable `--old-key`/`--old-ed25519-key`, or
   `--force`, with optional `--ed25519-key`, `--hedged` and same-directory `--output` when
   relative `from` templates exist); `pqc plan --markdown <path>` / `--html <path>` write
   Markdown/HTML migration plan reports and the JSON report adds `markdown`/`html`.
2. **Scanner and artifacts**: new `x509_certificate`, `x509_key_material` and `ssh_key_material`
   rules (`x509` scheme; PEM/OpenSSH body lines are skipped). Plan migrations gain an `effort`
   object and plans gain `effort_summary`; CBOM gains a `dependencies` graph; SARIF results gain
   single-location `codeFlows`. All are additive fields.
3. **Tooling and ergonomics (from the 0.10 theme)**: `version`/`--version`, `init`, `explain`,
   `doctor --fix`, `workorder new|diff|schema`, `completion bash|zsh|powershell`,
   `status --prometheus`, `loop --parallel N`, stable `error_code` in JSON errors, plugin groups
   `civilization.reviewer_rules` / `civilization.pqc_scanner_rules`, composite GitHub Action
   (`action.yml`), examples, security/community docs, and property/fuzz plus bundle-size
   regression tests. `hypothesis`/`coverage` remain optional dev dependencies.
4. **Tests**: the official ACVP FIPS 203/204 KAT subset is expanded, and locally generated
   Wycheproof-style edge tests are added; both remain regression testing only, not ACVP/CAVP
   certification. Property-based tests (`tests/test_properties.py`, skipped when optional
   `hypothesis` is unavailable), deterministic fuzz tests (`tests/test_fuzz_deterministic.py`),
   bundle-size/import-footprint checks (`tests/test_bundle_size.py`) and built-in rule-coverage
   tests (`tests/test_rule_coverage.py`) are included. Malformed Work Order JSON now consistently
   raises `WorkOrderError` instead of raw decoder exceptions.

## Upgrading to 0.9.0 (from 0.8.0)

0.9.0 is a post-quantum cryptography hardening release. Defaults remain backward compatible and
existing 0.8.0 commands and key files keep working.

1. **Optional PQC policy**: `.civilization.toml` gains a `[pqc]` table
   (`require_native_backend`, `allowed_backends`, `require_signed_workorders`,
   `allow_reference_dem`, `allow_pq_ots`) plus global `--require-native` / `--allow-reference`
   flags. Without configuration the old permissive behavior applies. Enabling
   `require_signed_workorders` makes a trusted Work Order key mandatory in Builder/Publisher.
2. **Encrypted key files (opt-in)**: `pqc keygen --encrypt [--kdf scrypt|argon2id]` writes a
   `cloud-civilization/pqc-key/v2` secret file (AES-256-GCM) instead of plaintext v1. The
   passphrase comes from `CLOUD_CIVILIZATION_KEY_PASSPHRASE`. Existing v1 key files still load.
3. **New hybrid KEM**: `hybrid-kem-v2` is available for keygen/encrypt/decrypt and addresses use
   version 7. It keeps the same key/ciphertext sizes as `hybrid-kem` but uses a transcript-binding
   X-Wing-style combiner and rejects weak X25519 outputs.
4. **Envelope v2**: `pqc encrypt` uses envelope v2 automatically for `hybrid-kem-v2` (v1 for
   other schemes); pass `--envelope-version 1|2` to override when encrypting. Decryption
   auto-detects the version, so existing v1 envelopes continue to decrypt unchanged.
5. **Hybrid Work Order signatures (opt-in)**: generate an Ed25519 key with
   `pqc keygen-ed25519` (requires optional `cryptography`) and pass `--ed25519-key` to
   `pqc draft`/`fix` or `pqc sign-workorder` to write a v2 signature containing both ML-DSA and
   Ed25519 components. Without it, v1 ML-DSA signatures are unchanged. Verify with repeatable
   `--key` / `--ed25519-key`; `build`, `orchestrate`, `resume`/`retry` and `publish` accept
   repeatable `--workorder-pubkey` and the new `--workorder-ed25519-pubkey`, plus
   `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY` (multiple paths separated by `os.pathsep`).
   If Ed25519 trust keys are configured, a v1 Work Order signature is rejected.
6. **Hedged signing**: `--hedged` on `pqc sign`, `pqc sign-workorder`, `pqc draft` and `pqc fix`
   requests randomized ML-DSA signing. Reference signing stays deterministic by default; native
   signing is always hedged. `deterministic=False` no longer forces the reference backend when
   `pqcrypto` is installed; reports include `hedged`, `deterministic` and `hedging_note`.
7. **Vector and differential tests**: the suite includes an ACVP FIPS 203/204 known-answer
   vector subset and cross-backend checks; a separate `native-pqc` CI job installs
   `.[dev,pqc,crypto]`. The default test job remains dependency-free. This is regression testing,
   not ACVP/CAVP certification.
8. **New command**: `pqc keygen-ed25519`. Existing commands remain unchanged.
9. **Richer scanner and CI artifacts**: `pqc scan`/`pqc plan` now detect dependency manifests
   (`manifest_packages` + `manifest_dependency` findings), SSH config/keys (`ssh_config`), legacy
   TLS/SSL (`tls_legacy_config`), classical JWT configs (`jwt_config`) and obsolete draft names
   (`obsolete_hybrid_draft`, `kyber_draft`, `dilithium_draft`). Existing line rules and their
   counts are unchanged. The `tls` migration target now recommends `X25519MLKEM768` instead of
   the obsolete `X25519Kyber768Draft00`. New optional flags `--cbom <path>` (CycloneDX 1.6),
   `--sarif <path>` (SARIF 2.1.0) and `--fail-on {never,any,low,medium,high,critical}` (exit `1`
   on matching findings, outputs still written) work on both `scan` and `plan`; JSON reports gain
   additive fields `fail_on`, `failed_on`, `cbom`, `sarif`, `sarif_rules`, `sarif_results`.
10. **New command**: `pqc bench [--backend ...] [--scheme <scheme> ...] [--iterations N]
    [--quick] [--json]` runs a wall-clock microbenchmark (default `ml-dsa-65`, `ml-kem-768`,
    `hybrid-kem-v2`; iterations `1..100`, default `3`; `--quick` forces `1`; `pq-ots` rejected).
    Results are noisy timing measurements only, not a side-channel/constant-time evaluation, and
    obey the same backend policy.
11. **Verification fingerprints**: `pqc verify-workorder` / `verify_workorder_file` results now
    also include `trusted_key_fingerprints` and `trusted_ed25519_key_fingerprints` (configured
    trust keys, empty list for Ed25519 on v1); `public_key_fingerprint` (and
    `ed25519_public_key_fingerprint` for v2) continue to identify the key that verified. Raw
    `pqc sign`/`verify` reports include `public_key_fingerprint`. Additive only.
12. **Version**: package version is now `0.9.0`.

## Upgrading to 0.8.0 (from 0.7.0)

0.8.0 hardens trust and reproducibility. All 0.7.0 commands keep working.

1. **Review approval is now commit-bound**: existing review reports created before 0.8.0 lack
   `head_commit` / `base_commit` / `workorder_sha256` and are rejected by `publish`. Re-run
   `civilization review <repo>` (or the Orchestrator) before publishing.
2. **Auto-rebase requires re-review**: `publish --auto-rebase` still rebases onto the updated
   upstream base, but then aborts because the reviewed commit changed. Re-run `review`, then
   `publish --approved` again. Use `--dry-run` to inspect the plan; it never rewrites history.
3. **New commands**: `workorder lint`, `doccheck`, `demo`, `config show`. Additive.
4. **Structured output**: `--json` errors now include `error_type`, `hint`, `next_action`,
   `command`, and `run_id` in addition to `status` and `error`; existing fields are unchanged.
   `--log-format json` (or `CLOUD_CIVILIZATION_LOG_FORMAT=json`) emits JSON log lines on stderr
   with `timestamp` and `run_id`.
5. **Optional config**: `.civilization.toml` in the project root applies defaults for
   `workspace` and `log_format` to CLI runs; inspect with `civilization config show`.
   Secrets are rejected in config files — keep using environment variables/key files.
6. **Release workflow**: tagging `v0.8.0` runs verify/build/install-smoke tests before any
   PyPI publish. PyPI Trusted Publishing still requires the `pypi` environment/repository
   configuration on PyPI and GitHub.

## Upgrading to 0.7.0 (from 0.6.0)

0.7.0 adds real PQC operations and signed Work Orders. All 0.6.0 commands keep working.

1. **No required changes** for existing Work Orders: unsigned Work Orders behave as before.
2. **Install optional extras** for native operations (optional):

   ```bash
   python -m pip install -e ".[pqc,crypto]"
   python -m civilization pqc backend   # confirms selected backend
   ```

3. **PQC scaffold bridge changed**: generated `pqc_bridge.py` now imports
   `civilization.pqc_backend` (using `backend="auto"`) instead of calling `pqcrypto` directly.
   Regenerate scaffolds with a fresh `pqc draft`/`pqc fix` if you want the new bridge.
4. **Signed Work Orders are opt-in**: pass `--workorder-pubkey <public.json>` (or set
   `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`) to `build`, `orchestrate`, `resume`/`retry` or
   `publish`. When configured, an unsigned/tampered/wrong-key Work Order fails closed. Without
   a trust anchor, signed Work Orders are reported as `unverified` in reports.
5. **`doctor` output**: the PQC check now reports the selected backend and native availability.
6. **New PQC commands**: `pqc backend`, `pqc keygen`, `pqc address`, `pqc sign`, `pqc verify`,
   `pqc encrypt`, `pqc decrypt`, `pqc sign-workorder`, `pqc verify-workorder`,
   `pqc selftest --backend`.

## Upgrading to 0.6.0 (from 0.5.0)

1. PQC commands are additive: `pqc scan`, `pqc plan`, `pqc draft`, `pqc fix`, `pqc selftest`.
2. `status`, `memory`, reports and the draft assistant automatically detect
   `*-pqc-report.json` / `*-pqc-plan.json` workspace artifacts when present.
3. No runtime dependency was added; the reference toolkit is pure Python.

## Upgrading to 0.5.0 (from 0.4.0)

1. Focus mode is additive: `focus`, `focus --clear`, `loop --only`, `loop --no-focus`.
2. `loop` without focus arguments behaves as before (normal GitHub discovery).

## Upgrading to 0.4.0 (from 0.3.0)

1. New commands: `draft`, `cleanup`, `report`, `feedback`, `resume`/`retry`, `status --watch`,
   `status --dashboard`.
2. Work Order schema gained optional fields: `sandbox`, `allowed_commands`, `container_sandbox`,
   `container_image`, `container_engine`, `allow_protected_files`, `max_file_size_kb`,
   `pr_draft`, `pr_labels`, `pr_reviewers`. Existing Work Orders remain valid.
3. Per-target locks are created under `workspace/.locks/`. Use `--force-unlock` if a run was
   interrupted in a way that leaves a stale lock.

## Upgrading to 0.3.0 (from 0.1.0)

1. Environment scrubbing is always applied to Builder/Reviewer/Publisher commands.
2. `--sandbox` enforces the command allowlist; extend it with `--allow-command` or the Work Order
   `allowed_commands` field.
3. `doctor` and `status` commands were added.

## Compatibility Policy

- Backward-compatible entry points (`core/loop.py`, `core/memory.py`,
  `agents/*/*_prototype.py`) are preserved.
- Existing CLI flags and JSON output shapes are kept unless a breaking change is explicitly
  documented in `CHANGELOG.md` and a major version.

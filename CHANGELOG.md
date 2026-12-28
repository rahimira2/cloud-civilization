# Changelog

All notable changes to Cloud Civilization are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Community and security docs**: `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`,
  `docs/COMPARISON.md`, `docs/COMPATIBILITY.md`, Persian overview in `docs/fa/README.md`,
  issue forms, and a pull request template under `.github/`.
- **GitHub Action and examples**: composite `action.yml` for PQC scanning with CBOM/SARIF
  outputs and severity gating; example Work Order and workflows under `examples/`.
- **Hardened automation**: SHA-pinned GitHub Actions, least-privilege workflow permissions,
  expanded 3-OS x 4-Python CI matrix, pytest coverage upload, a real Docker container-sandbox
  CI job (`tests/test_container_integration.py`), Release SBOM (`anchore/sbom-action`),
  Dependabot, CodeQL, OpenSSF Scorecard, scheduled `pip-audit`, and git-cliff configuration.
- **Demo asset**: [`docs/assets/demo.svg`](docs/assets/demo.svg) illustration of the offline demo.
- **CLI ergonomics**: `version`/`--version`, `init` (validated starter `.civilization.toml`),
  `explain <target>` (state/artifacts/Work Order/lock/PQC summary and suggested commands),
  `doctor --fix` (safe repairs only), `workorder new|diff|schema` plus
  [`schema/workorder.schema.json`](schema/workorder.schema.json), dependency-free
  `completion bash|zsh|powershell`, `status --prometheus` metrics and `summary` counts,
  `loop --parallel N` (1-16; deterministic `selected` order, per-target locks, serialized
  memory writes), extended `detect_test_command` ecosystems, and stable `error_code` in JSON
  error payloads (additive to `error_type`).
- **Extensibility**: entry-point plugin groups `civilization.reviewer_rules` and
  `civilization.pqc_scanner_rules` (`civilization/plugins.py`) let third-party packages add
  Reviewer/Scanner rules; malformed plugins are skipped with warnings.
- **Dev tooling extras**: optional `completion` extra (argcomplete) and dev tools `coverage` and
  `hypothesis`; the core package keeps zero mandatory dependencies.
- **PQC scanner depth**: `x509_certificate`, `x509_key_material` and `ssh_key_material` detectors
  for PEM certificates/CSRs/CRLs, PEM private keys and OpenSSH private/public keys (new `x509`
  scheme; PEM/OpenSSH body lines are skipped; key-material lines suppress token/SSH-config rules
  on the same line). CBOM represents `x509` as a `certificate` asset.
- **PQC migration plan reports and effort estimates**: each migration carries an `effort`
  estimate (`size`, `estimated_hours`, `range_hours`, `basis`) plus plan-level `effort_summary`
  (`total_hours`, `range_hours`, `by_priority`, `by_scheme`, `note`); add
  `render_plan_markdown`/`render_plan_html` and `write_plan_*` helpers plus
  `pqc plan --markdown <path>` / `--html <path>` (escaped, self-contained HTML; JSON report adds
  `markdown`/`html`).
- **CBOM graph and SARIF traces**: CBOM adds `dependencies` (`target` -> all assets/libraries,
  each `library:<package>` -> the scheme assets it was inventoried for); SARIF results add a
  single-location `codeFlows` trace with the finding message.
- **Work Order key rotation**: `pqc rekey-workorder` / `pqc_ops.rekey_workorder_file` with
  fail-closed verification of the previous signature (`--old-key`, repeatable
  `--old-ed25519-key`), `--force` override, `--output` copy (same directory required when
  relative `from` templates exist), v1 -> v1, v1 -> hybrid v2 and hybrid v2 -> v2 rotation.
- **Expanded ACVP subset and Wycheproof-style edge tests**: official ACVP KAT subset expanded for
  ML-KEM-768 (keygen/encaps/decaps/key-checks) and ML-DSA-44/65/87 (keygen, deterministic pure
  siggen, pure sigver valid and malformed); `tests/test_pqc_edges.py` adds locally generated
  boundary/negative vectors. Both remain regression tests only, not ACVP/CAVP validation or a
  conformance/security certification.
- **Property-based, fuzz and regression suites**: `tests/test_properties.py` adds Hypothesis
  property tests (skipped cleanly when optional `hypothesis` is absent) for scanner invariants,
  PEM body skipping, plan/CBOM/SARIF determinism, HTML/Markdown escaping, Work Order validation,
  safe repository paths, base64 bounds and address round-trip/tamper; deterministic seeded fuzz
  tests live in `tests/test_fuzz_deterministic.py`. `tests/test_bundle_size.py` enforces
  package/test-vector size budgets, zero mandatory dependencies and stdlib/optional-only imports.
  `tests/test_rule_coverage.py` requires a positive sample for every built-in PQC scanner and
  Reviewer pattern plus an end-to-end Reviewer fixture.

### Fixed

- Malformed Work Order JSON inputs (invalid UTF-8, truncated/invalid JSON, non-object roots,
  excessive nesting) now consistently raise `WorkOrderError` from `load_work_order`,
  `_read_order_object` and `workorder_digest`, and `lint_work_order` returns a structured error
  report. Work Order and `pqc_ops._strict_json_loads` parsing enforce an explicit maximum JSON
  nesting depth of 64 (deterministic across Python versions instead of relying on
  `RecursionError`), converting excess nesting to `WorkOrderError`/`PQCryptoError`.

## [0.9.0] - 2026-12-26

Post-quantum cryptography hardening: fail-closed policy, encrypted keys, hybrid v2 operations and
CI-ready inventory artifacts.

### Added

- **PQC policy and hardening**: `[pqc]` config (`require_native_backend`, `allowed_backends`,
  `require_signed_workorders`, `allow_reference_dem`, `allow_pq_ots`), global `--require-native`
  and `--allow-reference` flags, fail-closed backend resolution, strict bounded JSON/base64
  parsing, atomic key/signature writes with symlink rejection, encrypted key files v2
  (`scrypt`/Argon2id + AES-256-GCM via optional `cryptography`; passphrase from
  `CLOUD_CIVILIZATION_KEY_PASSPHRASE`), Windows ACL/DPAPI best-effort helpers and best-effort
  zeroization.
- **ACVP KAT and differential tests**: NIST ACVP FIPS 203/204 known-answer vector subset
  (`tests/vectors/acvp_kat.json`) as regression tests, cross-backend differential tests, and a
  separate `native-pqc` CI job installing `.[dev,pqc,crypto]` (the default test job stays
  dependency-free). This is not full ACVP/CAVP validation.
- **Hybrid KEM v2**: `hybrid-kem-v2` scheme with an X-Wing-style transcript-binding combiner
  and weak-X25519 rejection; address version 7.
- **Envelope v2**: transcript-bound envelope format binding version/scheme/backend/AEAD/KDF,
  recipient fingerprint, ephemeral public key and KEM ciphertext; auto-selected for
  `hybrid-kem-v2`, explicit `--envelope-version`, v1 decryption preserved.
- **Hybrid Work Order signatures**: `pqc keygen-ed25519` and
  `cloud-civilization/workorder-signature/v2` (ML-DSA + Ed25519 over the same Work Order
  digest), optional `cryptography` Ed25519 keys with encrypted v2 secret files, repeatable
  ML-DSA/Ed25519 trust keys for rotation (CLI and `os.pathsep`-separated env vars),
  auto-detected Ed25519 key files, fail-closed hybrid enforcement and v1 downgrade rejection.
- **Hedged ML-DSA signing**: `--hedged` on `pqc sign`, `pqc sign-workorder`, `pqc draft` and
  `pqc fix`; reports include `hedged`, `deterministic` and `hedging_note`.
- **Scanner detectors**: dependency manifest inventory (`manifest_packages` and
  `manifest_dependency` findings for `package.json`, `requirements*.txt`, `pyproject.toml`,
  `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `pom.xml`, `build.gradle*`, etc.), SSH
  config/key rules (`ssh_config`), legacy TLS/SSL rules (`tls_legacy_config`), classical JWT
  algorithm config (`jwt_config`) and obsolete draft PQC names (`obsolete_hybrid_draft`,
  `kyber_draft`, `dilithium_draft`). Findings gain a `detail` field; same-line precedence and
  manifest suppression avoid double counting.
- **CBOM, SARIF and CI gating**: `pqc scan`/`pqc plan` accept `--cbom <path>` (CycloneDX 1.6
  Cryptography BOM with cryptographic-asset and library components plus `CC-PQC-*`
  vulnerabilities), `--sarif <path>` (SARIF 2.1.0 rules/results with locations, snippets and
  partial fingerprints) and `--fail-on {never,any,low,medium,high,critical}` (exit `1` when
  findings meet the threshold while still writing outputs).
- **Benchmarks**: `pqc bench [--backend ...] [--scheme <scheme> ...] [--iterations N] [--quick]
  [--json]` runs wall-clock keygen/sign/verify and keygen/encapsulate/decapsulate timings
  (default `ml-dsa-65`, `ml-kem-768`, `hybrid-kem-v2`; iterations 1-100; `pq-ots` rejected).
- **Verification fingerprints**: Work Order verification reports include
  `trusted_key_fingerprints` and `trusted_ed25519_key_fingerprints`; raw sign/verify reports
  include `public_key_fingerprint`.

### Changed

- Release workflow supports `workflow_dispatch` for an existing tag and falls back to the
  `PYPI_API_TOKEN` repository secret (with `skip-existing`) when configured alongside PyPI
  Trusted Publishing, so a released tag can be published from GitHub Actions without a pending
  publisher.
- Native ML-DSA signing is always hedged; reference signing is deterministic by default and
  hedged on request. `deterministic=False` no longer forces the reference backend.
- Backend policy is enforced on key generation, signing, encryption/decryption and self-tests.
- Documentation security wording now distinguishes the ACVP vector subset regression tests from
  full ACVP/CAVP validation.
- Migration planner adds `recommended_kem_v2`, `recommended_tls_group`, `manifest_packages` and
  backend-aware code examples; the `tls` replacement now recommends `X25519MLKEM768` instead of
  the obsolete `X25519Kyber768Draft00`.
- Version bumped to `0.9.0`.

## [0.8.0] - 2026-12-24

Trust and reproducibility: every claim is checked, every approval is bound to an exact revision.

### Added

- **Documentation checks** (`civilization/doccheck.py`, `civilization doccheck [root] [--json]`):
  internal Markdown links/fragments/anchors (code fences skipped, vendored `workorders/`
  skipped), `pyproject.toml` vs `civilization.__version__` consistency, and top-level CLI
  documentation coverage. Wired into CI.
- **Work Order linting** (`civilization workorder lint <path> [--json] [--no-check-sources]`):
  validates structure, paths, template sources, and reports JSON `{workorder, ok, valid,
  errors, warnings, schema, error_count, warning_count, repo_name, branch}` without cloning,
  executing, or mutating anything.
- **Release verification** (`.github/workflows/release.yml`): tag-triggered `verify`
  (pytest, ruff, doccheck), `build` (tag/version equality, sdist + wheel, `twine check`,
  clean-venv wheel and sdist install smoke tests), PyPI Trusted Publishing (`pypi`
  environment, OIDC), build provenance attestation, and GitHub release creation that does not
  depend on PyPI being configured.
- **Windows CI**: matrix now runs Ubuntu and Windows on Python 3.10 and 3.12 with only
  `pytest`/`ruff`; added `tests/test_windows_compat.py` (Unicode/spaced paths, BOM JSON,
  shell quoting, command timeout rollback, stale/dead-PID lock recovery).
- **Commit-bound approval**: Reviewer reports record `head_commit`, `base_commit`, and
  `workorder_sha256` (canonical Work Order + `from` templates digest). Publisher refuses to
  publish if the review is unbound or if `HEAD`, the base commit, or the Work Order changed
  since review; `--auto-rebase` rewrites `HEAD`, aborts publication with a stale-approval
  error, and requires a fresh review before publishing. The approval is re-checked immediately
  before push. Publish reports include `reviewed_commit`, `reviewed_base_commit`,
  `workorder_sha256`, `approval`, and the publish stage records the commit.
- **Safe local demo** (`civilization demo [--workspace <dir>] [--json]`): creates a synthetic
  repository in the workspace, applies a Work Order with the real Builder, runs the real
  Reviewer, and writes HTML report + dashboard; never configures a remote or pushes. Refuses
  to overwrite non-demo directories; re-runs cleanly on demo-generated ones.
- **Configuration and structured errors** (`.civilization.toml`, `civilization config show
  [--config <path>] [--json]`): strict key/type validation, secret keys and token-like values
  rejected at load and masked in output; unique per-run `run_id`; structured JSON logs with
  timestamps (`--log-format json` / `CLOUD_CIVILIZATION_LOG_FORMAT=json`); error payloads now
  include `error_type`, `hint`, `next_action`, `command`, and `run_id`. Pipeline state records
  `run_id`.

### Changed

- `review` accepts `--workorder` (and the Orchestrator passes it) to bind approval to a
  specific Work Order file.
- Publish success reports set `"rebased": false` (any rebase that rewrites history requires
  re-review first; no unreviewed revision is ever pushed).
- Version bumped to `0.8.0`.

### Fixed

- Windows CI exposed that `relpath` returned drive-absolute paths when workspace and repo
  root were on different drives; the fallback now stays relative (`./...`) for reports/logs.
- README internal anchor for limitations and badge/cross-links; CLI handler map missing
  `workorder`; `doccheck` no longer flags `from civilization import ...` as a CLI command.

## [0.7.0] - 2026-12-22

Real post-quantum operations, optional native backends, and signed Work Orders.

### Added

- **Native PQC backends** (`civilization/pqc_backend.py`): backend discovery/selection with
  `auto` → `pqcrypto` (PQClean) → `oqs` (liboqs) → `reference` fallback; native adapters for
  ML-KEM-768 and ML-DSA-44/65/87; byte-compatible keys/ciphertexts/signatures across backends.
- **Real PQC operations** (`civilization/pqc_ops.py`): versioned key files
  (`cloud-civilization/pqc-key/v1`), address derive/decode, raw-file sign/verify with ML-DSA
  context separation, authenticated JSON envelope encrypt/decrypt (AES-256-GCM via
  `cryptography` or reference DEM), canonical Work Order digest and ML-DSA Work Order
  signing/verification, trust-anchor resolution.
- **CLI commands**: `pqc backend`, `pqc keygen`, `pqc address`, `pqc sign`, `pqc verify`,
  `pqc encrypt`, `pqc decrypt`, `pqc sign-workorder`, `pqc verify-workorder`;
  `pqc selftest --backend`; `pqc draft`/`fix --sign-key` and `--sign-backend`.
- **Signed Work Order trust gate**: `build`, `orchestrate`, `resume`/`retry` and `publish`
  accept `--workorder-pubkey` (or `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`) and fail closed on
  missing, tampered, wrong-key or wrong-scheme signatures; reports include
  `workorder_signature`.
- Optional extras in `pyproject.toml`: `pqc = ["pqcrypto>=1.0"]`,
  `crypto = ["cryptography>=41"]`.
- Tests for backend probing/fallback, reference wrappers, envelope authentication, native
  `pqcrypto` interop, fake `oqs` adapter, key/address/sign/envelope ops, CLI commands, Work
  Order signing/verification, builder/publisher trust gates.

### Changed

- PQC scaffold bridge (`pqc_bridge.py`) now uses `pqc_backend` with `auto` backend while
  preserving wrapper function names.
- `doctor` runs the backend-aware quick PQC self-test and reports the selected backend.
- `pqc_backend.encrypt`/`decrypt` authenticate envelope header fields (`version`, `scheme`,
  `backend`, `aead`, `kem_ciphertext`) plus user AAD.
- README, `docs/PQC.md`, `docs/ARCHITECTURE.md` and `docs/WORK_ORDER.md` updated for real
  PQC operations and signed Work Orders.

## [0.6.0] - 2026-12-22

Post-quantum cryptography assessment and migration foundation.

### Added

- Dependency-free reference PQC toolkit (`civilization/pqcrypto.py`): ML-KEM-768 (FIPS 203),
  ML-DSA-44/65/87 (FIPS 204), X25519 (RFC 7748), hybrid X25519+ML-KEM-768 KEM, Keccak-256,
  WOTS+-style `pq-ots`, versioned `pqc1...` addresses with checksums, reference KEM-DEM
  `seal`/`open_sealed`, generic dispatch, and `self_test`.
- Quantum-vulnerability scanner (`civilization/pqc.py`) with 13 heuristic rule families
  covering blockchains, wallets, custodial wallets, smart contracts and general code.
- Migration planner with severity ordering, replacement targets, code examples and a six-step
  hybrid transition checklist.
- `pqc scan`, `pqc plan`, `pqc draft` (alias `pqc fix`) and `pqc selftest` commands.
- Workspace artifacts `<repo>-pqc-report.json` / `<repo>-pqc-plan.json` and
  `workspace/<name>-pqc/` scaffold (`workorder.json`, `pqc_bridge.py`, `PQC_MIGRATION.md`,
  `context-pack.md`).
- PQC integrations in HTML reports/dashboard, `status`, `memory` and the draft assistant.
- Tests for PQC primitives, scanner, planner, scaffold and integrations.

## [0.5.0] - 2026-12-22

Single-project focus mode for the autonomous loop.

### Added

- `focus` command and persisted focus (`workspace/focus.json`).
- `loop --only <target>` (one-off focus) and `loop --no-focus`.
- Focus display in `status` and the dashboard.
- Tests for focus persistence, loop behavior and CLI.

## [0.4.0] - 2026-12-22

Draft assistant, workspace lifecycle, sandboxing, reporting and notifications.

### Added

- Draft assistant (`civilization/drafter.py`): Work Order skeleton + context pack from a
  blueprint, including lessons and stored PR feedback.
- Per-target workspace locks (`civilization/lock.py`) with stale detection, `--force-unlock`,
  and orchestrator `resume`/`retry`.
- Workspace cleanup (`civilization/cleanup.py`).
- Optional Docker/Podman container sandbox (`--container-sandbox`, `--container-engine`,
  `--container-image`).
- Deeper review scanning, protected-path and size/binary guards, Work Order
  `allow_protected_files` and `max_file_size_kb`.
- Categorised/searchable lessons and language inference in collective memory.
- PR feedback loop (`civilization feedback`).
- Static HTML target reports and workspace dashboard (`report`, `status --dashboard`).
- Status watch mode (`status --watch`).
- Optional webhook and Telegram notifications (`civilization/notify.py`).
- Tests for locks, memory search, phase-2 security/workflow, publisher and orchestrator.

### Changed

- Reviewer and Publisher now integrate PR feedback and sandbox/container metadata.

## [0.3.0] - 2026-12-22

Sandboxing, environment scrubbing, publisher protections and diagnostics.

### Added

- `civilization/sandbox.py`: credential environment scrubbing, command allowlist, isolated
  `HOME`/`TMP`.
- Builder and Reviewer run commands with scrubbed environments and optional sandbox mode.
- Publisher protections: PR existence checks, force-with-lease, base-advance detection and
  fork verification.
- `doctor` diagnostics and `status` overview commands.
- Tests for sandbox, doctor, status, builder, reviewer and publisher.

## [0.2.0] - 2026-12-22

Initial unified package and CLI.

### Added

- `civilization` package and `python -m civilization` CLI (`scout`, `analyze`, `build`,
  `review`, `orchestrate`, `publish`, `loop`, `memory`).
- Backward-compatible `agents/*` and `core/*` wrapper entry points.
- Work Order validation, safe path handling and pipeline state machine.
- Multiple review test commands and `--json`/`--verbose`/`--workspace` flags.
- pytest suite, GitHub Actions CI, `pyproject.toml` packaging, docs and third-party notices.

## [0.1.0] - 2026-12-22

Initial prototype release.

### Added

- Prototype agent scripts (`agents/architect`, `builder`, `orchestrator`, `publisher`,
  `reviewer`, `scout`), `core/loop.py`, `core/memory.py`, Work Order samples and collective
  memory ledger.

[Unreleased]: https://github.com/rahimira2/cloud-civilization/compare/3f427b6...HEAD
[0.9.0]: https://github.com/rahimira2/cloud-civilization/compare/97457a8...3f427b6
[0.8.0]: https://github.com/rahimira2/cloud-civilization/compare/6b5c7b9...97457a8
[0.7.0]: https://github.com/rahimira2/cloud-civilization/compare/13849ff...ce8e51a
[0.6.0]: https://github.com/rahimira2/cloud-civilization/compare/a36c440...13849ff
[0.5.0]: https://github.com/rahimira2/cloud-civilization/compare/265c754...a36c440
[0.4.0]: https://github.com/rahimira2/cloud-civilization/compare/8c7dce6...265c754
[0.3.0]: https://github.com/rahimira2/cloud-civilization/compare/70e5820...8c7dce6
[0.2.0]: https://github.com/rahimira2/cloud-civilization/compare/30337d6...70e5820
[0.1.0]: https://github.com/rahimira2/cloud-civilization/commit/30337d6

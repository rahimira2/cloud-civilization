# Changelog

All notable changes to Cloud Civilization are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Documentation: `CHANGELOG.md`, `CONTRIBUTING.md`, `docs/UPGRADE.md`.
- Release automation (`.github/workflows/release.yml`) using PyPI Trusted Publishing (OIDC)
  with source/provenance attestations, triggered by `v*` tags.

### Fixed

- README badges and cross-links now point at real files and workflows.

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

[Unreleased]: https://github.com/rahimira2/cloud-civilization/compare/ce8e51a...HEAD
[0.7.0]: https://github.com/rahimira2/cloud-civilization/compare/13849ff...ce8e51a
[0.6.0]: https://github.com/rahimira2/cloud-civilization/compare/a36c440...13849ff
[0.5.0]: https://github.com/rahimira2/cloud-civilization/compare/265c754...a36c440
[0.4.0]: https://github.com/rahimira2/cloud-civilization/compare/8c7dce6...265c754
[0.3.0]: https://github.com/rahimira2/cloud-civilization/compare/70e5820...8c7dce6
[0.2.0]: https://github.com/rahimira2/cloud-civilization/compare/30337d6...70e5820
[0.1.0]: https://github.com/rahimira2/cloud-civilization/commit/30337d6

# Architecture

Cloud Civilization is a small Python package (`civilization/`) that coordinates a
human-gated repair pipeline for GitHub repositories. The legacy prototype scripts under
`agents/` and `core/` are thin wrappers that forward to the unified CLI.

## Component Map

```mermaid
flowchart TD
    CLI["civilization.cli<br/>python -m civilization"] --> Scout
    CLI --> Architect
    CLI --> Builder
    CLI --> Reviewer
    CLI --> Orchestrator
    CLI --> Publisher
    CLI --> Loop
    CLI --> Focus["focus.py<br/>saved single-project focus"]
    CLI --> Memory
    CLI --> Doctor["doctor.py<br/>toolchain + auth checks"]
    CLI --> Status["status.py<br/>workspace overview + watch"]
    CLI --> Drafter["drafter.py<br/>Work Order draft + context pack"]
    CLI --> Cleanup["cleanup.py<br/>sandbox/lock/tmp cleanup"]
    CLI --> Report["report.py<br/>HTML report + dashboard"]
    CLI --> PQC["pqc.py<br/>PQC scan + plan + scaffold"]
    CLI --> PQCOps["pqc_ops.py<br/>keys, signatures, envelopes, signed Work Orders"]
    PQC --> PQCOps
    PQCOps --> PQCBackend["pqc_backend.py<br/>backend selection + envelopes"]
    PQCBackend --> PQCrypto["pqcrypto.py<br/>reference PQC primitives"]
    PQCBackend --> Native["pqcrypto / oqs<br/>optional native backends"]

    Scout["scout.py<br/>gh search"] -->|candidate repos| Loop
    Focus -->|saved focus / --only| Loop
    Focus --> Status
    Loop -->|analyze subprocess| Architect
    Loop --> Memory

    Architect["architect.py<br/>clone + graphify + scan"] -->|blueprint.json| Orchestrator
    Orchestrator["orchestrator.py<br/>state machine + lock + resume"] -->|subprocess build| Builder
    Orchestrator -->|subprocess review| Reviewer
    Orchestrator --> Memory
    Orchestrator --> Lock["lock.py<br/>workspace/.locks"]
    Orchestrator --> Report
    Orchestrator --> Notify["notify.py<br/>webhook + Telegram"]

    Architect --> Drafter
    Drafter -->|draft + context pack| Disk
    Memory --> Drafter

    Builder["builder.py<br/>apply Work Order + container"] -->|branch + patch + report| Orchestrator
    Builder --> PQCOps
    Reviewer["reviewer.py<br/>full-file audit + tests"] -->|review report| Orchestrator

    Publisher["publisher.py<br/>gated fork/PR + feedback"] --> Memory
    Publisher --> Report
    Publisher --> Notify
    Publisher --> PQCOps
    Memory["memory.py<br/>ledger + lessons + graph sync"] -->|memory/*.json| Disk[(memory/)]
    Report --> Disk
```

### Modules

| Module | Responsibility |
| :--- | :--- |
| `civilization/cli.py` | Argparse CLI, common flags (`--workspace`, `--json`, `--verbose`), command dispatch, user-facing error handling |
| `civilization/common.py` | Root/workspace resolution (`CLOUD_CIVILIZATION_HOME`, source checkout, per-user default; no CWD fallback), atomic and bounded/strict JSON I/O, safe relative paths, subprocess runner with timeout, Git hook disabling args, base-branch detection, GitHub URL parsing, logger, JSON emitter, `CivilizationError` |
| `civilization/sandbox.py` | Security/execution isolation policy (`default`, `require-sandbox`, `strict`), credential environment scrubbing, isolated HOME/TMP layout, executable allowlist and shell-operator policy (enforced in host-sandbox and container modes), hardened Docker/Podman container command builder (`--network=none`, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, resource limits, `--pull=never`, `/work` bind mount, tmpfs `/tmp`) |
| `civilization/config.py` | `.civilization.toml` loading/validation (bounded reads), `[security]` and `[pqc]` policy defaults/validation, config template |
| `civilization/plugins.py` | Opt-in, allowlisted third-party reviewer/scanner entry-point loading with version pins and load-report metadata |
| `civilization/state.py` | `PipelineStatus` enum and validated state transitions |
| `civilization/workorder.py` | Work Order schema validation (protected files, size/binary limits, container fields), safe path checks, template containment (`files[].from` inside the Work Order directory by default, explicit external opt-in), bounded template reads, loading |
| `civilization/scout.py` | GitHub repository search through `gh search repos` |
| `civilization/architect.py` | Acquire target (graphify clone or git fallback), optional graph extraction, structural scan, Completion Blueprint (with injected relevant lessons) |
| `civilization/builder.py` | Execute a Work Order: optional ML-DSA Work Order signature trust gate, branch, write/delete files, verify commands under env scrub/sandbox/container, size+binary+protected-path guards, rollback, commit, patch, report |
| `civilization/reviewer.py` | Diff parsing, full-file secret/code scan, hygiene/scope/metadata findings, scrubbed/sandboxed/containerized test command execution, relevant lessons + PR feedback, verdict |
| `civilization/orchestrator.py` | Analyze -> Build -> Review -> human gate, per-target workspace locks, resume/retry from last good stage, forwarding sandbox/allowlist/container options, persistent pipeline state, memory sync, HTML reports + notifications |
| `civilization/publisher.py` | Publication gates, optional Work Order signature trust gate, duplicate PR state checks, existing open PR update (`gh pr edit`), optional auto-rebase, fork management, force-with-lease branch push to fork, PR creation with draft/labels/reviewers, PR feedback fetch, reports + notifications |
| `civilization/lock.py` | Per-target lock files with pid/token, live/dead/corrupt/stale detection, force unlock |
| `civilization/cleanup.py` | Remove `.sandbox/*`, stale `.locks/*`, and stray `*.tmp` files (all or one target), report freed bytes |
| `civilization/drafter.py` | Draft Work Order skeleton (`files: []`, `commands: []`, `draft: true`) + Markdown context pack from a Blueprint, lessons, PR feedback and optional PQC scan/plan artifacts |
| `civilization/report.py` | Escaped static HTML target report (`<repo>-report.html`, including a PQC risk/findings/schemes section) and workspace `dashboard.html` (including a PQC column) |
| `civilization/notify.py` | Optional webhook / Telegram delivery on terminal pipeline status and publish; never raises |
| `civilization/focus.py` | Persisted single-project focus (`workspace/focus.json`): target normalization, validation, set/show/clear helpers |
| `civilization/pqcrypto.py` | Pure-Python, dependency-free reference PQC toolkit: ML-KEM-768 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), X25519, hybrid X25519+ML-KEM-768 KEM v1/v2, Keccak-256, WOTS+-style `pq-ots`, `pqc1...` addresses, reference KEM-DEM `seal`/`open_sealed`, generic dispatch, `self_test` |
| `civilization/pqc_policy.py` | `[pqc]` config policy validation, contextvar policy scope, fail-closed backend allow/deny rules |
| `civilization/pqc_backend.py` | Backend discovery/selection (`pqcrypto` -> `oqs` -> `reference`, policy-aware), native adapters, optional `cryptography` X25519/Ed25519/AES-256-GCM helpers, unified primitive API, envelope v1/v2, hedged signing, backend self-test |
| `civilization/pqc_ops.py` | File-based PQC operations: strict bounded parsing, v1/v2 key files (optional encrypted secret keys, Ed25519 keys), atomic/symlink-safe writes, addresses, file sign/verify (hedged option), envelope encrypt/decrypt, canonical Work Order digest and ML-DSA v1 / hybrid ML-DSA+Ed25519 v2 Work Order signing/verification, multi-key trust-anchor resolution |
| `civilization/pqc.py` | Quantum-vulnerability scanner (line rules plus manifest/config/SSH/TLS/JWT/PEM/X.509/OpenSSH detectors), migration planner with effort estimates and Markdown/HTML renderers, CycloneDX CBOM (with dependency graph) and SARIF (`codeFlows`) builders, PQC artifact recording, migration Work Order/scaffold/context-pack generator (backend-aware bridge, optional `--sign-key`/`--ed25519-key`/`--hedged`) |
| `civilization/loop.py` | One Scout -> filter -> Architect sweep, or a focused-project sweep that skips Scout and processes only the selected repository (and its pipeline when a Work Order exists) |
| `civilization/memory.py` | Collective memory ledger, per-target artifact sync (including PQC summary), categorized/language-tagged lessons, search and relevance ranking, cross-process lock for writes (`.memory.lock`), optional graphify global graph mirror |
| `civilization/doctor.py` | Environment diagnostics: Python, git, gh, gh auth, graphify, optional container engine, workspace, memory, Work Orders, optional backend-aware quick PQC self-test |
| `civilization/status.py` | Collect and print pipeline/build/review/publish/PQC status, active focus, and next actions per target; `--watch` refresh, `--dashboard` HTML |
| `civilization/contracts.py` | Versioned JSON contracts, dependency-free schema validation, canonical JSON/digests, explicit legacy migrations |
| `civilization/storage.py` | Atomic locked file storage, path confinement, JSON/JSONL stores, state-directory resolution (`CLOUD_CIVILIZATION_STATE_DIR` or `<repo>/.civilization`) |
| `civilization/signing.py` | Identity key generation and signature verification over `pqc_ops` keys; reference ML-DSA fallback is flagged non-production |
| `civilization/ledger.py` | Append-only hash-chained JSONL audit ledger, optional signatures, checkpoints, signed external checkpoint anchors (`ledger_anchor/v1`), verification and query helpers |
| `civilization/identity.py` | Actor registry (human/agent/service), roles, permissions, quotas, lifecycle status, separate trust-anchor store, deterministic authorization |
| `civilization/governance.py` | Governance modes (`legacy`/`governed`/`governed-strict`), versioned approval policy (including approval TTL), safe legacy→governed migration, signed policy decisions, local proposals/votes |
| `civilization/attestations.py` | Signed review/approval attestations bound to report/commit/base/Work Order/policy with approval nonce/expiry and one-time-use checks, ledger verification, governed publish authorization |

## Pipeline State Machine

Pipeline state is stored in `workspace/<repo>-pipeline.json` and validated by
`civilization/state.py` before every transition.

```mermaid
stateDiagram-v2
    [*] --> running
    running --> analyze_failed
    running --> awaiting_builder_work_order
    running --> build_failed
    running --> changes_requested
    running --> review_failed
    running --> awaiting_human_approval
    analyze_failed --> running: retry
    awaiting_builder_work_order --> running: retry
    build_failed --> running: retry
    changes_requested --> running: retry
    review_failed --> running: retry
    awaiting_human_approval --> published: publish --approved
    awaiting_human_approval --> running: re-run
    published --> running: re-run
```

Allowed transitions:

| From | To |
| :--- | :--- |
| *(new pipeline)* | `running` |
| `running` | `analyze_failed`, `awaiting_builder_work_order`, `build_failed`, `changes_requested`, `review_failed`, `awaiting_human_approval` |
| `analyze_failed`, `awaiting_builder_work_order`, `build_failed`, `changes_requested`, `review_failed` | `running` |
| `awaiting_human_approval` | `published`, `running` |
| `published` | `running` |

Setting the same status again is treated as idempotent. Any other transition raises
`InvalidTransition`.

### Stage outcomes

- `analyze_failed`: no repository URL or the Architect subprocess failed/did not produce a blueprint.
- `awaiting_builder_work_order`: no Work Order exists at `workorders/<repo_name>/workorder.json` (or `--workorder`).
- `build_failed`: Work Order validation failed, `repo_name` did not match, or the Builder exited non-zero / did not produce `committed` or `no_changes`.
- `changes_requested`: Reviewer returned `REQUEST_CHANGES` (exit code `2`) or a blocking finding.
- `review_failed`: Reviewer crashed or exited with an unexpected code and no `REQUEST_CHANGES` verdict.
- `awaiting_human_approval`: analyze, build and review succeeded. This is the normal stopping point of the Orchestrator.
- `published`: set only by the Publisher after all gates pass and a PR is created or reused.

The Orchestrator exits `0` only when the pipeline reaches `awaiting_human_approval`; all other
outcomes exit `1`.

### Focus mode

- `focus <target>` resolves a GitHub URL, `owner/repo`, or an existing workspace target name
  (using its blueprint/pipeline `repo_url`) and writes `workspace/focus.json` with `repo_name`,
  `repo_url`, `full_name`, and `created_at`. URL forms normalize to `https://github.com/<owner>/<repo>`
  and default target name `<owner>-<repo>`. `focus` shows the active focus and `focus --clear`
  removes it; malformed or corrupt focus files fail loudly.
- When focus is set, `loop` logs the focus, skips Scout entirely, and feeds that one repository
  (as an in-memory candidate, without an `isArchived`/size/known-repo filter) into the normal
  Architect step, then runs the full pipeline if `workorders/<name>/workorder.json` exists or
  records `awaiting_builder_work_order` otherwise. A focused repository is intentionally
  reprocessed on every sweep.
- `loop --only <target>` sets an unsaved one-sweep override (without overwriting `focus.json`).
  `loop --no-focus` ignores the saved focus for that sweep and runs normal GitHub discovery.
  `loop --max-targets` still caps how many candidates are processed in a normal sweep; because
  focus yields a single candidate it always gets processed when `max_targets >= 1`.
- `status` prints `Focus    : <label> (target: <name>)` and includes `focus` in its JSON;
  `dashboard.html` shows the active focus next to the target count. Focus never bypasses any
  Builder/Reviewer/Publisher gate.

### Post-quantum cryptography (PQC)

`pqc` is a deterministic, workspace-aware workflow for blockchains, non-custodial wallets,
custodial wallets and smart contracts. It is not a pipeline stage and does not modify the
Orchestrator state machine.

- **Scanner** (`pqc.py: scan_path`): walks code files under a directory (or a single file),
  skipping `SKIP_DIRS` (`.git`, `node_modules`, `dist`, `target`, `vendor`, virtualenvs, build
  output, etc.), binary files (NUL-byte probe) and binary extensions (`SKIP_EXT`). Each rule is
  `(rule, regex, category, scheme, severity, message, recommendation, migration_target)`. Rules
  cover `secp256k1`/`ecdsa`/`ed25519` (critical), `rsa`/`ecdh`/`bip32`/`bip39`/`ecrecover`/
  `custodial_kms` (high), `ecadd`/`ecmul`/`jwt` (medium), and `tls` (low). File/context
  detectors add dependency-manifest inventory (`package.json`, `requirements*.txt`,
  `pyproject.toml`, `Cargo.toml`, `go.mod`, etc. -> `manifest_packages` and
  `manifest_dependency` findings), SSH config/keys (`ssh_config`), PEM X.509
  certificates/CSRs/CRLs (`x509_certificate`), PEM private keys (`x509_key_material`),
  OpenSSH private/public key material (`ssh_key_material`; `x509`/`ssh` schemes with
  `certificate`/`key_material` categories; PEM/OpenSSH body lines are skipped), legacy TLS/SSL
  (`tls_legacy_config`), JWT algorithm config (`jwt_config`) and obsolete draft names
  (`obsolete_hybrid_draft`, `kyber_draft`, `dilithium_draft`). Same-line precedence avoids
  double counting the same scheme (key-material lines, SSH spans and manifest dependencies win
  over generic tokens). Findings record file/line/code, category (`blockchain`, `wallet`,
  `smart_contract`, `custodial_wallet`, `general`, `protocol`, `dependency`, `certificate`,
  `key_material`), scheme, quantum-broken flag, detail, migration target and recommendation. The
  report includes counts by scheme/category/severity, `schemes_detected`,
  `categories_detected`, `manifest_packages`, `quantum_risk` (highest severity or `none`) and
  `quantum_broken_count`.
- **Planner** (`pqc.py: plan_migration`): groups findings by scheme, sorts migrations
  critical -> high -> medium -> low, attaches replacement targets (`SCHEME_TO_REPLACEMENT`),
  per-scheme descriptions and backend-aware code examples, a rough `effort` estimate per
  migration (`size`, `estimated_hours`, `range_hours`, `basis`) and an `effort_summary`
  (`total_hours`, `range_hours`, `by_priority`, `by_scheme`, `note`), and emits a six-step hybrid
  transition checklist. Defaults: `ml-dsa-65` for signatures/addresses, `hybrid-kem` for key
  exchange/wrapping plus `recommended_kem_v2: hybrid-kem-v2` and
  `recommended_tls_group: X25519MLKEM768`; `manifest_packages` is copied from the scan.
  `render_plan_markdown`, `render_plan_html`, `write_plan_markdown` and `write_plan_html`
  produce the standalone plan reports (`pqc plan --markdown/--html`); effort values are planning
  aids, not delivery commitments.
- **CBOM/SARIF and CI gating** (`pqc.py: build_cbom`, `build_sarif`, `fail_on_triggered`):
  `pqc scan`/`pqc plan` can write a CycloneDX 1.6 CBOM (cryptographic-asset components with
  algorithm/protocol or certificate properties and evidence, library components for manifest
  packages, `CC-PQC-*` vulnerabilities with ratings/affects, and a `dependencies` graph linking
  `target` to all components and each library to the scheme assets it provides) and SARIF 2.1.0
  (rules, results with severity levels, locations, snippets, single-location `codeFlows`,
  partial fingerprints). `--fail-on {never,any,low,medium,high,critical}` exits `1` when any
  finding meets/exceeds the threshold; outputs are still written and JSON reports include
  `fail_on`, `failed_on`, `cbom`, `sarif`, `sarif_rules` and `sarif_results` (plus
  `markdown`/`html` plan report paths when requested).
- **Benchmarks** (`pqc_backend.py: benchmark`, CLI `pqc bench`): wall-clock microbenchmark of
  keygen/sign/verify and keygen/encapsulate/decapsulate for selected schemes (`--scheme`
  repeatable, `--iterations` 1..100, `--quick`, `--backend`), reporting mean/total ms and
  ops/sec. It respects backend policy and is explicitly not a side-channel or constant-time
  evaluation.
- **Scaffold** (`pqc.py: draft_work_order`): scans and plans, records
  `workspace/<name>-pqc-report.json` and `<name>-pqc-plan.json`, and writes
  `workspace/<name>-pqc/` containing `workorder.json`, backend-aware `pqc_bridge.py`,
  `PQC_MIGRATION.md` and `context-pack.md` (or all next to `--output`). The Work Order is
  `draft: true`, `pr_draft: true`, `allow_protected_files: false`; it adds
  `pqc/pqc_bridge.py` and `pqc/PQC_MIGRATION.md` and verifies with the PQC self-test command.
  `pqc fix` is an alias. With `--sign-key`, the generated Work Order is ML-DSA signed
  (deterministic by default; `--hedged` requests randomized signing); with both `--sign-key`
  and `--ed25519-key` it receives a hybrid v2 signature.
- **Backends** (`pqc_backend.py`): `resolve_backend` chooses `pqcrypto` (PQClean) then `oqs`
  (liboqs) for `auto`/`native`, falling back to the dependency-free `reference` backend only
  when `pqc_policy` allows it; explicit unavailable/disallowed backends fail. ML-KEM-768,
  ML-DSA-44/65/87 and both hybrid KEM versions are byte-compatible across backends. Test seeds
  and explicit signing randomness are reference-only; native ML-DSA signing is always hedged,
  reference signing is deterministic unless `deterministic=False`. Optional `cryptography`
  provides native X25519/Ed25519 and AES-256-GCM; without it the reference X25519 and KEM-DEM
  are used. `self_test(backend, quick)` verifies sizes, round-trips, tamper rejection, context
  separation, hybrid-kem-v2/envelope v2 and envelope v1 authentication, reference interop and
  Ed25519 when available.
- **Policy** (`pqc_policy.py`): `[pqc]` config (`require_native_backend`, `allowed_backends`,
  `require_signed_workorders`, `allow_reference_dem`, `allow_pq_ots`) with `--require-native` /
  `--allow-reference` per-run overrides; `policy_scope` for library callers; defaults stay
  permissive for backward compatibility.
- **Real operations** (`pqc_ops.py`): versioned JSON key files
  (`cloud-civilization/pqc-key/v1`, or encrypted `/v2` with scrypt/Argon2id + AES-256-GCM) with
  public/secret split, atomic writes, symlink rejection, address and SHA3-256 fingerprint;
  Ed25519 key files (`cloud-civilization/ed25519-key/v1|v2`); raw key loading with `--scheme`;
  `address` derive/decode; raw-file `sign`/`verify` with ML-DSA context separation (or
  single-use `pq-ots`) and optional hedged signing; authenticated JSON envelope
  `encrypt`/`decrypt` (v2 transcript-bound for `hybrid-kem-v2`, v1 backward compatible).
  CLI commands: `pqc backend|keygen|keygen-ed25519|address|sign|verify|encrypt|decrypt|
  sign-workorder|rekey-workorder|verify-workorder|selftest|bench|scan|plan|draft|fix`.
- **Signed Work Orders**: `sign_workorder_file` signs a canonical SHA-256 digest of the Work
  Order (excluding `signature`) plus `from_digests` (SHA-256 of every `from` template) with
  ML-DSA-44/65/87 and context `cloud-civilization/workorder/v1`; `pq-ots` is rejected. With an
  Ed25519 key it writes the hybrid v2 format (`cloud-civilization/workorder-signature/v2`),
  where Ed25519 signs `cloud-civilization/workorder/ed25519/v1 + b"\0" + digest`; both components
  must verify. `verify_workorder_file` checks format, context, scheme, fingerprint and signature
  over current Work Order and template bytes and accepts multiple ML-DSA/Ed25519 trust keys for
  rotation (Ed25519 key files auto-detected when passed as ML-DSA keys); Ed25519 trust keys make
  v1 signatures fail closed. `build`, `orchestrate`, `resume`/`retry` and `publish` accept
  repeatable `--workorder-pubkey` and `--workorder-ed25519-pubkey` flags or
  `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` / `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY`
  (`os.pathsep`-separated); when configured (or when policy requires signed Work Orders),
  verification fails closed before mutation/push, otherwise signed Work Orders are reported as
  `unverified`. Reports include `workorder_signature`. Verification results include the verified
  `public_key_fingerprint` (and `ed25519_public_key_fingerprint` for v2) plus
  `trusted_key_fingerprints` and `trusted_ed25519_key_fingerprints`.
  `rekey_workorder_file` (CLI `pqc rekey-workorder`) signs an unsigned Work Order or rotates an
  existing signature: it verifies the old signature fail-closed against `--old-key` /
  `--old-ed25519-key` before replacing it (or skips verification with `--force`), supports
  v1 -> v1, v1 -> hybrid v2 and hybrid v2 -> v2 rotation, writes atomically in place or to
  `--output` (same directory required when relative `from` templates exist), and reports
  `previous_signature`, `old_signature_verified`, `old_verification`, `in_place` and `force`.
- **Reference toolkit** (`pqcrypto.py`): pure-Python, dependency-free implementations of
  ML-KEM-768 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), X25519 (RFC 7748), hybrid X25519+ML-KEM-768
  KEM v1 (`SHA3-256("cloud-civilization/hybrid-kem-v1" || x25519_ss || ml_kem_ss)`) and
  `hybrid-kem-v2` (X-Wing-style combiner over x_ss, kem_ss, ephemeral public key, ML-KEM
  ciphertext and recipient public keys; address version 7), Keccak-256, WOTS+-style `pq-ots`
  (single-use), versioned `pqc1...` addresses (scheme byte + 20-byte SHA3-256 hash + 4-byte
  checksum), reference KEM-DEM `seal`/`open_sealed` (16-byte nonce, SHAKE256 keystream,
  HMAC-SHA3-256 tag), generic `generate_keypair`/`encapsulate`/`decapsulate`/`sign`/`verify`
  dispatch, and `self_test(quick=...)`.
- **Integrations**: `report.py` renders a PQC section per target and a dashboard column;
  `status.py` adds `pqc_risk`, `pqc_findings`, `pqc_schemes`, `pqc_next_action`, artifact flags
  and a `[PQC]` next-action line; `memory.py` syncs a `pqc` summary (`quantum_risk`, `findings`,
  `quantum_broken_count`, `schemes`, `migrations`), discovers `*-pqc-report.json` /
  `*-pqc-plan.json` targets, exposes `pqc_risk` in `memory summary`, and classifies PQC keywords
  as `security` lessons; `doctor.py` runs the optional backend-aware quick PQC self-test and
  reports backend availability; `drafter.py` includes PQC scan/plan artifacts in the context
  pack and Work Order `context["pqc"]` when present.
- **Honest limitations**: the pure-Python reference fallback is **not constant-time, not
  independently audited, and not FIPS/ACVP certified** (an expanded NIST ACVP FIPS 203/204
  known-answer vector subset plus locally generated Wycheproof-style edge tests are run as
  regression testing only). It is for tests, education and
  migration scaffolding only and must not protect real funds. Native backends (`pqcrypto`/`oqs`)
  are optional and exercised in a separate `native-pqc` CI job, not the default dependency-free
  job; they are not FIPS-validated merely by being installed. Production wallets, custodians and
  chains should use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) and vendor HSM/KMS with
  PQC support. The scanner combines heuristic line regexes with file/context detectors and can
  still miss custom/obfuscated/compiled crypto and flag comments/docs; manifest matching is a
  name inventory, not a version/vulnerability audit. CBOM/SARIF inherit those limits, migration
  effort values are rough planning heuristics, and `pqc rekey-workorder --force` bypasses
  old-signature verification by design; `pqc bench` measures wall-clock Python timings only (not
  side-channel/constant-time behavior).
  See [`PQC.md`](PQC.md).

### Locks, resume and cleanup

- **Workspace lock**: `orchestrate`/`resume` acquire `<workspace>/.locks/<repo_name>.lock`
  (JSON with `pid`, `token`, `command`, `acquired_at`, created with `O_CREAT|O_EXCL`) before
  reading or writing pipeline state and release it in a `finally` block. A conflicting live
  lock raises `WorkspaceLockedError` without touching the pipeline. A lock is considered stale
  when it is older than `--lock-stale-seconds` (default 21600), a corrupt lock is older than
  30 seconds, or its recorded pid is no longer alive; `--force-unlock` breaks any lock. A
  handle only deletes the lock file if its own token still matches.
- **Resume / retry**: `resume <repo>` (alias `retry`) reads the existing pipeline state and
  reuses stages that completed before the failure: an existing blueprint is reused instead of
  re-running Architect (unless `--force-analyze`), a committed build is reused instead of
  re-running Builder, and `resumed` stages are recorded in `stages`. The state records
  `resumed_from`. Missing pipeline state raises an error.
- **Cleanup**: `cleanup [repo_name]` removes `workspace/.sandbox/<repo_name>` (or every sandbox
  when no repo is given), `.locks/*.lock` files that are stale, and `*.tmp` files (`<repo>*.tmp`
  when scoped). `repo_name` is validated as a plain directory name so scoped cleanup cannot
  escape the workspace. Paths in the report are workspace-relative and include `repo_name`,
  `removed`, `removed_count`, `freed_bytes`, and `workspace`.
- **HTML reports/dashboard**: `report.py` renders escaped static HTML from the workspace
  artifacts; the Orchestrator and Publisher regenerate `<repo>-report.html` and
  `dashboard.html` on terminal outcomes, and `status --dashboard`/`report` can do the same on
  demand. Only `http(s)` URLs become links.
- **Notifications**: on every terminal `orchestrate` outcome and on `publish`, `notify.py` sends
  the status payload to `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` and/or Telegram
  (`CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID`). Without
  configuration it is a no-op; request failures are recorded and logged, not raised.

## Workspace Artifacts

All generated state lives under the workspace (default: `<repo>/workspace`, or the value of
`--workspace` / `CLOUD_CIVILIZATION_WORKSPACE`):

| Path | Producer | Contents |
| :--- | :--- | :--- |
| `<name>/` | Architect | Cloned target repository (working branch created by Builder) |
| `<name>/graphify-out/graph.json` | graphify (optional) | Structural code graph |
| `<name>-blueprint.json` | Architect | Summary, statistics, gaps, proposed steps, evidence, graph nodes/cycles, relevant lessons |
| `<name>-build-report.json` | Builder | Status, steps with command results, written/removed files, commit, patch path, rollback flag, `untracked_after_rollback`, sandbox/container/isolation metadata, security/PQC policy, signature status, external-template fields |
| `<name>-<branch>.patch` | Builder | Full `git format-patch` output for the commit (slashes in branch replaced with `-`) |
| `<name>-review-report.json` | Reviewer | Changed files, stats, findings, blocking count, test results, verdict, resolved base, full-scan files, relevant lessons, PR feedback, isolation/security policy fields, `plugins` load report, `pqc_policy`, signature status, `untracked_files` |
| `<name>-workorder-draft.json` | Draft assistant | Blueprint-derived Work Order skeleton (`files: []`, `commands: []`, `draft: true`, `pr_draft: true`, `context`) |
| `<name>-context-pack.md` | Draft assistant | Human-readable Markdown context pack (gaps, steps, evidence, lessons, PR feedback, optional PQC context, next steps) |
| `<name>-pqc-report.json` | PQC (`pqc scan`/`plan`/`draft`/`fix`, or `--output`) | Quantum-vulnerability scan report (risk, counts, findings, schemes, categories, manifest packages, summary) |
| `<name>-pqc-plan.json` | PQC (`pqc plan`/`draft`/`fix`, or `--output`) | Ordered migration plan (migrations with replacements, priorities, examples and effort estimates, `effort_summary`, steps, recommended schemes/TLS group, manifest packages) |
| `<name>-pqc/` | PQC (`pqc draft`/`fix`) | Draft migration Work Order (`workorder.json`, optionally ML-DSA signed), backend-aware bridge (`pqc_bridge.py`), `PQC_MIGRATION.md`, `context-pack.md` (or next to `--output`) |
| `<name>-pr-feedback.json` | Publisher (`feedback`) | PR number/title/state, comments/reviews with author/state/source/body/url, `changes_requested`, counts |
| `<name>-report.html` | Report / Orchestrator / Publisher | Escaped static HTML report for one target |
| `dashboard.html` | Report / Orchestrator / Publisher / Status | Workspace-wide dashboard linking each target report |
| `<name>-pipeline.json` | Orchestrator / Publisher | Status, repo URL, base, timestamps, stage history, `resumed_from` |
| `<name>-publish-report.json` | Publisher | Upstream, fork, branch, base, PR URL/number, approval/publication time, `updated_existing`, labels, reviewers, notifications, security/PQC policy, signature status, `allow_external_templates`, `untracked_files` |
| `<name>-pr-body.md` | Publisher | PR body written when creating a PR (or updating an existing open PR) |
| `.locks/<name>.lock` | Lock | Active per-target pipeline lock (pid, token, command, acquired_at) |
| `.sandbox/<name>/` | Builder / Reviewer | Isolated `home/`, `tmp/`, `cache/`, and Go cache directories used when `--sandbox` is enabled |
| `focus.json` | Focus (`focus <target>`) | Active single-project focus: `repo_name`, `repo_url`, `full_name`, `created_at` |
| `last-sweep.json` | Loop | Last Scout or focused sweep summary (`focus`, `candidates_seen`, `fresh_candidates`, `selected`) |

Reports store repository-relative paths via `relpath()` where possible so they remain portable.

### Trust state directory

Identity, trust anchors, ledger, attestations, governance policy/decisions, and proposals/votes
live under the state directory (`CLOUD_CIVILIZATION_STATE_DIR` or `<repo>/.civilization`,
git-ignored) rather than the workspace. See [`TRUST_AND_AUDIT.md`](TRUST_AND_AUDIT.md) for the
full layout (`identity/`, `ledger/`, `attestations/`, `policies/`, `governance/`), API, CLI,
governance modes, and threat limits. Legacy `workspace/`, `.civilization.toml`, and `memory/`
layouts remain readable and are not moved automatically.

## Collective Memory

`civilization/memory.py` maintains `memory/civilization-memory.json` (version 1) with:

- `targets`: one record per repository name, including `repo_url`, `status`, `blueprint`,
  `build`, `review`, `publish`, `pqc` (when PQC artifacts exist: `quantum_risk`, `findings`,
  `quantum_broken_count`, `schemes`, `migrations`), `pipeline_runs`,
  `last_pipeline_started_at`, `lessons`, `last_run`, and `graph_synced`.
- `events`: append-only (capped at the last 200) sync, lesson, and loop events.

`sync_target()` derives fields from the workspace artifacts above (including PQC scan/plan
artifacts). `sync_all()` discovers targets from blueprints, PQC reports/plans, and clone
directories. `pipeline_runs` increments
only when `pipeline.started_at` changes; re-syncing the same run does not inflate the count.
Legacy records without `last_pipeline_started_at` adopt the current run marker without an
extra increment. `tests_passed` is `true`/`false` only when tests actually ran, otherwise `null`.

Lessons are appended to both the target record/events and `memory/LESSONS.md`. Writes
(`add_lesson`, `sync_target` when it owns the write, `sync_all`) hold a cross-process lock file
(`memory/.memory.lock`, created with `O_CREAT|O_EXCL`, with timeout and stale/dead-PID
recovery). This prevents lost updates; lessons remain unverified inputs until the memory v2
provenance/status model lands. If `graphify-out/graph.json` exists and the `graphify` CLI is
available, the graph is mirrored into graphify's global graph with
`graphify global add <graph> --as <repo_name>`.

Each lesson is enriched on write and on read (legacy string/plain lessons included) with
`category`, `language`, and `tags`:

- `category` is inferred by keywords (`security` — including PQC/quantum terms, `tests`,
  `build`, `ci`, `docs`, `git`, `performance`, `review`, `general`) unless explicitly provided
  (`memory add-lesson --category`).
- `language` is inferred from the lesson text and target repository file suffixes unless
  provided (`--language`); `tags` includes category, language, and any `--tag` values
  (deduplicated).
- `memory search [query]` filters by `--repo`, `--category`, `--language`, and ranks lessons by
  keyword overlap (`--limit`, default 10). The CLI plain output shows `[category] (repo)` and
  JSON includes the full enriched lesson records.
- `relevant_lessons(repo_name, text=..., languages=..., categories=..., limit=...)` ranks the
  ledger for a target: same repository `+3`, matching language `+2`, matching category `+2`,
  token overlap up to `+2`. The top matches are injected into blueprints
  (`architect.py`), review reports (`reviewer.py`), and the draft assistant's draft/context
  pack (`drafter.py`). `memory summary` includes `lessons_count`.

Set `CLOUD_CIVILIZATION_MEMORY_DIR` to redirect the ledger (used by the test suite to avoid
touching the real memory files).

## Deterministic vs. Agent Boundary

The package contains deterministic tooling:

- GitHub search and git operations.
- Graphify invocation and fallback behavior.
- Regex-based structural scanning and heuristic review rules.
- Work Order validation, file application, command execution, rollback, commit and patch.
- Work Order validation, `<name>-workorder-draft.json` skeletons, context packs, HTML reports
  and dashboards, and notifications.
- PQC scanning, migration planning, CBOM/SARIF export, backend-aware PQC primitives/self-test,
  wall-clock benchmarks, key/signature/envelope operations, signed Work Order verification, and
  migration Work Order/scaffold generation.
- State transitions, memory sync, fork/PR mechanics, PR feedback retrieval, and locks.

The package does **not** call an LLM. Producing a Work Order (choosing a repair, writing the
new file contents, selecting verification commands, writing the commit message and PR body) is
the job of an agent or human. `draft` only derives a skeleton (empty `files`/`commands` plus
blueprint/lessons/feedback context) to make that authoring step easier. The Work Orders under
`workorders/` are checked-in artifacts from the reference deployment and can be replayed
against their targets.

## Safety Model

1. **Path and template safety** (`workorder.py`): every written or deleted path must be
   relative, must not contain `.`/`..` segments or NUL bytes, and must resolve inside the target
   repository. Every `files[].from` template must be a relative path that resolves inside the
   Work Order directory (absolute paths, drive/UNC paths, `..`, and symlink escapes rejected).
   Out-of-directory templates require the explicit `--allow-external-templates` /
   `[security] allow_external_templates = true` opt-in, emit a warning, and are recorded as
   `allow_external_templates` / `external_templates` in reports.
2. **Declared scope** (`builder.py`): only paths listed in the Work Order are written, deleted
   and staged. Rollback restores tracked files with `git reset --hard HEAD` and removes declared
   new files; untracked files created by commands are not deleted and are listed in
   `untracked_after_rollback` (Reviewer reports `untracked_files`; Publisher records and warns
   about them). Protected files (CI workflows under `.github/workflows` and
   `.github/actions`, `package.json`, `package-lock.json`, `go.mod`, `go.sum`, `pyproject.toml`,
   requirements files, `Dockerfile*`, `Makefile*`) are refused for both writes and deletions
   unless the Work Order sets `"allow_protected_files": true`.
3. **Content limits** (`workorder.py` / `builder.py`): binary content (NUL bytes) is refused for
   inline content and `from` templates. Every file must stay within `max_file_size_kb` (default
   `1024`), enforced at validation and again at write time before mutation; violations fail and
   roll back.
4. **Environment scrubbing** (`sandbox.py`): Builder and Reviewer commands always receive a
   copy of the environment with credential-like variables removed (GitHub, npm, PyPI, AWS,
   Azure, OpenAI/Anthropic/Gemini, SSH agent, kubeconfig, and `TOKEN`/`SECRET`/`PASSWORD`/
   `API_KEY`/`AUTH` token patterns).
5. **Sandbox mode** (`--sandbox` or Work Order `"sandbox": true`): commands are split on
   unquoted `&&` and each executable must be in the allowlist (extendable via
   `--allow-command` / `allowed_commands`). Redirection, pipes, command substitution,
   background `&`, `;`, and newlines are rejected; sensitive env assignments are refused;
   `HOME`/`USERPROFILE`, `TMP`/`TEMP`, XDG, npm/pip/Go caches are redirected under
   `workspace/.sandbox/<repo>/`. This is defense-in-depth, not OS/container isolation.
6. **Execution isolation policy** (`sandbox.py`): `[security] execution_policy` (or
   `--security-policy default|require-sandbox|strict`) governs whether commands may run on the
   host. `default` keeps legacy host execution but records `legacy_host_execution: true` and an
   `isolation_warnings` entry. `require-sandbox` fails closed unless the hardened container
   sandbox is active or the operator passes `--acknowledge-legacy-host` /
   `legacy_host_acknowledged = true` (warned and recorded); host-sandbox-only mode is not
   sufficient. `strict` requires the container sandbox and never permits host execution.
7. **Container sandbox** (`--container-sandbox` or Work Order `"container_sandbox": true`):
   verification/test commands run in Docker or Podman (`--container-engine auto|docker|podman`,
   default `python:3.12-slim`) with `--rm --network=none`, `--cap-drop=ALL`,
   `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit=256`, `--memory=2g`,
   `--cpus=2`, `--pull=never`, the repo bind-mounted read-write at `/work`, `--tmpfs /tmp`,
   `HOME=/tmp`, `TMPDIR=/tmp`, `CI=true`, and `--user uid:gid` on POSIX. The same command
   allowlist as host-sandbox mode is enforced before commands run. The engine is resolved up
   front so a missing engine fails closed before any mutation. The repository mount stays
   read-write and containers share the host kernel; it is not a VM.
8. **Git hook isolation** (`common.hooks_disabled_args`): Builder, Reviewer and Publisher Git
   commands pass `-c core.hooksPath=<empty dir inside .git>` and `-c core.fsmonitor=false`,
   preventing untrusted repository hooks or fsmonitor commands from executing.
9. **Fail closed** (`builder.py`): verification failure aborts before commit; if the commit is
   not produced the report status is `failed` or `failed_verification` and the exit code is `1`.
10. **Review gate** (`reviewer.py`): critical/high findings block approval. Secrets, sensitive
    files, `eval`/shell injection patterns, disabled TLS verification, and failing test commands
    are treated as blocking. The Reviewer scans the **full contents** of every existing changed
    file (up to `512 KiB`, skipping binary files), not just added diff hunks, so pre-existing
    secrets in touched files are caught too.
11. **Human gate** (`orchestrator.py`): the pipeline stops at `awaiting_human_approval` and has
    no code path that pushes or opens PRs.
12. **Publication gates** (`publisher.py`): approval is required — in `legacy` mode the
    deprecated `--approved` flag; in `governed`/`governed-strict` modes verified signed review
    and signed human approval attestations plus a verified ledger (`--approved` is ignored);
    pipeline and review gate
    JSON is read with bounded strict parsing and fails closed when missing, malformed, oversized,
    or deeply nested; pipeline status must be `awaiting_human_approval`; review must be
    `APPROVE` with `blocking_count == 0`; the current branch and clean tracked working tree must
    match (untracked files are recorded and warned about but not pushed). Existing PRs for the
    same head branch are checked across open/closed/merged states before any fork or push: an
    open PR is reused and updated (`gh pr edit` for title/body/labels/reviewers) unless
    `--no-update-existing`, while merged or closed PRs cause a refusal. The base branch must
    exist, be ahead-checked, and either match `origin` or be rebased with `--auto-rebase`
    (conflicts abort the rebase and fail closed). An existing fork must actually be a fork of
    the target upstream. The Publisher pushes with `--force-with-lease` to the `fork` remote
    (never to `origin`) and can create draft PRs with labels and reviewers. Reports and
    notifications are emitted on success.
13. **Concurrency and artifact bounds** (`lock.py`, `memory.py`, `common.py`): a per-target lock
    blocks concurrent `orchestrate`/`resume` runs on the same repository name; live locks
    require `--force-unlock`, stale locks are taken over automatically. Collective memory writes
    (`add_lesson`, `sync_target`, `sync_all`) additionally hold a cross-process
    `memory/.memory.lock` lock file with stale-lock recovery. Workspace/report/memory JSON reads
    are bounded (`common.MAX_JSON_BYTES`, nesting depth 64) and workspace root resolution honors
    `CLOUD_CIVILIZATION_HOME`, a detected source checkout, or a per-user default directory —
    never an implicit fallback to the current working directory.
14. **Plugin trust** (`plugins.py`): third-party reviewer/scanner entry points are disabled by
    default. Loading requires explicit opt-in (`--enable-plugins`, `[security] plugins_enabled`,
    or `CLOUD_CIVILIZATION_ENABLE_PLUGINS`) **and** a non-empty distribution allowlist (optional
    `name==version` pins via `--plugin-allowlist`, `[security] plugin_allowlist`, or
    `CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST`). Loaded plugin distribution/version/entry points are
    recorded in review and scan reports; invalid or failing plugins are contained.
15. **PQC and signed Work Orders** (`pqcrypto.py`, `pqc_backend.py`, `pqc_policy.py`, `pqc_ops.py`):
    the pure-Python reference fallback is not constant-time, not independently audited, and not
    ACVP/CAVP validated (the bundled NIST ACVP FIPS 203/204 KAT subset and locally generated
    Wycheproof-style edge tests are regression testing only);
    it is for tests, education and migration scaffolding only and must never protect real funds.
    Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) are used when installed and
    allowed by policy; they are exercised by a separate `native-pqc` CI job and are not
    FIPS-validated merely by being installed. PQC policy (`[pqc]` config, `--require-native` /
    `--allow-reference`) can require native backends, forbid `reference-dem`/`pq-ots` and require
    signed Work Orders. `pqc.profile = "strict"` (or `--pqc-profile strict`) enforces native
    backend only, signed Work Orders, verified signatures (`require_verified_signatures`), and
    disables reference DEM/`pq-ots`; an unverified signature requires the explicit
    `allow_unverified_signatures` / `--allow-unverified-signatures` acknowledgment and is
    recorded. `pq-ots` is single-use and reference-only; `seal`/`open_sealed` and
    `reference-dem` envelopes are reference constructions, not standardized AEADs. Key files may
    be encrypted locally (v2) and are written atomically; this is not an HSM/KMS. PQC scan/plan
    artifacts are advisory: the generated Work Order is a draft (`draft: true`, `pr_draft: true`,
    `allow_protected_files: false`) and still passes through Builder, Reviewer and the human
    approval gate. Work Orders can be signed with ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2)
    over the canonical Work Order digest + `from` template digests; `build`/`orchestrate`/
    `resume`/`retry`/`publish` fail closed when a trust anchor or policy requires verification
    (`--workorder-pubkey` / `--workorder-ed25519-pubkey`, the env vars,
    `require_signed_workorders`, `require_verified_signatures`, or the `strict` profile) and the
    signature is missing, tampered, hybrid-downgraded, or from another key/scheme. Without a
    trust anchor, signatures are reported as `unverified` (signed) or `unsigned` and the normal
    gates remain in force. Builder/Publisher reports record the effective `pqc_policy` and
    signature status/summary; Reviewer and scan reports record `pqc_policy` and the `plugins`
    load report. `pqc rekey-workorder`
    rotates the signing key (or adds an Ed25519 component to move v1 -> hybrid v2) only after
    fail-closed verification of the previous signature unless `--force` is explicit; the old
    trust anchor must remain in the verification set until rotation completes. The reference
    primitives are checked against an expanded official NIST ACVP FIPS 203/204 KAT subset and
    locally generated Wycheproof-style edge-case tests (regression testing only, not
    certification or proof of side-channel resistance).
16. **Governed approval and audit ledger** (`identity.py`, `ledger.py`, `attestations.py`,
    `governance.py`): `[governance] mode` defaults to `legacy` (the historical `--approved`
    path, which emits a deprecation warning). In `governed`/`governed-strict` modes the
    publisher verifies signed review and signed human approval attestations against the current
    branch/commit/base/Work Order/review report, an active trust anchor, separation of duties
    (reviewer/builder actors cannot approve; approver must be human), and a verified
    hash-chained ledger before any network/`gh` action; failure raises `approval_invalid` and
    aborts. `governed-strict` additionally rejects reference/non-production signatures and
    requires a signed ledger checkpoint covering the approval. The ledger and trust state are
    local files: tamper-evident, not tamper-proof, with no external anchoring or HSM/KMS.
    Identity/roles/quotas/trust and ledger operations are available via
    `identity ...` and `ledger verify|head|show|checkpoint`.

## Error Handling and Exit Codes

| Command | Exit codes |
| :--- | :--- |
| `scout`, `analyze`, `loop`, `status`, `focus` | `0` on success (Scout failures are logged and return an empty result); `1` on unexpected user-facing error or invalid focus file |
| `doctor` | `0` when all required checks pass (warnings/degraded allowed); `1` when a required check fails |
| `build` | `0` for `committed`, `no_changes`, or `dry_run`; `1` for validation, sandbox/container policy, runtime, size/binary or verification failures |
| `review` | `0` for `APPROVE`; `2` for `REQUEST_CHANGES`; `1` for fatal errors or sandbox/container policy rejection |
| `orchestrate`, `resume`, `retry` | `0` only for `awaiting_human_approval`; `1` for any other terminal pipeline status or a live lock conflict |
| `publish` | `0` for a published/dry-run/already-published result; `1` when a gate refuses, a base advanced without `--auto-rebase`, a duplicate PR exists, or a command fails |
| `draft`, `cleanup`, `report`, `feedback` | `0` on success; `1` on error (missing blueprint, invalid repo name, failed `gh pr view`, etc.) |
| `pqc` | `scan`, `plan`, `draft`, `fix`, `backend`, `keygen`, `keygen-ed25519`, `address`, `sign`, `encrypt`, `decrypt`, `sign-workorder`, `rekey-workorder`, `bench`: `0` on success; `1` on error (missing path, `draft`/`fix` on a file, invalid output, unavailable/disallowed backend, bad key/envelope, bad bench iterations, failed old-signature verification on rekey, etc.). `scan`/`plan` also exit `1` when `--fail-on` is triggered (outputs, including `--markdown`/`--html` reports, are still written). `verify`/`verify-workorder`: `0` when valid; `1` when invalid or on error. `selftest`: `0` when all checks pass; `1` when any check fails |
| `memory` | `0` on success; `1` on error (for example, showing an unknown target) |
| `approve`, `identity`, `ledger` | `0` on success; `1` on authorization/attestation/ledger/governance error |

With `--json`, structured results are printed to stdout. Log lines go to stderr in JSON mode
so stdout stays machine-readable. User-facing errors are reported as
`{"status": "error", "error": "..."}` when `--json` is active.

## Extension Points

- **New Work Orders**: add `workorders/<repo_name>/workorder.json` plus optional template
  files (see [`WORK_ORDER.md`](WORK_ORDER.md)).
- **New review rules**: extend `SECRET_PATTERNS`, `CODE_PATTERNS`, `HYGIENE_PATTERNS`, or
  `SENSITIVE_FILE_PATTERNS` in `civilization/reviewer.py`.
- **New analysis signals**: extend `scan_files()` / `build_blueprint()` in
  `civilization/architect.py`.
- **Sandbox policy**: extend `DEFAULT_ALLOWED_COMMANDS` / `SENSITIVE_EXACT` /
  `SENSITIVE_TOKEN_RE` in `civilization/sandbox.py`, or add `allowed_commands` to a Work Order.
- **PR feedback**: `publish` writes `workspace/<repo>-pr-feedback.json`; the Reviewer surfaces
  it as `pr_feedback`, the Draft assistant includes it (and switches to
  `civilization/followup-*` when `changes_requested` is true), and `draft --no-feedback`
  excludes it.
- **New PQC rules/schemes**: extend `_RULES`, `SCHEME_TO_REPLACEMENT`,
  `DEFAULT_PRIORITY`, `QUANTUM_BROKEN`, and `_migration_example` in `civilization/pqc.py`;
  add address versions/schemes in `civilization/pqcrypto.py` and backend adapters in
  `civilization/pqc_backend.py` (keep the reference/not-audited labeling in docs and scaffolds).
- **Scheduling**: run `python -m civilization loop` from cron, Task Scheduler, or an agent
  automation; use `--workspace` to isolate runs. Pin the loop to one repository with
  `python -m civilization focus <target>` (or a one-off `loop --only <target>`). Notifications
  let you watch `status --watch` or receive webhook/Telegram pushes instead of polling.

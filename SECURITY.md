# Security Policy

## Supported versions

| Version | Supported |
| :--- | :---: |
| 0.9.x | ✅ |
| < 0.9 | ❌ |

Security fixes are released for the latest minor line. Pre-1.0 releases may contain breaking
changes; see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Include affected version/commit, reproduction steps, impact, and any suggested fix.

If private reporting is unavailable, open a minimal issue asking the maintainer for a private
contact channel without disclosing exploit details.

Please include:

- Affected command, module, or Work Order field.
- A minimal proof of concept (a local synthetic repository is preferred; never attach real
  credentials or private keys).
- Whether the issue is in the deterministic pipeline, the sandbox/container layer, the PQC
  reference toolkit, an optional native backend, or packaging/CI.

We aim to acknowledge reports within 7 days and provide a remediation plan or a clear decision
within 30 days. Timelines are best-effort for this volunteer-maintained project.

## Scope and design boundaries

In scope:

- Bypassing Builder/Reviewer/human-approval gates or Work Order validation.
- Path traversal, symlink attacks, `files[].from` template escape, protected-file bypass,
  or command injection in sandbox mode.
- Bypassing the execution isolation policy (`[security] execution_policy`,
  `--security-policy`, `--require-sandbox`), the container command allowlist, or the
  plugin opt-in/allowlist.
- Credential leakage through logs, reports, environment scrubbing, or workspace artifacts.
- Signature verification bypass or downgrade in Work Order signing (v1/v2).
- PQC policy bypass (e.g. silently falling back to the reference backend when
  `require_native_backend = true`, or accepting unverified signatures in `strict` profile).
- Release/packaging compromise in the repository's workflows or build configuration.

Out of scope / known limitations (documented in the README and docs):

- **The pure-Python reference toolkit (`civilization/pqcrypto.py`) is not constant-time, not
  independently audited, and is not FIPS/ACVP certified.** It is for tests, education, and
  migration scaffolding. Do not use it to protect real funds or production secrets.
- Installing optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) does not by itself make
  a deployment FIPS-validated. Use audited libraries or a vendor HSM/KMS with PQC support in
  production.
- The Reviewer is a heuristic scanner plus configured tests; it is not a proof of correctness or
  security.
- Sandbox mode is defense-in-depth, not a VM. Container sandboxing is still not a VM, shares the
  host kernel, and deliberately keeps the repo bind mount read-write so verification can run.
- In `governed`/`governed-strict` modes, human approval and review attestations are signed,
  actor-bound records in an append-only hash-chained ledger (`docs/TRUST_AND_AUDIT.md`);
  approvals carry a one-time nonce and expiry (`governance.approval_ttl_seconds`) and are
  rejected if expired or already consumed by a `publish.completed` event. The ledger is
  tamper-evident only: local write access can still rewrite the whole state directory.
  Signed external checkpoint anchors can be exported and verified (`ledger anchor-export`,
  `ledger verify --anchor`) to detect truncation/rewrites, but anchoring is manual and
  there is no automatic anchor publication, no blockchain, and no HSM/KMS. In the default
  `legacy` mode, `pipeline.json`, `review-report.json`, and `--approved` remain mutable
  local JSON; `governance migrate` performs an audited transition to governed mode.
- Collective memory writes are cross-process locked, but lessons are still unverified free-form
  text injected into context (memory v2 with provenance/status is planned for Phase 3).
- Builder rollback restores tracked files and removes declared new files, but it does not delete
  arbitrary untracked files created by verification commands; it reports them
  (`untracked_after_rollback`, Reviewer/Publisher `untracked_files`).
- `pqc bench` is wall-clock timing only, not a side-channel or constant-time evaluation.
- The PQC scanner is a heuristic inventory, not a cryptographic audit.
- Social engineering, denial of service on GitHub-hosted infrastructure, and issues in upstream
  repositories used as Work Order examples are out of scope.

## Safe harbor

We will not pursue legal action against researchers who act in good faith, avoid privacy
violations and service disruption, and give reasonable time to fix an issue before public
disclosure. Please test only against repositories and workspaces you own or are authorized to
use.

## Security-relevant defaults

- The CLI never pushes without an explicit human gate: `--approved` in the default `legacy`
  mode (deprecated warning), or verified signed review + human approval attestations in
  `governed`/`governed-strict` mode, plus a commit-bound `APPROVE` review in all modes.
- The local trust layer (`identity/`, `ledger/`, `attestations/` under
  `CLOUD_CIVILIZATION_STATE_DIR` or `<repo>/.civilization`) keeps private keys out of the
  registry and ledger; trust anchors and actor records are separate files. Reference
  (non-production) ML-DSA signatures are rejected in `governed-strict` mode.
- Secrets are rejected in `.civilization.toml` and scrubbed from Builder/Reviewer command
  environments.
- Work Order `files[].from` templates must resolve inside the Work Order directory by default
  (absolute paths, `..`, and symlink escapes are rejected). External templates require the
  explicit `--allow-external-templates` / `[security] allow_external_templates = true` opt-in
  and are recorded in reports.
- `[security] execution_policy` supports `default`, `require-sandbox`, and `strict`.
  `require-sandbox` fails closed unless commands run in the hardened container sandbox (or the
  operator passes `--acknowledge-legacy-host`); `strict` requires the container sandbox and
  never permits host execution. Default mode preserves legacy host execution with a recorded
  warning.
- The container command builder applies `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit=256`, `--memory=2g`,
  `--cpus=2`, `--pull=never`, `--network=none`, and enforces the same command allowlist as host
  sandbox mode.
- Third-party reviewer/scanner plugins are disabled by default and require both explicit opt-in
  and a non-empty distribution allowlist (optional `name==version` pins); loaded plugins are
  recorded in reports.
- Workspace/memory root resolution honors `CLOUD_CIVILIZATION_HOME` and otherwise uses a safe
  source checkout or per-user default, never the current working directory as an implicit
  fallback. JSON artifact reads are size- and depth-bounded, and publication gates fail closed on
  unreadable or malformed pipeline/review JSON.
- Collective memory writes (`add_lesson`, `sync_target`, `sync_all`) hold a cross-process lock
  file with stale-lock recovery.
- `[pqc]` includes a `strict` profile (native backend only, signed + verified Work Orders, no
  reference DEM/`pq-ots`) and reports include effective PQC/security policy and signature status.
- Workflows use least-privilege permissions, pin third-party Actions to commit SHAs, pin Python
  tooling to exact versions in CI/release/audit/action/example workflows, and run CodeQL,
  OpenSSF Scorecard, and a scheduled `pip-audit`. Hashed dependency constraints/lock files are
  not yet in place.
- See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full safety model and
  [`docs/PQC.md`](docs/PQC.md) for PQC-specific boundaries.

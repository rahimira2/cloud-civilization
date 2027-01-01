# Security Audit — Cloud Civilization

**Audit date:** 2026-12-28 (findings); status updated 2026-12-29 after Phase 1 implementation  
**Target:** `rahimira2/cloud-civilization` publish clone at commit `b15c0f6` (`main`)  
**Package version audited:** `0.9.0` (`pyproject.toml`)  
**Audit type:** Static source/config review plus local test/check execution. No penetration test, fuzzing campaign, cryptographic audit, or CI re-run was performed.  
**Status:** Phase 1 security hardening, Phase 2 local trust/identity/audit/governance foundations, and Phase 2.5 external anchoring/migration/approval TTL-nonce replay protection have been implemented locally in the publish clone (uncommitted and unpushed) and verified with local tests/lint/doccheck. Finding statuses in §4 are updated below; sections retain their original audit-time evidence. Residual risks and later-phase items are recorded per finding. No commit, push, release, or repository-setting change was made.

> This audit evaluates the current deterministic repair CLI and PQC toolkit on its own
> terms. It does **not** treat the README's claims as evidence. Cloud Civilization today is
> a single-user, local, human-gated tool with a small optional PQC layer. It has no agent
> runtime, no multi-actor governance, no tamper-evident audit ledger, and no independent
> security certification.

---

## 1. Scope, evidence, and method

### 1.1 Reviewed artifacts

- All runtime modules in `civilization/` (33 modules), especially:
  `workorder.py`, `builder.py`, `reviewer.py`, `publisher.py`, `orchestrator.py`,
  `sandbox.py`, `common.py`, `memory.py`, `plugins.py`, `config.py`, `pqc.py`,
  `pqc_policy.py`, `pqc_ops.py`, `pqc_backend.py`, `pqcrypto.py`, `notify.py`,
  `report.py`, `status.py`.
- `pyproject.toml`, `schema/workorder.schema.json`, all checked-in `workorders/`,
  `examples/workflows/issue-command.yml` and `examples/workflows/pqc-scan.yml`.
- `action.yml`, `.github/workflows/ci.yml`, `release.yml`, `security-audit.yml`,
  `codeql.yml`, `scorecard.yml`, `.github/dependabot.yml`.
- `README.md`, `SECURITY.md`, `ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/PQC.md`,
  `docs/WORK_ORDER.md`, `docs/COMPATIBILITY.md`.
- Test inventory under `tests/` (39 test files, 460 collected tests) and the executed
  baseline checks recorded in `ARCHITECTURE_AUDIT.md`.

### 1.2 Local verification reproduced

Audit baseline (2026-12-28, commit `b15c0f6`):

- `python -m pytest` → **450 passed, 10 skipped** in 185.81s.
  Skips: 2 container integration tests (need `CIVILIZATION_TEST_CONTAINERS=1`), 8 optional
  `oqs` differential tests (native `oqs` not installed).
- `python -m coverage run -m pytest -q` + `coverage report -m` → **86%** combined
  statement/branch coverage.
- `ruff check .` → **All checks passed**.
- `python -m civilization doccheck --json` → `ok: true`, 0 problems.
- `git status --short` clean at `b15c0f6` before audit documents were added.

Phase 1 working tree (2026-12-29, local uncommitted changes):

- `python -m pytest` → **471 passed, 11 skipped** in 190.47s. Additional skip is one
  symlink-escape test skipped on a platform/user where symlink creation is unavailable.
  Container integration and `oqs` differential tests remain skipped (not run).
- `ruff check .` → **All checks passed**.
- `python -m civilization doccheck --json` → `ok: true`, 0 problems.
- Workflow YAML: all 8 files (`.github/workflows/*.yml`, `examples/workflows/*.yml`,
  `action.yml`) parse with PyYAML.
- `git status --short`: modified source/config/test/docs files plus the four untracked
  audit/plan documents and `tests/test_security_regressions.py`; nothing committed or pushed.
- Not verified in Phase 1: real Docker/Podman execution of the hardened command, real `oqs`
  differential tests, full `coverage` re-run, external security review.

### 1.3 Explicit non-verification

- Not verified: actual upstream PR states, GitHub branch-protection settings, repository
  secrets, dependency provenance of installed PyPI packages, container image contents,
  real `oqs`/liboqs interoperability, Docker/Podman runtime behavior in this audit.
- Not performed: independent cryptographic review, side-channel testing, formal threat
  modeling workshop, dynamic exploitation, or third-party supply-chain attestation audit.

---

## 2. Executive security summary

### 2.1 Current trust posture

Cloud Civilization's existing guardrails are coherent for the narrow local workflow:
declared-file Work Orders, target path containment, protected-file opt-in, commit- and
Work-Order-bound review reports, a mandatory explicit human flag before publishing,
fork-only publishing, git hooks disabled in Builder git operations, secret environment
scrubbing, and honest documented limits for PQC and the sandbox.

However, the trust model still assumes that **the local operator and local workspace are
trusted**, the **repository content being built/tested is trusted enough to execute**, and
**the host environment is acceptable** unless the operator opts into sandbox/container
modes. Those assumptions break down if the project is used for untrusted repositories,
multi-actor governance, autonomous agents, or a hosted/multi-tenant service.

### 2.2 Highest-priority risks

1. **SEC-01 / SEC-02 — Untrusted Work Orders and untrusted repositories can cause local
   file disclosure and host-level command execution.** `from` templates may point outside
   the Work Order directory, and Builder/Reviewer commands run on the host unsandboxed by
   default. Both are documented, but combine badly with any untrusted input.
2. **SEC-04 — Third-party plugin entry points execute in-process with full user
   privileges.** No plugin trust policy, version pinning, signature, or isolation exists.
3. **SEC-06 — Human approval and review reports are mutable local artifacts, not
   authenticated attestations.** This is sufficient for a single-operator local tool, but
   not for the Master Prompt's multi-agent governance and audit-ledger requirements.
4. **SEC-03 — CI/release/action build tooling installs unpinned Python packages from
   PyPI.** Actions are SHA-pinned, which is good, but the Python toolchain inputs remain
   mutable.
5. **SEC-07 / SEC-08 / SEC-10 — Memory and policy trust are permissive by default, and
   general JSON artifact reads are unbounded.** These become serious once memory feeds
   autonomous agents or multi-actor decisions.

### 2.3 Bottom line

The current code is suitable for **local experimentation with human-reviewed,
trusted repositories**, and its documented limitations are unusually candid. It is **not
ready** to be exposed to untrusted repositories/Work Orders autonomously, to untrusted
plugins, or to multi-actor governance without the remediation in
`IMPLEMENTATION_PLAN.md` Phase 1–3. No certification, constant-time property, FIPS/ACVP
status, or independent audit is claimed or should be inferred.

---

## 3. Trust model and security assumptions

### 3.1 Assets

- Local source repositories, clones, committed branches, and generated patches.
- Local user credentials and environment secrets (GitHub tokens, cloud keys, SSH agents,
  package registry tokens, API keys).
- Local workspace artifacts: review/publish reports, pipeline state, blueprints, mail
  memory ledger, key files, PQC reports/plans.
- Integrity of the human approval gate and publication target (branch, commit, PR).
- PQC key material, Work Order signatures, and trust anchors.
- CI/release workflows, PyPI artifacts, and package provenance.
- Future assets (not yet implemented): agent identities/credentials, collective memory,
  audit ledger, governance votes/proposals, benchmark datasets/results, plugin code.

### 3.2 Actors and trust assumptions in the current system

| Actor / input | Current assumption | Reality / gap |
| :--- | :--- | :--- |
| Local operator | Trusted; controls CLI flags, workspace, repo, env | No authenticated approval record; anyone with local write access can alter reports/pipeline state (SEC-06, SEC-09). |
| Upstream repository content | Treated as potentially untrusted for scanning/apply, **but tests/commands run on host by default** | SEC-02: malicious build/test scripts can read/write host files and access network. |
| Work Order author/signer | Signature checking only when trust keys are supplied/policy requires it; unsigned orders allowed by default | SEC-08: permissive default; `from` templates are not contained (SEC-01). |
| Local template author | Trusted to point `from` only where intended | SEC-01: absolute/escaped paths can read arbitrary local files into repo/PR. |
| Plugin package author | Trusted whenever installed in the Python environment | SEC-04: entry-point discovery executes code in-process during review/scan. |
| PyPI / build tools / container engine & image | Trusted supply chain | SEC-03: unpinned pip/tool installs; SEC-05: container/runtime hardening gaps. |
| PQC reference backend | Used as fallback by default when policy allows | Documented as not constant-time/audited/certified; policy defaults allow it (SEC-08). |
| GitHub and remote APIs | Trusted transport and auth via `gh`/`git` | Not independently audited; fork-only publication is a strong existing control. |

### 3.3 Explicit security assumptions

1. The host OS account, Python interpreter, installed CLI, `git`, `gh`, and container
   runtime are not compromised.
2. The operator reviews Work Orders and knows whether they are executing commands from a
   trusted repository. The CLI does not enforce this by default.
3. The workspace directory and repository clone are single-tenant; no adversarial local
   process shares them concurrently.
4. The GitHub fork/upstream and PyPI publication pipeline are operated by the repository
   owner with appropriate account security (2FA, branch protection, trusted publishing).
5. Reference PQC primitives are for tests/migration scaffolding only and must not protect
   real funds or production secrets.

---

## 4. Findings

Severity is qualitative (Critical / High / Medium / Low) based on impact and required
preconditions, not on a CVSS calculation. The detailed finding sections below preserve the
original audit-time evidence; current disposition is in the status column and the Phase 1
remediation log above.

| ID | Severity | Area | Finding | Status |
| :--- | :---: | :--- | :--- | :---: |
| SEC-01 | High | Work Order templates | `files[].from` can read arbitrary host files (absolute or escaped relative paths). | **Closed (Phase 1):** templates must resolve inside the Work Order directory by default; explicit `--allow-external-templates` / `[security] allow_external_templates` opt-in warns and is recorded. Tests in `tests/test_security_regressions.py`. |
| SEC-02 | High (Critical for untrusted/autonomous use) | Command execution | Builder/Reviewer execute repository commands on host unsandboxed and with network access by default. | **Mitigated (Phase 1):** execution policy `default`/`require-sandbox`/`strict`; `require-sandbox` fails closed unless the hardened container sandbox is active or host execution is explicitly acknowledged; `strict` requires containers. Legacy host default retained for compatibility with warnings/fields. Host execution remains inherently unsafe for untrusted repos. |
| SEC-03 | Medium–High | Supply chain | CI/release/action install unpinned `pip`/`pytest`/`ruff`/`build`/`twine`/`pip-audit` from PyPI; `action.yml` version input unpinned. | **Closed for version pinning (Phase 1):** exact tool pins in workflows/action/example, `setuptools==80.9.0` in `pyproject.toml`, `action.yml` exact-version validation, no `--upgrade pip`; all 8 YAML files parse. Hashed constraints/lock files remain a follow-up limitation. |
| SEC-04 | High (if untrusted packages installed) | Plugins | Entry-point plugin code runs in-process with user privileges; no trust/allowlist/sandbox. | **Closed for Phase 1 trust gate:** plugins disabled by default; loading requires explicit opt-in **and** non-empty distribution allowlist (optional exact `name==version`); loaded/skipped plugins recorded in reports; malformed plugins contained. Full plugin lifecycle/sandbox/signing remains Phase 5. |
| SEC-05 | Medium | Container sandbox | Container mode skips command allowlist, uses weak isolation flags, writable repo mount, no resource limits/seccomp/no-new-privileges/cap-drop. | **Partially mitigated (Phase 1):** allowlist enforced in container mode; hardened flags `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit=256`, `--memory=2g`, `--cpus=2`, `--pull=never`, `--network=none`; repo remains bind-mounted read-write; no seccomp/AppArmor profile or image digest pinning; still not a VM (shares host kernel). |
| SEC-06 | High for governance; Medium for current local use | Approval / audit | Human approval and review verdict are mutable local artifacts; not authenticated, signed, or append-only. | **Closed (Phase 2):** signed review/approval attestations, actor-bound ledger entries, governance modes (`legacy`/`governed`/`governed-strict`), and publisher gate enforced in all modes; immutable `--approved` path preserved only for legacy/local opt-in with explicit warning. Tests verify fail-closed verification and role separation. |
| SEC-07 | Medium | Collective memory | Read-modify-write memory writes lack a shared cross-process file lock; lessons are unverified and injected into future context. | **Partially mitigated (Phase 1):** cross-process lock file (`memory/.memory.lock`, timeout + stale/dead-PID recovery) around `add_lesson`, `sync_target` writes, `sync_all`; concurrent-process test added. Lessons remain unverified inputs until memory v2 (Phase 3). |
| SEC-08 | Medium | PQC / Work Order policy | Defaults allow reference backends/ops and unsigned Work Orders; signed Work Order with no trusted key proceeds as `unverified` unless policy requires signing. | **Partially mitigated (Phase 1):** `[pqc] profile = "strict"` preset, `require_verified_signatures`, explicit `allow_unverified_signatures` acknowledgment (warned/recorded), effective policy and signature status in reports. Defaults stay backward compatible/permissive; reference backend remains non-production; key lifecycle/revocation is Phase 6. |
| SEC-09 | Low–Medium | Workspace resolution | `common.ROOT` falls back to current working directory for installed runs; implicit workspace/memory paths can be hijacked by CWD. | **Closed (Phase 1):** `_detect_root` honors `CLOUD_CIVILIZATION_HOME`, then a detected source checkout, then `~/.cloud-civilization`; never an implicit CWD fallback. Tests added. |
| SEC-10 | Low–Medium | JSON artifact parsing | `common.read_json` has no size or nesting-depth limit and does not catch `RecursionError`; only Work Order/PQC paths use strict parsing. | **Closed (Phase 1):** bounded `read_json`/`load_json_bounded` (size + depth + UTF-8/RecursionError handling) and `read_json_strict` for security gates; Publisher gate artifacts fail closed; tests for deep/oversized/binary/missing/invalid JSON. |
| SEC-11 | Low | Artifact hygiene | Untracked files created by build/test commands are not removed by Builder rollback; review/publish ignore untracked files. | **Partially mitigated (Phase 1):** Builder rollback still removes only declared/tracked changes but records `untracked_after_rollback`; Reviewer records `untracked_files`; Publisher warns and records `untracked_files` (never pushes); README/docs rollback wording corrected. Untracked leftovers are still not deleted. |

### Phase 1 remediation log (2026-12-29)

- **Code:** `workorder.py` (template containment + bounded reads), `common.py` (bounded/strict JSON + safe root detection), `sandbox.py` (execution isolation policy, hardened container command, allowlist in container mode), `config.py` (`[security]`/`[pqc]` validation), `plugins.py` (opt-in + allowlist + load report), `pqc_policy.py` (profiles + signature policy), `builder.py`/`reviewer.py`/`publisher.py`/`orchestrator.py`/`cli.py` (policy propagation, enforcement, report visibility), `memory.py` (cross-process lock), `pqc.py` (policy/plugin metadata in scan reports).
- **Supply chain:** `pyproject.toml`, `.github/workflows/ci.yml`, `release.yml`, `security-audit.yml`, `action.yml`, `examples/workflows/issue-command.yml`.
- **Tests:** `tests/test_security_regressions.py` adds adversarial coverage for SEC-01–SEC-11 testable fixes; `tests/conftest.py` clears security/plugin/home environment variables; existing tests updated for the new config/PQC defaults and plugin opt-in.
- **Docs:** `SECURITY.md`, `README.md`, `docs/WORK_ORDER.md`, `docs/ARCHITECTURE.md`, `docs/PQC.md`, this audit, and `IMPLEMENTATION_PLAN.md`.
- **Verification evidence:** see §1.2 update and the final phase report. Local checks only; no Docker/Podman run, no `oqs` run, no external audit, and no push/commit/release.

### Phase 2 remediation log (2026-12-29)

- **Code:** `contracts.py` (versioned JSON contracts, canonical JSON/digests, migrations), `storage.py` (atomic locked file storage, path confinement), `signing.py` (identity keygen/sign/verify over `pqc_ops`), `ledger.py` (append-only hash-chained ledger + checkpoints), `identity.py` (actors/roles/permissions/quotas/trust anchors), `governance.py` (posture modes, approval policy, policy decisions, proposals/votes), `attestations.py` (signed review/approval attestations + governed publish authorization), plus integration in `config.py`, `reviewer.py`, `publisher.py`, `builder.py`, `orchestrator.py`, `memory.py`, `cli.py`.
- **Schemas:** `schema/*.schema.json` for `agent`, `approval_attestation`, `audit_event`, `benchmark_run`, `benchmark_task`, `event`, `memory_record`, `permission`, `plugin_manifest`, `policy`, `policy_decision`, `principal`, `proposal`, `review_attestation`, `role`, `vote` (existing `workorder.schema.json` unchanged).
- **Tests:** `tests/test_phase2_contracts.py`, `tests/test_phase2_storage.py`, `tests/test_phase2_ledger.py`, `tests/test_phase2_identity.py`, `tests/test_phase2_governance.py`, `tests/test_phase2_attestations.py`, `tests/test_phase2_workflow_governed.py`.
- **Docs:** new `docs/TRUST_AND_AUDIT.md`; updates to `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, `IMPLEMENTATION_PLAN.md`, this audit.
- **Verification evidence:** local tests/lint/doccheck; see the Phase 2 report. Local-only files; no Docker/Podman, no `oqs`, no external audit, no commit/push/release.

### Phase 2.5 remediation log (2027-01-01)

- **Code:** `ledger.py` (signed external checkpoint anchors `cloud-civilization/ledger_anchor/v1`, `list_checkpoints`, `export_anchor`, `verify_anchor`, `verify(anchor=...)`, `ledger anchor-export|anchor-verify|anchor-show`), `governance.py` (safe idempotent `migrate_governance`, `governance migrate`, `approval_ttl_seconds` policy), `attestations.py` (approval `nonce` + `expires_at`, nonce uniqueness against files/ledger, expiry and one-time-use enforcement at verification), `contracts.py` + `schema/approval_attestation.schema.json` (optional `nonce`/`expires_at`), `storage.py` (reject symlinks in any existing path component and lock path, not only the final path), `config.py`, `publisher.py`, `cli.py`.
- **Tests:** `tests/test_phase2_5.py` (anchoring export/verify/tamper/truncation/unknown-key/CLI, migration dry-run/apply/idempotency/strict/rejection/CLI, TTL/nonce/expiry/replay/backward compatibility).
- **Docs:** `docs/TRUST_AND_AUDIT.md`, `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, `IMPLEMENTATION_PLAN.md`, this audit.
- **Residual limitations:** anchors are exported/verified manually (no external publication or rotation automation); expiry uses the local clock; full control of local state directory and clock remains out of scope; reference signatures remain non-production; no HSM/KMS, no blockchain. SEC-06 remains closed for the local trust model with these bounds.

### SEC-01 — `files[].from` template path escapes the Work Order directory

**Evidence**

- `civilization/workorder.py:197-208` resolves a relative `from` path against
  `order_dir`, but if `source_path.is_absolute()` it uses the absolute path directly. It
  only checks existence, binary content, and size; no containment check is applied.
- `civilization/workorder.py:642-655` reads template bytes for `workorder_digest()` the
  same way. The digest binds the bytes if the Work Order is signed or reviewed, but does
  not prevent reading an unintended file before that point.
- `docs/WORK_ORDER.md:50` documents `(or absolute)`; `schema/workorder.schema.json`
  description says "resolved relative to the Work Order directory" — inconsistent.
- Builder copies the resulting bytes into a declared repository file. That file is then
  committed and included in the diff/patch and potentially in a published PR.

**Impact**

If an operator runs a Work Order from an untrusted source (e.g. downloaded, generated by a
less-trusted agent, or submitted in a PR) without inspecting every `from` path, local files
readable by the user can be copied into the target repository and later exposed via patch
artifact or public PR. This is a local file disclosure/exfiltration primitive. Signed
Work Orders verified against trusted keys reduce the risk because the signer chose the
path, but unsigned Work Orders are allowed by default (SEC-08).

**Remediation (Phase 1)**

1. Require `from` paths to resolve inside the Work Order directory by default; reject
   absolute paths, `..`, symlink escapes, and non-files using `resolve()` containment.
2. If backward compatibility is needed for trusted legacy workflows, gate external
   templates behind an explicit opt-in (`--allow-external-templates` or a config key with
   default off) and warn/record it in the report; never enable it implicitly for signed or
   remote Work Orders.
3. Reconcile `docs/WORK_ORDER.md` and schema descriptions.
4. Add adversarial tests: absolute `/etc/passwd`-style path (cross-platform temp file),
   `../outside.txt`, symlink escape, UNC/drive paths, missing template, and verify safe
   relative templates still work.

**Acceptance:** default validation rejects every out-of-directory template; only explicit
opt-in allows legacy behavior; tests and docs updated.

---

### SEC-02 — Default execution of repository commands is unsandboxed and network-enabled

**Evidence**

- `civilization/builder.py:158-171` enables sandbox only when `--sandbox`/Work Order
  `sandbox` is true; container only when `--container-sandbox`/Work Order
  `container_sandbox` is true. Otherwise commands run via `run_command(...)` on the host.
- `civilization/reviewer.py:361-377` behaves the same way for detected or supplied test
  commands.
- `civilization/sandbox.py:192-227` scrubs credential-like environment variable names and
  may isolate HOME/TMP caches, but does **not** block network access, filesystem reads
  outside the repo, process spawning, resource exhaustion, or reading non-env secrets from
  disk. README `Limitations` already documents this for `--sandbox`.
- `DEFAULT_ALLOWED_COMMANDS` includes broad build/test/package runners; allowlist
  validation rejects shell metacharacters in sandbox mode, but unsandboxed mode does not
  validate commands at all.
- `civilization/builder.py:53-81` rollback resets tracked files and removes declared new
  files, but cannot undo arbitrary side effects outside the repo or untracked files created
  by commands (SEC-11).

**Impact**

Running `civilization build`, `review`, `orchestrate`, or `loop` against an untrusted
repository can execute arbitrary code from that repository as the local user. A malicious
test/build script can exfiltrate readable files/env secrets over the network, persist by
modifying host files or writing git hooks that affect other tools, consume CPU/memory, or
attack local services. SDK/loop modes that auto-discover and process GitHub repositories
make this a direct path from a malicious upstream repo to host compromise.

**Remediation (Phase 1, staged for backward compatibility)**

1. Document a clear trust boundary: untrusted repositories must be run with container
   isolation or in an expendable VM/low-privilege account; enforce a policy flag for
   production/automation runs (`--require-sandbox`, config policy) that fails closed when
   isolation is unavailable.
2. Harden the built-in sandbox and container profiles (see SEC-05). Consider making
   container-first or explicit acknowledgment the default in a future major release,
   with a migration path and deprecation warning in the current line.
3. Ensure git hooks/config isolation is applied to all git invocations (already present in
   Builder via `hooks_disabled_args`; verify Publisher and other call sites).
4. Add tests that a malicious test command cannot read a sentinel env secret, cannot reach
   a local mock network endpoint in enforced mode, and that `--require-sandbox` fails
   closed if neither sandbox policy nor container engine can satisfy it.

**Acceptance:** automation mode can require isolation fail-closed; docs state exactly what
is and is not isolated; tests cover enforced mode.

---

### SEC-03 — Unpinned Python toolchain and package installs in CI/release/action

**Evidence**

- `.github/workflows/ci.yml` (`python -m pip install --upgrade pip`, `pip install -e ".[dev]"`) and release workflow install unpinned `pytest`, `ruff`, `build`, `twine`, `pip-audit` and dependencies from PyPI (`release.yml:40-41, 90-92`, `security-audit.yml`, `ci.yml:27-28, 62-63, 83-84`).
- `action.yml` runs `python -m pip install --upgrade pip` and installs either a
  user-supplied `cloud-civilization==$INPUT_VERSION` from PyPI or the local action checkout.
- `examples/workflows/issue-command.yml` runs `python -m pip install cloud-civilization`
  without a version pin.
- Positive controls: third-party GitHub Actions are SHA-pinned across workflows;
  permissions are least-privilege; release builds produce SBOM/provenance attestations
  and use PyPI trusted publishing.

**Impact**

A compromised or hijacked PyPI release of a build/test tool, a dependency confusion, or
a malicious version selected via `version` input can run arbitrary code in CI with the
workflow's permissions and access to release artifacts/OIDC publish stage. Even without
compromise, unpinned tools make builds non-reproducible and can silently change behavior
between runs. Release pipeline provenance proves the artifact came from the workflow, not
that the workflow's input toolchain was trustworthy.

**Remediation (Phase 1)**

1. Pin CI/tool versions (e.g. `pip==...`, `pytest==...`, `ruff==...`, `build==...`,
   `twine==...`, `pip-audit==...`) and install with hashed constraints or a lock file;
   pin build-system dependency `setuptools` version with hash or at least exact range;
   avoid `--upgrade pip` or pin it.
2. Remove unnecessary tooling installs; keep the default CI runtime dependency-free.
3. In `action.yml`, avoid uncontrolled PyPI version selection; accept only an exact
   allowlisted release/tag or require users to pin the action commit and default to local
   checkout; document verification/provenance.
4. Pin example workflow install to exact version.
5. Consider `pip install --only-binary=:all:` / `--require-hashes` where practical and
   platform constraints; verify pins in a scheduled update process (Dependabot/renovate).

**Acceptance:** no bare unpinned tool installs in workflows/action/example; release remains
reproducible and functional; tests/CI checks still green.

---

### SEC-04 — Plugins execute arbitrary code in-process during review/scan

**Evidence**

- `civilization/plugins.py` discovers `civilization.reviewer_rules` and
  `civilization.pqc_scanner_rules` via `importlib.metadata.entry_points()`, calls
  `entry_point.load()`, and executes returned callables. Exceptions are caught and logged,
  but loading/side effects happen before any catch.
- No allowlist, opt-in flag, manifest, version constraint, signature verification,
  process isolation, or resource limits. Any installed distribution with those entry
  points runs inside the `civilization review`/`pqc scan` process with full user
  privileges, access to env vars/files, and ability to alter process state.

**Impact**

Installing or dependency-confusing a package that declares these entry points grants code
execution whenever review/scan runs, including in CI or any future agent host. Plugin
rules cannot currently remove built-in findings, but arbitrary code can ignore findings,
modify workspace artifacts, exfiltrate secrets, or persist. In a multi-tenant or
extension-marketplace future, this is a critical trust boundary gap.

**Remediation (Phase 1 for opt-in; Phase 5 for full lifecycle)**

1. Make plugin loading explicit opt-in (CLI/config/env) and add a local allowlist of
   trusted distribution names/versions; log loaded plugin IDs and versions in reports.
2. Clarify trust boundary in docs; in CI, disable third-party plugin discovery unless
   explicitly enabled.
3. Later (extension platform phase): manifest schema, permissions/capabilities, signed
   plugin packages, isolated worker process/sandbox, version compatibility checks, and
   revocation.

**Acceptance:** default off or allowlisted; plugin execution is visible in reports and
audited; tests verify untrusted entry points are not loaded by default.

---

### SEC-05 — Container isolation is partial and not a security boundary against determined code

**Evidence**

- `civilization/sandbox.py:369-400` builds `engine run --rm --network=none --mount
  type=bind,source=<repo>,target=/work -w /work -e HOME=/tmp -e TMPDIR=/tmp -e CI=true
  --tmpfs /tmp [--user uid:gid] image sh -lc <command>`.
- Missing: `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  seccomp/AppArmor profile, `--pids-limit`, `--memory`, `--cpus`,
  `--ulimit`/disk quota, image digest pull policy, and network egress beyond `none`.
- The repo bind mount is read-write by design (tests/builds need writes), so malicious
  code can modify the working tree during the command; Builder/Reviewer then inspect those
  changes and Builder rollback is limited. A command in container mode is executed with
  `sh -lc` and **skips `validate_commands`** (`builder.py:168-171`,
  `reviewer.py:361-362`), so the command allowlist does not apply in container mode.
- The default image is a mutable tag (inspect `sandbox.py` `DEFAULT_CONTAINER_IMAGE`),
  and users can supply arbitrary image references via CLI/Work Order; no digest pinning.
- `--network=none` is a strong egress control, and `--user` is used on POSIX; README and
  docs explicitly call container mode "still not a VM."

**Impact**

In container mode, repo test/build code runs inside a shared-kernel container with fewer
restrictions than a hardened profile: it can exhaust host CPU/memory/PIDs, retain Linux
capabilities (subject to engine/default user), potentially exploit container/kernel
surface, alter the repo working tree, and use writable mounted paths. Not applying the
command allowlist means arbitrary shell commands are trusted from the Work Order/repo
while in container mode. Image tag mutation introduces supply-chain drift.

**Remediation (Phase 1)**

1. Add hardened flags by default where engine supports them: `--cap-drop=ALL`,
   `--security-opt=no-new-privileges`, `--read-only` with tmpfs for temp/work except repo,
   `--pids-limit`, `--memory`, `--cpus`, optional `--network=none` verification, and
   `--pull=never`/digest pinning policy.
2. Decide whether allowlist validation should also apply in container mode (or document
   explicitly that container mode intentionally permits arbitrary commands because
   isolation is the boundary); add tests.
3. On Windows/macOS where `--user` does not apply, document the residual risk or use
   rootless/VM-backed engines.
4. Never describe container mode as VM-grade isolation without independent review.

**Acceptance:** hardened flags tested via fake engine command capture; defaults documented;
warning if engine doesn't support required flags or cannot enforce policy.

---

### SEC-06 — Human approval and review records are unauthenticated mutable local state

**Evidence**

- `publisher.py:268-269`: publish refuses unless `approved=True` (CLI `--approved`), but
  this is a local boolean, not an authenticated actor/credential/signature.
- `publisher.py:324-410`: checks `pipeline["status"] == "awaiting_human_approval"`,
  review verdict/blocking count, branch, clean tracked tree, and that review report's
  `head_commit`/`base_commit`/`workorder_sha256` match current HEAD/base/digest. It also
  re-checks HEAD before push and validates optional Work Order signatures. This strong
  **binding** prevents stale/obvious mismatches from accidental drift, not deliberate
  forgery.
- Review/publish/pipeline JSON files are plain workspace files (`read_json`/`write_json`);
  no signatures, MACs, append-only ledger, or actor identity. Publisher trusts the
  `verdict: APPROVE` and `blocking_count: 0` in the review report; this audit found no
  Reviewer re-execution inside `publisher.py`.
- Publish report records `human_approved: true` and timestamps, but no authenticated
  approver identity/proof.

**Impact**

In the current single-user local tool, any local actor who can write the repo/workspace
(and invoke CLI) can forge pipeline status and a review report bound to the current
commit/base/Work Order digest, then pass `--approved` without running Reviewer or a real
human review. This violates a strict separation-of-duties or tamper-evident governance
requirement. Once agents or multiple operators share a workspace, a compromised agent/process
could self-approve its own Work Order and publish, which directly conflicts with the Master
Prompt's requirement that agents never self-authorize privileged operations.

**Remediation (Phase 2, with Phase 1 incremental signing)**

1. Treat human approval as a signed event bound to actor identity, review report hash,
   head/base/Work Order digest, timestamp, and policy version; store in append-only
   tamper-evident audit ledger (hash chain + optional signatures via optional crypto).
2. Sign or hash-chain review reports; Publisher verifies signatures/ledger before push and
   records the approval event ID in the PR/publish report. Fail closed on missing/invalid
   approval evidence when policy requires it.
3. Separate roles: Builder/Reviewer agents can propose; only an authorized human principal
   can approve; no agent can write approval events or modify ledger head.
4. Add tamper tests: mutate review verdict, pipeline status, approval timestamp, ledger
   entry; ensure verification fails and publish aborts. Keep local `--approved` legacy path
   only with explicit insecure/local-only config until migration.

**Acceptance:** approval is attributable and tamper-evident; forged local JSON can't
satisfy policy; existing explicit-human gate behavior preserved for local workflow.

**Phase 2 disposition (2026-12-29, local uncommitted implementation):** implemented the
signed attestation and ledger path. `civilization/attestations.py` creates/verifies signed
review and approval attestations bound to repo, branch, head/base commit, Work Order digest,
report digest, actor, and policy version; `civilization/ledger.py` records append-only
hash-chained events with optional signatures and signed checkpoints; `civilization/identity.py`
stores actors, roles, permissions, quotas, and separate trust anchors; `civilization/governance.py`
implements `legacy` (default, `--approved` emits a deprecation warning), `governed` (requires
signed review + signed human approval + verified ledger + separation of duties; `--approved`
ignored), and `governed-strict` (also rejects reference/non-production signatures and requires
a signed checkpoint covering the approval). `publisher.py` verifies `verify_publish_authorization`
before any network/`gh` action and records `policy.decision`, `publish.dry_run`, and
`publish.completed` ledger events. Tamper/mismatch/role-separation/self-approval tests are in
`tests/test_phase2_attestations.py` and `tests/test_phase2_workflow_governed.py`.

Residual limits: the ledger is local and tamper-evident only (an operator with write access to
the whole state directory can rewrite it together with checkpoints; external checkpoint
anchoring is not automated yet); no HSM/KMS; reference ML-DSA remains non-production and is
rejected in `governed-strict`; `legacy` mode intentionally preserves mutable JSON behavior.
See `docs/TRUST_AND_AUDIT.md`.

---

### SEC-07 — Collective memory writes are not cross-process locked; lessons are unverified input

**Evidence**

- `civilization/memory.py:454-480` (`sync_all`) and `482-542` (`add_lesson`) do
  load → mutate → save with no file lock. `loop.py` serializes its own in-process threads
  with a `threading.Lock` (and comment claims serialization), but independent CLI
  invocations/processes or direct library calls can race and overwrite each other's data.
- `loop.py:164-170, 238-255` performs read-modify-write under its thread lock; it is not
  a cross-process lock.
- `civilization/drafter.py:169-214`, `architect.py:380-397` inject `relevant_lessons` into
  blueprints/context packs. Lessons are free-form strings from `add-lesson` or prior
  events; no provenance signature, confidence, expiry, contradiction detection, or
  quarantine/verification status. `LESSONS.md` is plain Markdown.

**Impact**

Lost updates under concurrent runs; a malicious/incorrect lesson can persist indefinitely
and steer future Work Orders/context packs (prompt injection or false guidance), especially
once LLM agents consume context. No trusted verification prevents poisoned memory from
propagating.

**Remediation (Phase 3; Phase 1 add file lock)**

1. Use atomic locked updates (`filelock`-style lock via stdlib O_CREAT/exclusive lock or
   workspace lock helper) and transactional append-only event/snapshot schema.
2. Memory v2 records with provenance, actor/repo/commit, confidence/evidence, expiry,
   status, contradiction relations; unverified lessons must be clearly labeled and never
   auto-promoted to authoritative guidance.
3. Escape/neutralize lesson text in generated prompts; treat as untrusted data separated
   from instructions; add poisoning/contradiction/expiry tests and migration from v1.

**Acceptance:** concurrent writers do not lose events; memory entries carry provenance/status;
unverified content cannot silently become trusted policy.

---

### SEC-08 — Permissive PQC and Work Order signature defaults

**Evidence**

- `civilization/pqc_policy.py:37-42` defaults: `require_native_backend=False`,
  `allowed_backends=[]`, `require_signed_workorders=False`, `allow_reference_dem=True`,
  `allow_pq_ots=True`. `config.py:44-48` mirrors these defaults.
- `publisher.py:294-324`: when `require_signed_workorders` is true and no trusted key is
  configured, it raises; when false and no trust key is configured, a signed Work Order is
  recorded as `{"status": "unverified", "reason": "no trusted public key configured"}`
  and publication continues if other gates pass. Unsigned Work Orders proceed when policy
  does not require signatures.
- `docs/PQC.md:139-141` documents the permissive defaults and CLI overrides
  (`--require-native`, `--allow-reference`).

**Impact**

An operator may believe signatures/policy protect a pipeline while defaults silently allow
unsigned orders, unverified signatures, reference DEM, and one-time PQ-OTS. In a future
autonomous/multi-agent deployment this enables downgrade/impersonation paths unless policy
is explicitly strict. No vulnerability in verification itself was found here; trusted-key
verification fails closed per code.

**Remediation (Phase 1 documentation/CLI guard; Phase 2 policy engine; Phase 6 PQC)**

1. Surface effective policy and any "unverified/unsigned/reference" status in review,
   publish, and audit output; require explicit acknowledgment for unverified signatures in
   privileged flows.
2. Provide strict policy presets (`--policy-profile strict`) and docs; keep defaults
   backward compatible but fail closed for new autonomous/governance modes.
3. Do not silently fall back to reference backend when native required (verify tests
   already cover this). Never describe reference ops as production-grade.
4. Phase 6 adds key lifecycle/revocation/KMS-HSM interfaces and workload crypto policy.

**Acceptance:** unverified signatures cannot silently pass in strict/governed mode;
effective policy recorded in audit; tests for downgrade attempts.

---

### SEC-09 — Implicit workspace/root resolution from current working directory

**Evidence**

- `civilization/common.py:21-30` (`_detect_root`) returns the parent repo only if
  `agents/` or `memory/` is present; otherwise `ROOT` becomes the current working
  directory, and `DEFAULT_WORKSPACE = ROOT / "workspace"`.
- `resolve_workspace()` defaults to that path; memory/config helpers also resolve relative
  to CWD/project root in places.

**Impact**

Running the installed CLI from an arbitrary/untrusted directory can read/write
`workspace/` and memory files in that CWD, mixing artifacts between projects or consuming
planted JSON/reports. Combined with permissive JSON reads (SEC-10), a malicious repo/CWD
could influence status/reports or leak artifacts into the wrong project. Not a remote
exploit by itself, but a path-integrity/operational-safety concern for multi-project and
agent use.

**Remediation (Phase 2)**

- Make workspace/memory root explicit in config/profile; prefer `.civilization/` or
  user-data directory; warn or refuse when legacy CWD fallback is used in non-local/agent
  modes. Add tests with install-style CWD and untrusted planted workspace.

**Acceptance:** explicit root config is authoritative; CWD fallback is documented and
mode-gated; no cross-project artifact confusion in tests.

---

### SEC-10 — Unbounded `read_json` parsing and crash on deep nesting

**Evidence**

- `civilization/common.py:214-222` `read_json` does `json.loads(path.read_text(...))`
  and catches only `json.JSONDecodeError`/`OSError`; no file-size limit, no nesting-depth
  check (whereas `common.check_json_nesting_depth` exists at lines 172-202 and is used by
  `workorder.py:267` and strict PQC paths).
- `json.loads` can raise `RecursionError`/`MemoryError` on deeply nested or huge JSON,
  which would propagate in callers that expect `default`.
- Many workspace artifacts (pipeline, review, blueprint, memory, reports) are read through
  `read_json`.

**Impact**

A corrupted or malicious workspace JSON (or a file substituted by compromised local
process/agent) can crash commands, cause high memory/CPU usage, or silently yield `None`
and mis-drive gates. With multi-agent shared storage this becomes a denial-of-service and
state-confusion vector. (Also see SEC-06: malformed/mutated artifacts affecting gate state.)

**Remediation (Phase 1/2)**

- Add bounded read helper (`max_bytes`, depth limit, catch `RecursionError`/`ValueError`),
  use it for all workspace/report/memory artifacts; keep strict PQC parser where needed.
  Return structured errors rather than silently defaulting for security-relevant gates
  (pipeline/review/approval); never treat unreadable approval evidence as passing.
- Tests with oversized JSON, depth >64, invalid UTF-8, symlink/special files, and
  verification that gate-relevant corrupt artifacts fail closed.

**Acceptance:** all JSON reads bounded and fail closed at gates; tests cover corruption.

---

### SEC-11 — Untracked files and rollback scope (lower severity, documentation risk)

**Evidence**

- `builder.py:53-81` rollback does `git reset --hard HEAD` and removes only declared new
  paths that were not tracked at start. It does not clean untracked files created by test
  commands outside the Work Order declarations; `git clean` is not invoked.
- `publisher.py:353` checks `git status --porcelain --untracked-files=no`, so untracked
  files are ignored by publish gate (they also won't be pushed normally, but they remain
  in the workspace and can affect future commands).
- README safety section wording may imply broader cleanup than implemented;
  `docs/WORK_ORDER.md:310-311` describes rollback accurately.

**Impact**

Low direct security impact on push contents, but leftover untracked build/test artifacts
can leak secrets/files locally, alter later test behavior, or be picked up by later
actions. Doesn't meet the level of the other findings; fix as hygiene.

**Remediation (Phase 1)**

- Document accurate rollback semantics; add optional safe `git clean -fd` for declared/
  untracked files only after verifying no user files, or isolate commands to disposable
  containers; ensure Reviewer/publisher behavior around untracked artifacts is explicit and
  tested.

---

## 5. Verified positive security controls

- **Target path containment**: `safe_target` resolves target paths and rejects escapes and
  traversal (`workorder.py:92-100`, validation of files/delete); tests cover path/size/
  binary/protected cases (`test_phase2_security.py`, `test_workorder.py`).
- **Protected files require explicit opt-in** (`allow_protected_files`) with tests.
- **Work Order digest binds review/approval to canonical JSON + template bytes**;
  Publisher checks head/base/WorkOrder digest and branch, and rechecks HEAD immediately
  before push.
- **Explicit human gate and fork-only publication**: publisher refuses without
  `--approved`, refuses when pipeline not awaiting approval or review not APPROVE, only
  pushes to `fork` remote with `--force-with-lease`, and never pushes to `origin`.
- **Git hooks disabled** for Builder git operations (`hooks_disabled_args`: empty
  `core.hooksPath` + `core.fsmonitor=false`).
- **Environment scrubbing** removes credential-like env names before Builder/Reviewer
  commands, even unsandboxed, and supports isolated HOME/TMP/cache dirs.
- **Config rejects secret-like values** in `.civilization.toml`; unknown keys and type
  errors fail validation.
- **Optional signature verification fails closed** when trusted keys are configured but
  signature invalid; PQC key file writes are bounded/atomic with symlink checks
  (covered by PQC hardening tests).
- **Workflow hardening**: Actions SHA-pinned, least-privilege permissions, CodeQL,
  OpenSSF Scorecard, Dependabot, scheduled `pip-audit`, release build provenance
  attestation, CycloneDX SBOM, PyPI trusted publishing. (Python tool installs remain
  unpinned — SEC-03.)
- **Honest documented limits**: README/SECURITY/docs/PQC clearly state PQC reference is
  not constant-time/audited/FIPS/ACVP certified, scanner is heuristic, sandbox/container
  are not VM-grade, `pqc bench` is wall-clock only, and ACVP subset tests are regression
  checks.
- **Phase 1 additions (2026-12-29):** template containment with explicit external-template opt-in;
  execution isolation policy (`default`/`require-sandbox`/`strict`) with recorded warnings;
  hardened container command and allowlist enforcement in container mode; plugin opt-in +
  allowlist + report metadata; bounded/strict JSON reads with fail-closed publication gates;
  cross-process memory write lock; safe root detection honoring `CLOUD_CIVILIZATION_HOME`;
  exact Python tool pins in workflows/action/example; untracked-file visibility in
  Builder/Reviewer/Publisher reports; strict PQC profile and signature-status visibility.
- **Phase 2 additions (2026-12-29):** dependency-free versioned contracts/schemas and
  migrations; atomic locked storage with path confinement; append-only hash-chained audit
  ledger with optional signatures and signed checkpoints; identity/role/permission/quota
  registry with separate trust anchors; signed review and human approval attestations bound to
  report/commit/base/Work Order/policy version; governance modes `legacy`/`governed`/
  `governed-strict`; publisher fail-closed authorization gate and ledger events; strict mode
  rejects reference signatures and requires a signed checkpoint covering the approval.
  Remaining limits: ledger is local/tamper-evident only (no external anchoring), no HSM/KMS,
  reference crypto non-production, legacy mode preserves mutable local JSON behavior.

---

## 6. Documented limitations and accepted risks (not counted as new findings)

These are accurately documented and should remain explicit; they must not be re-labeled as
security guarantees:

1. **PQC reference implementation** (`civilization/pqcrypto.py`): pure-Python
   ML-KEM-768/ML-DSA, X25519, hybrid KEM variants, reference DEM, WOTS+-style OTS. Not
   constant-time, not independently audited, not FIPS-validated/ACVP-certified; reference
   DEM is not standardized AEAD; `pq-ots` is single-use/reference-only. ACVP KAT subset is
   regression testing only. Optional `pqcrypto`/`oqs` libraries are not FIPS-validated
   merely by installation. No production guarantees.
2. **PQC scanner/planner/CBOM/SARIF**: regex/context heuristics; can miss custom/
   obfuscated/compiled crypto and flag comments/docs; manifest matching is name-based, not
   version/vulnerability audit; PEM recognition is header-based without X.509/CSR/CRL/TLS
   parsing; no AST/data-flow. Treat as inventory aid, not cryptographic audit.
3. **Reviewer**: regex/line heuristics + changed-file full scan ≤512 KiB + configured/
   detected test commands; not AST/data-flow/taint analysis; not proof of correctness or
   security. Critical/high findings block, but undetected defects remain possible.
4. **Architect**: regex/TODO/stub heuristics + optional `graphify` signals; not a complete
   code audit.
5. **`pqc bench`**: wall-clock timings only; not side-channel/constant-time evaluation or
   production throughput evidence.
6. **No PR/upstream verification**: README "Proven Results" and seven upstream PRs are
   historical claims not verified by this audit; see RESEARCH_GAP_ANALYSIS.md.
7. **No third-party security review or certification** of Cloud Civilization itself.

---

## 7. Residual risks and security test gaps

- No full threat model covering future multi-agent LLM runtime, prompt injection,
  tool-use abuse, agent collusion, sybil identities, data poisoning, or model/provider
  compromise; must be written before autonomous agent phase.
- Phase 1 added unit/adversarial regression tests for malicious Work Order templates
  (SEC-01), execution isolation policies and allowlist enforcement (SEC-02/05), plugin
  allowlisting/failures (SEC-04), memory lock concurrency/staleness (SEC-07), PQC
  policy/signature handling (SEC-08), root detection (SEC-09), malformed/oversized/deep JSON
  and publisher gate failure (SEC-10), and untracked-file reporting (SEC-11). Still absent:
  dynamic host-exfiltration tests against real sandbox/container runtimes, container
  escape/resource-abuse testing (SEC-05), forged review/approval JSON and mutable workspace
  artifact attacks for governance (SEC-06), and poisoned memory lesson attacks (SEC-07).
- Container integration tests (2) and real `oqs` differential tests (8) are skipped
  locally/CI default; CI has separate jobs but this audit did not run Docker/Podman or
  install `oqs`.
- Coverage gaps in `pqc_ops.py` 73%, `pqc_backend.py` 78%, `publisher.py` 80%, `lock.py`
  76%, `architect.py` 71%; optional/error paths less exercised.
- Security of future LLM/prompt/plugin/SDK/API layers is entirely unassessed because those
  layers do not exist yet.
- Release tooling is not fully pinned (SEC-03); Dependabot updates Actions/Python deps
  need review, and hash pinning for Python packages is not yet present.

---

## 8. Prioritized remediation plan

| Priority | Finding(s) | Phase | Key outcome |
| :---: | :--- | :--- | :--- |
| P0 | SEC-01, SEC-02, SEC-03, SEC-04 | Phase 1 | Close file-escape, fail-closed isolation policy, pin toolchain, opt-in plugins, bounded JSON, memory lock, docs/tests. |
| P0/P1 | SEC-05, SEC-07, SEC-08, SEC-09, SEC-10, SEC-11 | Phase 1–3 | Container hardening, policy visibility, explicit workspace root, memory lock and v2 trust model. |
| P1 | SEC-06 | Phase 2 | Identity/permissions + signed/hash-chained audit ledger; approval/review attestations; human veto cannot be bypassed. |
| P1 | Future agent/plugin/API risks | Phase 2–5 | Threat model, governance, sandboxed tools/plugins, API authn/authz, adversarial tests before autonomy. |
| P2 | PQC lifecycle/scanner depth/research integrity | Phase 6–9 | Key lifecycle/revocation/KMS-HSM abstractions, AST/SBOM/X.509 analysis, benchmark reproducibility, paper claims only with evidence. |

Every remediation item must be delivered in the Master Prompt Part 13 format (explanation,
files, implementation, tests, execution evidence, security review, docs, actual results,
remaining limitations) and must preserve existing functionality/backward compatibility and
`dependencies = []` for the core package.

---

## 9. Audit conclusion

The repository has a **well-structured local safety contract** and an unusually honest
limitations culture. It should continue to be described as a human-gated deterministic
repair pipeline with an optional PQC reference toolkit — not as a secure autonomous
multi-agent civilization, certified PQC implementation, or audited platform.

Before any autonomous multi-agent, governance, plugin marketplace, or hosted-service work
begins, Phase 1 security remediation and Phase 2 identity/audit/governance foundations are
mandatory. No certification, constant-time behavior, production PQC readiness, or verified
external security review is claimed.

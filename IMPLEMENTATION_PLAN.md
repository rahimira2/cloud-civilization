# Implementation Plan — Cloud Civilization

**Plan date:** 2026-12-28  
**Baseline:** `rahimira2/cloud-civilization` publish clone at commit `b15c0f6` (`main`),
package version `0.9.0` as audited in `ARCHITECTURE_AUDIT.md`, `SECURITY_AUDIT.md`, and
`RESEARCH_GAP_ANALYSIS.md`.  
**Status:** Phase 0 audit/planning documents, Phase 1 security hardening, Phase 2
contracts/storage/identity/ledger/governance foundations, and Phase 2.5 external
anchoring / legacy→governed migration / approval TTL-nonce replay protection are
implemented locally in the publish clone and remain **uncommitted/unpushed**. Phases 3+
have not started and no release/push/repository-setting change has been made.

---

## 1. Purpose and scope

This plan converts the Master Development Prompt's long-term goals — a research-grade
multi-agent civilization with collective intelligence, governance, PQC trust
infrastructure, benchmarking, extension platform, observability, and publication — into
sequential, testable, security-reviewed phases starting from the current deterministic
human-gated repair CLI.

The plan is deliberately gated:

1. **Security and trust foundations first** (Phases 1–4). Autonomy must not be expanded
   on top of mutable approvals, unauthenticated identities, unsafe defaults, or an
   unverified memory store.
2. **Contracts, storage, and audit ledger before collective features** (Phase 2).
3. **PQC and extension/observability as separate tracks, not excuses to weaken defaults**
   (Phases 5–6).
4. **Autonomous agents only after governance/memory/security are real** (Phase 7).
5. **Benchmark evidence before research claims, and publication only from actual results**
   (Phases 8–9).
6. **One subsystem at a time**, each delivered in the Master Prompt Part 13 format and
   accepted before the next phase starts.

### Non-negotiable constraints for every phase

- Keep core `dependencies = []` in `pyproject.toml`; PQC/crypto/LLM/provider/plugin
  tooling stays optional and lazily imported; default CI stays dependency-free.
- Preserve existing functionality and backward compatibility wherever safe:
  versioned schemas/adapters, migration commands, opt-in legacy modes with warnings, and
  documented deprecations. Security-critical behavior changes require explicit migration
  notes and deprecation windows unless immediate fail-closed behavior is necessary.
- Never bypass Builder/Reviewer/human approval gates, and never let an agent approve or
  authorize its own privileged operation. Human veto remains final.
- Never treat unverified collective memory as trustworthy instructions/authority; label
  provenance/status and verify before promotion.
- Never execute untrusted repository content directly on the host by default once
  isolation policy exists; untrusted inputs are handled fail-closed and sandboxed where
  possible.
- Do not introduce a blockchain. The planned audit ledger is a locally verifiable,
  append-only hash chain (optionally signed with existing optional crypto); external
  anchoring can be considered later only with explicit architectural justification.
- Do not claim constant-time, audited, FIPS, ACVP/CAVP certification, production PQC,
  verified benchmark results, or publication acceptance unless actually independently
  established. Reference PQC remains clearly non-production.
- Do not publish releases, push commits, modify repository settings, or merge PRs without
  explicit authorization. Work stays in the publish clone; do not touch the original
  `Desktop\onix\cloud-civilization` checkout or unrelated `onix` changes.
- Every code/docs change must keep `python -m civilization doccheck --json`, `ruff check .`,
  and the test suite passing. No README/roadmap claim may precede implementation.
- Each phase includes: explanation, files, implementation, tests, execution evidence,
  security review, docs, actual results, remaining limitations (Part 13).

---

## 2. Verification and review protocol for every phase

Run locally with:

```powershell
$env:PYTHONIOENCODING='utf-8'
$py='C:\Users\SeeB-RayaneH\AppData\Local\Programs\Python\Python310\python.exe'
& $py -m civilization doccheck --json
& $py -m ruff check .
& $py -m pytest
```

Additional gates depending on phase:

- Targeted tests covering new behavior, failure/abuse cases, and backward compatibility.
- Coverage check on changed modules (`coverage run -m pytest` + `coverage report -m` when
  requested or useful).
- Optional extras jobs locally only if installed: `pytest` for `.[dev,pqc,crypto]`; real
  `oqs`/Docker tests only when environment is available and configured; never claim them
  passed if skipped.
- `git diff` review + secret scan; confirm no accidental files or credential material.
- Security review: update `SECURITY_AUDIT.md` findings status and add new threat-model
  deltas/abuse tests; verify fail-closed behavior and backward-compatibility tradeoffs.
- Docs review: required docs exist and are accurate; doccheck passes; no broken links to
  future files.
- No commit/push/release without explicit user authorization.

---

## 3. Phase overview

| Phase | Subsystem | Priority | Depends on | Status |
| :---: | :--- | :---: | :--- | :--- |
| 0 | Repository audit and plan | P0 | — | Audits/plan authored locally; doccheck/ruff/tests passed |
| 1 | Security hardening and supply-chain integrity | P0 | 0 | Implemented locally and verified; uncommitted/unpushed; accepted |
| 2 | Contracts, storage, identity, permissions, audit ledger | P0 | 1 | Implemented locally and verified; uncommitted/unpushed; awaiting user acceptance |
| 3 | Verifiable collective memory v2 | P1 | 2 | Not started |
| 4 | Governance and collective decision engine | P1 | 2, 3 | Not started |
| 5 | Extension platform (SDK/API/events/plugins) and observability | P1 | 2 | Not started |
| 6 | PQC trust infrastructure depth (scanner, SBOM, lifecycle, policy) | P1 | 2 | Not started |
| 7 | Autonomous multi-agent runtime (experimental, gated) | P1 | 1–6 | Not started |
| 8 | Reproducible benchmark harness and experiments | P0 for research claims | 1–7 | Not started |
| 9 | Research findings and publication draft | Required deliverable | 8 | Not started |
| 10 | Release engineering, contract freeze, docs/security closeout | P1 | 1–9 | Not started |

Phases 1 → 2 → 3 → 4 are strictly sequential. Phases 5 and 6 may be planned in parallel
in design but will be implemented one at a time after Phase 2 per the "one subsystem at a
time" rule. Phase 7 must not start before Phases 1–4 are accepted and Phase 5–6 interfaces
needed by agents are stable.

---

## 4. Phase details

### Phase 0 — Audit baseline (current)

**Goal:** establish honest baseline and prioritized plan before any feature work.

**Deliverables:**

- `ARCHITECTURE_AUDIT.md`: implemented/partial/planned matrix, strengths, debt, gaps.
- `SECURITY_AUDIT.md`: trust model, SEC-01–SEC-11 findings, positive controls, residual
  risks, remediation priorities.
- `RESEARCH_GAP_ANALYSIS.md`: research assets/gaps, proposed RQs, benchmark/statistics/
  publication requirements, gap matrix.
- `IMPLEMENTATION_PLAN.md`: this plan.

**Executed evidence:**

- Baseline `pytest`: 450 passed, 10 skipped (460 collected, 185.81s).
- Baseline coverage: 86% combined statement/branch (8,883 stmts, 1,077 missed, 3,522
  branches, 512 partial).
- `ruff check .`: passed.
- `doccheck --json`: ok, 0 problems.
- Final re-run after adding the four audit/plan documents:
  - `python -m civilization doccheck --json`: `ok: true`, 0 problems.
  - `ruff check .`: All checks passed (ruff 0.17.8).
  - `python -m pytest`: 450 passed, 10 skipped in 167.67s (same 2 container + 8 `oqs`
    skips as baseline).
- `git status --short`: only the four audit/plan Markdown files are untracked; no source
  or configuration changes.

**Limitations:** Audit is static/local; no external PR verification, no crypto audit, no
live container/`oqs` execution, no benchmark/experiment. Audit docs are local and
uncommitted unless authorized.

**Exit gate:** audits/plan accurate, checks pass; user agrees to proceed to Phase 1.

---

### Phase 1 — Security hardening and supply-chain integrity

**Why first:** autonomy, governance, memory, and plugin marketplace all amplify the
current trust gaps (SEC-01–SEC-11). Closing these is a prerequisite for every later phase.

**Scope:** address all P0/P1 security items in a backward-compatible way, with regression
tests and updated limitations documentation. Do not build autonomous agents here.

**Planned work items:**

1. **Template containment (SEC-01)**
   - Make `files[].from` resolve strictly within the Work Order directory by default
     (reject absolute, `..`, symlink escapes, non-files); add optional explicit
     `--allow-external-templates`/config opt-in for legacy trusted workflows with warnings
     and record in report.
   - Reconcile schema and `docs/WORK_ORDER.md`; tests for path escape variants.
2. **Execution isolation policy (SEC-02, SEC-05, SEC-11)**
   - Add fail-closed isolation policy (e.g. `--require-sandbox` / config `[security]
     execution_policy = ...`) for CI/automation/governed modes; clear error when neither
     hardened sandbox nor container can satisfy it.
   - Harden container command construction: `--cap-drop=ALL`,
     `--security-opt=no-new-privileges`, `--read-only` + tmpfs where feasible,
     `--pids-limit`, `--memory`, `--cpus`, image digest/pull policy support; capture/test
     engine args via fake runner.
   - Decide and document allowlist validation behavior in container mode (currently
     skipped); default safe and test both explicit modes.
   - Keep legacy host execution possible only with explicit acknowledgment/warning;
     document upgrade path and residual limitations (container still not a VM).
   - Clarify rollback/untracked-file behavior; add optional disposable workspace or clean
     semantics where safe.
3. **Plugin trust (SEC-04)**
   - Disable third-party entry-point plugin loading by default in review/scan; require
     explicit opt-in + optional allowlist of distribution names/versions; record loaded
     plugin IDs/versions in reports. Preserve core regex rules.
   - Tests: malicious/entry-point fixture not loaded by default; allowlisted fake plugin
     loads; malformed plugin cannot crash core; report includes plugin metadata.
4. **Supply-chain pinning (SEC-03)**
   - Pin Python tool versions (pip/pytest/ruff/build/twine/pip-audit) and hashed
     constraints/lock where feasible in `ci.yml`, `release.yml`, `security-audit.yml`;
     pin build-system dependency range/version.
   - Restrict `action.yml` version input to verified release versions (or local action
     checkout default) and pin `examples/workflows/issue-command.yml` install; document
     provenance.
   - Verify workflows still syntactically valid and release smoke tests still pass (no
     release actually published).
5. **Artifact parsing and workspace integrity (SEC-07 partial, SEC-09, SEC-10)**
   - Add bounded JSON read helper (max size, nesting depth, catch `RecursionError`) and use
     for workspace/report/memory artifacts; security-gate reads fail closed with structured
     errors rather than silent `None`.
   - Make workspace/memory root explicit in config; avoid silent CWD hijack in packaged/
     automation mode; document legacy fallback.
   - Add cross-process file lock for memory writes (full memory v2 remains Phase 3).
6. **Policy visibility and unverified signature handling (SEC-08 partial)**
   - Record effective PQC policy, signed/unverified/unsigned status, and reference backend
     usage in reports/logs; require explicit acknowledgment for unverified signatures in
     strict/governed modes; provide strict policy preset docs.
   - Do not change crypto primitives or claim new guarantees.
7. **Security regression suite and docs**
   - Add `tests/test_security_regressions.py` (or split by area) covering SEC-01–SEC-10
     testable fixes.
   - Update `SECURITY.md`, README limitations, `docs/WORK_ORDER.md`, `docs/ARCHITECTURE.md`,
     `docs/PQC.md`, and `SECURITY_AUDIT.md` finding statuses. Fix README CI FAQ drift and
     rollback wording.

**Files (anticipated):** `civilization/workorder.py`, `common.py`, `sandbox.py`,
`builder.py`, `reviewer.py`, `plugins.py`, `memory.py`, `publisher.py`, `orchestrator.py`,
`config.py`, `cli.py`, `pqc_ops.py` (reporting/visibility only), `pyproject.toml`,
`action.yml`, `examples/workflows/issue-command.yml`, `.github/workflows/*.yml`,
`tests/*`, relevant docs.

**Tests / execution:** all existing tests plus new adversarial tests; ruff; doccheck.
Container argument tests via stubbed runner; no claim of real Docker test unless run.

**Security review:** verify SEC-01/02/03/04 fixed; SEC-05/07/08/09/10/11 updated with
residual risk; confirm no secret logging; confirm agent/human gates untouched.

**Docs:** update audit findings and honest limitations; no overclaiming.

**Exit criteria:** default unsafe behaviors either fixed or explicitly policy-gated with
warnings; existing workflow tests pass with documented migration; `dependencies=[]`
unchanged; all checks green; Part 13 report written.

**Remaining limitations (expected):** container still not VM; host execution available
only via explicit legacy opt-in and remains inherently unsafe for untrusted repos; no
tamper-evident audit yet (Phase 2); memory still v1 (Phase 3); reference PQC still
non-production.

**Phase 1 implementation status (2026-12-29):** all seven planned work items were implemented
in the publish clone (uncommitted/unpushed), with these deviations/notes:

1. **Template containment (SEC-01)** — done; default rejects absolute/drive/UNC, `..`, and
   symlink escapes; explicit `--allow-external-templates` / `[security]
   allow_external_templates` opt-in warns and is recorded as `allow_external_templates` /
   `external_templates`; schema regenerated.
2. **Execution isolation (SEC-02/05/11)** — done: `[security] execution_policy`
   `default`/`require-sandbox`/`strict`, `--security-policy`, `--require-sandbox`,
   `--acknowledge-legacy-host`; container command hardened with `--cap-drop=ALL`,
   `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit=256`, `--memory=2g`,
   `--cpus=2`, `--pull=never`, `--network=none`; allowlist enforced in container and host
   sandbox modes. Deviations: repo mount remains read-write; no seccomp/AppArmor profile or
   image digest pinning; `default` retains legacy host execution with recorded warning.
3. **Plugin trust (SEC-04)** — done: disabled by default; explicit opt-in + non-empty allowlist
   (optional exact `name==version`); load report in Reviewer/scan artifacts; plugin failures
   contained.
4. **Supply chain (SEC-03)** — exact Python tool pins applied to CI/release/security-audit,
   `action.yml` (plus exact-version validation), example workflow, and `pyproject.toml`
   (`setuptools==80.9.0`); no `--upgrade pip`. Deviation: hashed constraints/lock files were
   **not** added because the dependency set is small and optional; remains an explicit
   limitation.
5. **Artifacts/workspace/memory (SEC-07 partial, SEC-09, SEC-10)** — bounded JSON reads
   (`MAX_JSON_BYTES`, depth 64) + strict gate reads; Publisher fails closed on corrupt/missing
   gate JSON; `_detect_root` honors `CLOUD_CIVILIZATION_HOME` then source checkout then
   `~/.cloud-civilization`; memory writes use `.memory.lock` with timeout/stale recovery.
   Lessons remain unverified (Phase 3).
6. **PQC visibility/signature policy (SEC-08 partial)** — `strict` profile, signature
   requirements, explicit unverified acknowledgment, policy/signature summaries and plugin
   metadata in reports. Defaults stay permissive for backward compatibility; no crypto
   primitive changes.
7. **Tests/docs/audit** — `tests/test_security_regressions.py`, conftest env cleanup, docs and
   audit statuses updated (SEC-01/03/09/10 closed; SEC-05/07/08/11 partially mitigated; SEC-06
   open for Phase 2).

**Executed evidence:** `pytest` → 471 passed, 11 skipped (190.47s; skips remain 2 container
integration, 8 `oqs`, 1 unavailable symlink test); `ruff check .` → passed;
`python -m civilization doccheck --json` → `ok: true`, 0 problems; 8 workflow/action YAML files
parse with PyYAML. Not run: real Docker/Podman hardened command, `oqs` tests, full coverage
re-run, external security review.

---

### Phase 2 — Contracts, storage abstraction, identity, permissions, and audit ledger

**Why:** multi-agent governance and tamper-evident research need versioned data
contracts, explicit actor identity/permissions, and append-only verifiable history.
Without this, approvals/memory/votes remain mutable JSON (SEC-06, SEC-07).

**Planned work items:**

1. **Versioned data contracts**
   - JSON Schemas + dependency-free validators for: `agent`, `principal`, `role`,
     `permission`, `proposal`, `vote`, `policy`, `policy_decision`, `audit_event`,
     `approval_attestation`, `review_attestation`, `memory_record`, future `benchmark_task`
     / `benchmark_run`, `plugin_manifest`, `event`.
   - Include schema version and canonical serialization; additive-compatible changes only
     for v1; explicit migration for artifacts.
2. **Storage abstraction**
   - Define `Storage`/`WorkspaceStore` interface and default file-backed JSON/JSONL
     implementation; atomic writes + per-record/file lock + schema validation hooks.
   - Keep legacy file layout readability; provide migration/import for existing
     `workspace/`, `.civilization.toml`, `memory/`.
   - No mandatory DB dependency; future adapters optional.
3. **Audit ledger (no blockchain)**
   - Append-only JSONL (or chunked log) ledger with sequence number, UTC timestamp, actor
     ID, action, subject IDs, payload hash, previous-entry hash, entry hash, optional
     signature; per-append lock; verification CLI/library detects edits, deletion,
     reordering, truncation relative to checkpoints; periodic signed checkpoints.
   - Use stdlib SHA-256 for hash chain; optional signatures through existing optional crypto
     contracts (explicitly labeled non-production if using reference PQC; Ed25519 via
     optional `cryptography` preferred when available; never silently fall back in strict
     mode).
   - Events for pipeline transitions, file apply/rollback, review, approval, publish,
     policy decisions, memory changes, governance votes, future agent actions.
   - Justification recorded: local tamper-evident provenance is the requirement; no
     distributed consensus/blockchain needed.
4. **Identity, permissions, quotas, lifecycle**
   - Local principal/agent registry with IDs, roles, key references (no plaintext private
     keys in registry/ledger), status/lifecycle (active/suspended/retired), permission
     scopes, quotas/resource limits; trust-anchor configuration separate from actor
     metadata.
   - Deterministic authorization checks (e.g. Builder/Reviewer cannot approve; only
     authorized human principal can approve/publish; agent cannot modify its own role/
     quota/trust root).
   - Key creation/import command helpers reuse hardened `pqc_ops` file handling; do not
     require crypto extras for basic ID registry but signatures required for governed
     approvals.
5. **Signed review/approval attestations (SEC-06)**
   - Reviewer output can be signed/hash-recorded; human approval is a signed attestation
     bound to review report hash, commit/base/Work Order digest, actor ID, policy version,
     timestamp and recorded in ledger.
   - Publisher verifies attestation + ledger + bindings in governed/governed-strict mode;
     legacy local `--approved` path remains only in explicit legacy/local mode with
     warnings until deprecation; new modes fail closed on missing/invalid/forged approval.
   - No agent can write a human approval event.
6. **Tests**
   - Schema validation/fuzz tests; canonicalization; storage crash/atomicity/lock tests;
     concurrent ledger appends without lost/corrupted entries; tamper/truncation/
     reordering/deletion detection; signature failure/unknown key fail-closed; forged
     review JSON/pipeline status cannot publish in governed mode; role/self-approval
     denial; migration preserves v1 artifacts; legacy local workflow still passes tests.
7. **Docs**
   - Add `docs/TRUST_AND_AUDIT.md` (or equivalent; link only existing files) covering
     identity, roles, permissions, ledger format/guarantees/limits, key handling, threat
     assumptions, legacy mode/deprecation.
   - Update SECURITY_AUDIT (SEC-06 status), SECURITY.md, docs/ARCHITECTURE.md,
     docs/COMPATIBILITY.md.

**Files (anticipated):** new modules under `civilization/` (contracts/schemas, storage,
ledger, identity, auth, attestations), `schema/*.json`, `publisher.py`, `orchestrator.py`,
`reviewer.py`, `cli.py`, `config.py`, tests, docs.

**Security review focus:** fail-closed verification; no self-authorization; key material
handling; secrets not logged; ledger integrity/DoS bounds; no mandatory deps; optional
signature policy explicit; backward compatibility of legacy mode.

**Exit criteria:** governed mode can prove who approved what and detect tampering; forged
local state fails; all tests/checks pass; Part 13 report.

**Remaining limitations:** local-only trust anchor unless configured otherwise; no HSM/KMS
integration yet (Phase 6); no multi-host consensus; reference crypto remains
non-production; external checkpoint anchors were added in Phase 2.5 as manual
export/verify operations (no automatic publication/rotation).

**Phase 2 implementation status (2026-12-29):** all planned work items were implemented in
the publish clone (local, uncommitted/unpushed):

- **Contracts/schemas:** `civilization/contracts.py`; 17 JSON Schemas under `schema/`
  (16 new contracts + existing `workorder.schema.json`); canonical JSON/digests and explicit
  legacy migrations.
- **Storage:** `civilization/storage.py` with atomic writes, per-path locks (timeout +
  stale-lock recovery), path confinement, `JsonRecordStore`, `JsonlLog`, `WorkspaceStore`,
  and state-dir resolution via `CLOUD_CIVILIZATION_STATE_DIR` or `<repo>/.civilization`.
- **Audit ledger:** `civilization/ledger.py` append-only hash-chained JSONL, optional
  signatures, checkpoints, verification of edits/deletion/reordering/truncation, CLI
  `ledger verify|head|show|checkpoint`.
- **Identity/permissions/quotas:** `civilization/identity.py` actors (human/agent/service),
  roles/permissions, lifecycle status, quotas, separate trust-anchor store, deterministic
  authorization, separation of duties (builder/reviewer cannot approve), CLI `identity ...`.
- **Attestations/governance:** `civilization/attestations.py`, `civilization/governance.py`,
  `civilization/signing.py`; signed review/approval attestations bound to repo/branch/commit/
  base/Work Order/report/policy; modes `legacy` (default, deprecated `--approved` warning),
  `governed`, and `governed-strict` (rejects reference signatures, requires signed checkpoint).
- **Publisher integration:** `publisher.py` verifies `verify_publish_authorization` before
  any network/`gh` action and records `policy.decision`, `publish.dry_run`,
  `publish.completed` ledger events.
- **Docs:** new `docs/TRUST_AND_AUDIT.md`; updates to `README.md`, `SECURITY.md`,
  `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`, `SECURITY_AUDIT.md` (SEC-06), this plan.
- **Tests:** `tests/test_phase2_contracts.py`, `tests/test_phase2_storage.py`,
  `tests/test_phase2_ledger.py`, `tests/test_phase2_identity.py`,
  `tests/test_phase2_governance.py`, `tests/test_phase2_attestations.py`,
  `tests/test_phase2_workflow_governed.py`; final full-suite/lint/doccheck evidence is in
  the Phase 2 report.
- **Not verified:** real Docker/Podman, `oqs`, external security review, coverage re-run;
  HSM/KMS are not implemented.

### Phase 2.5 — External anchor, legacy→governed migration, approval TTL/nonce

**Goal:** close the remaining Phase 2 governance/audit gaps without changing defaults or
adding dependencies.

**Implementation status (2027-01-01):** implemented locally in the publish clone
(uncommitted/unpushed):

- **External checkpoint anchoring:** `ledger.export_anchor` writes a signed
  `cloud-civilization/ledger_anchor/v1` document (domain-separated anchor signature over a
  signed checkpoint); `AuditLedger.verify_anchor` / `verify(anchor=...)` fail closed on
  unknown/malformed signatures, signer/actor mismatches, truncated ledgers, and local
  checkpoint rewrites/removals; `list_checkpoints`; CLI `ledger anchor-export`,
  `anchor-verify`, `anchor-show`, `ledger verify --anchor`.
- **Legacy → governed migration:** `governance.migrate_governance` / `governance migrate`
  with dry-run default, ledger pre-validation, optional admin bootstrap, approval policy
  record, `[governance]`-only TOML update preserving other content/comments (atomic),
  `governance.migrated` ledger event, strict forcing reference signatures off, and
  idempotent `up_to_date` re-runs.
- **Approval TTL/nonce:** `governance.approval_ttl_seconds` (default 86400, CLI
  `--approval-ttl-seconds`); approval `nonce` + `expires_at` in the signed record/ledger
  payload (`approve --ttl/--expires-at/--nonce`); nonce uniqueness against files and
  ledger; expiry (`attestation_expired`) and one-time use after `publish.completed`
  (`attestation_replayed`) enforced at verification; optional fields preserve legacy
  approval compatibility.
- **Tests/docs:** `tests/test_phase2_5.py`; updates to `docs/TRUST_AND_AUDIT.md`,
  `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/COMPATIBILITY.md`,
  `SECURITY_AUDIT.md`, this plan. Full suite/lint/doccheck evidence is in the Phase 2.5
  report.
- **Limitations:** anchor storage/publication/rotation is manual; expiry relies on the
  local clock; no HSM/KMS, no blockchain, no multi-host consensus; reference crypto remains
  non-production.

---

### Phase 3 — Verifiable collective memory v2

**Why:** current memory is an unverified mutable ledger with poisoning/concurrency risks
(SEC-07) and is far from the Master Prompt's verifiable collective-memory requirement.

**Planned work items:**

1. **Memory v2 record model**
   - Record types episodic / semantic / procedural; fields: id, version, scope
     (global/target/category), content, structured metadata, provenance (actor, repo,
     commit, run, source hashes), created/updated/expiry timestamps, status
     (`proposed`/`verified`/`disputed`/`expired`/`retracted`), confidence + evidence
     references, verification info, contradiction links, trust level, optional signature,
     schema version.
   - Separation of unverified observations from authoritative guidance; no auto-promotion.
2. **Store and integrity**
   - Append-only events + current-state snapshots under storage abstraction with
     cross-process locks and atomic transactions; tamper-evidence via Phase 2 ledger
     events/hash chain; support migration from v1 `civilization-memory.json` and
     `LESSONS.md` into clearly unverified v1-imported records (no trust elevation).
   - Contradiction detection: explicit conflict relations and deterministic rules for
     flagging/disputing; expiry/TTL and retraction lifecycle.
3. **Trust-aware retrieval**
   - Query/ranking API with scope, type, status, recency/expiry, confidence, provenance,
     contradiction filters; deterministic keyword/BM25-like scoring (no mandatory
     embeddings/providers); optional embedding adapter behind extra later if justified.
   - Treat retrieved text as untrusted data when injected into context; escape/delimit so
     future agent prompts treat it as data, not instructions.
4. **Verification workflow**
   - Human/authorized-verifier actions to verify/dispute/retract records; evidence links;
     all changes audited in ledger; no agent can self-verify its own memory/privileged
     claims.
5. **Tests**
   - Migration idempotence/backcompat; concurrent add/sync/lesson writers; crash recovery;
     expiry/retraction; contradiction paths; poisoning attempts (fake authoritative lesson,
     prompt injection text, oversized/cyclic data); retrieval relevance sanity; tamper
     detection; ledger event completeness; existing `memory` CLI behavior preserved.
6. **Docs**
   - Add `COLLECTIVE_MEMORY.md` (required doc): schema, lifecycle, trust model, retrieval,
     migration, limitations; update docs/ARCHITECTURE.md, README, SECURITY_AUDIT SEC-07.

**Files (anticipated):** new memory modules/schemas, `civilization/memory.py`
(backcompat facade), `drafter.py`, `architect.py`, `loop.py`, `orchestrator.py`,
`cli.py`, tests, docs.

**Security review focus:** prompt-injection containment, trust labeling, no silent trust
promotion, secret/PII retention policy, access controls, migration safety.

**Exit criteria:** verified/unverified separation enforced; concurrent safe; migration
tested; poisoning tests pass; docs accurate; Part 13 report.

**Remaining limitations:** verification quality depends on human/authorized reviewers;
no automated truth oracle; optional embeddings not included by default; local-only storage.

---

### Phase 4 — Governance and collective decision engine

**Why:** current governance is only a local boolean human gate; the Master Prompt
requires proposals, consensus, conflict resolution, policy, and human veto integration.

**Planned work items:**

1. **Proposal and decision lifecycle**
   - Proposal schema (author, scope, rationale, evidence, requested action, risk/impact,
     policy checks, status, deadlines); deterministic states (draft → open → voting/
     review → accepted/rejected/escalated/withdrawn/expired); immutable history via ledger.
   - Actions map to governed operations (e.g., approve publish, memory verification,
     policy/config changes, plugin enablement, budget changes), with explicit permission
     checks.
2. **Voting / consensus / conflict arbitration**
   - Deterministic rules configurable as named policy profiles: quorum, thresholds,
     weighted/unweighted votes (only from authenticated eligible principals/agents),
     timeouts, ties, vetoes, appeals, conflict-of-interest declarations.
   - Conflict arbitration between competing proposals/agents; deadlock escalates to human
     principal; human veto is final and recorded.
   - Resource/quota and reputation signals derived from audited ledger outcomes, not
     self-reported; resistant to simple duplicate/sybil identities under local trust
     assumptions (documented; not claimed Byzantine fault tolerance).
3. **Policy engine**
   - Declarative, versioned policy rules evaluated deterministically (no arbitrary code
     eval); clear allow/deny/escalate decisions with reasons, rule IDs, policy version;
     defaults fail closed for privileged actions; override precedence explicit.
   - Effective policy + decision emitted as structured decision artifacts and ledger
     events; tests for precedence/downgrade/typos.
4. **Human veto and non-self-authorization**
   - Agents may draft/propose/comment/vote if permitted, but cannot approve own proposals,
     self-verify memory, alter permissions/quotas/trust roots, or bypass human gate.
   - Approved human principal required for publish/governed privileged actions; tests
     simulate collusion/self-approval/replay of old approvals and ensure denial + audit.
5. **Tests**
   - State machine/property tests; quorum/threshold/timeouts/ties; conflict resolution;
     sybil/duplicate IDs; forged votes; replay/stale approvals; policy precedence;
     escalation to human; ledger completeness; deterministic replay from event log.
   - Governance integration with existing pipeline: no existing human-gated behavior
     bypassed; legacy local mode unchanged/migrated explicitly.
6. **Docs**
   - Add `AGENT_GOVERNANCE.md` (required doc): model, roles, proposal/voting/conflict/policy
     semantics, threat assumptions, human veto, auditability, limits; update README/
     ARCHITECTURE/SECURITY_AUDIT.

**Files (anticipated):** new governance/policy modules and schemas, integration in
`publisher.py`, `orchestrator.py`, `reviewer.py`, `cli.py`, `config.py`, tests, docs.

**Security review focus:** authorization bypass, self-approval, vote forgery/replay,
policy bypass/typo fail-open, covert privilege escalation, denial-of-service via
proposal spam/quota, privacy/secret content in proposals, no blockchain claims.

**Exit criteria:** governance decisions deterministic and auditable; human veto enforced;
agents cannot self-authorize; tests/adversarial suite pass; required doc accurate; Part 13
report.

**Remaining limitations:** governance is local/single-trust-domain unless federation is
designed later; reputation only as good as identity trust anchors; no claim of solving
Byzantine consensus or incentive design.

---

### Phase 5 — Extension platform (SDK, API, events, plugins) and observability

**Why:** Master Prompt requires a public extension/API/storage/event platform and
observability (live dashboard, metrics, traces, audit viewer, alerting); current system
has only in-process regex plugins and static reports.

**Planned work items:**

1. **Public Python SDK & API surface**
   - Create `civilization.sdk` with documented stable entry points for pipeline,
     workflow, storage, events, identity, memory, governance, PQC, plugins, and
     benchmark APIs as applicable; semantic versioning/deprecation policy for SDK/API v1.
   - Add API reference doc `API_REFERENCE.md` generated/curated from actual public
     signatures (verify doccheck). Versioned contracts from Phase 2 reused.
2. **Storage adapters & event bus**
   - Formalize storage adapter interface and file-backed adapter (default); optional
     SQLite adapter behind stdlib? Keep default dep-free (sqlite3 stdlib is available);
     avoid mandatory external services.
   - Event bus with structured events (schema, IDs, timestamps, correlation IDs), file
     JSONL/WAL delivery, at-least-once/ordering/idempotency documented; subscription API;
     bounded queues/backpressure; event logs feed audit/traces/metrics.
   - `civilization events ...` CLI for inspection/replay maybe; update docs/CLI tests.
3. **Local HTTP API (optional, explicit start)**
   - Stdlib-based local HTTP API with versioned `/api/v1`, auth token/identity checks,
     localhost bind by default, CSRF/CORS safe defaults, request size/time limits, no
     arbitrary command execution without governance/permissions; structured errors;
     tests via local test server; no mandatory web framework.
4. **Plugin lifecycle and isolation**
   - Plugin manifest schema (id, version, API compatibility, permissions/capabilities,
     entry point, checksum/signature optional, settings schema); enable/disable/remove/
     allowlist; audit events.
   - Execute third-party rule/extension plugins out-of-process (worker protocol with
     timeout, memory/output bounds, minimal env, no implicit workspace/secret access),
     or at minimum strict opt-in/allowlist until worker exists; signed plugin trust policy.
   - Plugin API compatibility/deprecation tests; hostile plugin crash/timeout/malformed
     output tests.
5. **Observability**
   - Structured JSON logs with correlation/run/span IDs; lightweight tracing spans across
     pipeline stages/tools/agents/gates (JSONL or SQLite); metrics registry with
     Prometheus text endpoint and CLI snapshot (counters/histograms for runs, stage
     durations, failures, blocks, approval latency, policy denials, tool calls).
   - Real data-backed dashboard/report refresh and audit viewer (HTML-escaped, local
     server optional) + alert rules/evaluation (failures, security findings, gate bypass
     attempts, ledger verification failure, budget threshold) integrated with existing
     webhook/Telegram notifications; no secrets leaked.
   - Tests for escaping/XSS, auth, pagination/bounds, metrics correctness, trace
     correlation, alert triggers, plugin/event failure isolation.
6. **Docs**
   - `API_REFERENCE.md` (required), extension/plugin guide, observability docs, update
     README/ARCHITECTURE/SECURITY_AUDIT/ROADMAP.

**Files (anticipated):** `civilization/sdk/`, `storage.py`, `events.py`, `api.py`
(or similar), `plugins.py` split/worker, `observability.py`, `metrics.py`, `tracing.py`,
`cli.py`, schemas/tests/docs.

**Security review focus:** API authn/authz/input limits, SSRF/path traversal, plugin
sandbox escape/DoS, event log integrity, XSS in live dashboard, secret redaction in
traces/logs/metrics, backward compatibility.

**Exit criteria:** third-party code cannot execute in-process by default; SDK/API/event
contracts tested and documented; observability works on real pipeline/memory/governance
events; all checks pass; Part 13 report.

**Remaining limitations:** localhost API only unless TLS/auth deployment guide added;
worker sandbox not VM-grade; no claims of production multi-tenant service.

---

### Phase 6 — PQC trust infrastructure depth

**Why:** existing PQC tooling is valuable but reference-level + heuristic scanner; Master
Prompt requires deeper PQC architecture, scanner/planner, policy, lifecycle and trust
infrastructure. Keep optional extras separate and never overclaim certification.

**Planned work items:**

1. **Refactor/split PQC monoliths carefully**
   - Break scanner/planner/CBOM/SARIF, backend adapters, key ops into focused modules with
     stable public imports preserved; de-duplicate X25519/hybrid/base64 helpers (single
     implementation + differential tests) before adding features. (Prefer smaller safe
     refactors with no behavior change.)
2. **Scanner analysis depth**
   - Add language-aware Python AST analysis (stdlib `ast`) for imports/API calls/constants
     and data-flow-lite taint where practical; define rules with confidence/evidence.
   - Optional dependency/parser integration for JavaScript/other languages only if
     dependency-free core remains; clearly report analyzer limitations.
   - X.509/CSR/CRL/TLS parsing using optional `cryptography` where installed (algorithms,
     key sizes, signatures, validity, chain basics) with explicit graceful fallback and
     never falsely claiming parsing when unavailable; fixture tests.
   - SBOM ingestion (CycloneDX/SPDX) and manifest/lockfile version-range parsing where
     feasible (ROADMAP item); distinguish inventory vs version/vulnerability audit.
   - Improve CBOM/SARIF evidence/confidence/false-positive guidance; keep deterministic
     output/fixtures.
3. **Crypto-agility policy and key lifecycle**
   - Workload-level crypto policy (allowed schemes/backends, minimum key sizes, signature
     requirements, deprecation deadlines, migration exceptions) integrated with Phase 2/4
     policy/audit; fail closed in strict profiles.
   - Key metadata/lifecycle states (active/rotating/revoked/expired), rotation/revocation
     commands/records, citable audit events; trust-anchor rotation; revocation checks in
     verification paths where applicable; define limits.
   - KMS/HSM provider interface with explicit unsupported/error behavior by default;
     optional adapters only with real backends/tests; no mock claiming production
     integration. Document when real external service is required.
4. **Planner/migration validation**
   - Structured migration plan with risk/effort/verification steps and optional generated
     patch draft/signing; validate plan against target tests/fixtures where possible;
     never auto-publish migration changes without normal review/human approval.
5. **PQC tests/evaluation**
   - Preserve ACVP KAT subset regression tests and differential/fake backend tests; add
     parser/SBOM/AST/version/lifecycle tests; fuzz malformed inputs; optional extras CI
     job for `cryptography`/`pqcrypto`/`oqs` as available.
   - Create a small labeled scanner accuracy corpus (synthetic + permissive fixtures) and
     evaluation script with precision/recall per rule/category; report limitations.
     Full research-grade evaluation is part of Phase 8 benchmark protocol.
   - Do not claim constant-time, independent audit, FIPS, ACVP certification, or
     production readiness; preserve reference warnings in UI/docs/scaffolds.
6. **Docs**
   - `PQC_ARCHITECTURE.md` (required), update `docs/PQC.md`, README, ROADMAP boxes only
     when truly complete, SECURITY_AUDIT.

**Files (anticipated):** split PQC modules, new analyzer modules under
`civilization/pqc/` or similar with backcompat shims, `pqc_ops.py`, `pqc_policy.py`,
`config.py`, `cli.py`, scanner fixtures/tests, docs.

**Security review focus:** parser/DoS on hostile certs/SBOM (size/depth limits), optional
dependency isolation, key lifecycle/revocation fail-closed, policy downgrade, no secret
leakage, no overclaims.

**Exit criteria:** deeper detection with tests/fixtures; key lifecycle/policy integrated
with audit; optional extras only; reference limitations intact; all checks pass; Part 13
report.

**Remaining limitations:** still not a formal verification/crypto audit; analyzer coverage
language-dependent; optional parsing unavailable without extras; reference toolkit stays
non-production.

---

### Phase 7 — Autonomous multi-agent runtime (experimental, gated)

**Why:** the core "multi-agent civilization" capability; must come only after security,
identity/ledger, memory, governance, extension/observability, and PQC interfaces exist.

**Planned work items:**

1. **Agent model and provider abstraction**
   - Define agent roles (Scout, Architect, Builder, Reviewer, Security, Research,
     Governance, Memory, Coordinator) with permissions/capabilities/quotas via Phase 2–4;
     explicit lifecycle and audit.
   - Provider interface with deterministic offline mock/replay provider as default for
     tests; optional real LLM provider adapter (via optional extra or stdlib HTTP) with no
     mandatory dependency; secrets from env/credential store never logged; timeouts,
     retries, budget/token caps, cancellation.
   - Agents operate on tasks through a broker; tool calls go through policy checks and
     sandbox/container execution; no direct host shell or self-granted permissions.
2. **Coordination and collective workflows**
   - Task allocation/delegation, messaging/proposal flow, conflict escalation to
     governance; Builder/Reviewer separation preserved; human approval gate unchanged;
     Coordinator cannot override governance/human veto.
   - Prompt/context assembly separates system policy, untrusted repo content, memory data;
     injection-resistant delimiters/allowlists; tool output treated as untrusted data.
   - Memory interactions go through Phase 3 services (verified/unverified labeling);
     decisions/actions logged to Phase 2 ledger; observability spans/metrics from Phase 5.
3. **Safety invariants**
   - No agent self-approval/self-verification/privilege escalation; per-agent budgets and
     rate limits; kill switch; deterministic mock tests prove gate enforcement.
   - Default disabled/official mode still deterministic human-gated pipeline unless
     operator explicitly enables experimental agent mode; clear labeling.
4. **Tests**
   - Deterministic mock-provider tests for full scout→analyze→draft→build→review→human
     gate flow; prompt injection fixtures; tool abuse/escape attempts; memory poisoning;
     governance conflicts; budget exhaustion/timeouts; provider failure/retry; secret
     non-leakage; replay/audit reconstruction; no-network mock tests for default CI.
   - Optional real-provider tests skipped unless credentials provided; result claims
     require benchmark Phase 8, not anecdotal runs.
5. **Docs**
   - Update `docs/ARCHITECTURE.md`, `AGENT_GOVERNANCE.md`, `COLLECTIVE_MEMORY.md`,
     `API_REFERENCE.md`, README honestly labeling experimental status/limitations; threat
     model update for LLM/agent risks.

**Files (anticipated):** agent runtime modules, provider adapters, tool broker,
coordination modules, CLI commands, schemas, tests, docs.

**Security review focus:** prompt injection/tool misuse, authorization bypass, secret
handling, model/provider data leakage, budget/DoS, sandbox enforcement, audit coverage.

**Exit criteria:** agents fully mediated by permissions/governance/audit; adversarial
mock tests pass; experimental mode off by default; no autonomous claims beyond tests;
Part 13 report.

**Remaining limitations:** depends on external model quality/cost/availability; no claim
of general autonomy or emergent collective intelligence; LLM nondeterminism; safety
depends on sandbox/policy configuration; no production deployment claim.

---

### Phase 8 — Reproducible benchmark harness and experiments

**Why:** Master Prompt requires a benchmark of ≥100 tasks, Baselines A–D, memory/governance
ablations, statistics, raw data, and reproducible results before any research claims.

**Planned work items:**

1. **Protocol and task corpus**
   - Write `BENCHMARK_METHODOLOGY.md` **before running**: exact Baseline A–D definitions
     from the Master Prompt, RQs/hypotheses, task schema/categories/difficulty, inclusion/
     exclusion, metric definitions, statistics, ablations, contamination controls,
     ethics/safety/legal/licensing, resource budgets, stopping/negative-result reporting.
   - Build ≥100-task corpus with frozen repos/commits, provenance/license metadata, hidden
     tests/acceptance rubrics, adversarial/refusal/PQC/governance categories; validation
     and duplicate/leak review; held-out split.
2. **Harness**
   - Implement `civilization benchmark` / `benchmarks/` runner: task loader/validator,
     environment manifests (container digests, versions/hashes, seeds, tool policy),
     isolated execution, deterministic mock/provider adapters, budget/timeout controls,
     structured per-run/per-event raw JSONL logs, resumable runs, checksums.
   - Baseline runners A–D and ablations (memory off/v1/v2; governance off/on variants);
     same task/interface/budget enforcement.
   - Metrics and stats scripts (stdlib-first; optional analysis extras allowed only if
     documented; raw outputs regenerable); reports include all failures/aborted runs.
   - Unit/integration tests for harness with tiny synthetic fixture tasks (deterministic
     fake baselines) in default CI; independent validation of task rubric; no benchmark
     claims from synthetic harness tests.
3. **Execution**
   - Run small pilot; fix protocol/harness; freeze versions; run full benchmark with
     operator-authorized resources/API keys if required; record actual commands,
     environment, costs, failures, and raw data locally. If real-provider credentials or
     budget are unavailable, report that the full study was not run and claim no results.
   - Compute all pre-registered statistics honestly (CIs/effect sizes/corrections); keep
     negative/inconclusive results.
4. **Tests**
   - Schema/task validation; repro manifest completeness; deterministic mock runs;
     timeout/failure capture; aggregation/statistics unit tests on synthetic data; raw
     data integrity; no accidental network/secret leakage in default mode; doccheck on
     methodology/results links.
5. **Docs**
   - `BENCHMARK_METHODOLOGY.md` (required) with protocol/results tables generated from
     analysis; README link only after creation; update ROADMAP only after verified
     completion.

**Files (anticipated):** `benchmarks/` (tasks, fixtures, scripts, manifests), benchmark
package module, schemas, analysis scripts, tests, docs.

**Security review focus:** untrusted task execution sandboxing, data/licensing/secret
scrub, supply-chain pinning, raw-data publication safety, no benchmark leakage into
training contexts (where controllable), reproducibility integrity.

**Exit criteria:** protocol pre-written; ≥100 valid tasks frozen; harness/baselines run
reproducibly with logs; all claims traceable to raw data; or explicitly report inability
to run and withhold results. Part 13 report includes actual run counts/results/limits.

**Remaining limitations (expected):** model/provider drift and cost; finite task corpus
not universal; human grading subjectivity; no claim of AGI/collective intelligence.

---

### Phase 9 — Research findings and publication draft

**Why:** final research deliverable; only legitimate after Phase 8 actual results.

**Planned work items:**

1. Analyze frozen benchmark data using pre-registered analysis; write
   `RESEARCH_FINDINGS.md` with methods/results/negative results/uncertainty/threats to
   validity/error analysis/limitations; all numbers reproducible from scripts/raw data.
2. Perform real literature review; build verified bibliography (authors/title/venue/year/
   DOI/URL checked against primary sources); no fabricated or inferred citations. If
   external literature access is unavailable, do not invent references; mark gaps/avoid
   unsupported claims.
3. Write paper draft (venue-neutral Markdown/LaTeX artifact) with system architecture,
   governance/memory/PQC/observability descriptions tied to actual implementation,
   benchmark protocol, results, ethics/safety, reproducibility/artifact availability,
   author contributions/conflicts; include honest statements where results are
   inconclusive/negative.
4. Internal/independent review (if someone other than implementer is available), security
   and secret/license review, reproducibility rerun (at least scripted fresh run) before
   any publication/push.
5. Update README/docs to link findings only after verified; do not claim peer review/
   acceptance unless it happens; no releases/push without authorization.

**Tests/verification:** regenerate all tables/figures/numbers from raw data; link check/
doccheck; reproducibility checklist; citation verification checklist; no secret/PII.

**Exit criteria:** results fully supported by real data; citations verified; limitations
explicit; publication draft review completed; Part 13 report.

**Remaining limitations:** if benchmark runs unavailable, clearly state no research
findings; publication not submitted/released without user instruction.

---

### Phase 10 — Release engineering, contract freeze, and documentation closeout

**Why:** ensure the platform is maintainable/reproducible after all subsystems land.

**Planned work items:**

1. Freeze v1 schemas/API contracts; define semantic versioning/deprecation policy;
   ensure migration paths/tests from v0.9 artifacts and each schema version.
2. Ensure all six required docs (`API_REFERENCE.md`, `AGENT_GOVERNANCE.md`,
   `COLLECTIVE_MEMORY.md`, `PQC_ARCHITECTURE.md`, `BENCHMARK_METHODOLOGY.md`,
   `RESEARCH_FINDINGS.md`) are accurate and internally linked; update README/ARCHITECTURE/
   SECURITY/PQC/COMPATIBILITY/ROADMAP (check only genuinely completed boxes); fix known
   docs drift.
3. Finalize CI: dependency-free default job; optional extras jobs; container integration;
   SBOM/provenance; pinned tooling/hashes; docs check; security regression suite; coverage
   thresholds based on actual measurements; no secret scanning regressions.
4. Full security review/update `SECURITY_AUDIT.md`; verify `dependencies=[]` and optional
   import safety; verify no unintended network/LLM calls in default mode; audit packaging
   via `python -m build` smoke test locally if authorized; no publish.
5. Prepare local release notes/changelog artifact; actual tag/release/PyPI/push only with
   explicit user authorization.

**Exit criteria:** all checks green; docs accurate; known unresolved limitations listed;
user authorization for any external release action.

---

## 5. Backward compatibility and migration strategy

- **Additive schemas first:** new v2 memory/governance/audit records coexist with existing
  v1 artifacts; explicit migration commands produce backups and validation reports.
- **CLI compatibility:** keep existing top-level commands/options/outputs working; new
  behavior opt-in (policy/profile/flags) until deprecation notices; security-critical
  defaults changes only with clear migration docs and warnings (Phase 1 plan preserves
  explicit legacy opt-ins).
- **Security gate compatibility:** existing local human-gated workflow continues to work
  in explicit legacy/local mode during transition; governed/autonomous modes require
  signed approvals/ledger and fail closed. Never weaken existing gate checks in legacy
  mode.
- **Dependency contract:** `dependencies=[]` must remain; new optional capabilities
  under extras with guarded imports and clear errors; default test/CI must not require
  network, LLM keys, Docker, or crypto extras.
- **PQC labeling:** reference backend and non-certified status remain explicit everywhere;
  optional native backends not silently certified; strict policy modes fail closed.

---

## 6. Risk register

| Risk | Likelihood | Impact | Mitigation |
| :--- | :---: | :---: | :--- |
| Scope is a multi-milestone platform, not a patch | High | High | Sequential phases, strict exit gates, no autonomy before Phase 7, no claims before results. |
| Security hardening breaks existing local workflows | Medium | Medium | Backcompat opt-ins/migrations, deprecation windows, tests for legacy vs strict modes. |
| False security/autonomy/PQC claims creep into docs/README | Medium | High | Doccheck + audit gates; preserve honest-limitations language; review every claim against tests/evidence; no certifications. |
| Dependency creep / optional extras break default dep-free CI | Medium | High | `dependencies=[]` test/grep gate; lazy imports; extras optional jobs; no mandatory DB/web/LLM libs. |
| Agent benchmark cannot run due to missing API keys/cost/container | Medium | High | Deterministic mock/offline harness first; explicitly withhold results if real runs unavailable; no fabricated data. |
| Memory poisoning/prompt injection in multi-agent use | High if unmitigated | High | Phase 3 provenance/verification/trust labels, Phase 2 ledger, Phase 7 delimiters/tool mediation/adversarial tests. |
| Governance deadlocks or self-authorization | Medium | High | Deterministic policies, human veto/escalation, non-self-approval tests, audit reconstruction. |
| Plugin/API attack surface | High if unmitigated | High | Out-of-process plugins, allowlists/signatures, authn/authz, localhost default, limits/tests. |
| Supply-chain compromise of unpinned tooling/PyPI | Medium | High | Phase 1 pinning/hashes/provenance; minimal installs; review Dependabot updates. |
| Benchmark contamination/statistical errors | Medium | High | Pre-registered protocol, frozen split, seeds, raw data, independent analysis/reproduction step. |
| Reference PQC misused in production | Medium | Critical | Keep explicit warnings/scaffold labels; strict policy profiles; never claim audited/FIPS/ACVP; document production alternatives. |
| Schema churn / compatibility debt | Medium | Medium | Versioned contracts, migrations, additive changes, contract freeze Phase 10. |

---

## 7. Definition of done for the overall program

The Master Prompt can be considered fully delivered only when all of the following are true
and evidenced (not merely promised):

1. Security findings accepted/fixed; threat model current; default modes fail closed where
   required; supply chain pinned; tests/adversarial suite pass.
2. Identity, permissions, signed approvals/reviews, and tamper-evident audit ledger exist
   and enforce no self-authorization + human veto.
3. Verifiable memory v2 with provenance/status/expiry/contradiction/poisoning defenses and
   migration exists and is tested.
4. Governance engine (proposals, voting/consensus, conflict arbitration, policy engine,
   human veto) exists, deterministic, audited, tested.
5. Public SDK/API/events/storage/plugin lifecycle + observability (metrics/traces/live
   dashboard/audit viewer/alerts) exist and are documented.
6. PQC depth (AST/SBOM/X.509/CSR/CRL/TLS where supported, lifecycle/revocation, workload
   policy, KMS/HSM abstraction) exists with honest limitations and no false certification
   claims.
7. Autonomous multi-agent runtime is experimental, permissioned, sandboxed, memory/
   governance/audit integrated, and validated by adversarial mock tests; default remains
   safe human-gated.
8. Benchmark harness has ≥100 validated tasks, Baselines A–D, memory/governance ablations,
   pre-written methodology, reproducible environment/raw data, statistical analysis, and
   actual executed results (or explicit statement that runs were not possible — then no
   result claims).
9. `RESEARCH_FINDINGS.md` and publication draft are grounded in actual data with verified
   citations; required docs exist and doccheck passes; security/license/reproducibility
   review completed.
10. Core `dependencies = []`, default CI dependency-free, backward compatibility/migration
    verified, audits/docs truthful, and all release/push actions explicitly authorized.

Until then, the repository must be described by what actually exists and passes at each
phase — never by the target architecture or planned results.

---

## 8. Immediate next step

After the audit/plan documents pass doccheck, ruff, and tests, the recommended next action
is **Phase 1 — Security hardening and supply-chain integrity**, delivered in full Part 13
format with tests, execution evidence, security review, docs, actual results, and remaining
limitations. No feature expansion or commits/pushes happen before explicit user
authorization.

# Architecture Audit — Cloud Civilization

**Audit date:** 2026-12-28  
**Target:** `rahimira2/cloud-civilization` publish clone at commit `b15c0f6` (`main`)  
**Package version audited:** `0.9.0` (`pyproject.toml`)  
**Audit status:** Pre-expansion baseline. No feature work has been performed yet.

> This document is deliberately blunt: Cloud Civilization today is a **deterministic,
> human-gated repair pipeline with a dependency-free PQC toolkit**. It is **not** an
> autonomous multi-agent civilization, a governance engine, a benchmark platform, or a
> research publication. The large majority of the Master Development Prompt's requested
> subsystems do not exist yet. Nothing in this audit is inferred from README claims alone;
> every statement below is grounded in source, tests, configuration, or an executed command.

---

## 1. Audit method and reproduced checks

### 1.1 What was inspected

- All 33 runtime modules under `civilization/` (source, not just docstrings), including the
  CLI dispatch table, pipeline gates, sandbox, memory, reporting, configuration, and PQC
  modules.
- All 39 test files under `tests/` plus `tests/vectors/acvp_kat.json` and `conftest.py`.
- `pyproject.toml`, `schema/workorder.schema.json`, checked-in `workorders/` (7 targets),
  `examples/`, `action.yml`, `.github/workflows/*` (CI, release, CodeQL, Scorecard,
  security-audit), `dependabot.yml`, `.claude`-independent project docs
  (`README.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/ARCHITECTURE.md`, `docs/PQC.md`, `docs/WORK_ORDER.md`,
  `docs/UPGRADE.md`, `docs/COMPARISON.md`, `docs/COMPATIBILITY.md`, `docs/fa/README.md`).
- `agents/*/identity.md` and `agents/*/*_prototype.py`, `core/*.py`, and
  `tools/fix_workorder.py` (legacy wrappers/static prompt assets).
- `memory/civilization-memory.json`, `memory/LESSONS.md`.

### 1.2 Commands executed locally

Environment: Windows, Python 3.10 (`C:\Users\SeeB-RayaneH\AppData\Local\Programs\Python\Python310\python.exe`), `PYTHONIOENCODING=utf-8`, working directory = publish clone.

| Command | Result |
| :--- | :--- |
| `python -m pytest` | **450 passed, 10 skipped** in 185.81s (460 collected) |
| `python -m pytest -q -rs` | Skips: 2 × `tests/test_container_integration.py` (needs `CIVILIZATION_TEST_CONTAINERS=1`), 8 × `tests/test_pqc_differential.py` (optional native backend `oqs` not installed) |
| `python -m coverage run -m pytest -q` then `coverage report -m` | **86%** combined statement/branch coverage (8,883 statements, 1,077 missed, 3,522 branches, 512 partial) |
| `ruff check .` | **All checks passed** (ruff 0.17.x, config `E,F,I,W,B`, line length 120) |
| `python -m civilization doccheck --json` | `ok: true`, 0 problems |
| `python -m pytest --collect-only -q` | 460 tests across 39 files |
| Final re-run after adding audit documents: `doccheck --json`, `ruff check .`, plain `python -m pytest` | doccheck `ok: true` 0 problems; ruff All checks passed; **450 passed, 10 skipped in 167.67s** |

### 1.3 What this audit did **not** verify

- No external network verification of the 7 upstream Pull Requests listed under README
  "Proven Results"; the checked-in Work Orders are evidence of declared changes, not
  independent proof of PR status, review outcome, or maintainer acceptance.
- Optional `oqs` differential tests and real Docker/Podman container integration tests were
  not executed in this audit (skipped locally); the release/native CI workflows were read
  statically and it is recorded here that they exist, not re-run.
- No independent cryptographic audit, side-channel testing, formal verification, or
  performance benchmarking was performed.
- No live `gh` / GitHub API interaction, publishing, or push was performed.

---

## 2. Executive summary

### 2.1 What exists (implemented, working, tested)

1. **Deterministic repair pipeline** (`scout` → `analyze` → `build` → `review` →
   `orchestrate`/`resume` → human gate → `publish` → `feedback`):
   - Work Order contract with schema, validation, protected-file policy, size/binary
     guards, path containment, deterministic digest covering templates, and optional
     ML-DSA / hybrid ML-DSA+Ed25519 signatures.
   - Architect clones and heuristically profiles a repository (TODO/FIXME/stubs, languages,
     tests/CI/license presence; optional `graphify` graph).
   - Builder applies declared files/deletions, runs verification commands, rolls back on
     failure, commits only declared files, emits full patch and JSON report.
   - Reviewer performs regex/heuristic scans over changed files and added lines plus
     auto-detected or supplied test commands; critical/high findings block.
   - Orchestrator runs the stages under a per-target lock, enforces the state machine,
     supports resume/retry, writes reports/dashboard and notifications, and **always stops
     at `awaiting_human_approval`**.
   - Publisher enforces explicit `--approved`, pipeline status, review verdict, commit/base/
     Work Order digest binding, clean branch state, duplicate/merged PR checks, fork
     identity, upstream base freshness (with opt-in rebase invalidation), force-with-lease
     push to fork, and PR creation/update. It never pushes to `origin`.
   - Queue/automation loop (`loop`) and focus mode (`focus`) for scheduled sweeps.
2. **Post-quantum cryptography toolkit**:
   - Reference pure-Python ML-KEM-768, ML-DSA-44/65/87, X25519, hybrid KEM v1/v2,
     WOTS+-style one-time signatures, addresses, reference DEM envelopes, self-tests.
   - Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) and optional
     `cryptography` helpers (Ed25519, AES-256-GCM, encrypted v2 key files, DPAPI/ACL
     hardening best-effort).
   - Policy layer (`[pqc]`), fail-closed backend selection, strict bounded JSON parsing,
     atomic/symlink-safe key-file writes, signed Work Orders, rekeying.
   - Heuristic PQC scanner + migration planner + CycloneDX 1.6 CBOM + SARIF 2.1.0 +
     `--fail-on` gating, plus a checked-in GitHub Action.
3. **Collective memory (minimal)**: JSON ledger of targets, derived pipeline state,
   categorized/language-tagged lessons, keyword relevance search, event list capped at 200,
   optional `graphify` mirror.
4. **Operations/UX**: JSON output, structured errors, log formats, project config
   `.civilization.toml` with secret rejection, doctor/init/demo/doctor --fix, shell
   completion, static escaped HTML reports/dashboard, Prometheus text status, webhook/
   Telegram notifications, workspace cleanup, per-target locks, legacy wrapper scripts.
5. **Engineering hygiene**: zero mandatory runtime dependencies (`dependencies = []`),
   `pyproject.toml` optional extras only; 3-OS CI matrix (Ubuntu/Windows/macOS × Python
   3.10/3.12/3.13/3.14), native PQC job, container sandbox job; SHA-pinned Actions;
   CodeQL, OpenSSF Scorecard, scheduled `pip-audit`; release workflow with wheel/sdist smoke
   tests, provenance attestation, CycloneDX SBOM; strong test suite locally.

### 2.2 What does **not** exist (requested by the Master Development Prompt)

The following are **absent** as implemented subsystems; a few have tiny analogues only:

| Requested capability | Current state |
| :--- | :--- |
| Autonomous multi-agent roles (Scout/Architect/Builder/Reviewer/Publisher/Research/Security/Governance/Memory/Coordinator) | Deterministic modules cover a subset; **no LLM or autonomous agent runtime exists** (`docs/ARCHITECTURE.md` "Deterministic vs. Agent Boundary" explicitly says the package does not call an LLM). Research, Security, Governance, Memory, Coordinator agents do not exist. |
| Agent identity, credentials, permissions, lifecycle, reputation, resource limits | None. Only optional Work Order signer signatures and static role prompt files under `agents/*/identity.md` (not enforced identity). |
| Governance engine: proposals, voting/consensus, conflict arbitration, policy engine, human veto integration | None. Only a static config file and the human `--approved` gate. |
| Append-only tamper-evident audit ledger | None. Pipeline JSON/reports and memory events (capped at 200) are mutable local files. |
| Verifiable collective graph memory (episodic/semantic/procedural, confidence, expiry, contradiction detection, provenance, verification) | Minimal JSON ledger + lessons + optional graphify mirror. No provenance signatures, confidence, expiry, contradiction detection, verification, or graph query API. |
| PQC scanner depth: AST/data-flow analysis, API usage detection, X.509/CSR/CRL/TLS handshake parsing, dependency versions, SBOM ingestion, crypto-agility planner validation | Regex/context heuristics only; PEM headers are recognized without X.509 parsing; manifest matches are name-based, not version-aware; no SBOM input; no AST/data-flow. |
| PQC key lifecycle / KMS-HSM integration / revocation / crypto-agility policy per workload | Reference/native ops + key files + signed Work Orders. No revocation, KMS/HSM interface, or workload-level crypto policy. |
| Reproducible benchmark harness (≥100 tasks, baselines A–D, memory/governance ablations, statistics, raw data) | None. `pqc bench` is a wall-clock microbenchmark only. The 7 checked-in Work Orders are replayable artifacts, not a benchmark dataset or evaluation harness. |
| Research publication, methodology, citations, verified results | None. No paper, bibliography, benchmark methodology, statistical analysis, or research findings docs. README "Proven Results" is an unverified historical claim list. |
| Extension platform: public SDK, REST API, event bus, storage/workspace abstraction, plugin lifecycle/sandbox | Only Python entry-point plugin groups for **regex rules** in Reviewer and PQC scanner (`plugins.py`), loaded in-process with no versioning/lifecycle/sandbox. |
| Observability: live dashboard, metrics endpoint/exporters, traces, audit viewer, alerting | Static escaped HTML report/dashboard, `status --prometheus` text output, `status --watch`, JSON/text logs, webhook/Telegram notifications. No metrics server, tracing, structured event stream, or live UI over real data. |
| Release engineering for the new platform (schema/format freezes, deprecation enforcement, hardened release toolchain) | Basic release workflow exists; toolchain is partially unpinned, contracts not frozen, no external security review. |
| Required documentation set (`API_REFERENCE.md`, `AGENT_GOVERNANCE.md`, `COLLECTIVE_MEMORY.md`, `PQC_ARCHITECTURE.md`, `BENCHMARK_METHODOLOGY.md`, `RESEARCH_FINDINGS.md`) | All absent (confirmed by file probe). |

**Conclusion:** the repository is a credible, well-tested v0.9 engineering foundation for a
**future** platform, with unusually honest limitations documentation. It must not be
presented as already satisfying the Master Development Prompt. The distance to the
requested system is a multi-milestone program, not a small extension.

---

## 3. Implemented / partial / planned capability matrix

Legend: **I** = implemented and exercised; **P** = partial or narrow analogue; **N** = not
implemented.

| Capability | State | Evidence and notes |
| :--- | :---: | :--- |
| Work Order schema/validation/path safety/protected files | I | `civilization/workorder.py` (588 lines), `schema/workorder.schema.json`; tests `test_workorder.py`, `test_phase2_security.py`. Note: `from` template path may be absolute/escape order dir (see `SECURITY_AUDIT.md` SEC-01). |
| Deterministic Apply/Verify/Commit/Rollback Builder | I | `builder.py` (346 lines) git hooks disabled, env scrubbed, sandbox/container modes, size/binary guards, patch export. No default sandbox (see SEC-02). |
| Reviewer heuristics + tests + commit-bound report | I | `reviewer.py` (443 lines): regex secrets/code/hygiene, full-file scan ≤512 KiB, test auto-detection for ~12 ecosystems, plugin rules. Heuristic only, no AST/data-flow. |
| Orchestrator state machine, lock, resume/retry | I | `orchestrator.py` (471 lines), `state.py`, `lock.py`; tests `test_orchestrator.py`, `test_state.py`, `test_lock.py`. |
| Explicit human publication gate + PR workflow | I | `publisher.py` (705 lines): `--approved`, commit/base/Work Order digest binding, fork-only force-with-lease, PR update/create, feedback fetch. Human approval is a local boolean flag, not cryptographically bound to an actor (SEC-06). |
| Scout/Architect/Loop/Focus/Draft/Cleanup/Doctor/Reports | I | `scout.py` (27 lines, `gh search`), `architect.py`, `loop.py`, `focus.py`, `drafter.py`, `cleanup.py`, `doctor.py`, `report.py`, `status.py`; tests cover each. Architect is regex/heuristic + optional graphify. |
| Collective memory ledger + lessons + search | P | `memory.py` (516 lines): JSON targets/events/lessons, keyword ranking, optional graphify mirror. No confidence/expiry/contradiction/provenance/verification; events capped at 200; no concurrency control (SEC-07). |
| Configuration and secret rejection | I | `config.py` (477 lines), `.civilization.toml` custom parser fallback for Python 3.10; strict keys/types, secret patterns rejected. |
| PQC reference primitives + optional native backends | I | `pqcrypto.py` (1,714 lines), `pqc_backend.py` (1,639 lines), `pqc_policy.py`; optional extras; clear non-production warnings. Reference is not constant-time/audited/FIPS/ACVP certified (correctly documented). |
| PQC key/signature/envelope ops + signed Work Orders | I | `pqc_ops.py` (2,130 lines): strict bounded JSON, atomic writes, encrypted v2 keys (optional `cryptography`), ML-DSA v1 / hybrid ML-DSA+Ed25519 v2 Work Order signatures, rekeying, trust-anchor resolution. No revocation/KMS/HSM (SECURITY/PQC gap). |
| PQC scanner/planner/CBOM/SARIF/Action | P | `pqc.py` (1,888 lines): regex + manifest/SSH/TLS/JWT/PEM header rules, migration plan/effort, CycloneDX 1.6 CBOM, SARIF 2.1.0, `--fail-on`. No AST/data-flow, no actual X.509/CSR/CRL/TLS parsing, dependency versions, or SBOM ingestion. |
| PQC benchmark | N (micro only) | `pqc bench` in `pqc_backend.py` measures wall-clock Python/native op timings; not side-channel evaluation and not a civilization benchmark. |
| Agent identities / permissions / reputation / quotas | N | No identity, reputation, credential, resource-quota, or role-enforcement subsystem. `agents/*/identity.md` are static external-agent prompt text and `*_prototype.py` forward to CLI. |
| Governance (proposals, consensus, conflict arbitration, policies) | N | No proposal/consensus/conflict engine or policy language. Only config constants and human gate. |
| Append-only audit ledger | N | No signed/hash-chained ledger. Mutable JSON reports + 200-event memory list. |
| Multi-agent autonomous orchestration | N | No LLM calls anywhere in `civilization/` (grep for openai/anthropic/llm/prompt/http clients confirms; only `notify.py` network POST and `gh`/`git` subprocesses). |
| Benchmark framework / datasets / baselines / ablations / stats | N | No benchmark directory, runner, task schema, results, or analysis scripts. |
| REST API / SDK / event bus / storage abstraction | N | CLI + Python module imports only; filesystem/JSON storage hardcoded; entry-point regex plugins only. |
| Live observability (metrics/traces/live dashboard) | P | Static HTML reports/dashboard and Prometheus text status; no server, traces, or live data pipeline. |
| Research paper / citations / methodology docs | N | None. Required six docs all absent. |

---

## 4. Architecture strengths

1. **Excellent safety-first contract design for the narrow problem.** Work Order declaration,
   protected-path opt-in, deterministic digest binding review/approval, fail-closed gates,
   and fork-only publication are coherent and heavily tested.
2. **Human gate is genuinely enforced in code.** `orchestrator.py` has no push path;
   `publisher.py` validates pipeline status, review verdict, commit/base/Work Order digests,
   clean tree, branch, duplicate PRs, fork identity, and re-checks HEAD before push.
3. **Dependency-free default.** `dependencies = []`; stdlib-only runtime; optional PQC
   extras; CI default job installs only `.[dev]`.
4. **Honest documentation culture.** `SECURITY.md` and README limit PQC claims explicitly
   (not constant-time, not audited, not FIPS/ACVP certified); `docs/ARCHITECTURE.md`
   explicitly states the package does not call an LLM. This is a strong base for research
   integrity if preserved.
5. **Good test depth for existing surface.** 460 tests, property/fuzz tests, bundle-size and
   rule-coverage tests, 86% statement+branch coverage, end-to-end synthetic repo tests,
   cross-platform CI, container integration job, and PQC vector/differential tests.
6. **Reasonable supply-chain baseline for Actions.** Third-party Actions are commit-SHA
   pinned; CodeQL, Scorecard, Dependabot, and scheduled `pip-audit` exist, though unpinned
   Python tool installs remain a gap (SEC-03).

---

## 5. Technical debt and architecture weaknesses

### 5.1 Monolithic modules and coupling

| Module | Lines | Concern |
| :--- | ---: | :--- |
| `civilization/pqc_ops.py` | 2,130 | Key files, DPAPI/ACL, encrypted envelopes, file ops, Work Order signing/verification, trust anchors all in one module. |
| `civilization/pqc.py` | 1,888 | Scanner rules, planner, Markdown/HTML rendering, CBOM, SARIF, scaffold generation, context pack. |
| `civilization/cli.py` | 1,833 | Argparse definitions, dispatch, formatting for ~40 subcommands. |
| `civilization/pqcrypto.py` | 1,714 | All reference primitives in one file. |
| `civilization/pqc_backend.py` | 1,639 | Backend probes/adapters, envelopes, self-test, benchmarks. |

These modules mix policy, cryptography, presentation, and I/O. Any new subsystem added in
the same style will accelerate coupling and make security review harder. The future
platform should introduce explicit interfaces/adapters rather than extending CLI/monoliths.

### 5.2 Duplicated implementations

- X25519 internals are implemented twice (`pqcrypto.py:1299-1345` and
  `pqc_backend.py:374-411`); hybrid combiners are likewise duplicated
  (`pqcrypto.py:1357` and `pqc_backend.py:414`).
- Base64 helpers duplicate across `pqc_backend.py:988-1004` and `pqc_ops.py:101-123`.
- There are two context-pack renderers with overlapping intent: `pqc.py:render_context_pack`
  and `drafter.py:render_context_pack`.
- Markdown/HTML presentation logic lives both in `pqc.py` and `report.py`; report styling is
  repeated between target report and dashboard.
- Risk: divergent fixes, double maintenance, and inconsistent security checks between copies
  (e.g., one base64 decoder grows stricter than the other).

### 5.3 Storage, workspace, and state model

- All state is local JSON/Markdown in a workspace directory; there is no storage interface,
  schema migration mechanism for artifacts, transaction/locking for memory writes
  (`memory.sync_all` reads-modifies-writes without a lock), or artifact authentication.
- `common.ROOT` detection (`common.py:21-29`) chooses the parent directory only if
  `agents/` or `memory/` exists, otherwise the **current working directory**. In an installed
  package run from an untrusted directory, default `workorders/`, `memory/`, and `workspace/`
  resolve relative to that CWD. This implicit behavior is fragile for multi-tenant or
  untrusted-repo use.
- `README`/docs correctly describe local-only, single-target-per-lock execution, but nothing
  prevents distinct targets sharing global memory/ledger files.
- `read_json` is used pervasively for artifacts without size/depth bounds while `pqc_ops`
  has strict bounded parsing (see SEC-10). There are two different JSON trust models.

### 5.4 Agent/pipeline boundary is "deterministic automation", not agents

- Static files under `agents/*/identity.md` describe personas but are never loaded by the
  package; `agents/*/*_prototype.py` and `core/*.py` are backward-compatible CLI wrappers.
- `drafter.py` creates an empty skeleton (`files: []`, `commands: []`) plus context; it does
  not author repairs. There is no planning, tool-use, memory retrieval, critique, or
  reflection loop.
- Therefore the architecture has no mechanism for role-based permissions, agent messaging,
  task delegation, reputation, voting, dispute resolution, or autonomous research.

### 5.5 Observability and extension surfaces

- Observability is passive artifacts: `status` aggregates files on demand; HTML is static;
  Prometheus output is a rendered string on demand (`status.render_prometheus`), not an HTTP
  endpoint; logs are line-oriented; no trace/span IDs correlate stages beyond `run_id` on
  state; no metrics for durations/failures aggregated over time.
- Extension point is limited to entry-point regex rules loaded in-process (`plugins.py`).
  There is no public Python SDK contract, API versioning, event bus, plugin lifecycle,
  dependency/version constraints, or plugin isolation. Plugin failures are swallowed with
  warnings, but plugin side effects are unsandboxed.

### 5.6 Documentation drift and small inconsistencies

- `README.md` FAQ (line 1162) says CI covers "Ubuntu and Windows on Python 3.10 and 3.12",
  while `.github/workflows/ci.yml` and the README CI table (line 1108) cover Ubuntu, Windows,
  **and macOS** × Python **3.10, 3.12, 3.13, 3.14** plus native-PQC and container jobs.
- `docs/WORK_ORDER.md:50` explicitly documents `from` templates as "resolved relative to the
  Work Order directory (or absolute)", so SEC-01 is currently documented behavior — but it
  contradicts the containment principle implied by the rest of the security model and the
  schema description ("Template path resolved relative to the Work Order directory").
- README's rollback wording can be read as removing all untracked files; implementation
  (`builder.py:53-81`) removes only Work Order–declared untracked files and restores tracked
  files with `git reset --hard HEAD`. Untracked files created by verification commands are
  not cleaned.
- README "Proven Results" and "seven upstream Pull Requests" are historical claims without
  reproducible verification artifacts in this audit. They must not be cited as benchmark
  evidence.
- `ROADMAP.md` v1.0 lists "Published compatibility and security audit documentation" as
  unchecked even though `docs/COMPATIBILITY.md` and this audit exist/are being added; this is
  roadmap housekeeping, not a functional defect, and should be reconciled later without
  overstating external review status.

### 5.7 Test and CI gaps

- Strong unit/integration coverage, but:
  - Container integration runs only when `CIVILIZATION_TEST_CONTAINERS=1` (2 skips locally
    and in default CI job; separate CI job exists).
  - `oqs` adapter is not installed in CI; tested with a fake module only
    (`tests/test_pqc_differential.py` 8 skips locally). Real `oqs` interoperability remains
    unverified in this audit.
  - No load/soak/concurrency tests for memory writes, parallel loop memory races, or
    workspace lock contention beyond basic lock tests.
  - No adversarial test suite for future agent/tool trust boundaries; current security tests
    target path/protected files/sandbox/env only.
  - No benchmark regression harness; `test_bundle_size.py` protects package artifact size
    only.
  - Coverage misses include error paths in `publisher.py` (80%), `lock.py` (76%),
    `architect.py` (71%), `pqc_ops.py` (73%), `pqc_backend.py` (78%), and optional native
    paths.

---

## 6. Gap mapping to the Master Development Prompt

| Workstream | Current baseline | Gap severity |
| :--- | :--- | :---: |
| Multi-agent civilization (roles, coordination, task market, autonomy) | Deterministic pipeline + static prompt files; no agent runtime or LLM integration | **Very large** |
| Agent identity/permissions/credentials/reputation/quotas | None | **Very large** |
| Collective intelligence governance (proposals, consensus, conflict arbitration, policy) | Human gate only; no proposal/vote/conflict/policy engine | **Very large** |
| Verifiable collective memory | Minimal JSON ledger + lessons; no verification/confidence/expiry/contradiction/graph API | **Large** |
| PQC trust infrastructure | Strong reference/optional-native primitives, signing, policy; missing scanner depth, X.509/CSR/CRL/TLS parsing, SBOM ingestion, KMS/HSM, revocation | **Large** |
| Benchmarking & evaluation | None beyond `pqc bench` wall-clock; 7 Work Order examples | **Very large** |
| Research publication | None; only engineering docs | **Very large** |
| Extension platform (SDK/API/events/storage/plugins) | Regex entry-point plugins only; filesystem JSON | **Very large** |
| Observability (live dashboard, metrics, traces, audit) | Static HTML + Prometheus text + logs/notifications | **Large** |
| Security suite & threat model | Good deterministic guardrails + `SECURITY.md`; no formal threat model doc, no adversarial suite, several concrete findings in `SECURITY_AUDIT.md` | **Large** |
| Documentation set required by prompt | Missing six required documents; current docs honest but narrow | **Large** |
| Release engineering | Good baseline workflow; unpinned Python tooling, mutable image/action references, no frozen contracts/external review | **Medium–Large** |

---

## 7. Architectural recommendations (priority order)

1. **Do not expand autonomy on top of the current trust model.** First close the concrete
   security findings (template path escape, default unsandboxed execution, unpinned build
   tooling, plugin trust, tainted local approvals) and write the threat model. This is
   Phase 1 in `IMPLEMENTATION_PLAN.md`.
2. **Introduce versioned contracts and a storage/event boundary before agents.** Define
   schemas for agents, proposals, signatures, audit events, memory records, tasks, and
   benchmark results; keep JSON/file storage as the default adapter with an interface so
   SQLite/event backends can be added without touching domain logic.
3. **Build governance and the append-only ledger before collective memory and multi-agent
   orchestration.** Identity (reuse PQC/Ed25519 signing), permissions, proposals,
   deterministic policy evaluation, hash-chained signed events, and human veto should be
   foundational, not bolted on.
4. **Make memory verifiable and scoped.** Separate episodic/semantic/procedural records,
   add provenance/signatures, confidence, TTL, contradiction tracking, retrieval tests, and
   migration from the v1 ledger. Never auto-trust unverified lessons.
5. **Deepen PQC as a separate, optional-dependency track.** AST/data-flow analysis,
   certificate/CSR/CRL/TLS parsing with explicit optional `cryptography` usage, SBOM
   ingestion, dependency version ranges, migration planning validation, KMS/HSM abstraction,
   revocation; keep reference toolkit clearly non-production and dependency-free core.
6. **Add extension + observability primitives once contracts are stable.** Public Python SDK
   and typed API, local HTTP API (optional stdlib server), file-backed event bus, storage
   adapters, plugin lifecycle/sandbox/provenance, structured metrics/traces/audit viewer.
7. **Build the benchmark harness and run pilot tasks before claiming results.** No numeric
   or comparative claims without checked-in methodology, raw data, seeds, container
   digests, and reproducible scripts. Define Baselines A–D and ablations explicitly.
8. **Only then add autonomous agents and publish.** Integrate LLM/agent providers behind an
   interface with deterministic fallback, sandboxed tool execution, prompt-injection
   defenses, quotas, governance integration, and an adversarial test suite. Write the
   research paper/publication only from actual benchmark evidence with verified citations.

---

## 8. Bottom line

- **Maturity:** strong, well-tested **experimental deterministic repair CLI + PQC
  reference toolkit** at v0.9.0. Not a multi-agent civilization or research platform.
- **Immediate risk:** several concrete security weaknesses in untrusted-input handling,
  default execution, supply chain, and trust/audit integrity; see `SECURITY_AUDIT.md`.
- **Do not claim:** autonomy, collective intelligence, governance, consensus, verifiable
  memory, benchmark results, production PQC, FIPS/ACVP certification, or external audit.
- **Next action:** complete the audit review, then execute Phase 1 (security hardening) and
  sequential phases in `IMPLEMENTATION_PLAN.md`, one subsystem at a time with tests,
  security review, docs, and honest result reporting.

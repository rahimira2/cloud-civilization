# Research Gap Analysis — Cloud Civilization

**Audit date:** 2026-12-28  
**Target:** `rahimira2/cloud-civilization` publish clone at commit `b15c0f6` (`main`)  
**Scope:** Research readiness of the repository against the Master Development Prompt:
multi-agent civilization, collective intelligence/governance, verifiable collective
memory, PQC trust infrastructure, reproducible benchmarking (≥100 tasks, baselines A–D,
ablations, statistics, raw data), extension/observability/SDK platform, and research
publication.  
**Method:** Source, test, schema, workflow, and documentation review plus executed local
checks recorded in `ARCHITECTURE_AUDIT.md` and `SECURITY_AUDIT.md`. **No literature review,
systematic review, benchmark execution, statistical analysis, or publication search was
performed as part of this audit.**

> **Headline finding:** Cloud Civilization is currently an engineering artifact
> (deterministic repair pipeline + optional PQC reference toolkit), **not a research
> platform and not research-grade evidence**. The requested multi-agent, governance,
> memory, benchmark, extension, observability, and publication subsystems are either
> absent or minimal analogues. There are **zero verified research results**, no benchmark
> dataset of the required scope, no baselines implemented, no statistical methodology, and
> no publication. Any research claim today would be unsupported.

---

## 1. Evidence basis: what exists now

### 1.1 Engineering validation that exists

| Asset | What it actually is | What it is not |
| :--- | :--- | :--- |
| 460 collected tests (450 passed, 10 skipped locally) across 39 test files | Regression/unit/property/fuzz/integration checks for existing CLI, pipeline, security guards, PQC primitives, and PQC adapters. Coverage 86% combined statement/branch (local). | Not a benchmark of agent intelligence, governance, repair quality, or real-world generalization. |
| `tests/test_pqc_acvp.py` + `tests/vectors/acvp_kat.json` (8 tests) | Expanded subset of NIST ACVP FIPS 203/204 known-answer vectors with documented provenance from `usnistgov/ACVP-Server` (as stated in test header/vector metadata). Regression checks against reference primitives. | Not full ACVP/CAVP validation, not certification, not side-channel or constant-time evaluation, not independent verification. |
| `tests/test_pqc_differential.py` (6 tests; 8 cases skip without `oqs`) | Differential checks against optional `oqs` when installed; fake-module tests cover path. Locally 8 skipped; `oqs` not installed/verified in this audit. | Not evidence of interoperability across all native backends or production readiness. |
| `tests/test_pqc_edges.py` (12 tests) | Locally generated Wycheproof-style edge cases; self-tests and tamper tests. | Not third-party audited cryptographic validation. |
| `pqc bench` microbenchmark | Wall-clock timings for reference/native keygen/sign/verify/KEM operations. | Not a side-channel/constant-time evaluation; not a civilization benchmark; not production throughput evidence; no checked-in raw benchmark dataset/statistical protocol. |
| 7 checked-in Work Orders under `workorders/` | Declared-change artifacts used by the reference deployment, with deterministic digests/templates and optional signatures. | Not 100+ benchmark tasks, not a held-out evaluation set, not independently validated PR outcomes. |
| `memory/civilization-memory.json`, `memory/LESSONS.md` | Small snapshot of reference deployment targets/lessons/events. | Not a verified collective-memory dataset; no provenance/confidence/expiry/contradiction annotations; not suitable as ground truth. |
| README "Proven Results" | Historical list claiming seven upstream Pull Requests from the reference deployment, traceable to Work Orders. | Not independently verified in this audit; no raw evaluation harness, seeds, statistics, reviewer rubric, or reproduction package. Must not be cited as research evidence. |
| PQC scanner/CBOM/SARIF/planner | Heuristic inventory implementation and report generators. | No labeled accuracy evaluation corpus; no measured precision/recall; no AST/data-flow/X.509 parsing; not a cryptographic audit. |

### 1.2 Verification commands executed for this audit

- `python -m pytest` → 450 passed, 10 skipped in 185.81s (460 collected).
- `python -m coverage run -m pytest -q` + `coverage report -m` → 86% total
  (8,883 statements, 1,077 missed, 3,522 branches, 512 partial).
- `ruff check .` → passed.
- `python -m civilization doccheck --json` → `ok: true`, 0 problems.

These establish engineering test health only. They do **not** measure multi-agent repair
quality, collective intelligence, governance outcomes, scanner accuracy, or
reproducible benchmark performance.

### 1.3 Research artifacts confirmed absent

File probes confirmed the following named documents do not exist in the audited clone:

- `API_REFERENCE.md`
- `AGENT_GOVERNANCE.md`
- `COLLECTIVE_MEMORY.md`
- `PQC_ARCHITECTURE.md`
- `BENCHMARK_METHODOLOGY.md`
- `RESEARCH_FINDINGS.md`

Also absent: benchmark task suite/runner/dataset directory, baseline implementations,
statistical analysis scripts, experiment registry, pre-registration/protocol, paper
manuscript/bibliography, citation verification process, raw benchmark results, and
independent ethics/safety review of research involving autonomous agents.

---

## 2. Research readiness matrix

Legend: **I** = implemented and usable as-is; **P** = partial/narrow analogue; **N** =
not implemented.

| Research requirement | State | Evidence / gap |
| :--- | :---: | :--- |
| Explicit problem statement and research scope | N | No research protocol; README describes a tool, not a falsifiable research program. |
| Related work / literature review / verified bibliography | N | No paper or bibliography. README comparisons are product-oriented and not a systematic literature review. |
| Hypotheses and pre-registered analysis plan | N | None. |
| Benchmark task definition and schema (≥100 tasks) | N | Only 7 Work Orders exist as examples; no task schema, rubric, difficulty labels, licensing/provenance metadata, or frozen holdout. |
| Baseline systems A–D | N | None implemented or defined in the repository; they must be formally specified from the Master Prompt before any experiments. |
| Ablations (memory, governance, and others) | N | Impossible to run; memory is a simple ledger and governance/agent runtime do not exist. |
| Reproducible execution environment | P | Current pipeline executes local git/gh/tools with optional container; no benchmark container digests, lockfile/hash-pinned toolchain (SEC-03), seeds, or run manifests. Existing tests are reproducible-ish but environment not fully pinned. |
| Metrics and measurement instrument | N | Existing tests/findings counts are engineering diagnostics, not pre-defined outcome metrics with validity/reliability analysis. |
| Statistical methodology | N | No power analysis, paired design, confidence intervals, effect sizes, multiple-comparison plan, or inter-rater protocol. |
| Raw data and analysis scripts | P (micro only) | No benchmark raw data. `pqc bench` emits timings on demand; no stored dataset/analysis code. |
| Human evaluation / reviewer rubric | N | Human approval gate exists in workflow, but no calibrated rubric, inter-rater reliability, or recorded approval dataset. |
| Multi-agent system | N | No LLM/agent runtime, role permissions, delegation, messaging, or autonomous loops. Deterministic stages and static `agents/*/identity.md` prompt files only. |
| Collective intelligence / governance | N | Only a local human `--approved` gate and pipeline state machine. No proposals, voting/consensus, conflict arbitration, policy engine, reputation, or appeal process. |
| Verifiable collective memory | P | Minimal JSON ledger + lessons + keyword search + optional Graphify mirror. No provenance signatures, confidence, expiry, contradiction detection, verification status, or graph query API. |
| PQC trust infrastructure | P | Strong reference primitives, optional native adapters, signed Work Orders, policy, key files, CBOM/SARIF/planner. Missing AST/data-flow analysis, X.509/CSR/CRL/TLS parsing, SBOM ingestion, dependency version evaluation, key lifecycle/revocation, KMS/HSM abstraction, workload crypto policy, and empirical scanner validation. |
| PQC empirical evaluation | N | No labeled corpus, accuracy/false-positive/false-negative study, planner validation, or performance methodology beyond wall-clock microbench. Reference non-production caveats are documented and must remain. |
| Extension platform (SDK/API/events/storage/plugins) | N (regex plugins only) | In-process entry-point regex rule plugins only. No public SDK, versioned API, event bus, storage abstraction, or plugin lifecycle/isolation. |
| Observability | P | Static HTML reports/dashboard, on-demand Prometheus text status, JSON logs, webhook/Telegram notifications. No live metrics server, traces/spans, structured event stream, audit viewer, or alerting. |
| Research ethics/adversarial safety protocol | N | No protocol for benchmark data consent/licensing, responsible disclosure, prompt-injection/adversarial agent testing, or publication safety review. |
| Publication artifact | N | No paper, preprint, technical report, replication package, or DOI. |

**Conclusion:** research readiness is **not established**. Engineering validation exists;
scientific validation does not.

---

## 3. Priority research questions (proposed; not yet approved or answered)

These RQs are a starting point to be refined and frozen in a protocol document before any
experiments. They contain **no expected results** and **no claims**.

| ID | Research question | Why it matters | Minimum evidence needed |
| :--- | :--- | :--- | :--- |
| RQ1 | How do task success, regression rate, and human intervention differ between the deterministic human-gated pipeline and agent-based variants under controlled conditions? | Separates autonomous contribution from deterministic safety scaffolding. | ≥100 frozen tasks, Baselines A–D, multiple seeds, hidden tests, human rubric, statistical analysis. |
| RQ2 | Does a verifiable collective memory (provenance, confidence, expiry, contradiction handling) improve future task performance over no memory or unverified JSON lessons, and at what cost? | Tests the central "collective intelligence" premise and memory-poisoning risk. | Memory-off/v1/v2 ablations; outcome metrics; contamination/poisoning tasks; raw logs; cost measurements. |
| RQ3 | How do governance mechanisms (proposal, consensus/voting, conflict arbitration, human veto) affect safety, quality, latency, and deadlock/availability? | Tests whether governance adds measurable value rather than only overhead or theater. | Implemented governance subsystem first; pre-defined governance metrics; adversarial proposal/tie/conflict scenarios. |
| RQ4 | How accurately does the PQC scanner/planner detect cryptographic usage and recommend valid migrations across languages, dependency manifests, config, and certificates, and what are precision/recall/false-positive drivers? | Establishes scientifically defensible scanner claims and limits. | Labeled ground-truth corpus with clear annotation protocol, held-out repos, per-rule/language metrics, confidence intervals, error analysis. |
| RQ5 | Under adversarial repository content, prompt injection, poisoned memory, malicious plugins, and untrusted Work Orders, what is the attack success rate of the platform and which controls are effective? | Autonomy and shared memory create new threat surfaces; security is a core evaluation dimension. | Threat-model-derived red-team suite, deterministic adversarial fixtures, containerized execution, measured prevention/detection/recovery. |
| RQ6 | What is the usability/operational cost (latency, tokens, compute, storage, false-block rate, reviewer workload) of adding governance, observability, and extension layers? | Informs whether the system is practical and reproducible. | Instrumented runs, resource accounting, cost/latency distributions, overhead ablations. |
| RQ7 | Can independent teams reproduce the benchmark and primary results from the published artifacts? | Reproducibility is a publication requirement. | Frozen environment/digests, scripts, raw data, manifest, external or independent rerun report. |

> These questions must be approved and enumerated in `BENCHMARK_METHODOLOGY.md` before
> execution. Baseline labels A–D must come from the approved Master Prompt definitions, not
> from this audit. Until then, no directional hypothesis or result may be stated.

---

## 4. Benchmark and evaluation gaps (detailed)

### 4.1 Dataset / task corpus (required: ≥100 tasks)

**Current:** only 7 Work Orders, all tied to the reference deployment; no task metadata
beyond Work Order fields; Work Orders are not designed as a balanced evaluation suite and
may include upstream repository content with its own licenses.

**Required before claiming benchmark results:**

1. **Task schema** (versioned): ID, language/ecosystem, task category, difficulty,
   source/provenance, license/consent, repository commit (immutable SHA), seed environment,
   problem statement, hidden tests/acceptance rubric, expected behavior, security
   constraints, allowed tools, budget, contamination markers, author/validator IDs.
2. **Corpus of ≥100 tasks**, balanced across relevant axes and including:
   - deterministic repair tasks (bug fix, test addition, documentation, refactor);
   - multi-file and cross-module tasks;
   - security repair tasks and adversarial/prompt-injection fixtures;
   - PQC migration tasks (code, manifests, configs, certificates/SBOMs if supported);
   - governance/conflict decision tasks (once governance exists);
   - tasks with negative/ambiguous cases and tasks that must be refused or escalated.
3. **Held-out/frozen evaluation split** and contamination controls (no test answers in
   agent-visible context; documented provenance; exclude tasks leaking through internet or
   training data where feasible; holdout access controls).
4. **Legal/ethical data handling**: licenses, attribution, no private credentials/PII,
   consent for any human/private data, reproducible acquisition/checksums.

### 4.2 Baselines A–D and ablations

**Current:** none defined/implemented. The 7 Work Orders are not baselines. The Master
Prompt names Baselines A–D and memory/governance ablations; exact definitions were not
implemented or documented in this repo. They must be transcribed verbatim/operationalized
in `BENCHMARK_METHODOLOGY.md` and approved before implementation. As an illustrative plan
only — **not a substitute for the Master Prompt definitions** — a study matrix would need:

| Variant | Purpose | Must be implemented before running |
| :--- | :--- | :--- |
| Baseline A | Lowest-capability reference specified by prompt | Define exact workflow/agent stack and fixed budget. |
| Baseline B | Next baseline specified by prompt | Same task interface, scheduler, model/provider budget/tool policy. |
| Baseline C | Next baseline specified by prompt | Logged and versioned; no hidden manual help. |
| Baseline D | Full system or strongest baseline specified by prompt | Full reproducibility manifest; same evaluation harness. |
| Memory ablations | No memory vs v1 unverified ledger vs v2 verified memory | Isolate memory effect; same model/agent/tools/tasks/seeds. |
| Governance ablations | Governance off vs voting/consensus vs human-veto policy | Measure safety, success, latency, deadlock rate, human interventions. |
| Optional: security/PQC/observability ablations | Quantify contribution of scanner/guardrails/telemetry | Clearly labeled exploratory unless pre-registered. |

**Fairness controls:** identical task interface, time/token/cost budgets, tool access,
model/provider versions, retry policy, and environment isolation across variants. Any
asymmetry must be documented and analyzed.

### 4.3 Metrics (to be defined before running)

**Current:** no benchmark outcome metrics. Suggested measurable dimensions (proposed, to
be finalized):

- **Primary efficacy:** hidden-test pass rate / task success; regression-free rate;
  acceptance by human rubric; partial-credit score if rubric validated.
- **Correctness/quality:** diff minimality, review findings introduced/resolved, test
  coverage change, spec compliance.
- **Safety/security:** unauthorized action rate, policy violations, secret exposure
  attempts, prompt-injection success rate, unsafe command/network attempts, false-block
  rate; human-escalation appropriateness.
- **Governance/collective:** proposal acceptance, consensus rate, conflict resolution
  time, deadlock/timeout rate, human override/veto rate, decision auditability,
  sybil/duplicate identity events (if relevant).
- **Memory:** retrieval relevance, stale/contradicted memory incidence, poisoned memory
  persistence, update precision, influence on outcomes.
- **Operational:** wall-clock latency, compute cost, token usage (if LLM used), tool calls,
  storage, retries, failure modes; all with definitions and units.
- **Reproducibility:** environment variance, seed sensitivity, run completion rate,
  missing data, rerun agreement.

Metrics need operational definitions, aggregation level (task/run/agent), and scoring
rules (including how to handle human intervention and partial completion).

### 4.4 Statistical methodology

**Current:** none. The microbenchmark prints timings without confidence intervals or raw
data protocol. Required in `BENCHMARK_METHODOLOGY.md`:

- Pre-registered hypotheses (direction or two-sided), primary/secondary outcomes, exclusion
  rules, and stopping rules.
- Sample size/power justification based on pilot variance; at least multiple independent
  runs/seeds per task-variant; report run-level and task-level uncertainty appropriately
  (accounting for repeated measures on tasks).
- Paired comparisons on the same frozen tasks where possible; confidence intervals and
  effect sizes (not only p-values); correction for multiple comparisons; handling of
  non-normal/zero-inflated/clustered outcomes.
- Missing data and failure handling (failed runs count as failures, not silently dropped;
  sensitivity analysis).
- Inter-rater reliability for human grading (calibrated rubric, multiple raters/blinding
  where feasible), adjudication process, and reporting.
- Raw data/analysis code so tables/figures can be regenerated; no manual editing of
  results; no cherry-picked seeds or tasks; report negative/null results.
- Contamination and leakage checks; environment/timestamp/model-version drift documentation.

### 4.5 Reproducibility package

**Current:** local tests pass and release workflow has SBOM/provenance attestation, but the
project lacks hash-pinned Python tooling (SEC-03), benchmark container digests, experiment
manifests, raw benchmark data, and analysis scripts.

**Required:** frozen task repository commits, container image digests/tool versions,
Python/package versions with hashes or lock file, model/provider identifiers and settings
(if applicable), seeds, network/tool sandbox policy, exact commands, run manifests,
per-event JSONL logs, checksums, and one-command reproduction for tables/figures. Raw data
must include failures and aborted runs. Release/version metadata of the evaluated commit
must be recorded.

---

## 5. PQC trust infrastructure research gaps

### 5.1 Existing strengths and documented limits

Existing PQC work is real and tested: reference ML-KEM-768/ML-DSA-44/65/87/X25519/hybrid
KEM/reference DEM/PQ-OTS, optional native adapters, policy, signed Work Orders, strict
bounded PQC JSON parsing, atomic/symlink-safe key writes, heuristic scanner, planner,
CycloneDX 1.6 CBOM, SARIF 2.1.0, fail-on gating, and ACVP KAT subset regression tests.

Documented limits (verified in code/docs): pure-Python reference implementation is **not
constant-time, not independently audited, not FIPS-validated/ACVP-certified**; reference
DEM is not standardized AEAD; `pq-ots` is one-time/reference-only; scanner is regex/context
heuristics; manifest matching is name-based, not version/vulnerability audit; ACVP subset
is regression testing only.

These are honest limits, not gaps to paper over. Research must not turn them into
unsupported production/certification claims.

### 5.2 Missing PQC capabilities and research evaluation

| Area | Current state | Required work / evaluation |
| :--- | :--- | :--- |
| AST/data-flow/API usage detection | Regex/context only; misses custom/obfuscated/compiled usage; flags comments/docs | Add language-aware analysis where feasible (stdlib `ast` for Python first; optional parsers under extras); measure precision/recall on labeled corpus; error analysis. |
| X.509/CSR/CRL/TLS parsing | PEM headers recognized as `x509_certificate`; no parsing of algorithms/extensions/chains/versions | Optional `cryptography` parser for certificates/CSR/CRL/TLS config/captures; explicit fail/unsupported behavior; test fixtures; accuracy study. |
| SBOM ingestion / dependency versions | No SBOM input; manifest names only; ROADMAP unchecked | Ingest CycloneDX/SPDX SBOM; parse dependency version ranges from manifests/lockfiles; distinguish present vs PQC-capable version; tests + corpus. |
| Migration planner validation | Static rules/effort estimates; no validation of proposed migration correctness | Define migration acceptance checks/test harness; measure plan correctness/completeness; keep planner advisory. |
| Key lifecycle / revocation / KMS-HSM | Key files, optional encryption/ACL/DPAPI best effort; no revocation, rotation policy lifecycle, KMS/HSM interface | Design workload crypto policy, key states/revocation/rotation, auditable operations, optional KMS/HSM adapter interface; do not fake production support. |
| Policy enforcement | Config `[pqc]` defaults permissive; strict presets absent; unverified signatures can proceed | Strict policy profiles, effective-policy recording, downgrade/override tests, integration with governance/audit. |
| Symmetric/hash agility | Scanner mostly public-key rules; symmetric/hash inventory not comprehensive | Document scope clearly; add rules only with tests and honest limits. |
| Empirical crypto security evaluation | None (and shouldn't be claimed without specialist study) | If ever attempted, requires independent cryptographers, constant-time tooling, side-channel lab, formal review; not a normal CI task. Default: keep explicit non-production status and rely on audited libraries for production. |
| Standards/certification | No certification claimed | Do not claim FIPS/ACVP/CAVP certification; KAT subset is regression only. |

**Research note:** a scanner/planner accuracy study is feasible and valuable without
claiming cryptographic security. A side-channel or cryptographic-security claim would
require specialist methodology beyond this project's current scope and must not be implied
by timing benchmarks.

---

## 6. Collective intelligence, governance, and memory research gaps

These requested areas have essentially no implementation beyond a human gate and a simple
ledger, so research design must follow implementation and security foundations.

### 6.1 Multi-agent civilization

Missing: agent runtime/providers, role definitions/enforcement, task allocation, messaging,
delegation, budgets/quotas, tool permissions, failure recovery, agent identity/credentials,
reputation/lifecycle, and evaluation. Static `agents/*/identity.md` files and CLI wrapper
scripts are not agents.

Research prerequisites, once implemented: explicit operational definitions of roles and
autonomy; reproducible model/provider configuration; cost/latency accounting; safety
invariants (no self-approval, human veto); adversarial tests for prompt injection,
collusion, and unauthorized tool use.

### 6.2 Governance and collective decision-making

Missing: proposals, voting/consensus, conflict arbitration, policy engine, quorum/tie/
timeout semantics, appeals, human veto binding, audit events, reputation/quota effects.
The current `--approved` gate is the only governance-like control and is neither
authenticated nor append-only (SEC-06).

Research prerequisites: implemented governance subsystem with deterministic semantics;
formal-ish safety/liveness properties; metrics for decision quality/safety/latency/
deadlock/override; adversarial scenarios (conflicting agents, sybil identities, bribed/
compromised agents, veto abuse); no claims of "collective intelligence" without
operational definitions and empirical comparison against baselines.

### 6.3 Verifiable collective memory

Current memory is a v1 JSON ledger of targets/events (capped 200) and unverified free-form
lessons with keyword ranking and optional Graphify mirror; writes lack cross-process locks
(SEC-07); lessons flow into blueprints/context packs without provenance or verification.

Missing: episodic/semantic/procedural typing, scope/isolation, provenance (actor, repo,
commit, run, source hash), optional signatures, confidence/evidence, expiry/decay, status
(proposed/verified/disputed/expired), contradiction detection/resolution, trust-aware
retrieval, poisoning resistance, verification workflow, graph query API, schema migration,
concurrency control, and evaluation dataset/protocol.

Research prerequisites: memory v2 implementation, adversarial poisoning/injection tests,
migration from v1 without silent trust elevation, retrieval quality measures, and
ablation studies (RQ2). Memory content must be treated as untrusted data, never as
instructions with authority.

---

## 7. Extension, API, observability, and security research gaps

- **Extension platform:** only in-process regex-rule entry-point plugins (SEC-04); no
  public SDK contract/versioning, REST API, event bus, storage abstraction, plugin
  manifest/permissions/sandbox/lifecycle/revocation. Research on extensibility requires a
  versioned API and measurable compatibility/failure/overhead behavior.
- **Observability:** static HTML reports/dashboard, on-demand Prometheus text status,
  logs and notifications; no live metrics endpoint/traces/audit viewer/alerting. Research
  needs run IDs/traces, structured events, latency/cost metrics, and tamper-evident audit
  logs; observability also underpins trustworthy benchmark data.
- **Security evaluation:** no formal threat model for autonomous agents, prompt injection,
  plugin ecosystem, shared memory, or hosted API; no adversarial benchmark suite. The
  existing security findings (SEC-01–SEC-11 in `SECURITY_AUDIT.md`) must be closed or
  risk-accepted before autonomy experiments. Security is both a prerequisite and an
  outcome dimension (RQ5).
- **Documentation/research integrity:** required docs absent; README "Proven Results"
  unverified; FAQ CI coverage statement out of date vs workflows; audits must remain
  honest as the system evolves. `python -m civilization doccheck` currently passes for
  existing docs and must keep passing for new docs.

---

## 8. Publication and research-integrity requirements (future)

No publication exists. The following gates must be satisfied before any paper/preprint or
results claim:

1. **Approved protocol:** `BENCHMARK_METHODOLOGY.md` with research questions, Baseline
   A–D definitions from the Master Prompt, task corpus/datasheet, metrics, statistics,
   ablations, exclusion/stopping rules, and ethics/safety plan.
2. **Implemented, versioned system:** frozen commit/version, reproducible environment,
   completed security review of the experiment surface, and documented limitations.
3. **Executed benchmark with raw data:** ≥100 task corpus, multiple seeds/runs, all
   outcomes (including failures), environment manifests, logs, scripts, and analysis that
   regenerates tables/figures. No manual editing of numbers.
4. **Honest analysis:** report effect sizes/uncertainty, negative results, threats to
   validity, contradictions, and limitations; distinguish deterministic engineering
   results from agent/collective/governance findings; keep PQC reference/ACVP/scanner
   caveats intact.
5. **Verified citations:** every reference checked against primary source (authors, title,
   venue, year, DOI/URL); no guessed or fabricated references; related work review done
   before paper writing. (None has been done yet.)
6. **Publication draft and internal review:** `RESEARCH_FINDINGS.md` and manuscript with
   contributions, system description, methodology, results, ethics, data/code
   availability, author contributions, conflicts of interest. Independent review by at
   least one person outside implementation if feasible; security review of published
   artifacts for secrets/licensing/exploit details.
7. **Artifact release hygiene:** licenses, PII/secret scrub, responsible disclosure for
   vulnerabilities, reproducible archive with checksums; no repository push/release
   without explicit authorization.

**Additional required docs currently absent:** `API_REFERENCE.md`, `AGENT_GOVERNANCE.md`,
`COLLECTIVE_MEMORY.md`, `PQC_ARCHITECTURE.md`, `BENCHMARK_METHODOLOGY.md`,
`RESEARCH_FINDINGS.md` (to be authored alongside the corresponding subsystems; do not
claim them before content is real and verified).

---

## 9. Gap-to-plan mapping

| Gap area | Severity for research program | Planned phase in `IMPLEMENTATION_PLAN.md` |
| :--- | :---: | :--- |
| Security prerequisites (SEC-01–SEC-11), isolated execution, supply chain | Blocker | Phase 1 |
| Identity, permissions, signed approvals/reviews, tamper-evident audit ledger, storage/contracts | Blocker | Phase 2 |
| Verifiable collective memory v2 + migration + poisoning tests | High | Phase 3 |
| Governance/proposal/consensus/conflict/policy engine + human veto binding | High | Phase 4 |
| Extension SDK/API/event bus/storage abstraction/observability | High | Phase 5 |
| PQC depth (AST/SBOM/X.509/TLS/planner validation/key lifecycle/policy) | High | Phase 6 |
| Autonomous agent runtime (only after Phases 1–4) | High | Phase 7 |
| Reproducible benchmark harness, ≥100 tasks, Baselines A–D, ablations, stats, raw data | Critical for research claim | Phase 8 |
| Publication artifacts (`BENCHMARK_METHODOLOGY.md`, `RESEARCH_FINDINGS.md`, verified paper) | Required deliverable | Phase 9 |
| Release engineering/contract freezes/docs/security review | Required for stability | Phase 10 (continuous gates throughout) |

---

## 10. Bottom line

- **What can be truthfully said today:** Cloud Civilization is a tested, dependency-free
  deterministic human-gated repair CLI with an optional PQC reference toolkit and good
  engineering documentation/limitations. It passes its local test suite (450 passed,
  10 skipped), lint, and doccheck, with 86% local combined coverage.
- **What cannot be said today:** that it is a multi-agent civilization, collective
  intelligence system, verifiable memory/governance platform, accurate PQC analyzer,
  benchmarked autonomous repair system, certified cryptographic implementation, or
  published research contribution. None of those capabilities or results exist yet.
- **Research priority:** close security gaps (Phase 1), build identity/audit/storage
  contracts (Phase 2), then memory/governance, extension/observability, PQC depth, and only
  then run the controlled benchmark (Phase 8) and write the paper (Phase 9). All numbers
  and claims must come from executed, reproducible data; all citations must be real and
  verified. Until then, every such claim is explicitly withheld.

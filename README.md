# Cloud Civilization

> **A human-gated autonomous repair pipeline for GitHub repositories.**
>
> یک خط لولهٔ ترمیم خودکار و انسان‌محور برای مخازن گیت‌هاب

[![CI](https://github.com/rahimira2/cloud-civilization/actions/workflows/ci.yml/badge.svg)](https://github.com/rahimira2/cloud-civilization/actions/workflows/ci.yml)
[![Release](https://github.com/rahimira2/cloud-civilization/actions/workflows/release.yml/badge.svg)](https://github.com/rahimira2/cloud-civilization/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/cloud-civilization.svg)](https://pypi.org/project/cloud-civilization/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Code style: ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

**Cloud Civilization turns declared, auditable Work Orders into tested pull requests — and stops at a human gate before anything is pushed.** It automates the mechanical parts (discovery, cloning, structural analysis, applying changes, running verification, reviewing, packaging a PR) while keeping human or agent judgment over *what* to change and *when* to publish.

It also ships a dependency-free **post-quantum cryptography (PQC)** toolkit: a scanner, migration planner, buildable Work Order scaffold, and real key/address/signature/encrypted-envelope operations with optional native backends.

> **خلاصه فارسی:** کلود سیویلیزیشن یک خط لولهٔ ترمیم خودکار و انسان‌محور برای مخازن GitHub است که تغییرات را از روی «Work Order»های قابل‌حسابرسی اعمال می‌کند، تست می‌گیرد و همیشه پیش از انتشار در دروازهٔ انسانی متوقف می‌شود. این پروژه همچنین یک جعبه‌ابزار پساکوانتومی بدون وابستگی اجباری برای اسکن، برنامهٔ مهاجرت و عملیات کلید، امضا و پوشش رمزنگاری‌شده ارائه می‌دهد.

---

## Table of Contents

- [What Is Cloud Civilization](#what-is-cloud-civilization)
- [Current Release](#current-release)
- [Proven Results](#proven-results)
- [Quick Start](#quick-start)
- [How It Works](#how-it-works)
- [Workflow Guide](#workflow-guide)
- [Command Reference](#command-reference)
- [Configuration and Environment](#configuration-and-environment)
- [Work Orders](#work-orders)
- [Post-Quantum Cryptography](#post-quantum-cryptography)
- [Trust, Governance, and Audit](#trust-governance-and-audit)
- [Workspace and Repository Layout](#workspace-and-repository-layout)
- [Safety Model](#safety-model)
- [Notifications and Container Sandbox](#notifications-and-container-sandbox)
- [Testing and CI](#testing-and-ci)
- [Limitations (Honest and Complete)](#limitations-honest-and-complete)
- [FAQ](#faq)
- [Reference Deployment and Scheduled Autonomy](#reference-deployment-and-scheduled-autonomy)
- [Contributing](#contributing)
- [Documentation](#documentation)
- [License](#license)
- [Links](#links)

---

## What Is Cloud Civilization

Cloud Civilization is an experimental multi-agent repair pipeline plus a deterministic Python CLI (`python -m civilization`, console script `civilization`). Agents or humans investigate repositories and declare a repair as a **Work Order**; the package executes that contract safely, tests it, audits it, and prepares a Pull Request for human approval.

| What most automation does | What Cloud Civilization does |
| :--- | :--- |
| Generates code with LLMs | **Executes declared, auditable Work Orders** |
| Pushes directly to `main` | **Stops at a human gate** — never pushes autonomously |
| Black-box changes | **Full traceability**: Blueprint → Work Order → Patch → Review → PR |
| One-shot runs | **Resumable pipeline** with per-target locks and a validated state machine |
| No memory | **Collective memory** of lessons, PR feedback, and patterns across runs |
| Ignores cryptography inventory | **PQC scan, plan, CBOM/SARIF, signed Work Orders, and reference crypto operations** |

> **Philosophy:** Deterministic automation for the mechanical parts; human/agent judgment for the creative parts. The Python package executes and audits — it does not "invent" repairs.

**What it is not:** a sandbox/VM replacement, a proof of correctness, an LLM, a package-update bot, or a production HSM. See [Limitations (Honest and Complete)](#limitations-honest-and-complete).

---

## Current Release

**v0.9.0 — PQC Hardening** · released **2026-12-26**

- PyPI: [cloud-civilization 0.9.0](https://pypi.org/project/cloud-civilization/0.9.0/) (wheel + sdist)
- GitHub: [Release v0.9.0](https://github.com/rahimira2/cloud-civilization/releases/tag/v0.9.0)
- Changelog: [`CHANGELOG.md`](CHANGELOG.md) · Upgrade notes: [`docs/UPGRADE.md`](docs/UPGRADE.md)

### Release Highlights

- **PQC policy and hardening** — `[pqc]` configuration (`require_native_backend`, `allowed_backends`, `require_signed_workorders`, `allow_reference_dem`, `allow_pq_ots`), global `--require-native` / `--allow-reference` overrides, fail-closed backend resolution, strict bounded JSON/base64 parsing, atomic symlink-safe writes, and optional encrypted v2 key files (`scrypt`/Argon2id + AES-256-GCM, passphrase via `CLOUD_CIVILIZATION_KEY_PASSPHRASE`).
- **Hybrid KEM v2 and envelope v2** — `hybrid-kem-v2` uses an X-Wing-style transcript-binding combiner with weak-X25519 rejection (address version 7); envelope v2 binds version, scheme, backend, AEAD, KDF, recipient fingerprint, ephemeral key, and KEM ciphertext; v1 envelopes still decrypt.
- **Hybrid Work Order signatures and hedged signing** — `pqc keygen-ed25519`, `cloud-civilization/workorder-signature/v2` with ML-DSA + Ed25519 over the same digest, repeatable ML-DSA/Ed25519 trust anchors for key rotation, fail-closed hybrid enforcement and v1 downgrade rejection; `--hedged` randomized ML-DSA signing with honest reporting.
- **Vector and differential testing** — an expanded subset of NIST ACVP FIPS 203/204 known-answer vectors (`tests/vectors/acvp_kat.json`), locally generated Wycheproof-style edge tests, and cross-backend differential tests run in a separate `native-pqc` CI job; this is regression testing, **not** ACVP/CAVP certification.
- **Richer scanner and CI artifacts** — dependency-manifest inventory, SSH config/key, legacy TLS/SSL, classical JWT algorithm config, and obsolete draft PQC name detectors; CycloneDX 1.6 CBOM (`--cbom`), SARIF 2.1.0 (`--sarif`), and `--fail-on` severity gating on `pqc scan`/`pqc plan`.
- **Benchmarks** — `pqc bench` wall-clock microbenchmarks for keygen/sign/verify and KEM operations (not a side-channel or constant-time evaluation).
- **Release automation** — tag-triggered or manually dispatched release workflow with verification, wheel/sdist smoke tests, provenance attestation, PyPI publishing (Trusted Publishing or `PYPI_API_TOKEN` fallback), and GitHub Release assets.

### Version History

| Version | Codename | Focus |
| :--- | :--- | :--- |
| **v0.9.0** | **PQC Hardening** | PQC policy + encrypted keys, ACVP KAT subset + differential tests, `hybrid-kem-v2` + envelope v2, hybrid ML-DSA + Ed25519 Work Orders, hedged signing, manifest/config/SSH/TLS scanner rules, CycloneDX CBOM + SARIF + `--fail-on`, `pqc bench` |
| v0.8.0 | Trust & Reproducibility | Docs checks, Work Order linting, release and package-install verification, Windows CI, commit/Work-Order-bound review approval, safe local demo, `.civilization.toml`, structured errors and logs |
| v0.7.0 | PQC Operations | Native backends (`pqcrypto`/PQClean, `oqs`/liboqs) with reference fallback; file-based keygen, addresses, signatures, authenticated KEM envelopes; ML-DSA-signed Work Orders enforced by Builder/Publisher when trust anchors are configured |
| v0.6.0 | PQC Foundation | Quantum-vulnerability scanner, migration planner, scaffold generator (`pqc scan\|plan\|draft\|fix`), reference toolkit |
| v0.5.0 | Focus Mode | Single-project focus, workspace locks, resume/cleanup |
| v0.4.0 | Draft Assistant | Draft skeleton + context pack, deeper review, Docker/Podman sandbox, categorized lessons, PR feedback, HTML reports, webhook/Telegram |

👉 **[Full Changelog](CHANGELOG.md)** · **[Upgrade Guide](docs/UPGRADE.md)**

---

## Proven Results

Seven upstream Pull Requests produced by the reference deployment — each traceable to a checked-in Work Order under [`workorders/`](workorders/):

| Repository | PR | Focus | Work Order |
| :--- | :--- | :--- | :--- |
| `cli/cli` | [#15397](https://github.com/cli/cli/pull/15397) | Validate full 40-char SHA, clarify help, add regression test | [`cli-cli`](workorders/cli-cli/workorder.json) |
| `ddo/fast` | [#28](https://github.com/ddo/fast/pull/28) | Fix unit flag validation, harden concurrency, add tests/CI | [`ddo-fast`](workorders/ddo-fast/workorder.json) |
| `epalmans/helpwanted` | [#2](https://github.com/epalmans/helpwanted/pull/2) | Harden dependency URL parsing, add tests/CI | [`epalmans-helpwanted`](workorders/epalmans-helpwanted/workorder.json) |
| `frozzare/helpwanted` | [#1](https://github.com/frozzare/helpwanted/pull/1) | Modernize to Go modules, fix queries, add tests/CI | [`frozzare-helpwanted`](workorders/frozzare-helpwanted/workorder.json) |
| `laurandarius/Issues-Hunt` | [#8](https://github.com/laurandarius/Issues-Hunt/pull/8) | Extract search helpers, add tests, CI, license | [`laurandarius-Issues-Hunt`](workorders/laurandarius-Issues-Hunt/workorder.json) |
| `m0nt4ld0/crucigrama` | [#61](https://github.com/m0nt4ld0/crucigrama/pull/61) | Fix print/view-answers bugs, add tests/CI/license | [`m0nt4ld0-crucigrama`](workorders/m0nt4ld0-crucigrama/workorder.json) |
| `ShinNoNoir/twitterwebsearch` | [#17](https://github.com/ShinNoNoir/twitterwebsearch/pull/17) | Modernize to Python 3, handle non-JSON, add tests/CI | [`ShinNoNoir-twitterwebsearch`](workorders/ShinNoNoir-twitterwebsearch/workorder.json) |

---

## Quick Start

### Prerequisites

| Tool | Required? | Purpose |
| :--- | :---: | :--- |
| Python 3.10+ | ✅ | Runtime (CI runs Python 3.10 and 3.12 on Ubuntu and Windows) |
| Git | ✅ | Repository operations |
| [GitHub CLI (`gh`)](https://cli.github.com/) | ✅ for GitHub commands | `gh auth login`; search, clone helpers, fork/PR operations, PR feedback |
| `graphify` CLI | ⭕ optional | Graph-backed analysis (falls back to `git clone` + structural scan) |
| Docker or Podman | ⭕ optional | `--container-sandbox` isolation |
| `pqcrypto` / `oqs` / `cryptography` | ⭕ optional | Native PQC backends, AES-256-GCM, Ed25519, encrypted keys |

Offline commands such as `demo`, `pqc`, `workorder lint`, `doccheck`, and `config show` do not need `gh` or network access.

### Installation

```bash
# Option A: install from PyPI (zero mandatory runtime dependencies)
python -m pip install cloud-civilization
civilization --help

# Option B: editable clone for development (includes pytest + ruff)
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization
python -m pip install -e ".[dev]"
python -m civilization doctor

# Optional native PQC backend and crypto helpers (never required for core or CI)
python -m pip install -e ".[pqc,crypto]"                # local checkout
python -m pip install "cloud-civilization[pqc,crypto]"  # PyPI install
```

> **Zero mandatory runtime dependencies** — `dependencies = []` in [`pyproject.toml`](pyproject.toml). Without extras, PQC operations use the pure-Python reference fallback.

### Run Without Installing

From the repository root:

```bash
python -m civilization --help
python -m civilization doctor
```

### Safe Local Demo (No GitHub, No Push)

```bash
# Creates a synthetic repo in a throwaway workspace, applies a Work Order with
# the real Builder, runs tests + Reviewer, and writes HTML reports.
python -m civilization demo --workspace /tmp/civilization-demo
python -m civilization demo --workspace /tmp/civilization-demo --json
```

The demo never configures a remote or pushes. Re-running in the same workspace is allowed only for demo-generated directories (it refuses to overwrite non-demo directories).

![Safe local demo: Builder -> Reviewer -> HTML report, no push](docs/assets/demo.svg)

---

## How It Works

```mermaid
flowchart LR
    S[SCOUT<br/>gh search] -->|candidate repos| A[ARCHITECT<br/>clone + graphify + scan]
    A -->|Completion Blueprint| H[HUMAN or AGENT<br/>authors Work Order]
    H -->|workorder.json| B[BUILDER<br/>apply + verify + commit]
    B -->|branch + patch| R[REVIEWER<br/>diff + full-file scan + tests]
    R -->|REQUEST_CHANGES| B
    R -->|APPROVE| G{HUMAN GATE<br/>awaiting_human_approval}
    G -->|publish --approved| P[PUBLISHER<br/>fork + force-with-lease + PR]
    P --> PR[Pull Request]
    Q[PQC toolkit<br/>scan + plan + signed Work Orders] -.-> H
    A -.-> M[(Collective Memory)]
    B -.-> M
    R -.-> M
    P -.-> M
    L[LOOP or scheduler] -.-> S
    L -.-> A
```

**The deterministic boundary**

| Concern | Owner |
| :--- | :--- |
| Decide *what* to repair and write the Work Order | Human or agent |
| Validate, apply, verify, roll back, commit, patch | Builder (deterministic) |
| Scan changed files, run tests, return a verdict | Reviewer (deterministic heuristics + commands) |
| Enforce state machine, locks, resume, stop at human gate | Orchestrator (deterministic) |
| Push branch and open/update PR | Publisher **after explicit approval and all gates** |
| PQC inventory, migration plan, signed Work Order | PQC toolkit (advisory artifacts, same gates still apply) |

---

## Workflow Guide

### Step 0 — Doctor, Init, and Config

```bash
python -m civilization --version
python -m civilization init .            # optional starter .civilization.toml
python -m civilization doctor
python -m civilization doctor --fix      # safe repairs only
python -m civilization config show
```

`init [directory] [--force]` writes a commented `.civilization.toml` starter (validated, secret-free) and creates the workspace/memory directories; it refuses to overwrite an existing config without `--force`. `doctor` checks Python, Git, `gh`, `gh auth`, `graphify`, optional container engine, workspace, memory, Work Order validity, and runs a quick backend-aware PQC self-test. `doctor --fix` only applies safe repairs (create missing workspace/memory directories, initialize a missing memory ledger, remove a leftover probe); existing or corrupt data is never overwritten. `config show [--json]` prints the effective `.civilization.toml` configuration with secrets masked.

### Step 1 — Scout Candidates

```bash
python -m civilization scout --query "label:help-wanted" --limit 5
python -m civilization scout --query "label:help-wanted" --limit 5 --json
```

Searches GitHub via `gh search repos` and prints candidate repositories. Scout failures are logged and return an empty result.

### Step 2 — Analyze a Target (Architect)

```bash
python -m civilization analyze https://github.com/<owner>/<repo> --name <short-name>
```

Clones the repository into `workspace/<short-name>/`, runs `graphify` when available (otherwise falls back to a git clone + structural scan), detects gaps/stubs/TODOs, and writes:

- `workspace/<short-name>-blueprint.json` — summary, statistics, identified gaps, proposed steps, evidence, graph signals, and relevant lessons.
- `workspace/<short-name>/graphify-out/graph.json` — optional structural graph.

### Step 3 — Draft Assistant (Optional)

```bash
python -m civilization draft <short-name>
python -m civilization draft <short-name> --no-feedback
```

Writes a Work Order skeleton to `workspace/<short-name>-workorder-draft.json` (`files: []`, `commands: []`, `draft: true`, `pr_draft: true`, plus context) and a Markdown context pack to `workspace/<short-name>-context-pack.md` (gaps, steps, evidence, relevant lessons, PR feedback unless `--no-feedback`, and PQC scan/plan context when artifacts exist).

A human or agent then writes the final Work Order at `workorders/<short-name>/workorder.json`.

### Step 4 — Author and Validate the Work Order

```bash
# Structural + path + template + size/protected-file validation; no clone, no execution
python -m civilization workorder lint workorders/<short-name>/workorder.json --json

# Optional helpers: scaffold a skeleton, diff two Work Orders, dump the JSON Schema
python -m civilization workorder new <short-name> --repo-url https://github.com/<owner>/<repo>
python -m civilization workorder diff old.json new.json --json
python -m civilization workorder schema --output schema/workorder.schema.json

# Inspect the Builder plan without mutations
python -m civilization build workorders/<short-name>/workorder.json --dry-run
```

Use `workorder lint --no-check-sources` to skip checking that `from` templates exist on disk. `workorder new` writes a non-buildable skeleton (empty `files`/`commands`) and refuses to overwrite without `--force`. `workorder diff` exits `0` when the two Work Orders are equal and `1` when they differ. `workorder schema` prints or writes the draft 2020-12 schema (`schema/workorder.schema.json`). See [Work Orders](#work-orders) and [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md).

### Step 5 — Build and Verify

```bash
# Sandboxed verification (allowlisted commands, isolated HOME/TMP, env scrubbing)
python -m civilization build workorders/<short-name>/workorder.json --sandbox

# Network-isolated container verification (hardened flags, allowlist enforced)
python -m civilization build workorders/<short-name>/workorder.json \
  --container-sandbox --container-image python:3.12-slim

# Fail closed unless the container sandbox is active (no host execution)
python -m civilization build workorders/<short-name>/workorder.json \
  --security-policy strict --container-sandbox

# Optional signed-Work-Order trust anchors (fail closed if invalid)
python -m civilization build workorders/<short-name>/workorder.json \
  --sandbox \
  --workorder-pubkey keys/wallet.public.json \
  --workorder-ed25519-pubkey keys/signer-ed.public.json
```

The Builder writes only declared paths inside the clone, runs declared verification commands (outside or inside the sandbox), rolls back on failure, commits only after verification passes, and emits `<name>-<branch>.patch` plus `<name>-build-report.json`. Use `--allow-command NAME` (repeatable) to extend the sandbox allowlist.

### Step 6 — Review

```bash
python -m civilization review <short-name> --base auto --sandbox \
  --test-command "pytest -q" --test-command "ruff check ." \
  --workorder workorders/<short-name>/workorder.json
```

The Reviewer:

- Scans the **full contents** of every changed file (up to 512 KiB, skipping binaries) for secrets and risky patterns, not only diff hunks.
- Checks scope, hygiene, metadata, and stored PR feedback.
- Runs verification commands (all Work Order commands when invoked through the Orchestrator).
- Writes `<name>-review-report.json` with findings, test results, verdict, and commit-bound approval fields (`head_commit`, `base_commit`, `workorder_sha256`).

Exit codes: `0` = `APPROVE`, `2` = `REQUEST_CHANGES`, `1` = fatal error or sandbox/container policy rejection.

### Step 7 — Orchestrate, Resume, Retry

```bash
# analyze -> build -> review -> stop at awaiting_human_approval
python -m civilization orchestrate --repo-name <short-name> --base auto --sandbox

# Resume from the last good stage (retry is an alias)
python -m civilization resume <short-name>
python -m civilization retry <short-name>
python -m civilization orchestrate --repo-name <short-name> --resume
```

Useful flags: `--force-analyze`, `--workorder <path>`, `--allow-command`, container flags, `--force-unlock`, `--lock-stale-seconds`, and repeatable `--workorder-pubkey` / `--workorder-ed25519-pubkey`.

The Orchestrator holds a per-target lock in `workspace/.locks/<name>.lock`, persists pipeline state, writes reports/dashboard and optional notifications, and **always stops at `awaiting_human_approval`**. It exits `0` only when the pipeline reaches that state.

### Step 8 — Publish (Human Gate)

```bash
# Inspect the publication plan first (never pushes)
python -m civilization publish <short-name> --approved --dry-run

# Publish after explicit human approval
python -m civilization publish <short-name> --approved

# Optional PR metadata
python -m civilization publish <short-name> --approved \
  --draft --label needs-triage --reviewer <login> --auto-rebase
```

An existing open PR for the same head branch is updated unless `--no-update-existing` is passed; merged or closed PRs cause a refusal to avoid duplicates. Publishing requires approval — `--approved` in the default `legacy` mode, or a verified signed review + human approval attestation in `[governance] mode = "governed"`/`"governed-strict"` (see [Trust, Governance, and Audit](#trust-governance-and-audit)) — a clean working tree, the expected branch, an `APPROVE` review bound to the current commit/base/Work Order, and every gate listed in [Safety Model](#safety-model). Trust anchors (`--workorder-pubkey` / `--workorder-ed25519-pubkey` or env vars) enforce signed Work Orders fail-closed.

### Step 9 — Pull Request Feedback Loop

```bash
python -m civilization feedback <short-name>
python -m civilization feedback <short-name> --upstream owner/repo --pr-number 123
```

Fetches PR comments/reviews into `workspace/<short-name>-pr-feedback.json`. The next `analyze`, `draft`, and `review` cycle consumes the feedback; when changes are requested, the Draft Assistant switches to follow-up branch naming.

### Step 10 — Status, Reports, Cleanup, Docs and Config

```bash
python -m civilization status
python -m civilization status <short-name> --json
python -m civilization explain <short-name>
python -m civilization status --prometheus
python -m civilization status --watch --interval 5 --dashboard --iterations 12
python -m civilization report <short-name>
python -m civilization cleanup <short-name>
python -m civilization cleanup
python -m civilization doccheck --json
python -m civilization config show --json
python -m civilization completion bash   # or zsh / powershell
```

- `status` summarizes pipeline/build/review/PR/PQC state and the next action per target; `--watch` refreshes, `--dashboard` writes `dashboard.html`, and `--prometheus` prints Prometheus text exposition metrics (`civilization_targets`, `civilization_status_targets`, `civilization_pqc_risk_targets`, `civilization_target_info`, `civilization_target_artifact`, and finding counters).
- `explain <name>` shows one target's state, artifacts, Work Order/lock status, PQC risk, and suggested next commands (`--json` for machines).
- `completion bash|zsh|powershell [--output <file>]` prints a static completion script generated from the CLI parser; no extra dependency is required.
- `report <name>` writes `<name>-report.html` (including a PQC section when artifacts exist); omitting the name refreshes the dashboard only.
- `cleanup [name]` removes `.sandbox/`, stale locks (older than `--stale-seconds`, default 6 hours), and stray `*.tmp` files; reports freed bytes.
- `doccheck` validates internal Markdown links/anchors, version consistency between `pyproject.toml` and `civilization/__init__.py`, and that every top-level CLI command is documented.
- `config show` prints effective configuration with secrets masked.

### Step 11 — Autonomous Sweep and Focus Mode

```bash
# One Scout -> filter -> analyze sweep; runs pipeline when a Work Order exists
python -m civilization loop --limit 10 --max-targets 1

# Persist focus on one project (written to workspace/focus.json)
python -m civilization focus https://github.com/<owner>/<repo>
python -m civilization focus                    # show active focus
python -m civilization focus --clear            # return to GitHub discovery
python -m civilization loop                     # process only the focused repo
python -m civilization loop --only owner/repo   # one-off override, not saved
python -m civilization loop --no-focus          # ignore saved focus this sweep
python -m civilization loop --limit 10 --parallel 4  # process up to 4 candidates at once
```

Normal sweeps skip archived, oversized (`--max-size-kb`), and known repositories, then stop at `awaiting_builder_work_order` when no Work Order exists. A focused sweep skips Scout and reprocesses that single repository on every sweep by design. `--parallel N` (1–16, default 1) analyzes/builds up to `N` fresh candidates concurrently; each target keeps its own workspace lock and collective-memory updates are serialized. The reported `selected` order stays deterministic. Focus and parallelism never bypass Builder, Reviewer, or human approval gates.

### Step 12 — Collective Memory

```bash
python -m civilization memory summary
python -m civilization memory show <short-name>
python -m civilization memory add-lesson <short-name> "Lesson text" \
  --category security --language python --tag tokens
python -m civilization memory search "token" --category security --language python --limit 5
python -m civilization memory sync <short-name>
python -m civilization memory sync-all
```

Memory lives in `memory/civilization-memory.json` and `memory/LESSONS.md` (override the directory with `CLOUD_CIVILIZATION_MEMORY_DIR`). Lessons are enriched with inferred or explicit `category`, `language`, and `tags`; highest-scoring relevant lessons are injected into blueprints, review reports, drafts, and context packs. PQC reads are summarized into memory too.

---

## Command Reference

| Command | Purpose |
| :--- | :--- |
| `version` | Print the package version (`--version` is a global alias; `--json` supported) |
| `init` | Write a starter `.civilization.toml` and create workspace/memory directories (`[directory]`, `--force`, `--json`) |
| `scout` | Search GitHub for candidate repositories (`--query`, `--limit`) |
| `analyze` | Clone, optionally graph-map, structurally scan, and emit a Completion Blueprint (`--name`) |
| `draft` | Generate a draft Work Order skeleton and context pack (`--output`, `--no-feedback`) |
| `workorder lint` | Validate Work Order structure, safe paths, template sources, size/protected rules (`--no-check-sources`, `--json`) |
| `workorder new` | Create a starter Work Order skeleton (`--repo-url`, `--branch`, `--commit-message`, `--output`, `--force`) |
| `workorder diff` | Show recursive field differences between two Work Orders (`--json`; exit `0` equal, `1` different) |
| `workorder schema` | Print or write (`--output`) the Work Order JSON Schema (draft 2020-12) |
| `build` | Apply a Work Order, run verification, roll back on failure, commit and emit patch/report (`--dry-run`, `--sandbox`, `--allow-command`, container flags, trust anchors) |
| `review` | Audit a Builder branch with diff + full-file scans and test commands (`--base`, `--workorder`, `--test-command`, `--test-timeout`, sandbox/container flags) |
| `orchestrate` | Run analyze → build → review and stop at the human gate (`--repo-name`, `--resume`, `--force-analyze`, lock and trust-anchor flags) |
| `resume` / `retry` | Resume an interrupted or failed pipeline from its last good stage (aliases) |
| `approve` | Sign a human approval attestation for a reviewed branch (governed modes; `--ttl`, `--expires-at`, `--nonce`) |
| `publish` | Publish a reviewed branch as a PR after `--approved` and all gates (`--dry-run`, `--draft`, `--label`, `--reviewer`, `--auto-rebase`, `--no-update-existing`, trust anchors) |
| `feedback` | Fetch PR comments/reviews for the next cycle (`--upstream`, `--pr-number`) |
| `status` | Workspace-wide status and next action per target (`--json`, `--watch`, `--interval`, `--iterations`, `--dashboard`, `--prometheus`) |
| `explain` | Explain one target's state, artifacts, Work Order/lock, PQC risk, and suggested commands (`--json`) |
| `report` | Write `<name>-report.html` and `dashboard.html` |
| `cleanup` | Remove sandboxes, stale locks, and `*.tmp` files for all or one target (`--stale-seconds`) |
| `loop` | Run one Scout sweep, or process the focused project (`--limit`, `--max-targets`, `--max-size-kb`, `--query`, `--only`, `--no-focus`, `--parallel N`) |
| `focus` | Show, set, or clear the persisted single-project focus (`--name`, `--clear`) |
| `pqc` | Post-quantum toolkit: `scan`, `plan`, `draft`/`fix`, `bench`, `backend`, `selftest`, `keygen`, `keygen-ed25519`, `address`, `sign`, `verify`, `encrypt`, `decrypt`, `sign-workorder`, `rekey-workorder`, `verify-workorder` |
| `memory` | Collective memory: `summary`, `show`, `search`, `add-lesson`, `sync`, `sync-all` |
| `identity` | Identity, roles, quotas, and trust anchors: `init`, `create-principal`, `create-agent`, `assign-role`, `set-status`, `set-quotas`, `add-key`, `trust-add`, `trust-revoke`, `trust-list`, `list`, `show`, `validate`, `keygen` |
| `ledger` | Append-only hash-chained audit ledger: `verify` (`--anchor`), `head`, `show`, `checkpoint`, `anchor-export`, `anchor-verify`, `anchor-show` |
| `governance` | Governance administration: `migrate` (`--target-mode governed\|governed-strict`, `--dry-run`, `--apply`, `--admin`, `--config`) |
| `doctor` | Toolchain, authentication, workspace, memory, Work Order, and quick PQC diagnostics (`--fix` for safe repairs) |
| `completion` | Print or write (`--output`) a shell completion script (`bash`, `zsh`, `powershell`) |
| `demo` | Safe offline end-to-end demo on a synthetic repository (real Builder + Reviewer + HTML report; never pushes) |
| `doccheck` | Verify Markdown links/anchors, version consistency, and documented CLI coverage (`[root]`, `--json`) |
| `config show` | Print effective `.civilization.toml` configuration (`--config`, `--json`) |

### Global Options

| Option | Description |
| :--- | :--- |
| `--version` | Print `civilization <version>` and exit (same as the `version` command) |
| `--workspace <dir>` | Workspace root for clones and artifacts (default: `workspace/`; env `CLOUD_CIVILIZATION_WORKSPACE`) |
| `--json` | Machine-readable JSON output on stdout (logs go to stderr) |
| `--verbose` | Verbose logging |
| `--log-format text\|json` | Text or structured JSON log lines (env `CLOUD_CIVILIZATION_LOG_FORMAT`, config `log_format`) |
| `--require-native` | Require an installed native PQC backend and fail closed (config `pqc.require_native_backend`) |
| `--allow-reference` | Allow the pure-Python reference backend for one invocation even when policy disables it |
| `--actor <id>` | Registered actor id for signed reviews/approvals, identity administration, and ledger checkpoints |
| `--signing-key <path>` | Secret key JSON used to sign attestations, ledger events, or checkpoints |
| `--governance-mode legacy\|governed\|governed-strict` | Override `[governance] mode` for one invocation |
| `--approval-policy-version <ver>` | Override `governance.approval_policy_version` |
| `--checkpoint-interval <n>` | Override `governance.checkpoint_interval` |
| `--allow-reference-signatures` | Allow non-production reference ML-DSA for attestations/ledger (rejected in governed-strict) |
| `--approval-ttl-seconds <n>` | Default approval expiry in seconds (override `governance.approval_ttl_seconds`; `0` requires explicit expiry) |

### Exit Codes and JSON Output

| Command | Exit codes |
| :--- | :--- |
| `version`, `init`, `completion`, `explain` | `0` success; `1` user-facing error (e.g. `init` refuses to overwrite without `--force`, `explain` unknown target) |
| `scout`, `analyze`, `loop`, `status`, `focus` | `0` success; `1` user-facing error or invalid focus file (Scout failures are logged and return an empty result) |
| `doctor` | `0` required checks pass (warnings allowed); `1` required check fails |
| `build` | `0` for `committed`, `no_changes`, or `dry_run`; `1` for validation, sandbox/container policy, runtime, size/binary, or verification failures |
| `review` | `0` `APPROVE`; `2` `REQUEST_CHANGES`; `1` fatal error or sandbox/container policy rejection |
| `orchestrate`, `resume`, `retry` | `0` only for `awaiting_human_approval`; `1` any other terminal status or live lock conflict |
| `publish` | `0` published, dry-run, or already-published; `1` gate refusal, advanced base without `--auto-rebase`, duplicate PR, or command failure |
| `draft`, `cleanup`, `report`, `feedback`, `memory`, `demo`, `config show` | `0` success; `1` error |
| `workorder lint`, `doccheck` | `0` valid/pass; `1` invalid/violations |
| `workorder new`, `workorder schema` | `0` success; `1` error (`workorder new` refuses to overwrite without `--force`) |
| `workorder diff` | `0` Work Orders are equal; `1` they differ or an input is invalid |
| `approve`, `identity`, `ledger`, `governance` | `0` success; `1` authorization/attestation/ledger/governance error (`ledger anchor-verify` and `ledger verify --anchor` also exit `1` on anchor mismatch/invalid anchor) |
| `pqc` | Most subcommands: `0` success, `1` error. `scan`/`plan` also exit `1` when `--fail-on` triggers (outputs still written). `verify`/`verify-workorder`: `0` valid, `1` invalid/error. `selftest`: `0` all pass, `1` failure |

With `--json`, successful results are printed to stdout. User-facing errors use:

```json
{
  "status": "error",
  "ok": false,
  "error": "...",
  "error_type": "...",
  "error_code": "...",
  "hint": "...",
  "next_action": "...",
  "command": "...",
  "run_id": "..."
}
```

JSON log lines include `timestamp`, `level`, `component`, `message`, and `run_id`.

---

## Configuration and Environment

### `.civilization.toml`

Optional project-root configuration, auto-detected from the current directory or the project root (`config show --config <path>` for an explicit file). Missing file means defaults apply.

```toml
# Defaults shown; every key is optional.
workspace = "workspace"       # unset = <repo>/workspace (or --workspace / env)
base = "auto"                 # base branch policy for review/publish
command_timeout = 600         # seconds per Builder command
test_timeout = 600            # seconds per Reviewer test command
log_format = "text"           # "text" or "json"

[publish]
auto_rebase = false
draft = false
labels = []                   # default: no labels added to new PRs
reviewers = []                # default: no reviewers requested

[review]
sandbox = false
container_sandbox = false
# container_image = "python:3.12-slim"  # unset = Work Order default
container_engine = "auto"     # "auto", "docker", or "podman"

[security]
execution_policy = "default"    # "default", "require-sandbox", or "strict"
require_sandbox = false         # fail closed unless commands run in the container sandbox
allow_external_templates = false  # opt-in for legacy files[].from outside the Work Order dir
plugins_enabled = false         # opt-in for third-party reviewer/scanner entry points
plugin_allowlist = []           # distribution names (optional "name==version") allowed to load
legacy_host_acknowledged = false  # explicit ack for host execution under require-sandbox
allow_unverified_signatures = false  # explicit ack for unverified signatures in governed flows

[pqc]
profile = "default"             # "default" or "strict" (strict = native + signed + verified)
require_native_backend = false  # true: never fall back to reference backend
allowed_backends = []           # subset of ["reference", "pqcrypto", "oqs"]; empty = all
require_signed_workorders = false  # true: Builder/Publisher require a trusted Work Order key
require_verified_signatures = false  # true: signed-but-unverified Work Orders fail closed
allow_unverified_signatures = false  # explicit ack when verified signatures are required
allow_reference_dem = true      # false: require aes-256-gcm envelopes
allow_pq_ots = true             # false: disable the one-time reference-only scheme

[governance]
mode = "legacy"                  # "legacy", "governed", or "governed-strict"
approval_policy_version = "cloud-civilization/approval-policy/v1"
checkpoint_interval = 25         # signed ledger checkpoint interval (0 disables periodic)
allow_reference_signatures = false  # non-production reference ML-DSA (forbidden in strict)
approval_ttl_seconds = 86400     # default approval expiry (0 requires explicit expiry/ttl)
```

- Unknown keys, wrong types, invalid values, and conflicting PQC policy fail loudly with a structured error and hint.
- **Secrets are rejected in config files** (keys or values matching token/password/secret/private-key patterns). Use environment variables or key files. `config show` also masks secret-like values defensively.
- The PQC defaults keep backward compatibility; for production or governed/automation flows use `[pqc] profile = "strict"` (or `--pqc-profile strict`), or enable `require_native_backend` (or a restrictive `allowed_backends`), `allow_reference_dem = false`, `require_signed_workorders = true`, `require_verified_signatures = true`, and `allow_pq_ots = false`.
- The `[security]` defaults also keep backward compatibility (legacy host execution with a recorded warning). Use `execution_policy = "require-sandbox"` or `"strict"`, keep plugins disabled, and leave `allow_external_templates` off unless you trust the Work Order author.

### Environment Variables

| Variable | Used by | Purpose |
| :--- | :--- | :--- |
| `CLOUD_CIVILIZATION_HOME` | All commands | Explicit base directory (`workspace/`, `memory/`, etc.) for installed runs; overrides source-checkout/per-user detection and never falls back to the current working directory |
| `CLOUD_CIVILIZATION_WORKSPACE` | All commands | Workspace directory (overridden by `--workspace`) |
| `CLOUD_CIVILIZATION_MEMORY_DIR` | Memory commands | Collective memory ledger directory (default `memory/`) |
| `CLOUD_CIVILIZATION_STATE_DIR` | Identity/ledger/attestations/governance | Trust state directory (default `<repo>/.civilization`) |
| `CLOUD_CIVILIZATION_LOG_FORMAT` | All commands | `text` or `json` log line format |
| `CLOUD_CIVILIZATION_SECURITY_POLICY` | Builder/Reviewer/Orchestrator | `default`, `require-sandbox`, or `strict` execution isolation policy (CLI flags win) |
| `CLOUD_CIVILIZATION_ACKNOWLEDGE_LEGACY_HOST` | Builder/Reviewer/Orchestrator | `true` explicitly acknowledges host execution under `require-sandbox` (recorded in reports) |
| `CLOUD_CIVILIZATION_ENABLE_PLUGINS` | Review/`pqc scan` | `true` opts in to third-party plugin entry points (still requires an allowlist) |
| `CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST` | Review/`pqc scan` | Comma-separated plugin distribution allowlist (optional `name==version` pins) |
| `CLOUD_CIVILIZATION_CONTAINER_ENGINE` | Builder/Reviewer/Orchestrator | `auto`, `docker`, or `podman` when container sandbox is enabled |
| `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` | Orchestrator/Publisher | JSON POST to this URL on terminal pipeline status and publication |
| `CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID` | Orchestrator/Publisher | Short Telegram message on the same events |
| `CLOUD_CIVILIZATION_KEY_PASSPHRASE` | PQC commands | Passphrase for encrypted v2 key files (never pass secrets on the command line) |
| `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` | `build`, `orchestrate`, `resume`/`retry`, `publish` | Trusted ML-DSA public key JSON path(s); multiple paths separated by `os.pathsep` (`:` POSIX, `;` Windows) |
| `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY` | Same commands | Trusted Ed25519 public key JSON path(s) for hybrid v2 Work Orders; `os.pathsep`-separated |

> GitHub CLI authentication uses `gh auth login` (or its own `GH_TOKEN`/`GITHUB_TOKEN`). Builder/Reviewer/Publisher commands run with credential-like variables scrubbed from their environment.

---

## Work Orders

A **Work Order** is the auditable contract between an author and the deterministic Builder. It lives at `workorders/<repo_name>/workorder.json` with optional template files next to it.

```json
{
  "repo_name": "example",
  "target_repo": "https://github.com/owner/example",
  "branch": "civilization/fix-greeting",
  "commit_message": "Fix greeting typo\n\n- Correct the greeting returned by greet()\n- Add a regression test",
  "files": [
    {
      "path": "src/app.py",
      "content": "def greet():\n    return 'hello'\n"
    },
    {
      "path": "tests/test_app.py",
      "from": "test_app.py"
    }
  ],
  "commands": ["python -m unittest discover -s tests -q"],
  "command_timeout": 300,
  "sandbox": true
}
```

| Field | Notes |
| :--- | :--- |
| `repo_name` | Required; plain directory name of the workspace target |
| `branch`, `commit_message` | Required; branch name is validated, commit message must be non-empty (first line becomes fallback PR title) |
| `files[]` | Each entry has `path` plus exactly one of inline `content` or `from` (template path resolved relative to the Work Order directory and contained inside it by default) |
| `delete[]` | Repository-relative paths removed with `git rm -r`; must not overlap written files |
| `commands[]` | Verification commands; non-empty strings; default `[]` |
| `target_repo`, `fork_name` | Upstream GitHub URL and optional fork repo name for publishing |
| `pr_title`, `pr_body`, `pr_draft`, `pr_labels`, `pr_reviewers` | Pull Request metadata |
| `sandbox`, `allowed_commands`, `container_sandbox`, `container_image`, `container_engine` | Command isolation settings |
| `allow_protected_files` | Default `false`; protected files (CI workflows, manifests, lockfiles, requirements, Dockerfiles, Makefiles) are refused unless `true` |
| `max_file_size_kb` | Default `1024`; binary content (NUL bytes) is always rejected |
| `command_timeout` | Default `600` seconds per command |
| `signature` | Optional ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2) signature over the Work Order and `from` templates |

- At least one entry in `files` or `delete` is required; empty Work Orders are rejected. `workorder new` intentionally writes a non-buildable skeleton (empty `files`/`commands`) for a human or agent to complete.
- Paths are validated before any mutation: relative only, no `.`/`..`, no NUL bytes, no duplicates/conflicts, must resolve inside the repository.
- `files[].from` templates must resolve inside the Work Order directory by default (absolute/drive/UNC paths, `..`, and symlink escapes are rejected). Trusted legacy Work Orders can opt in with `--allow-external-templates` or `[security] allow_external_templates = true`; the opt-in emits a warning and is recorded as `allow_external_templates` / `external_templates` in reports.
- JSON Schema (draft 2020-12) for editors and validation: [`schema/workorder.schema.json`](schema/workorder.schema.json), regenerated with `workorder schema --output schema/workorder.schema.json`. Structural and template checks still happen in `civilization.workorder.validate_work_order`.
- Use [`tools/fix_workorder.py`](tools/fix_workorder.py) to inline `from` templates into a self-contained Work Order; use `workorder diff` to review changes between two Work Orders.
- Full field reference, validation messages, execution semantics, and examples: [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md).

---

## Post-Quantum Cryptography

`pqc` is a deterministic, workspace-aware toolkit for blockchains, non-wallets/custodial wallets, smart contracts, and general codebases. It does not change the pipeline state machine; PQC artifacts are advisory and still pass through Builder, Reviewer, and the human gate.

> [!WARNING]
> **The pure-Python reference toolkit in [`civilization/pqcrypto.py`](civilization/pqcrypto.py) is for tests, education, and migration scaffolding. It is NOT constant-time, has NOT been independently audited, and is NOT FIPS/ACVP certified.** The test suite runs an expanded subset of NIST ACVP FIPS 203/204 known-answer vectors (`tests/vectors/acvp_kat.json`) and locally generated Wycheproof-style edge tests as regression checks — not full ACVP/CAVP validation or a conformance suite. **Do NOT use the reference implementation to protect real funds.** Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) are not FIPS-validated merely by being installed. Use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or a vendor HSM/KMS with FIPS 203/204 support in production.

### PQC at a Glance

```bash
# Backends and self-test
python -m civilization pqc backend --json
python -m civilization pqc selftest --quick
python -m civilization pqc selftest --backend auto --json

# Keys, addresses, signatures
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet --json
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet \
  --encrypt --kdf scrypt --json
python -m civilization pqc keygen-ed25519 --out keys --name signer-ed --json
python -m civilization pqc address --key keys/wallet.public.json --hrp pqc --json
python -m civilization pqc address --decode pqc1... --json
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin \
  --output tx.sig --context wallet --hedged --json
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin \
  --signature tx.sig --context wallet --json

# Authenticated envelopes (KEM + AEAD)
python -m civilization pqc keygen --scheme hybrid-kem-v2 --out keys --name vault --json
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin \
  --output envelope.json --aad vault-1 --aead auto --envelope-version auto --json
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json \
  --output secret.bin --aad vault-1 --json

# Scanner, migration planner, CI artifacts, benchmarks
python -m civilization pqc scan <path> --output report.json \
  --cbom cbom.json --sarif results.sarif --fail-on never --json
python -m civilization pqc plan <path> --output plan.json \
  --markdown plan.md --html plan.html \
  --cbom cbom.json --sarif results.sarif --fail-on high --json
python -m civilization pqc bench --quick --json

# Buildable migration Work Order scaffold and signatures
python -m civilization pqc draft <path> --output workorder.json \
  --sign-key keys/wallet.secret.json --ed25519-key keys/signer-ed.secret.json --hedged
python -m civilization pqc fix <path>        # alias for pqc draft
python -m civilization pqc sign-workorder workorder.json \
  --key keys/wallet.secret.json --ed25519-key keys/signer-ed.secret.json --json
python -m civilization pqc verify-workorder workorder.json \
  --key keys/wallet.public.json --ed25519-key keys/signer-ed.public.json --json
python -m civilization pqc rekey-workorder workorder.json \
  --key keys/new-wallet.secret.json --ed25519-key keys/new-signer-ed.secret.json \
  --old-key keys/wallet.public.json --old-ed25519-key keys/signer-ed.public.json --json
```

All subcommands accept `--json`; errors exit `1` and emit `{"status": "error" | "invalid", ...}`. `pqc scan` and `pqc plan` also exit `1` when `--fail-on` is triggered while still writing outputs.

👉 **Complete guide:** [`docs/PQC.md`](docs/PQC.md) — policy details, formats, scanner rules, envelope v2 transcript, integrations, production guidance, and honest limitations.

### Backends

| Backend | Source | Schemes | Notes |
| :--- | :--- | :--- | :--- |
| `reference` | `civilization/pqcrypto.py` | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87`, `pq-ots` | Always available; pure Python; **not constant-time, not audited, not FIPS-validated** |
| `pqcrypto` | Optional `pqcrypto` package (PQClean C) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native keygen/encaps/sign; OS randomness; ML-DSA signing is always hedged |
| `oqs` | Optional `oqs` package (liboqs) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native; ML-DSA context requires adapter support |

**Selection rules (`resolve_backend`):**

- `auto` → tries permitted `pqcrypto`, then `oqs`, then falls back to `reference` when policy allows.
- `native` → requires a permitted, installed native backend; fails otherwise.
- Explicit backend names must be available and allowed by policy, otherwise errors include the install hint or policy reason.
- ML-KEM-768 and ML-DSA-44/65/87 keys, ciphertexts, and signatures are **byte-compatible** across backends (FIPS 203/204). `hybrid-kem` and `hybrid-kem-v2` share key/ciphertext sizes and combine reference X25519 with the backend's ML-KEM-768.
- Deterministic test seeds (`seed=...`) and explicit signing randomness (`rnd=...`) are **reference-only**.
- Native ML-DSA signing is always hedged; reference signing is deterministic by default and hedged with `--hedged` (`deterministic=False`). Reports record `hedged`, `deterministic`, and `hedging_note`.
- `pq-ots` is **reference-only** and single-use: `auto` resolves to `reference`, explicit native backends error, and policy can disable it (`allow_pq_ots = false`).
- Ed25519 is not a backend scheme; optional `cryptography` provides `pqc_backend.ed25519_*` helpers for hybrid Work Order signatures.

**Hybrid KEM combiners:**

- `hybrid-kem`: `SHA3-256("cloud-civilization/hybrid-kem-v1" || x25519_ss || ml_kem_ss)`
- `hybrid-kem-v2`: `SHA3-256("cloud-civilization/hybrid-kem-v2" || x_ss || kem_ss || ephemeral_pk || mlkem_ct || recipient_x_pk || recipient_mlkem_pk)` — X-Wing-style transcript binding; both legs reject weak/all-zero X25519 outputs; address version 7.

**Optional extras** (never required for core or default CI):

```bash
python -m pip install -e ".[pqc]"      # pqcrypto (PQClean) native backend
python -m pip install -e ".[crypto]"   # cryptography: AES-256-GCM, X25519/Ed25519, encrypted keys
```

`pqc_backend.capabilities()` reports `cryptography`, AEAD backend, native X25519, Ed25519, and OpenSSL availability. Use `pqc backend --json` to inspect the selected default backend.

### PQC Policy and Hardening

`[pqc]` in `.civilization.toml` (see [Configuration](#configuration-and-environment)) controls fail-closed behavior. `--require-native`, `--allow-reference`, `--pqc-profile default|strict`, `--require-signed-workorders`, `--require-verified-signatures`, and `--allow-unverified-signatures` override it for one invocation; library callers can use `pqc_policy.policy_scope({...})`. With no configuration the backward-compatible permissive defaults apply; `profile = "strict"` requires a native backend, signed and verified Work Orders, `aes-256-gcm` envelopes, and no `pq-ots`. Reports include the effective `pqc_policy` summary and Work Order signature status (`unsigned`, `unverified`, or `verified`).

Additional hardening in `pqc_ops`:

- Strict bounded JSON parsing (duplicate keys and `NaN`/`Infinity` rejected; maximum nesting depth 64; file-size limits) and bounded base64/field validation.
- Atomic writes via temporary file + replace; symlink targets are rejected for key/signature writes; existing key files are not overwritten without `--force`.
- Secret key files can be encrypted (v2) with AES-256-GCM and a KDF-derived key (`scrypt` standard library, or `argon2id` when provided by the installed crypto stack). The passphrase is read from `CLOUD_CIVILIZATION_KEY_PASSPHRASE` (or passed by library callers) and never placed on the command line. Wrong passphrases and tampered files fail closed with a generic authentication error.
- Windows ACL/DPAPI helpers and zeroization of derived keys/temporary buffers are best-effort only (Python cannot guarantee secure memory wiping) and are not an HSM/KMS or OS key-store substitute.
- `pqc selftest` checks the selected backend: sizes, round-trips, tamper rejection, context separation, reference interoperability, `hybrid-kem-v2` and envelope v2 round-trip/tamper rejection, hedged-signing sanity, and reference known-answer checks. `doctor` runs the quick self-test.

### Keys, Addresses, Signatures, and Envelopes

**Key files.** `pqc keygen` writes `<name>.public.json` (`kind: "public"`) and `<name>.secret.json` (`kind: "secret"`, best-effort `0600` on POSIX).

- Unencrypted format: `cloud-civilization/pqc-key/v1` with `scheme`, `backend`, base64 key material, versioned `pqc1...` address, `address_hrp`, `sha3-256:<hex>` fingerprint, and `created_at`. Loading validates base64, scheme, key sizes, fingerprint, and address. Raw binary keys are accepted with `--scheme`.
- Encrypted secret format: `cloud-civilization/pqc-key/v2` — no plaintext `secret_key`; an `encryption` object stores `algorithm: "aes-256-gcm"`, KDF (`scrypt` or `argon2id`), salt, nonce, params, and ciphertext, with key metadata authenticated as AAD. Public keys are always plain JSON. `--encrypt` requires the optional `cryptography` package.
- `pqc keygen-ed25519` writes `cloud-civilization/ed25519-key/v1` (or encrypted `/v2`) files with `scheme: "ed25519"` and `backend: "cryptography"`; requires optional `cryptography`.

**Addresses.** `pqc address --key <public.json>` derives a checksummed address; `pqc address --decode <address>` validates and decodes one. Format: `<hrp>1<version byte><20-byte SHA3-256(public_key)><4-byte checksum>` (hex body). Scheme versions: `ml-dsa-44`=1, `ml-dsa-65`=2, `ml-dsa-87`=3, `ml-kem-768`=4, `hybrid-kem`=5, `pq-ots`=6, `hybrid-kem-v2`=7. Custom HRP via `--hrp`.

**Signatures.** `pqc sign` writes raw signature bytes over the exact input file (`-` reads stdin); `pqc verify` checks them. Supported schemes: `ml-dsa-44/65/87` (optional `--context` up to 255 bytes) and single-use `pq-ots` (no context). Exit `0` with `{"status": "ok", "valid": true}` on success; exit `1` with `{"status": "invalid", "valid": false}` for wrong message/context/key; malformed inputs error and exit `1`. `--hedged` requests randomized ML-DSA signing (native is always hedged; reference is deterministic by default). Reports include `public_key_fingerprint`, `hedged`, `deterministic`, and `hedging_note`. Ed25519 is used only for hybrid Work Order signatures.

**Authenticated envelopes (KEM + AEAD).** `pqc encrypt` writes a JSON envelope to a `hybrid-kem-v2`, `hybrid-kem`, or `ml-kem-768` public key; `pqc decrypt` authenticates and decrypts with the matching secret key.

- `--envelope-version auto` (default): v2 for `hybrid-kem-v2`, v1 otherwise; `1` or `2` forces the version for encryption; decryption auto-detects.
- `--aead auto` (default): `aes-256-gcm` when `cryptography` is available, otherwise `reference-dem` (subject to policy `allow_reference_dem`).
- `aes-256-gcm`: HKDF-SHA256 derives a 32-byte key; random 12-byte nonce and AES-256-GCM ciphertext (`kdf`, `nonce`, `ciphertext`).
- `reference-dem`: `pqcrypto.seal` (SHAKE256 keystream + HMAC-SHA3-256 tag) stored in `sealed` — a **reference construction, not a standardized AEAD**.
- **Envelope v1** stores `version: 1`, `scheme`, `backend`, `aead`, `kem_ciphertext`; AAD binds header fields and user `--aad`.
- **Envelope v2** adds `kdf`, `ephemeral_public_key` (hybrids; must equal the first 32 bytes of `kem_ciphertext`), `recipient_key_fingerprint` (`sha3-256:...`), and `transcript_hash` (SHA3-256 over length-prefixed version/scheme/backend/AEAD/KDF/fingerprint/ephemeral key/KEM ciphertext). Key derivation and AAD bind the transcript hash; decryption re-derives the recipient fingerprint from the secret key.
- Tampering with any field, wrong AAD, or wrong key fails authentication. Decryption selects the backend from `--backend`/`auto` (ignoring the untrusted `backend` label for crypto selection) while authenticating that label via transcript/AAD. Keys and ciphertexts are interoperable across backends.

### Scanner

`pqc scan` walks a file or directory, skips common non-source directories (`.git`, `node_modules`, `dist`, `target`, `vendor`, virtualenvs, build output, `graphify-out`, etc.), binary files (NUL-byte probe), and binary extensions. It combines line regex rules with file/context detectors and avoids double-counting the same scheme on one line.

| Rule | Scheme | Category | Severity | Suggested Replacement |
| :--- | :--- | :--- | :---: | :--- |
| `secp256k1` | `secp256k1` | blockchain | 🔴 critical | `ml-dsa-65` |
| `ecdsa` | `ecdsa` | blockchain | 🔴 critical | `ml-dsa-65` |
| `ed25519` | `ed25519` | blockchain | 🔴 critical | `ml-dsa-65` |
| `rsa` | `rsa` | general | 🟠 high | `ml-dsa-65` |
| `ecdh` | `ecdh` | general | 🟠 high | `hybrid-kem` |
| `bip32` | `bip32` | wallet | 🟠 high | `derive_address (ml-dsa-65)` |
| `bip39` | `bip39` | wallet | 🟠 high | `derive_address (ml-dsa-65)` |
| `ecrecover` | `ecrecover` | smart_contract | 🟠 high | `ml-dsa-65` (off-chain / precompile migration) |
| `custodial_kms` | `custodial` | custodial_wallet | 🟠 high | `hybrid-kem` key wrap + HSM/KMS with PQC support |
| `ecadd` | `ecadd` | smart_contract | 🟡 medium | `ml-dsa-65` |
| `ecmul` | `ecmul` | smart_contract | 🟡 medium | `ml-dsa-65` |
| `jwt` | `jwt` | general | 🟡 medium | `ml-dsa-65` (post-quantum JWT or hybrid JOSE) |
| `tls` | `tls` | general | 🟢 low | `hybrid-kem-v2` (TLS 1.3 hybrid KEM, e.g. X25519MLKEM768) |
| `tls_legacy_config` | `tls-legacy` | protocol | 🟠 high | TLS 1.3 with X25519MLKEM768 hybrid key exchange |
| `jwt_config` | `jwt` | general | 🟡 medium | `ml-dsa-65` (post-quantum JWT or hybrid JOSE) |
| `ssh_config` | `ssh` | protocol | 🟠 high | ML-DSA-65 host keys + `mlkem768x25519-sha256` KEX |
| `manifest_dependency` | per package | dependency | critical / high / medium | per-scheme replacement |
| `obsolete_hybrid_draft` | `obsolete-hybrid` | general | 🟡 medium | `X25519MLKEM768` |
| `kyber_draft` | `kyber-draft` | general | 🟡 medium | `ML-KEM-768` (FIPS 203) / `hybrid-kem-v2` |
| `dilithium_draft` | `dilithium-draft` | general | 🟡 medium | `ML-DSA-65` (FIPS 204) |

Patterns cover Python, Solidity, JavaScript/TypeScript, Go, Rust, and other text files. Context-aware detectors add:

- **Dependency manifests** (`package.json`, `requirements*.txt`, `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `pom.xml`, `build.gradle*`, `pubspec.yaml`, `vcpkg.json`, `conanfile.*`): crypto packages are inventoried into `manifest_packages` and reported as `manifest_dependency` with `detail: <package>`. Severity follows the package scheme (`ecdsa`/`secp256k1`/`ed25519`: critical, `rsa`: high, `jwt`/crypto-dependency: medium).
- **SSH config/keys**: `ssh-rsa`, `ssh-dss`, `ssh_host_dsa_key`, `ssh_host_rsa_key`, `id_dsa`, `id_rsa`, `diffie-hellman-group*`, `curve25519-sha256`, `rsa-sha2-*`, and cert variants.
- **Legacy TLS/SSL**: `TLSv1`, `TLS 1.0`, `TLS 1.1`, `SSLv2`, `SSLv3`, `PROTOCOL_TLSv1*` (TLS 1.3 is not flagging as legacy).
- **JWT configuration**: `alg`/`algorithm` set to `RS*`, `ES*`, `PS*`, or `EdDSA` when a generic `jwt` rule did not already match.
- **Obsolete draft PQC names**: `X25519Kyber768Draft00`/`X25519Kyber768`, draft `Kyber512/768/1024`, and draft `Dilithium2..5`.

Each finding includes: `rule`, `scheme`, `category`, `severity`, `quantum_broken`, `detail`, `file` (repo-relative for directory scans), `line`, `code`, `message`, `recommendation`, and `migration_target`.

Scan reports include: `status`, `scanned`, `scanned_at`, `files_scanned`, `finding_count`, `quantum_risk` (highest severity or `none`), `quantum_broken_count`, `findings`, `schemes_detected`, `categories_detected`, `manifest_packages`, `summary` (`by_scheme`, `by_category`, `by_severity`), `pqc_policy` (effective policy summary), and `plugins` (plugin load report).

> **Heuristic, not a cryptographic audit.** Rules can flag comments/docs and can miss custom, obfuscated, or compiled crypto; manifest matching is name-based inventory, not a version or vulnerability audit.

### CBOM, SARIF, and CI Gating

`pqc scan` and `pqc plan` support machine-readable outputs and gating:

```bash
python -m civilization pqc scan . --output report.json \
  --cbom cbom.json --sarif results.sarif --fail-on high --json
```

- `--cbom <path>` writes a **CycloneDX 1.6 Cryptography BOM**: `cryptographic-asset` components per detected scheme (with `cryptoProperties`, evidence occurrences, severity, `quantumBroken`, migration target, finding count), `library` components for `manifest_packages`, and `CC-PQC-*` vulnerabilities with severity ratings and `affects` references.
- `--sarif <path>` writes **SARIF 2.1.0**: one rule per rule id and one result per finding with locations (`%SRCROOT%` URIs), snippet, severity level mapping (`critical`/`high` → `error`, `medium` → `warning`, `low` → `note`), `partialFingerprints.cloudCivilizationFindingV1`, and PQC properties.
- `--fail-on {never,any,low,medium,high,critical}` (default `never`) exits `1` when any finding meets or exceeds the threshold (`any` = at least one finding). Outputs are still written, and JSON reports include `fail_on`, `failed_on`, `cbom`, `sarif`, `sarif_rules`, and `sarif_results`.

### Migration Planner and Benchmarks

`pqc plan` turns a scan into an ordered migration plan:

- `migrations`: one entry per detected scheme, sorted critical → high → medium → low, with `scheme`, `replacement`, `priority`, `quantum_broken`, `finding_count`, `categories`, `description`, and a backend-aware code `example`.
- `recommended_address_scheme: "ml-dsa-65"`; `recommended_kem: "hybrid-kem"` (kept for compatibility); `recommended_kem_v2: "hybrid-kem-v2"`; `recommended_tls_group: "X25519MLKEM768"`.
- `manifest_packages`: dependency packages inventoried from manifests.
- `steps`: six-step hybrid transition checklist (inventory, generate keys, parallel classical + PQC transition, derive PQ addresses, wrap custodial keys, test round-trip/tamper/determinism).

`pqc bench` runs wall-clock microbenchmarks:

```bash
python -m civilization pqc bench --quick --json
python -m civilization pqc bench --backend reference --scheme ml-dsa-65 \
  --scheme hybrid-kem-v2 --iterations 5 --json
```

- `--scheme` is repeatable (default `ml-dsa-65`, `ml-kem-768`, `hybrid-kem-v2`); `pq-ots` is rejected.
- `--iterations` is `1..100` (default `3`); `--quick` forces `1`; `--backend` obeys PQC policy.
- Results report `scheme`, `kind`, resolved `backend`, `iterations`, `hedged`, and per-operation `total_ms`, `mean_ms`, `ops_per_second`.
- Benchmarks are noisy Python timing only — **not** a side-channel or constant-time evaluation and not production throughput evidence.

### Work Order Scaffold and Signing

`pqc draft` (alias `pqc fix`) writes:

| Path | Contents |
| :--- | :--- |
| `workspace/<name>-pqc-report.json` | Scan report |
| `workspace/<name>-pqc-plan.json` | Migration plan |
| `workspace/<name>-pqc/workorder.json` (or `--output`) | Draft Work Order (`draft: true`, `pr_draft: true`, `allow_protected_files: false`) |
| `workspace/<name>-pqc/pqc_bridge.py` | Backend-aware bridge calling `civilization.pqc_backend` (ML-KEM, ML-DSA, hybrid KEM, addresses, seal) |
| `workspace/<name>-pqc/PQC_MIGRATION.md` | Migration notes for the scanned project |
| `workspace/<name>-pqc/context-pack.md` | Human-readable PQC context pack (detected schemes, plan steps, honest limitations) |

With `--output`, all scaffold files are written next to the output JSON so relative `from` templates resolve. The generated Work Order adds `pqc/pqc_bridge.py` and `pqc/PQC_MIGRATION.md` and verifies with:

```bash
python -c "from civilization.pqcrypto import self_test; r=self_test(); assert r['status']=='ok', r['failed']"
```

The target repository must have `civilization` importable in the verification environment (for example `pip install -e .` or vendored). The generated Work Order is still a draft: Builder validation, Reviewer, and the human approval gate all apply.

**ML-DSA Work Order signatures (v1).** `pqc draft --sign-key` or `pqc sign-workorder` attaches:

```json
"signature": {
  "format": "cloud-civilization/workorder-signature/v1",
  "scheme": "ml-dsa-65",
  "backend": "pqcrypto",
  "context": "cloud-civilization/workorder/v1",
  "public_key_fingerprint": "sha3-256:...",
  "value": "<base64 signature>",
  "signed_at": "..."
}
```

The signed payload is `SHA-256` of canonical JSON (sorted keys, compact separators) containing `format: "cloud-civilization/workorder-signing/v1"`, the Work Order with `signature` removed, and `from_digests` mapping every `from` template path to its SHA-256. **Signing binds both Work Order fields and template contents.** Only `ml-dsa-44/65/87` keys are accepted; `pq-ots` is rejected. Pass `--hedged` to request hedged ML-DSA signing.

**Hybrid v2 signatures (optional, requires `cryptography`).** Generate an Ed25519 key with `pqc keygen-ed25519` and pass `--ed25519-key <secret.json>` to `pqc draft`/`fix` or `pqc sign-workorder`. The stored signature uses `format: "cloud-civilization/workorder-signature/v2"` with the same top-level ML-DSA fields plus:

```json
"ed25519": {
  "algorithm": "ed25519",
  "backend": "cryptography",
  "context": "cloud-civilization/workorder/ed25519/v1",
  "public_key_fingerprint": "sha3-256:...",
  "value": "<base64 signature>"
}
```

Both components sign the same digest; Ed25519 signs `context + b"\0" + digest`. Without `--ed25519-key`, v1 is preserved.

**Verification.** `pqc verify-workorder` accepts repeatable `--key` (ML-DSA; Ed25519 files passed via `--key` are auto-detected) and repeatable `--ed25519-key` for key rotation. A v2 signature fails closed unless both a trusted ML-DSA key and a trusted Ed25519 key verify; configuring Ed25519 trust keys makes v1 signatures fail closed. Reports include `public_key_fingerprint`, `ed25519_public_key_fingerprint` (v2), `trusted_key_fingerprints`, and `trusted_ed25519_key_fingerprints`.

**Trust-anchor enforcement.** Pass repeatable `--workorder-pubkey <public.json>` and `--workorder-ed25519-pubkey <public.json>` (or set `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` / `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY`, multiple paths separated by `os.pathsep`; explicit flags win) to `build`, `orchestrate`, `resume`/`retry`, and `publish`. When configured:

- Missing, tampered, wrong-key, or wrong-scheme signatures (including a hybrid downgrade) **fail closed before any mutation or push**.
- Without a trust anchor, signed Work Orders are accepted but reported as `unverified` in Builder/Publisher reports; unsigned Work Orders behave as before.
- Policy `[pqc] require_signed_workorders = true` makes a trust anchor mandatory in Builder/Publisher even without a flag. `require_verified_signatures = true` also rejects signed-but-unverified Work Orders unless `allow_unverified_signatures = true` / `--allow-unverified-signatures` is explicitly acknowledged, and `--pqc-profile strict` / `[pqc] profile = "strict"` enables all of these plus native-only backends and no reference DEM/`pq-ots`.
- Reports record `pqc_policy`, `workorder_signature_status`, and `workorder_signature_summary`.
- **Signing never bypasses Builder, Reviewer, or human approval gates.**

### Reference Toolkit

| Scheme | Standard | Public Key | Secret Key | Signature / Ciphertext |
| :--- | :--- | ---: | ---: | ---: |
| `ml-kem-768` | FIPS 203 | 1184 B | 2400 B | 1088 B ct, 32 B shared secret |
| `ml-dsa-44` | FIPS 204 | 1312 B | 2560 B | 2420 B signature |
| `ml-dsa-65` | FIPS 204 | 1952 B | 4032 B | 3309 B signature |
| `ml-dsa-87` | FIPS 204 | 2592 B | 4896 B | 4627 B signature |
| `hybrid-kem` | X25519 (RFC 7748) + ML-KEM-768 | 1216 B | 2432 B | 1120 B ct, 32 B shared secret |
| `hybrid-kem-v2` | X25519 + ML-KEM-768 (X-Wing-style transcript combiner) | 1216 B | 2432 B | 1120 B ct, 32 B shared secret |
| `pq-ots` | WOTS+-style hash-based OTS (Keccak-256) | 32 B | 32 B | 2144 B signature |

```python
from civilization import pqcrypto, pqc_backend, pqc_ops

# Generic backend-aware primitives (auto -> native when installed, else reference)
pk, sk = pqc_backend.generate_keypair("ml-dsa-65")
sig = pqc_backend.sign("ml-dsa-65", sk, b"tx", ctx=b"wallet")
assert pqc_backend.verify("ml-dsa-65", pk, b"tx", sig, ctx=b"wallet")

# KEM + authenticated envelope
kem_pk, kem_sk = pqc_backend.generate_keypair("hybrid-kem")
envelope = pqc_backend.encrypt(b"secret", kem_pk, scheme="hybrid-kem", aad=b"vault-1")
assert pqc_backend.decrypt(envelope, kem_sk, aad=b"vault-1") == b"secret"

# File-based key files, signatures, and Work Orders
info = pqc_ops.write_keypair("keys", "ml-dsa-65", name="wallet")
pqc_ops.sign_file("tx.bin", "tx.sig", info["secret_key_path"], context="wallet")
assert pqc_ops.verify_file("tx.bin", "tx.sig", info["public_key_path"], context="wallet")["valid"]

# Direct reference primitives remain available
ek, dk = pqcrypto.ml_kem_keygen()                    # 64-byte seed optional
shared, ciphertext = pqcrypto.ml_kem_encaps(ek)      # 32-byte seed optional
assert pqcrypto.ml_kem_decaps(dk, ciphertext) == shared

pk, sk = pqcrypto.ml_dsa_keygen(parameter_set="ml-dsa-65")
sig = pqcrypto.ml_dsa_sign(sk, b"tx", ctx=b"wallet")
assert pqcrypto.ml_dsa_verify(pk, b"tx", sig, ctx=b"wallet")

ots_pk, ots_sk = pqcrypto.pq_ots_keygen()            # NEVER reuse a key
ots_sig = pqcrypto.pq_ots_sign(ots_sk, b"message")
assert pqcrypto.pq_ots_verify(ots_pk, b"message", ots_sig)

addr = pqcrypto.derive_address(pk, "ml-dsa-65")      # starts with "pqc1"
assert pqcrypto.verify_address(pk, addr, "ml-dsa-65")
```

- `seal`/`open_sealed` is a reference encrypt-then-MAC construction (SHAKE256 keystream + HMAC-SHA3-256 tag) — **not a standardized AEAD and not audited**.
- Invalid keys, lengths, seeds, parameters, addresses, or tampered envelopes raise `PQCryptoError` (a `ValueError` subclass); `ml_dsa_verify`/`pq_ots_verify`/`pqc_backend.verify` return `False` for malformed signatures.
- ML-KEM decapsulation uses implicit rejection (tampered ciphertext yields a different shared secret) and rejects corrupted secret keys. ML-KEM decapsulation key layout follows FIPS 203: `dk_pke(1152) || ek(1184) || H(ek)(32) || z(32)`.

### Integrations

- **HTML reports / dashboard** — `<name>-report.html` includes a "Post-quantum cryptography" section (risk badge, findings, quantum-broken count, detected schemes, migration targets, plan steps); `dashboard.html` includes a PQC risk column.
- **Status** — discovers `*-pqc-report.json` / `*-pqc-plan.json`, adds `pqc_risk`, `pqc_findings`, `pqc_schemes`, `pqc_next_action`, artifact flags, a `PQC` table column, and a `[PQC]` next-action line.
- **Memory** — records `pqc: {quantum_risk, findings, quantum_broken_count, schemes, migrations}`; `sync-all` discovers PQC-only targets; PQC/quantum keywords classify lessons as `security`.
- **Doctor** — optional `pqc` check runs the quick backend-aware self-test and reports selected/native backend availability.
- **Draft Assistant** — when PQC artifacts exist, adds a "Post-quantum cryptography" section to the context pack and `context.pqc` (`scan`/`plan`) to the draft Work Order.
- **Builder/Publisher** — optional ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2) Work Order verification with single or rotated trust anchors, recorded in `workorder_signature`.

See [`docs/PQC.md`](docs/PQC.md) for production guidance and complete reference details.

---

## Trust, Governance, and Audit

Phase 2 adds a local, file-backed trust layer under the state directory (`CLOUD_CIVILIZATION_STATE_DIR` or `<repo>/.civilization`): versioned contracts (`schema/*.schema.json`), atomic locked storage, an identity/role/quota registry with separate trust anchors, an append-only hash-chained audit ledger, and signed review/approval attestations. Phase 2.5 adds signed external checkpoint anchors, safe `governance migrate` from legacy to governed mode, and approval TTL/nonce replay protection.

```bash
# Identity + trust anchors
python -m civilization identity init --admin alice
python -m civilization identity create-principal bob --actor alice --role reviewer
python -m civilization --actor alice identity keygen --out-dir keys/bob --name bob
python -m civilization --actor alice identity trust-add bob keys/bob/public_key.json

# Migrate legacy config to governed (dry run first; --apply to change)
python -m civilization governance migrate --target-mode governed --dry-run
python -m civilization governance migrate --target-mode governed --apply --admin alice

# Governed flow (set [governance] mode = "governed" or pass --governance-mode governed)
python -m civilization review target --actor bob --signing-key keys/bob/secret_key.json
python -m civilization --actor alice approve target --signing-key keys/alice/secret_key.json
python -m civilization publish target --dry-run
python -m civilization ledger verify --require-signatures

# External signed anchor (store the anchor file off-box)
python -m civilization ledger checkpoint --signing-key keys/alice/secret_key.json
python -m civilization ledger anchor-export --output /secure/anchors/target.json --signing-key keys/alice/secret_key.json
python -m civilization ledger verify --anchor /secure/anchors/target.json
```

- `governed` requires a signed review attestation, a signed human approval attestation (bound to the report, commit, base, Work Order, actor, and policy version), a verified ledger, and separation of duties; `--approved` is ignored with a warning. `governed-strict` also rejects reference/non-production signatures and requires a signed checkpoint covering the approval.
- Approvals carry a signed one-time `nonce` and `expires_at` (default `governance.approval_ttl_seconds = 86400`; override with `--ttl`/`--expires-at`). Expired approvals and approvals already consumed by a `publish.completed` ledger event are rejected; nonce reuse is rejected at creation. Historical approvals without these optional fields remain verifiable.
- `legacy` (the default) preserves the historical `--approved` password-only flow with a deprecation warning; `governance migrate` performs a safe, idempotent, audited transition.
- `ledger verify|head|show|checkpoint` verifies the hash chain, signatures, and checkpoints; `--require-signatures`, `--require-signed-checkpoint`, and `--anchor <file>` fail closed. `ledger anchor-export|anchor-verify|anchor-show` manage signed external anchors that detect truncation/rewriting of the local ledger.
- The ledger is tamper-evident, not tamper-proof: local write access can rewrite the whole state directory, so store signed anchors off-box and verify against them. Anchoring is manual (no automatic publication) and there is no blockchain and no HSM/KMS integration.

Full details, state layout, threat assumptions, and limits: [`docs/TRUST_AND_AUDIT.md`](docs/TRUST_AND_AUDIT.md).

---

## Workspace and Repository Layout

### Workspace Artifacts

All generated state lives under the workspace (default `<repo>/workspace/`, or `--workspace` / `CLOUD_CIVILIZATION_WORKSPACE`). Runtime artifacts are local and git-ignored.

| Path | Producer | Contents |
| :--- | :--- | :--- |
| `<name>/` | Architect | Cloned target repository |
| `<name>/graphify-out/graph.json` | graphify (optional) | Structural code graph |
| `<name>-blueprint.json` | Architect | Summary, statistics, gaps, proposed steps, evidence, graph signals, relevant lessons |
| `<name>-build-report.json` | Builder | Status, steps/command results, written/removed files, commit, patch path, rollback, sandbox/container metadata |
| `<name>-<branch>.patch` | Builder | Full `git format-patch` output |
| `<name>-review-report.json` | Reviewer | Changed files, findings, blocking count, test results, verdict, `head_commit`, `base_commit`, `workorder_sha256`, lessons, PR feedback |
| `<name>-workorder-draft.json` | Draft Assistant | Blueprint-derived Work Order skeleton (`files: []`, `commands: []`, `draft: true`, `pr_draft: true`, `context`) |
| `<name>-context-pack.md` | Draft Assistant | Markdown context pack (gaps, steps, evidence, lessons, PR feedback, PQC context) |
| `<name>-pqc-report.json` | PQC | Scan report |
| `<name>-pqc-plan.json` | PQC | Ordered migration plan |
| `<name>-pqc/` | PQC (`draft`/`fix`) | Draft migration Work Order, backend-aware bridge, `PQC_MIGRATION.md`, `context-pack.md` |
| `<name>-pr-feedback.json` | Publisher/Feedback | PR comments/reviews, `changes_requested`, counts |
| `<name>-report.html` | Report/Orchestrator/Publisher | Escaped static HTML target report |
| `dashboard.html` | Report/Orchestrator/Publisher/Status | Workspace-wide dashboard |
| `<name>-pipeline.json` | Orchestrator/Publisher | Status, repo URL, base, timestamps, stage history, `resumed_from` |
| `<name>-publish-report.json` | Publisher | Upstream, fork, branch, base, PR URL/number, approval/publication time, `updated_existing`, labels, reviewers, notifications |
| `<name>-pr-body.md` | Publisher | Pull Request body |
| `.locks/<name>.lock` | Lock | Active per-target lock (pid, token, command, acquired_at) |
| `.sandbox/<name>/` | Builder/Reviewer | Isolated `home/`, `tmp/`, `cache/`, Go cache when sandbox mode is enabled |
| `focus.json` | Focus | Active single-project focus |
| `last-sweep.json` | Loop | Last Scout or focused sweep summary |

### Repository Structure

```text
.
├── civilization/              # Python package and CLI
│   ├── cli.py                 # argparse entry point for all top-level commands
│   ├── config.py              # .civilization.toml loading/validation, secret rejection
│   ├── common.py              # paths, JSON I/O, subprocess runner, logging, Git hook isolation
│   ├── sandbox.py             # env scrubbing, command allowlist, container command builder
│   ├── state.py               # PipelineStatus enum + validated transitions
│   ├── workorder.py           # Work Order schema validation + safe paths
│   ├── scout.py               # GitHub repository search
│   ├── architect.py           # clone, graphify extraction, structural scan, blueprint
│   ├── drafter.py             # draft Work Order skeleton + context pack
│   ├── builder.py             # apply Work Order, verify, rollback, commit, patch, trust gate
│   ├── reviewer.py            # full-file + diff audit, tests, verdict, feedback, lessons
│   ├── orchestrator.py        # analyze -> build -> review -> human gate, locks, resume
│   ├── publisher.py           # gated fork/push/PR, existing-PR update, feedback, trust gate
│   ├── lock.py                # per-target workspace locks
│   ├── cleanup.py             # sandbox/lock/tmp housekeeping
│   ├── report.py              # static escaped HTML reports + dashboard
│   ├── notify.py              # optional webhook / Telegram notifications
│   ├── focus.py               # persisted single-project focus
│   ├── loop.py                # one Scout -> Architect sweep or focused sweep
│   ├── memory.py              # collective memory ledger, lessons, search, graph sync
│   ├── doctor.py              # toolchain/auth/workspace diagnostics
│   ├── status.py              # workspace-wide status, watch mode, dashboard
│   ├── demo.py                # offline synthetic-repo end-to-end demo
│   ├── doccheck.py            # Markdown link/anchor, version, and CLI doc checks
│   ├── pqcrypto.py            # pure-Python reference PQC primitives
│   ├── pqc_policy.py          # [pqc] policy validation and fail-closed backend rules
│   ├── pqc_backend.py         # backend selection (pqcrypto/oqs/reference), envelopes, self-test
│   ├── pqc_ops.py             # key files, addresses, signatures, envelopes, signed Work Orders
│   ├── pqc.py                 # PQC scanner, planner, CBOM/SARIF, bench, scaffold generator
│   ├── contracts.py           # versioned JSON contracts, canonical JSON, digests, migrations
│   ├── storage.py             # atomic file storage, locks, path confinement, legacy migration
│   ├── signing.py             # identity signing/verification over pqc_ops keys
│   ├── ledger.py              # append-only hash-chained audit ledger + signed checkpoints/anchors
│   ├── identity.py            # actors, roles, permissions, quotas, trust anchors
│   ├── governance.py          # governance modes, policy/migration, decisions, proposals/votes
│   └── attestations.py        # signed review/approval attestations + governed publish gate
├── agents/                    # Role identities + backward-compatible wrapper entry points
├── core/                      # Legacy loop/memory wrappers
├── workorders/                # Reproducible Work Orders from the reference repairs
├── memory/                    # Collective memory ledger snapshot + LESSONS.md
├── docs/
│   ├── ARCHITECTURE.md        # Components, state machine, artifacts, safety model, exit codes
│   ├── TRUST_AND_AUDIT.md     # Identity, roles, trust anchors, ledger, attestations, governance
│   ├── PQC.md                 # PQC guide, commands, policy, formats, production guidance
│   ├── WORK_ORDER.md          # Work Order schema, execution semantics, examples
│   └── UPGRADE.md             # Version upgrade guide
├── schema/                    # Versioned JSON Schemas for contracts (workorder + Phase 2 types)
├── tools/fix_workorder.py     # Inline `from` templates into a self-contained Work Order
├── tests/                     # pytest suite (unit, property/fuzz, bundle-size, rule-coverage, end-to-end)
│   └── vectors/acvp_kat.json  # NIST FIPS 203/204 ACVP KAT subset for regression tests
├── .github/workflows/
│   ├── ci.yml                 # Lint + docs checks + tests across 3 OS x 4 Python versions
│   └── release.yml            # Tag verify, build/smoke-test, attest, PyPI publish, GitHub release
├── pyproject.toml             # Packaging, extras, console script, ruff/pytest config
├── CHANGELOG.md               # Version history
├── CONTRIBUTING.md            # Development and contribution guidelines
├── THIRD_PARTY_NOTICES.md     # Upstream licenses for Work Order templates
└── LICENSE                    # MIT
```

---

## Safety Model

### 1. Declared Scope and Work Order Validation

Before any mutation, the Work Order is validated: relative paths only, no `.`/`..` or NUL bytes, no duplicate/conflicting paths, valid branch names, existing template sources, bounded content size (`max_file_size_kb`, default 1024 KiB), no binary content, and protected files refused unless `allow_protected_files: true`. The Builder writes/deletes only declared paths and stages nothing else.

### 2. Environment Scrubbing

Builder and Reviewer commands **always** run with credential-like variables removed — even without `--sandbox`: exact names such as `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `AWS_*`, `AZURE_CLIENT_SECRET`, `OPENAI_API_KEY`, `HF_TOKEN`, `SSH_AUTH_SOCK`, `KUBECONFIG`, `NETRC`, and any variable matching sensitive patterns (`TOKEN`, `SECRET`, `PASSWORD`, `CREDENTIAL`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY`, `AUTH`, `SESSION_TOKEN`).

### 3. Sandbox Mode and Execution Isolation Policy

`--sandbox` or `"sandbox": true`:

- Commands are split on unquoted `&&`; each executable must be on the allowlist (extend with `--allow-command` or Work Order `allowed_commands`).
- Shell redirection, pipes, command substitution, background `&`, `;`, and newlines are rejected; sensitive environment assignments are refused.
- `HOME`/`USERPROFILE`, `TMP`/`TEMP`, XDG and package caches are isolated under `workspace/.sandbox/<name>/`.

`[security] execution_policy` (or `--security-policy default|require-sandbox|strict`):

- `default` keeps legacy host execution for repositories without sandbox/container flags, with a warning and `legacy_host_execution: true` recorded in reports.
- `require-sandbox` (alias `--require-sandbox`) fails closed unless the hardened container sandbox is active. Host execution requires explicit `--acknowledge-legacy-host` / `[security] legacy_host_acknowledged = true` and is warned and recorded. Host-sandbox-only mode is not sufficient.
- `strict` requires the container sandbox and never permits host execution.

> **Sandbox mode is defense-in-depth, not a container or VM.** Commands still run as the current OS user and network is not blocked. Use `--container-sandbox` with `require-sandbox`/`strict` or a dedicated low-privilege account/VM for adversarial repositories.

### 4. Container Sandbox

`--container-sandbox` (or Work Order `"container_sandbox": true`) runs verification/test commands in Docker or Podman (`--container-engine auto|docker|podman`, image default `python:3.12-slim`) with `--rm --network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit=256`, `--memory=2g`, `--cpus=2`, `--pull=never`, the repo bind-mounted read-write at `/work`, `--tmpfs /tmp`, `HOME=/tmp`, `TMPDIR=/tmp`, `CI=true`, and `--user uid:gid` on POSIX. The same command allowlist as host-sandbox mode is enforced before any command runs. The engine is resolved before any mutation, so a missing engine fails closed. The image must already exist locally and contain the project toolchain; the container still shares the host kernel and is not a VM.

### 5. Git Hook Isolation

All Builder, Reviewer, and Publisher Git invocations pass a private empty `core.hooksPath` (inside `.git`) and `core.fsmonitor=false`, so hooks or fsmonitor commands from a cloned target **cannot run** during checkout, commit, rebase, or push.

### 6. Builder Rollback and Fail-Closed Verification

Verification failure aborts before commit. Rollback restores tracked modifications (`git reset --hard HEAD`) and removes newly created files declared by the Work Order; **other untracked files created by commands are not deleted** and are listed in `untracked_after_rollback` (report status `failed` or `failed_verification`, exit `1`). Commits happen only after verification passes; the full patch and build report are emitted. Reviewer and Publisher reports list `untracked_files`; Publisher warns about them but never pushes them.

### 7. Reviewer Gate

Critical/high findings block approval. Secrets, sensitive files, `eval`/shell-injection patterns, disabled TLS verification, and failing test commands are blocking. The Reviewer scans full contents of changed files (up to 512 KiB, skipping binaries), not just added hunks, so pre-existing secrets in touched files are caught. The Reviewer is a heuristic scanner + configured tests — **not a proof of correctness or security**.

### 8. Orchestrator Human Gate and Locks

The Orchestrator enforces the validated state machine (`running` → `awaiting_human_approval`, `changes_requested`, `build_failed`, `review_failed`, `analyze_failed`, `awaiting_builder_work_order`, `published`), holds a per-target lock (`workspace/.locks/<name>.lock`) so concurrent runs cannot collide, supports resume/retry from the last good stage, writes state/reports/dashboard and notifications, and **always stops at `awaiting_human_approval`** — it has no code path that pushes or opens PRs.

### 9. Publisher Gates (All Must Pass)

1. Approval is satisfied: in `legacy` mode `--approved` is passed (deprecated warning); in `governed`/`governed-strict` mode `--approved` is ignored and a verified signed review attestation plus signed human approval attestation and verified ledger are required (`governed-strict` also rejects reference signatures and requires a signed checkpoint).
2. The PQC Work Order signature policy is satisfied: when trust anchor(s) are configured (`--workorder-pubkey` / `--workorder-ed25519-pubkey`, their env vars, policy `require_signed_workorders`/`require_verified_signatures`, or the `strict` profile), the Work Order carries valid ML-DSA (and Ed25519 for v2) signature(s) from trusted key(s) over the current Work Order and `from` templates; unverified signatures require explicit `allow_unverified_signatures` acknowledgment.
3. Pipeline status is `awaiting_human_approval` (or `published`, which returns `already_published`). Pipeline and review gate files are parsed with bounded strict JSON reads and fail closed if missing, malformed, oversized, or deeply nested.
4. Review verdict is `APPROVE` with `blocking_count == 0`, and the review report is **commit-bound**: `head_commit` equals current `HEAD`, `base_commit` equals the local base, and `workorder_sha256` matches the current Work Order digest. Missing binding, changed code, edited Work Order, or a rebase invalidates approval.
5. Working tree is clean, on the Work Order branch, and the branch has commits ahead of base.
6. After `git fetch origin <base>`, the upstream base has not advanced. If it advanced and `--auto-rebase` is passed, the branch is rebased and publication aborts with a stale-approval error — re-run `review`, then `publish --approved` again (an unreviewed revision is never pushed).
7. Commit-bound approval is re-checked immediately before push; push uses `--force-with-lease` to the fork remote (never `origin`).
8. Existing PRs for the same head branch are checked: an open PR is reused/updated via `gh pr edit` (unless `--no-update-existing`); merged/closed PRs cause refusal to avoid duplicates.
9. An existing fork is confirmed to be an actual fork of the target upstream before pushing.
10. All build/review/publication reports and optional notifications are emitted.

### 10. Signed Work Orders, Plugins, and PQC Boundaries

Work Order signature enforcement is opt-in via trust anchor or `[pqc]` policy; missing, tampered, wrong-key, wrong-scheme, or downgraded signatures fail closed before mutation/push. Without a trust anchor, signed Work Orders are accepted and reported as `unverified` (or rejected when `require_verified_signatures`/`strict` is active unless explicitly acknowledged). Third-party reviewer/scanner plugins are **disabled by default** and require explicit opt-in plus a non-empty allowlist (optional `name==version`); loaded plugins are recorded in reports. PQC scan/plan artifacts and generated Work Orders are advisory drafts and **never bypass** Builder, Reviewer, or human approval gates.

### 11. Bounded Artifacts, Root Resolution, and Memory Lock

JSON artifact reads are bounded by size (`MAX_JSON_BYTES`, 16 MiB) and nesting depth (64); strict gate reads fail closed. Workspace/memory root resolution honors `CLOUD_CIVILIZATION_HOME`, then a detected source checkout, then `~/.cloud-civilization` — never an implicit current-working-directory fallback. Collective memory writes hold a cross-process lock file (`memory/.memory.lock`) with timeout and stale-lock recovery; lessons remain unverified inputs.

### 12. Focus Mode

`focus <target>` persists one repository in `workspace/focus.json` so `loop` skips Scout and processes it every sweep. `loop --only <target>` is a one-sweep override; `loop --no-focus` ignores saved focus. Focus bypasses normal discovery filters (archived/size/known-repo and `--max-targets`) but **never bypasses any approval gate**.

---

## Notifications and Container Sandbox

### Notifications

Set `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` for a JSON POST, and/or `CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID` for a short Telegram message. Events fire on terminal `orchestrate` outcomes and on `publish`. With no variables configured, notifications are a no-op; delivery failures are logged and never fatal.

### Container Flags

```bash
--container-sandbox                    # also "container_sandbox": true in the Work Order
--container-engine auto|docker|podman  # or CLOUD_CIVILIZATION_CONTAINER_ENGINE
--container-image python:3.12-slim     # or "container_image" in the Work Order
--security-policy default|require-sandbox|strict  # or --require-sandbox
--acknowledge-legacy-host              # explicit ack for host execution under require-sandbox
```

Available on `build`, `review`, `orchestrate`, and `resume`/`retry` (the policy flags are common flags on all commands and are forwarded by the Orchestrator).

---

## Testing and CI

### Local Checks

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest -q
python -m civilization doccheck
```

The suite includes unit, property-based/fuzz, bundle-size and rule-coverage tests plus end-to-end tests built on synthetic local Git repositories. Tests needing optional packages use `pytest.importorskip` or `skipif` and skip automatically.

To simulate dependency-free CI locally, use a clean virtual environment with only `.[dev]` installed (no `pqcrypto`, `cryptography`, or `oqs`); the full suite must pass there. `ruff` uses line length 120 and rules `E`, `F`, `I`, `W`, `B`.

### GitHub Actions CI

| Job | Runner matrix | Installs | Runs |
| :--- | :--- | :--- | :--- |
| `test` | Ubuntu + Windows + macOS × Python 3.10, 3.12, 3.13, 3.14 | `pip install -e ".[dev]"` only | `ruff check .`, `python -m civilization doccheck`, `coverage run -m pytest -q`, `coverage report -m`, coverage XML artifact upload |
| `native-pqc` | Ubuntu + Windows × Python 3.12 | `pip install -e ".[dev,pqc,crypto]"` | asserts default backend is native (`pqcrypto` or `oqs`), runs ACVP KAT + edge-case + differential + backend + hardening tests, runs `pqc selftest --backend auto --json` |
| `container-sandbox` | Ubuntu × Python 3.12 | `pip install -e ".[dev]"` + `docker pull python:3.12-slim` | real Docker sandbox integration tests (`CIVILIZATION_TEST_CONTAINERS=1 pytest -q tests/test_container_integration.py`) |

The default test job stays dependency-free by design. `tests/test_pqc_acvp.py` + `tests/vectors/acvp_kat.json` are regression checks over an expanded NIST FIPS 203/204 KAT subset (not full ACVP/CAVP validation), and `tests/test_pqc_edges.py` adds locally generated Wycheproof-style edge cases. `oqs` is not installed in CI; its adapter is covered with a fake module in tests.

Additional workflows: `codeql.yml` (CodeQL security-and-quality analysis), `scorecard.yml` (OpenSSF Scorecard with SARIF upload), and `security-audit.yml` (scheduled `pip-audit` over optional/dev dependencies). All third-party Actions are pinned to commit SHAs, Python tooling in CI/release/audit/action/example workflows is pinned to exact versions (`pip==26.3.1`, `pytest==9.2.0`, `ruff==0.17.8`, `coverage==7.16.2`, `build==1.6.1`, `twine==7.0.0`, `pip-audit==2.10.1`, `setuptools==80.9.0` in `pyproject.toml`), and `dependabot.yml` keeps Actions and Python development dependencies updated. Hashed constraint/lock files are not in place yet. Release artifacts include a CycloneDX SBOM.

### Release Workflow

The `Release` workflow runs on `v*` tag pushes or manual `workflow_dispatch` with an existing tag:

1. **Verify tagged commit** — install `pytest` and `ruff`, run lint, `doccheck`, and `pytest -q`.
2. **Build and smoke-test distributions** — check tag/version equality, build wheel + sdist, run `twine check`, and install/test each artifact in clean virtual environments (including console script and `python -m civilization --help`).
3. **Build provenance attestation** — GitHub artifact attestation for built distributions.
4. **Publish to PyPI** — `pypi` environment; uses the `PYPI_API_TOKEN` secret when configured (with `skip-existing`) or PyPI Trusted Publishing (OIDC).
5. **Create GitHub release** — attaches wheel and sdist (independent of PyPI job success) with generated notes.

---

## Limitations (Honest and Complete)

| Area | Limitation |
| :--- | :--- |
| **Reviewer** | Static heuristic scanner plus configured test commands. Not a proof of correctness or security; human PR review remains essential. |
| **Sandbox** | Defense-in-depth, NOT a container or VM. Commands run as the current OS user and network is not blocked. Buggy or malicious build scripts can still modify accessible files. Use `--container-sandbox` or a dedicated low-privilege account/VM for adversarial repositories. |
| **Container Sandbox** | Still not a VM. Runs with `--network=none`, `--cap-drop=ALL`, `no-new-privileges`, `--read-only` root, resource limits, `--pull=never`, isolated `HOME` and `/tmp`, and the same command allowlist as host sandbox, but the repo is bind-mounted read-write at `/work` and containers share the host kernel. Image must already be local and include the toolchain. `--user` only on POSIX. Engines that reject a hardening flag fail the run. Engine must be installed or runs fail closed. |
| **Execution Isolation Policy** | `require-sandbox`/`strict` fail closed when the container sandbox cannot satisfy them; `default` still permits legacy host execution, warned and recorded. Host execution (even acknowledged) is inherently unsafe for untrusted repositories. |
| **Rollback / Untracked Files** | Rollback restores tracked files and removes declared new files, but does not delete other untracked files created by commands; they are reported as `untracked_after_rollback`/`untracked_files` (never pushed). |
| **Plugins** | Default off; loading requires explicit opt-in plus a non-empty allowlist (optional exact version pins). Allowlisted plugins still run in-process with user privileges — no sandbox, signature, or permission model yet. |
| **Supply Chain** | Workflows/action pin Python tooling and the issue example to exact versions and Actions to commit SHAs, but hashed constraints/lock files are not yet used; Dependabot keeps pins updated. `action.yml` accepts only an exact release version. |
| **Human Approval / Audit** | `governed`/`governed-strict` modes require signed, expiring, single-use review and human approval attestations recorded in a local hash-chained ledger; `legacy` mode still uses mutable `--approved`/pipeline/review files (use `governance migrate`). The ledger is local and tamper-evident only: signed external anchors can be exported and verified manually to detect truncation/rewrites, but there is no automatic anchoring, no blockchain, and no HSM/KMS; defender trust in the local filesystem remains necessary. See [`docs/TRUST_AND_AUDIT.md`](docs/TRUST_AND_AUDIT.md). |
| **Architect Scan** | Heuristic (regex-based TODO/stub/empty-body detection); graph signals used only when `graphify` is available. |
| **Repair Authorship** | The deterministic package does NOT author repairs. An agent or human must produce the Work Order; repair quality depends on that Work Order. |
| **Test Auto-Detection** | Best-effort. Pass `--test-command` explicitly (Orchestrator forwards Work Order commands) for reliable verification. |
| **Pipeline Scope** | Single-target, single-branch. Per-target locks prevent concurrent runs on the same target; distinct targets share a workspace and global memory. Workspace artifacts and clones are local and git-ignored. |
| **PQC Reference** | `civilization/pqcrypto.py` is pure Python for auditability, tests, scaffolding, and dependency-free demos: **not constant-time, not independently audited, not FIPS/ACVP certified (the bundled ACVP KAT subset and edge tests are regression testing only). Do not use for real funds.** Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) are not FIPS-validated merely by being installed. `pq-ots` is single-use and reference-only; `reference-dem` is a reference construction, not standardized AEAD. Encrypted v2 key files and Ed25519 keys require optional `cryptography`; ACL/DPAPI helpers and zeroization are best-effort, not HSM/KMS. `hybrid-kem-v2`, envelope v2, hybrid ML-DSA + Ed25519 Work Order signatures, and hedged signing are available but remain subject to the same honest limits. Production systems must use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or vendor HSM/KMS with PQC support. |
| **PQC Scanner** | Heuristic line regexes plus file/context detectors for dependency manifests, SSH/TLS/JWT configuration, and obsolete draft names. Skips binaries and common build/vendor directories. Can miss custom, obfuscated, or compiled crypto while flagging docs/comments; manifest matching is name-based inventory, not a version/vulnerability audit. CBOM/SARIF outputs inherit these limits. Treat it as a starting inventory, not a complete cryptographic audit. |
| **PQC Bench** | `pqc bench` measures wall-clock Python timings only. Results are noisy, are not a side-channel or constant-time evaluation, and do not predict native library or production throughput. |
| **PQC Signatures** | Work Order signature enforcement is opt-in via trust anchor or policy; without one, signatures are reported as `unverified`. Signing never bypasses Builder, Reviewer, or approval gates. |
| **Optional Dependencies** | Native backend, differential, encrypted-key, and Ed25519 tests are skipped when optional extras are missing; the default CI job is deliberately dependency-free. |
| **Focus Mode** | Pins `loop` to one repository at a time. Run separate workspaces (or use `--only` / `focus --clear`) to process multiple repositories. The focused target is reprocessed on every sweep by design. |
| **Memory** | `memory/` in this repository is a snapshot from the reference deployment, not a hosted service or shared database. Use `CLOUD_CIVILIZATION_MEMORY_DIR` for a separate ledger. Writes are cross-process locked, but lessons remain unverified free-form text injected into context; provenance/status/quarantine arrive with memory v2 (Phase 3). |
| **Auto-Rebase** | Updates the branch after a review report was produced; because approval is commit-bound, publication then requires a fresh `review` before publishing. |

---

## FAQ

**Does this replace human developers?**
No. It automates the mechanical parts (scouting, cloning, scanning, applying declared changes, running tests, creating PRs). The judgment — what to fix and how — comes from a human or agent writing the Work Order, and a human approves publication.

**Do I need an LLM to use the CLI?**
No. The package is deterministic and has no runtime LLM dependency. An external agent or human can consume the Completion Blueprint and context pack to author Work Orders.

**Can I use this without GitHub?**
Offline commands (`demo`, `pqc`, `workorder lint`, `doccheck`, `config show`) work without GitHub. `scout`, GitHub-backed `analyze`/`loop`, `publish`, and `feedback` require the GitHub CLI (`gh`) and authentication. Builder/Reviewer/Orchestrator are Git-based and could be adapted to other forges.

**Which Python versions and platforms are supported?**
Python 3.10+; the test matrix covers Ubuntu, Windows, and macOS on Python 3.10, 3.12, 3.13, and 3.14, with native-PQC jobs on Ubuntu and Windows (Python 3.12) and a Docker container-sandbox job on Ubuntu. Pure-Python components work cross-platform; container `--user`, POSIX `0600` key permissions, and ACL/DPAPI hardening helpers are platform-specific or best-effort.

**Is the PQC reference implementation safe for production?**
**No.** See [Limitations (Honest and Complete)](#limitations-honest-and-complete). Use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or a vendor HSM/KMS with PQC support.

**How do I install native PQC backends or enable encrypted keys?**
Install the optional extras (`pip install "cloud-civilization[pqc,crypto]"` or `pip install -e ".[pqc,crypto]"`). Native backends (`pqcrypto`/`oqs`) enable faster PQC operations; `cryptography` enables AES-256-GCM envelopes, Ed25519 keys, and encrypted v2 key files. Encrypted key generation/loading reads `CLOUD_CIVILIZATION_KEY_PASSPHRASE`.

**How do I enforce signed Work Orders?**
Generate an ML-DSA key (and optionally an Ed25519 key for hybrid v2), sign with `pqc sign-workorder` or `pqc draft --sign-key [--ed25519-key]`, then pass `--workorder-pubkey` (and `--workorder-ed25519-pubkey`) or set the matching env vars on `build`, `orchestrate`, `resume`/`retry`, and `publish`. Alternatively set `[pqc] require_signed_workorders = true` in `.civilization.toml`; use `profile = "strict"` (or `require_verified_signatures = true`) to also reject signed-but-unverified Work Orders unless `allow_unverified_signatures`/`--allow-unverified-signatures` is explicitly acknowledged.

**How do I require container isolation for commands?**
Set `[security] execution_policy = "require-sandbox"` or `"strict"` (or pass `--require-sandbox`/`--security-policy strict`), install Docker or Podman, and pull the image locally (the container runs with `--pull=never`). `require-sandbox` allows host execution only with explicit `--acknowledge-legacy-host`; `strict` never allows host execution.

**Why weren't my third-party plugins loaded?**
Plugins are disabled by default. Enable them explicitly with `--enable-plugins` / `[security] plugins_enabled = true` / `CLOUD_CIVILIZATION_ENABLE_PLUGINS=true` **and** provide a non-empty allowlist (`--plugin-allowlist NAME[==VERSION]`, `[security] plugin_allowlist`, or `CLOUD_CIVILIZATION_PLUGIN_ALLOWLIST`). Reports record loaded distribution/version/entry points and skipped plugins with reasons.

**How do I gate PQC findings in CI?**
Run `pqc scan <path> --sarif results.sarif --cbom cbom.json --fail-on high --json`; it exits `1` when findings meet or exceed the threshold while still writing the outputs.

**How does this differ from Dependabot / Renovate / GitHub Actions?**
Those automate dependency updates. Cloud Civilization automates arbitrary code repairs declared in a Work Order, with full audit trail, sandboxing, review, and a human gate.

**Can I run multiple pipelines in parallel?**
Per-target locks prevent concurrent runs on the same target. Distinct targets can share one workspace and global memory; use separate workspaces (`--workspace` or `CLOUD_CIVILIZATION_WORKSPACE`) for full isolation.

**What if the Reviewer misses something?**
The Reviewer is a heuristic scanner plus configured tests, not a proof of correctness. Human review of the PR remains essential — that is why the human gate exists.

**How do I contribute a new PQC scheme or scanner rule?**
Extend `_RULES`, the file/context detectors, `SCHEME_TO_REPLACEMENT`, `DEFAULT_PRIORITY`, `QUANTUM_BROKEN`, `_CBOM_SCHEME_META`, and `_migration_example` in `civilization/pqc.py`; add address versions/schemes in `civilization/pqcrypto.py` and backend adapters in `civilization/pqc_backend.py`. Keep the reference/not-audited labeling in docs and scaffolds.

---

## Reference Deployment and Scheduled Autonomy

The repository includes the reference deployment's Work Orders, collective memory snapshot, and lessons that produced the PRs listed under [Proven Results](#proven-results).

In that deployment, an OpenCode automation ran daily:

```bash
python -m civilization loop --limit 10 --max-targets 1
```

This is optional and not required to use the CLI. To pin autonomy to one project:

```bash
python -m civilization focus <target>
# Schedule: python -m civilization loop
```

Targets without a Work Order stop at `awaiting_builder_work_order` for a Builder agent or human to pick up. Scheduling is external (cron, Task Scheduler, or an agent automation); notifications and `status --watch` let you monitor sweeps without polling.

---

## Contributing

1. **Install dev dependencies:** `python -m pip install -e ".[dev]"` (keep `dependencies = []` in `pyproject.toml`).
2. **Run checks:** `ruff check .`, `pytest -q`, and `python -m civilization doccheck` before opening a PR. The test suite must pass without optional packages installed.
3. **Tests:** add tests for every behavior change, bug fix, and new CLI command; CLI tests should assert exit codes and JSON shapes.
4. **Work Orders:** keep them minimal, reproducible, and free of secrets or unrelated refactors; templates live next to `workorder.json`.
5. **Schema changes:** update [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) if you change the Work Order schema, and keep backward-compatible entry points (`agents/`, `core/`) working.
6. **Documentation:** update relevant docs in `docs/` and add a `CHANGELOG.md` entry under "Unreleased".
7. **Honesty:** keep PQC reference wording accurate (not constant-time, not audited, not ACVP-certified, not for real funds).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for detailed guidelines.

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [`README.md`](README.md) | Overview, quick start, workflow guide, command reference, honest limitations |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Full state machine, component map, workspace artifacts, safety model, exit codes, extension points |
| [`docs/PQC.md`](docs/PQC.md) | PQC guide: backends, policy, key files, addresses, signatures, envelopes, scanner, CBOM/SARIF, planner, signing, reference toolkit, production guidance, honest limitations |
| [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) | Work Order schema, field reference, validation errors, execution semantics, signing, PR feedback loop |
| [`docs/TRUST_AND_AUDIT.md`](docs/TRUST_AND_AUDIT.md) | Identity, roles, permissions, trust anchors, audit ledger, signed attestations, governance modes, threat limits |
| [`docs/UPGRADE.md`](docs/UPGRADE.md) | Version upgrade guide and migration notes |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | How Cloud Civilization compares with adjacent automation and PQC inventory tools |
| [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) | Compatibility, deprecation, and PQC backend support policy |
| [`docs/fa/README.md`](docs/fa/README.md) | Persian (Farsi) overview and quick start |
| [`SECURITY.md`](SECURITY.md) | Security policy, private vulnerability reporting, and trust boundaries |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Contributor Covenant code of conduct |
| [`ROADMAP.md`](ROADMAP.md) | Direction, non-goals, and planned work |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history (Keep a Changelog) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development setup, guidelines, tests, documentation rules |
| [`action.yml`](action.yml) | Composite GitHub Action for PQC scanning with CBOM/SARIF outputs |
| [`examples/`](examples/) | Minimal Work Order and example workflows (PQC scan, issue command) |
| [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) | Upstream licenses for Work Order templates |
| [Security model and limitations](#limitations-honest-and-complete) | This README's safety-model and honest-limitations sections |

---

## License

Cloud Civilization is released under the **[MIT License](LICENSE)**.

Work Orders may include source or test templates derived from upstream repositories; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for their licenses.

---

## Links

| Resource | Link |
| :--- | :--- |
| **Repository** | https://github.com/rahimira2/cloud-civilization |
| **Issues** | https://github.com/rahimira2/cloud-civilization/issues |
| **Pull Requests** | https://github.com/rahimira2/cloud-civilization/pulls |
| **Actions (CI)** | https://github.com/rahimira2/cloud-civilization/actions |
| **Releases** | https://github.com/rahimira2/cloud-civilization/releases |
| **v0.9.0 Release** | https://github.com/rahimira2/cloud-civilization/releases/tag/v0.9.0 |
| **PyPI** | [cloud-civilization](https://pypi.org/project/cloud-civilization/) — v0.9.0 published on `v*` tags via the `Release` workflow (`PYPI_API_TOKEN` or Trusted Publishing) |
| **Changelog** | [`CHANGELOG.md`](CHANGELOG.md) |
| **Contributing** | [`CONTRIBUTING.md`](CONTRIBUTING.md) |
| **Security Policy** | [`SECURITY.md`](SECURITY.md) |
| **Code of Conduct** | [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) |
| **Roadmap** | [`ROADMAP.md`](ROADMAP.md) |
| **PQC Scan Action** | [`action.yml`](action.yml) |

---

*Built with deterministic automation, human judgment, and a healthy dose of post-quantum paranoia.* 🔐

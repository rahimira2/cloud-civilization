# Cloud Civilization

> A human-gated autonomous repair pipeline for GitHub repositories.
>
> یک خط لوله‌ی ترمیم خودکار و انسان‌محور برای مخازن گیت‌هاب

Cloud Civilization is an experimental multi-agent system that finds unfinished open-source
projects, maps their structure, applies small targeted repairs on isolated branches, reviews
the resulting diff, and stops for explicit human approval before opening a Pull Request.

**The civilization never pushes to an upstream repository on its own.** The Publisher only
runs with `--approved` after the pipeline reaches `awaiting_human_approval` and the Reviewer
returns `APPROVE` with zero blocking findings.

## How It Works

```mermaid
flowchart LR
    S[Scout<br/>gh search] -->|candidate repos| A[Architect<br/>clone + graphify + scan]
    A -->|Completion Blueprint| H[Builder agent / human<br/>writes Work Order]
    H -->|workorder.json| B[Builder<br/>apply + verify + commit]
    B -->|branch + patch| R[Reviewer<br/>diff scan + test commands]
    R -->|REQUEST_CHANGES| B
    R -->|APPROVE| G{Human gate<br/>awaiting_human_approval}
    G -->|publish --approved| P[Publisher<br/>fork + push + PR]
    P --> PR[Pull Request]
    A -.-> M[(Collective memory)]
    B -.-> M
    R -.-> M
    P -.-> M
    L[Loop / scheduler] -.-> S
    L -.-> A
```

### Deterministic Python vs. agent work

This repository separates deterministic automation from model-driven decisions:

| Layer | What it does | Where it lives |
| :--- | :--- | :--- |
| **Deterministic pipeline** | Scouting via `gh search`, cloning, graph extraction, structural scanning, Work Order execution, test runs, diff auditing, state transitions, memory updates, fork/PR publication | `civilization/` (Python package + CLI) |
| **Agent / human work** | Reading a Blueprint and deciding what to repair, writing the Work Order (`files`, `commands`, commit message, PR body), responding to review feedback | OpenCode agents or a human; the resulting Work Order is a JSON file |

The Python package does **not** generate code by itself. It executes and audits a declared
Work Order, and `draft` can derive a skeleton plus context pack to speed up authoring. The
`workorders/` directory contains the concrete Work Orders from the reference repairs below, so
every published result is reproducible from the repository.

Current release: **v0.7.0** — makes PQC operations real: an optional native backend layer
(`pqcrypto`/PQClean, `oqs`/liboqs, or the dependency-free pure-Python reference fallback),
file-based key generation, addresses, signatures and authenticated KEM envelopes
(`pqc keygen|address|sign|verify|encrypt|decrypt`), and ML-DSA-signed Work Orders enforced by
Builder/Publisher via `--workorder-pubkey` (or `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`). Builds on
v0.6.0's PQC scanner/migration planner and scaffold (`pqc scan|plan|draft|fix`), v0.5.0's
project focus mode (`focus`, `loop --only`, `loop --no-focus`), v0.4.0's draft assistant,
workspace locks/resume/cleanup, deeper review scanning with protected-path and size/binary
guards, optional Docker/Podman container sandbox, categorised/searchable lessons, PR feedback
loop, HTML reports/dashboard, watch mode, and optional webhook/Telegram notifications.

## Results

Seven upstream Pull Requests were produced by the reference deployment of this pipeline:

| Upstream repository | Pull Request | Focus |
| :--- | :--- | :--- |
| `cli/cli` | [#15397](https://github.com/cli/cli/pull/15397) | Validate full 40-character SHA for `--match-head-commit`, clarify help text, add regression test |
| `ddo/fast` | [#28](https://github.com/ddo/fast/pull/28) | Fix unit flag validation, harden output concurrency, add tests and CI |
| `epalmans/helpwanted` | [#2](https://github.com/epalmans/helpwanted/pull/2) | Harden dependency URL parsing, add tests and CI |
| `frozzare/helpwanted` | [#1](https://github.com/frozzare/helpwanted/pull/1) | Modernize to Go modules, fix query building, add tests and CI |
| `laurandarius/Issues-Hunt` | [#8](https://github.com/laurandarius/Issues-Hunt/pull/8) | Extract search URL helpers, add tests, CI and license |
| `m0nt4ld0/crucigrama` | [#61](https://github.com/m0nt4ld0/crucigrama/pull/61) | Fix print and view-answers bugs, add tests, CI and license |
| `ShinNoNoir/twitterwebsearch` | [#17](https://github.com/ShinNoNoir/twitterwebsearch/pull/17) | Modernize to Python 3, handle non-JSON responses, add tests and CI |

Each row corresponds to a Work Order under [`workorders/`](workorders/) and an entry in the
collective memory ledger (`memory/civilization-memory.json`).

## Quick Start

### Requirements

- Python 3.10+
- Git
- [GitHub CLI](https://cli.github.com/) (`gh`), authenticated with `gh auth login`
- Optional: `graphify` CLI on `PATH` for graph-backed analysis and global graph sync. Without
  it, the Architect still works: it falls back to `git clone` and skips graph extraction.
- Optional: Docker or Podman for `--container-sandbox`. Without either, container runs fail
  closed and `doctor` reports a non-fatal warning.

### Install

```bash
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization
python -m pip install -e ".[dev]"

# Optional native PQC backend (PQClean via pqcrypto) and AES-256-GCM/X25519 helpers
python -m pip install -e ".[pqc,crypto]"
```

The package has no mandatory runtime dependencies (`dependencies = []`); without the optional
extras, PQC operations use the pure-Python reference fallback.

You can also run the package without installing it from the repository root:

```bash
python -m civilization --help
```

After installation, the `civilization` console script is available and equivalent to
`python -m civilization`.

### Typical workflow

```bash
# 0) Doctor: verify Python, git, gh, gh auth, optional graphify, workspace and memory
python -m civilization doctor

# 1) Scout: find candidate repositories
python -m civilization scout --query "label:help-wanted" --limit 5

# 2) Architect: clone, map and analyze one target into a Completion Blueprint
python -m civilization analyze https://github.com/<owner>/<repo> --name <short-name>

# 3) Draft assistant (optional): turn a Blueprint into a Work Order skeleton + context pack
#    Writes workspace/<short-name>-workorder-draft.json and <short-name>-context-pack.md
#    (includes relevant lessons and stored PR feedback unless --no-feedback)
python -m civilization draft <short-name>
#    Then write a Work Order (by an agent or a human) at workorders/<short-name>/workorder.json
#    See docs/WORK_ORDER.md for the schema.

# 3b) Post-quantum cryptography: scan, plan, scaffold and real key/sign/encrypt operations
python -m civilization pqc backend
python -m civilization pqc scan <path-or-clone>
python -m civilization pqc plan <path> --output workspace/<short-name>-pqc-plan.json
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig
python -m civilization pqc keygen --scheme hybrid-kem --out keys --name vault
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin
python -m civilization pqc draft <path> --sign-key keys/wallet.secret.json   # or: pqc fix <path>
#    Writes workspace/<name>-pqc-report.json, <name>-pqc-plan.json, and
#    workspace/<name>-pqc/{workorder.json,pqc_bridge.py,PQC_MIGRATION.md,context-pack.md}
#    Then build it like any Work Order (the human gate still applies):
python -m civilization build workspace/<name>-pqc/workorder.json --dry-run --workorder-pubkey keys/wallet.public.json
python -m civilization pqc selftest --quick

# 4) Builder: validate first, then execute on an isolated branch
#    --sandbox enforces the command allowlist, isolates HOME/TMP, scrubs secrets and disables Git hooks
#    --container-sandbox runs verification commands in a network-isolated Docker/Podman container
python -m civilization build workorders/<short-name>/workorder.json --dry-run
python -m civilization build workorders/<short-name>/workorder.json --sandbox
python -m civilization build workorders/<short-name>/workorder.json --container-sandbox --container-image python:3.12-slim

# 5) Reviewer: audit the branch against its base and run verification commands
python -m civilization review <short-name> --base auto --sandbox \
  --test-command "pytest -q" --test-command "ruff check ."

# 6) Orchestrator: analyze -> build -> review, stopping at the human gate
#    Per-target workspace locks block concurrent runs; --force-unlock breaks a stuck lock
python -m civilization orchestrate --repo-name <short-name> --base auto --sandbox
#    Resume an interrupted/failed run from its last good stage (retry is an alias)
python -m civilization resume <short-name>
python -m civilization orchestrate --repo-name <short-name> --resume

# 7) Publisher: inspect the plan, then publish after explicit human approval
python -m civilization publish <short-name> --approved --dry-run
python -m civilization publish <short-name> --approved
#    Optional PR metadata and base handling:
#    --draft --label needs-triage --reviewer <login> --auto-rebase
#    An existing open PR is updated (title/body/labels/reviewers) unless --no-update-existing
# 7b) Feedback loop: pull PR comments/reviews into workspace/<short-name>-pr-feedback.json
python -m civilization feedback <short-name>
#    Then re-run analyze/draft; feedback makes draft use civilization/followup-* and
#    feeds the reviewer and draft assistant on the next cycle.

# 8) Status, reports and housekeeping
python -m civilization status
python -m civilization status <short-name> --json
python -m civilization status --watch --interval 5 --dashboard
python -m civilization report <short-name>   # <short-name>-report.html + dashboard.html
python -m civilization cleanup <short-name>  # remove .sandbox/<short-name>, stale locks, *.tmp
python -m civilization cleanup               # clean everything in the workspace

# 9) Autonomous sweep: scout -> filter -> analyze -> (pipeline if a Work Order exists)
python -m civilization loop --limit 10 --max-targets 1

#    Focus the loop on one specific project (persisted in workspace/focus.json)
python -m civilization focus https://github.com/<owner>/<repo>
python -m civilization focus                     # show active focus
python -m civilization focus --clear             # return to normal GitHub discovery
python -m civilization loop                      # skips Scout; only processes the focused repo
python -m civilization loop --only owner/repo    # one-off focus without saving it
python -m civilization loop --no-focus           # ignore saved focus for this sweep

# 10) Collective memory
python -m civilization memory summary
python -m civilization memory show <short-name>
python -m civilization memory add-lesson <short-name> "Lesson text" \
  --category security --language python --tag tokens
python -m civilization memory search "token" --category security --language python --limit 5
```

Every command accepts `--workspace <dir>` (or the `CLOUD_CIVILIZATION_WORKSPACE` environment
variable), `--json` for machine-readable output, and `--verbose`. Blueprints, clones, patches,
reports and pipeline state are written under `workspace/`. Collective memory lives under
`memory/` (override with `CLOUD_CIVILIZATION_MEMORY_DIR`).

### Notifications and container sandbox (optional)

- **Notifications**: when `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` is set, a JSON POST is sent on every
  terminal pipeline status and on publication. With `CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` and
  `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID` set, a short Telegram message is sent as well. With no
  variables configured notifications are a no-op; delivery failures are logged, never fatal.
- **Container sandbox**: `--container-sandbox` (or Work Order `"container_sandbox": true`) runs
  Builder and Reviewer verification/test commands inside Docker or Podman with `--network=none`,
  the repo bind-mounted at `/work`, a `tmpfs` `/tmp`, and `HOME`/`TMPDIR` pointing at it. Choose
  the engine with `--container-engine auto|docker|podman` or
  `CLOUD_CIVILIZATION_CONTAINER_ENGINE`; the default image is `python:3.12-slim`
  (`--container-image` / `"container_image"` overrides). The image must already contain the
  project toolchain, and the repo bind mount stays writable.

Commands that run repository-controlled build/test scripts (`build`, `review`, and
`orchestrate`) always scrub credential-like variables such as `GITHUB_TOKEN`, `GH_TOKEN`,
`NPM_TOKEN`, `AWS_*`, `OPENAI_API_KEY`, and `SSH_AUTH_SOCK` from the command environment, even
without `--sandbox`. Pass `--allow-command <name>` (repeatable) or set `allowed_commands` in a
Work Order to extend the sandbox allowlist.

### Post-quantum cryptography (PQC)

`civilization pqc` provides a deterministic PQC assessment, migration, and real operation
toolkit for blockchains, non-custodial wallets, custodial wallets and smart contracts:

```bash
# Backends and self-test
python -m civilization pqc backend [--json]
python -m civilization pqc selftest [--quick] [--backend auto|native|reference|pqcrypto|oqs] [--json]

# Keys, addresses, signatures and authenticated envelopes
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet [--backend auto] [--json]
python -m civilization pqc address --key keys/wallet.public.json [--hrp pqc] [--json]
python -m civilization pqc address --decode pqc1... [--json]
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig [--context wallet] [--json]
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig [--context wallet] [--json]
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json [--aad text] [--aead auto|aes-256-gcm|reference-dem] [--json]
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin [--aad text] [--json]

# Signed migration Work Orders
python -m civilization pqc draft <path> [--output workorder.json] [--sign-key keys/wallet.secret.json] [--sign-backend auto] [--json]
python -m civilization pqc fix <path> ...   # alias for draft
python -m civilization pqc sign-workorder workorder.json --key keys/wallet.secret.json [--json]
python -m civilization pqc verify-workorder workorder.json --key keys/wallet.public.json [--json]

# Scan and migration plan
python -m civilization pqc scan <path> [--output report.json] [--json]
python -m civilization pqc plan <path> [--output plan.json] [--json]
```

- **Backends** (`civilization/pqc_backend.py`): `backend=auto` selects a native backend when
  installed (`pqcrypto`/PQClean, then `oqs`/liboqs) and otherwise falls back to the
  dependency-free pure-Python reference implementation (`pqcrypto.py`). ML-KEM-768 and
  ML-DSA-44/65/87 keys, ciphertexts and signatures are byte-compatible across backends.
  Deterministic test seeds and hedged signing randomness are reference-only; `pq-ots` is
  reference-only. Optional extras: `pip install -e ".[pqc]"` (`pqcrypto`) and
  `pip install -e ".[crypto]"` (`cryptography` for AES-256-GCM envelopes and native X25519).
  `pqc backend` reports availability and capabilities; `doctor` uses the selected backend's
  quick self-test.
- **Keys, addresses, signatures, envelopes** (`civilization/pqc_ops.py`): `pqc keygen` writes
  `<name>.public.json` and `<name>.secret.json` (`cloud-civilization/pqc-key/v1`, scheme,
  backend, base64 key material, versioned `pqc1...` address and SHA3-256 fingerprint). `pqc sign`
  / `pqc verify` operate on raw file bytes with ML-DSA context separation (and single-use
  `pq-ots`). `pqc encrypt` / `pqc decrypt` use a KEM (`hybrid-kem` or `ml-kem-768`) with
  AES-256-GCM (HKDF-SHA256) when `cryptography` is available or the reference KEM-DEM
  `seal`/`open_sealed` otherwise; the envelope header (`version`, `scheme`, `backend`, `aead`,
  `kem_ciphertext`) and user AAD are authenticated. Verification failures exit `1` with a
  structured JSON report.
- **Signed Work Orders**: `pqc draft --sign-key` or `pqc sign-workorder` attaches an ML-DSA
  signature over a canonical SHA-256 digest of the Work Order (excluding `signature`) plus
  SHA-256 digests of every `from` template. Pass `--workorder-pubkey <public-key.json>` (or set
  `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`) to `build`, `orchestrate`, `resume`/`retry` or
  `publish` to require and verify the signature; when a trust anchor is configured, missing,
  tampered, wrong-key or wrong-scheme signatures fail closed before any mutation/push. Without a
  trust anchor, signed Work Orders are accepted and reported as `unverified` (normal gates still
  apply). `pq-ots` is rejected for Work Orders.
- **Scanner** (`pqc scan`): walks code files (skipping `.git`, `node_modules`, `dist`, `target`,
  `vendor`, binaries and common build directories) and reports findings for quantum-vulnerable
  schemes and patterns: `secp256k1`, `ecdsa`, `ed25519` (critical); `rsa`, `ecdh`, `bip32`,
  `bip39`, `ecrecover`, custodial KMS/key-vault patterns (high); `ecadd`, `ecmul`, `jwt`
  (medium); `tls` (low). Each finding includes file/line/code, category (`blockchain`, `wallet`,
  `smart_contract`, `custodial_wallet`, `general`), migration target and recommendation.
- **Planner** (`pqc plan`): turns a scan into an ordered migration plan (critical -> low) with
  per-scheme replacement targets, finding counts, categories, code examples and a six-step
  hybrid-transition checklist. Recommended defaults are `ML-DSA-65` for signatures/addresses and
  hybrid `X25519 + ML-KEM-768` for key exchange/key wrapping.
- **Work Order scaffold** (`pqc draft` / `pqc fix`): scans, plans, writes
  `workspace/<name>-pqc-report.json` and `workspace/<name>-pqc-plan.json`, and generates
  `workspace/<name>-pqc/workorder.json` plus a backend-aware `pqc_bridge.py`, `PQC_MIGRATION.md`
  and `context-pack.md`. The draft Work Order adds `pqc/pqc_bridge.py` and
  `pqc/PQC_MIGRATION.md` to the target repo and verifies with the PQC self-test; it is a normal
  `draft: true`, `pr_draft: true` Work Order, so the Builder/Reviewer/Publisher gates and human
  approval still apply.
- **Reference toolkit** (`civilization/pqcrypto.py`): dependency-free pure-Python reference
  implementations of ML-KEM-768 (FIPS 203), ML-DSA-44/65/87 (FIPS 204), X25519 (RFC 7748),
  hybrid `X25519 + ML-KEM-768` KEM, Keccak-256, a WOTS+-style hash-based one-time signature
  (`pq-ots`), versioned `pqc1...` addresses with checksums, and a reference KEM-DEM `seal`/
  `open_sealed` envelope. `pqc selftest` checks known vectors, round-trips and tamper rejection.
- **Integrations**: HTML reports/dashboard show a PQC risk/findings/schemes section and column;
  `status` adds PQC fields and a `[PQC]` next action; `memory` records a `pqc` summary per target
  and classifies PQC lessons as `security`; `doctor` runs the backend-aware quick PQC self-test;
  the draft assistant includes PQC artifacts in its context pack and Work Order context when
  present; Builder/Publisher reports include Work Order signature verification status.

**Honest limitations:** the pure-Python reference fallback in `civilization/pqcrypto.py` is for
tests, education and migration scaffolding. It is **not constant-time**, has **not been
independently audited**, and has **not been validated against official NIST ACVP vectors** — do
not use it to protect real funds. Native backends (`pqcrypto`/PQClean, `oqs`/liboqs) are optional
and not installed by default or in CI; their security depends on the upstream library and they
are not FIPS-validated merely by being installed. `pq-ots` is a one-time signature (never reuse a
key) and is reference-only; `reference-dem` is a reference construction, not a standardized
AEAD. Production wallets, custodians and chains should use audited libraries (liboqs, OpenSSL
3.5+, BoringSSL) and a vendor HSM/KMS with PQC support, following the hybrid migration plan. The
scanner is regex-based and heuristic: it can miss custom/obfuscated crypto or manifest-only
dependencies and can flag documentation/comments. See [`docs/PQC.md`](docs/PQC.md) for the full
guide.

### Backward-compatible entry points

The original prototype scripts are kept as thin wrappers around the unified CLI:

```bash
python agents/scout/scout_prototype.py --limit 5
python agents/architect/architect_prototype.py https://github.com/<owner>/<repo> --name <short-name>
python agents/builder/builder_prototype.py workorders/<short-name>/workorder.json
python agents/reviewer/reviewer_prototype.py <short-name> --base auto
python agents/orchestrator/orchestrator_prototype.py --repo-name <short-name> --base auto
python agents/publisher/publisher_prototype.py <short-name> --approved --base auto
python core/loop.py --limit 10 --max-targets 1
python core/memory.py summary
```

New integrations should prefer `python -m civilization <command>`.

## Repository Structure

```text
.
├── civilization/            # Unified Python package and CLI
│   ├── cli.py               # argparse entry point for all commands
│   ├── common.py            # paths, JSON I/O, subprocess runner, logging, Git hook disabling
│   ├── sandbox.py           # env credential scrubbing, command allowlist, isolated HOME/TMP
│   ├── state.py             # PipelineStatus enum + validated transitions
│   ├── workorder.py         # Work Order schema validation + safe paths
│   ├── scout.py             # GitHub repository search
│   ├── architect.py         # clone, graphify extraction, structural scan, blueprint
│   ├── builder.py           # apply Work Order, verify, rollback, commit, patch
│   ├── reviewer.py          # full-file + diff audit, test runner, verdict, PR feedback, lessons
│   ├── orchestrator.py      # analyze -> build -> review -> human gate, resume, locks
│   ├── publisher.py         # gated fork/push/PR creation, existing-PR update, PR feedback
│   ├── lock.py              # per-target workspace locks (pid/token, stale detection)
│   ├── cleanup.py           # workspace housekeeping (.sandbox, stale locks, *.tmp)
│   ├── drafter.py           # Work Order draft skeleton + context pack from a blueprint
│   ├── report.py            # static escaped HTML target reports + workspace dashboard
│   ├── notify.py            # optional webhook / Telegram notifications
│   ├── focus.py             # persisted single-project focus + loop override
│   ├── pqcrypto.py          # pure-Python reference PQC primitives (ML-KEM, ML-DSA, hybrid KEM, addresses)
│   ├── pqc_backend.py       # PQC backend selection (pqcrypto/oqs/reference), envelopes, self-test
│   ├── pqc_ops.py           # key files, addresses, file sign/verify, envelopes, signed Work Orders
│   ├── pqc.py               # PQC scanner, migration planner, Work Order/scaffold generator
│   ├── loop.py              # one Scout -> Architect sweep (or focused-project sweep)
│   ├── memory.py            # collective memory ledger, lesson categories/search, graph sync
│   ├── doctor.py            # local toolchain/auth/workspace diagnostics
│   └── status.py            # workspace-wide status overview, watch mode, dashboard
├── agents/                  # Role identities + legacy prototype wrappers
├── core/                    # Legacy loop/memory wrappers
├── workorders/              # Reproducible Work Orders from the reference repairs
├── memory/                  # Collective memory ledger and LESSONS.md
├── docs/
│   ├── ARCHITECTURE.md      # Components, state machine, artifacts, safety model
│   ├── PQC.md               # Post-quantum cryptography guide, commands, honest limitations
│   └── WORK_ORDER.md        # Work Order schema and execution semantics
├── tools/fix_workorder.py   # Helper to inline `from` file references
├── tests/                   # pytest suite (unit + end-to-end with local git repos)
├── .github/workflows/ci.yml # Lint + tests on Python 3.10 and 3.12
├── pyproject.toml           # Packaging, console script, ruff/pytest config
├── THIRD_PARTY_NOTICES.md   # Upstream licenses for Work Order templates
└── LICENSE                  # MIT
```

## Safety and Human Gate

- **Environment scrubbing** (`sandbox.py`): Builder and Reviewer test commands always run with
  credential-like environment variables removed (`GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`,
  `AWS_*`, `OPENAI_API_KEY`, `SSH_AUTH_SOCK`, `KUBECONFIG`, and name patterns containing
  `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, etc.).
- **Sandbox mode** (`--sandbox`, or `"sandbox": true` in a Work Order): verification/test
  commands must match a build/test tool allowlist, shell redirection/pipes/command
  substitution are rejected, `HOME`/`TMP`/caches are isolated under `workspace/.sandbox/`, and
  sensitive environment assignments are refused. The allowlist can be extended with
  `--allow-command` or `allowed_commands`.
- **Git hook isolation**: all Builder, Reviewer and Publisher Git invocations pass a private
  empty `core.hooksPath` and disable `core.fsmonitor`, so hooks from a cloned target cannot run
  during checkout, commit, rebase, or push.
- **Builder** writes only declared relative paths inside the target clone, runs the declared
  verification commands, rolls back on failure, and commits only after verification passes.
  It refuses protected files (CI workflows, lockfiles, manifests, Dockerfiles) unless the Work
  Order sets `"allow_protected_files": true`, and rejects binary files and files above
  `max_file_size_kb` (default 1024). It emits a full `git format-patch` file and a build report.
- **Reviewer** scans the full contents of every changed file (not just diff hunks) for secrets
  and risky patterns, checks scope/metadata, runs the verification commands (all Work Order
  commands when invoked through the Orchestrator), records relevant lessons and any stored PR
  feedback, and returns `APPROVE` or `REQUEST_CHANGES` (exit code `2`).
- **Orchestrator** enforces the pipeline state machine, holds a per-target lock
  (`workspace/.locks/<name>.lock`) so concurrent runs cannot collide, supports `resume`/`retry`
  from the last good stage, writes HTML reports and the dashboard, and always stops at
  `awaiting_human_approval`; it never pushes or opens Pull Requests.
- **Publisher** refuses to run without `--approved`, requires pipeline status
  `awaiting_human_approval`, a clean `APPROVE` review with zero blocking findings, a clean
  working tree, and the expected branch. Before pushing it checks existing PRs for the same
  head branch: an open PR is reused and updated (title/body/labels/reviewers) unless
  `--no-update-existing`, while merged or closed PRs cause a refusal to avoid duplicates. It
  uses `--force-with-lease`, verifies the base has not advanced (or rebases with
  `--auto-rebase`), verifies an existing repository is actually a fork of the target upstream,
  pushes the branch to the `fork` remote (never `origin`), opens a Pull Request with optional
  `--draft`, `--label`, and `--reviewer` metadata, writes an HTML report, and sends
  notifications when configured.
- **Work Order validation** rejects absolute paths, `..` traversal, duplicate/conflicting
  paths, invalid branch names, missing template sources, binary/oversized contents, protected
  files without permission, malformed commands, and invalid sandbox/container/PR metadata
  before any repository mutation.
- **Collective memory** classifies lessons by category, infers languages from text and paths,
  supports keyword/category/language/repo search, and injects the highest-scoring relevant
  lessons into blueprints, review reports, drafts and context packs.
- **Doctor** checks the local runtime, `git`, `gh`, GitHub authentication, optional `graphify`,
  optional Docker/Podman, workspace writability, collective memory, Work Order validity, and the
  backend-aware optional quick PQC self-test.
  **Status** summarizes pipeline/build/review/PR/PQC state and the next action per target, with
  optional `--watch` refresh and HTML `--dashboard`.
- **Post-quantum cryptography** (`pqc`): scans code for quantum-vulnerable schemes, emits an
  ordered migration plan, generates a buildable migration Work Order + scaffold, and provides
  real key/address/sign/verify/encrypt/decrypt operations over optional native backends
  (`pqcrypto`, `oqs`) with a pure-Python reference fallback. Work Orders can be ML-DSA signed and
  are verified fail-closed by Builder/Publisher when a trusted public key is configured via
  `--workorder-pubkey` or `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`. The reference primitives are
  dependency-free code (not constant-time, not audited, not NIST-validated) and must not protect
  real funds; production use requires audited PQC libraries and HSM/KMS support. PQC findings are
  advisory artifacts and never bypass the Builder, Reviewer, or human approval gates.
- **Focus mode** (`focus <target>`, persisted in `workspace/focus.json`) makes `loop` skip
  Scout and process only that one project: each sweep re-runs Architect and launches the full
  pipeline if `workorders/<name>/workorder.json` exists, otherwise it stops at
  `awaiting_builder_work_order`. Targets can be a GitHub URL, `owner/repo`, or an existing
  workspace target name. `loop --only <target>` overrides for one sweep, `loop --no-focus`
  ignores the saved focus, and `status`/dashboard display the active focus. Focus bypasses the
  normal archived/size/known-repo and `--max-targets` discovery filters but never bypasses the
  human approval gate before publishing.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full state machine and artifact
reference, [`docs/PQC.md`](docs/PQC.md) for post-quantum cryptography usage and limitations, and
[`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) for the Work Order contract.

## Limitations

- The Reviewer is a static heuristic scanner plus the configured test commands. It is not a
  proof of correctness or security; human review of the PR remains essential.
- **Sandbox mode is defense-in-depth, not a container or virtual machine.** Commands still run
  as the current OS user, network access is not blocked, and a buggy or malicious build script
  can still modify files the current user can access. Use `--container-sandbox` for a
  network-isolated container, or a dedicated low-privilege OS account/VM for adversarial
  repositories.
- **Container sandbox is still not a VM.** It runs with `--network=none` and an isolated
  `HOME`/`/tmp`, but the repository directory is bind-mounted read-write at `/work` so build
  outputs and commits can be written; the image must already include the project toolchain,
  `--user` is only applied on POSIX hosts, and all commands share the same container network
  namespace.
- The Architect's structural scan is heuristic (regex-based TODO/stub/empty-body detection).
  Graph-based signals are used when `graphify` is available.
- The deterministic package does not author repairs. An agent or human must produce the Work
  Order; the quality of the repair depends on that Work Order.
- Test command auto-detection in the Reviewer is best-effort. Pass `--test-command` explicitly
  (the Orchestrator forwards every Work Order command) for reliable verification.
- The pipeline is single-target and single-branch. Per-target locks prevent concurrent runs
  on the same target, but distinct targets share one workspace and the global memory ledger.
  Workspace artifacts and clones are local and git-ignored.
- **PQC reference implementations are not production cryptography.** `civilization/pqcrypto.py`
  is pure Python for auditability, tests and migration scaffolding: it is not constant-time, not
  independently audited, and not validated against NIST ACVP vectors. Do not use it to protect
  real funds. Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) can be installed with
  `pip install -e ".[pqc]"`; CI and default installs use the reference fallback. Native backends
  are not FIPS-validated merely by being installed, and `oqs` is not installed in the reference
  CI environment. `pq-ots` keys are single-use and reference-only, and `reference-dem` is a
  reference KEM-DEM construction, not a standardized AEAD. Production systems must use audited
  libraries (liboqs, OpenSSL 3.5+, BoringSSL) or vendor HSM/KMS with PQC support.
- The PQC scanner is regex-based and heuristic. It skips binaries and common build/vendor
  directories, and it can miss custom, obfuscated, or dependency-manifest-only cryptography while
  flagging documentation and comments. Treat its output as a starting inventory, not a complete
  cryptographic audit.
- Focus mode pins `loop` to one repository at a time; run separate workspaces (or `--only` /
  `focus --clear`) to process multiple repositories. A focused target is reprocessed on every
  sweep by design.
- Container sandbox tests run only if Docker or Podman is installed; when neither is present
  `doctor` warns and container runs fail closed.
- `memory/` in this repository is a snapshot from the reference deployment; it is not a hosted
  service or shared database. Use `CLOUD_CIVILIZATION_MEMORY_DIR` to point at a separate ledger.
- `--auto-rebase` updates the branch after the review report was produced; re-running the
  Reviewer before publishing is recommended when the rebase is non-trivial.

## Reference Deployment and Scheduled Autonomy

The repository includes the Work Orders, collective memory snapshot, and lessons from the
reference deployment that produced the Pull Requests listed above. In that deployment an
OpenCode automation ran `python -m civilization loop --limit 10 --max-targets 1` daily; this is
optional and not required to use the CLI. To keep autonomy pinned to one project, run
`python -m civilization focus <target>` and schedule `python -m civilization loop` instead.
Targets without a Work Order stop at `awaiting_builder_work_order` for a Builder agent or human
to pick up.

## Contributing

1. Install development dependencies: `python -m pip install -e ".[dev]"`.
2. Run `ruff check .` and `pytest -q` before opening a Pull Request.
3. Keep Work Orders minimal, reproducible, and free of secrets or unrelated refactors.
4. Update `docs/WORK_ORDER.md` if you change the Work Order schema, and add tests for behavior
   changes.

## License

Cloud Civilization is released under the [MIT License](LICENSE). Work Orders may include
source or test templates derived from upstream repositories; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for their licenses.

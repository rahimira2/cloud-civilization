# Cloud Civilization

> **A human-gated autonomous repair pipeline for GitHub repositories.**
>
> یک خط لوله‌ی ترمیم خودکار و انسان‌محور برای مخازن گیت‌هاب

[![CI](https://github.com/rahimira2/cloud-civilization/actions/workflows/ci.yml/badge.svg)](https://github.com/rahimira2/cloud-civilization/actions/workflows/ci.yml)
[![Release](https://github.com/rahimira2/cloud-civilization/actions/workflows/release.yml/badge.svg)](https://github.com/rahimira2/cloud-civilization/actions/workflows/release.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code style: ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)
[![PyPI](https://img.shields.io/pypi/v/cloud-civilization.svg)](https://pypi.org/project/cloud-civilization/)

---

## 🎯 What Is This?

Cloud Civilization is an **experimental multi-agent automation system** that turns "help wanted" issues into production-ready Pull Requests — with a human in the loop at every critical decision point.

```mermaid
flowchart LR
    S[SCOUT<br/>gh search] -->|candidate repos| A[ARCHITECT<br/>clone + graphify + scan]
    A -->|Completion Blueprint| H[HUMAN / AGENT<br/>writes Work Order]
    H -->|workorder.json| B[BUILDER<br/>apply + verify + commit]
    B -->|branch + patch| R[REVIEWER<br/>diff scan + test commands]
    R -->|REQUEST_CHANGES| B
    R -->|APPROVE| G{HUMAN GATE<br/>awaiting_human_approval}
    G -->|publish --approved| P[PUBLISHER<br/>fork + push + PR]
    P --> PR[Pull Request]
    A -.-> M[(Collective Memory)]
    B -.-> M
    R -.-> M
    P -.-> M
    L[LOOP / scheduler] -.-> S
    L -.-> A
```

### The Core Idea

| What most automation does | What Cloud Civilization does |
| :--- | :--- |
| Generates code with LLMs | **Executes declared, auditable Work Orders** |
| Pushes directly to `main` | **Stops at human gate** — never pushes autonomously |
| Black-box changes | **Full traceability**: Blueprint → Work Order → Patch → Review → PR |
| One-shot runs | **Resumable pipeline** with per-target locks and state machine |
| No memory | **Collective memory** of lessons, feedback, and patterns across runs |

> **Philosophy:** Deterministic automation for the mechanical parts; human/agent judgment for the creative parts. The Python package executes and audits — it does not "invent" repairs.

---

## 📦 Current Release: **v0.9.0**

| Version | Codename | Focus |
| :--- | :--- | :--- |
| **v0.9.0** | **PQC Hardening** | PQC policy + encrypted keys, ACVP KAT subset/differential tests, `hybrid-kem-v2` + envelope v2, hybrid ML-DSA + Ed25519 Work Orders, hedged signing, manifest/config/SSH/TLS scanner rules, CycloneDX CBOM + SARIF + `--fail-on`, `pqc bench` |
| v0.8.0 | Trust & Reproducibility | Docs checks, Work Order linting, release/package install verification, Windows CI, commit/Work-Order-bound review approval, safe local demo, `.civilization.toml` config + structured errors |
| v0.7.0 | PQC Operations | Native backends (`pqcrypto`/PQClean, `oqs`/liboqs) with reference fallback; file-based keygen, addresses, signatures, authenticated KEM envelopes; ML-DSA-signed Work Orders enforced by Builder/Publisher via trust anchor |
| v0.6.0 | PQC Foundation | Quantum-vulnerability scanner, migration planner, scaffold generator (`pqc scan\|plan\|draft\|fix`), reference toolkit |
| v0.5.0 | Focus Mode | Single-project focus, workspace locks, resume/cleanup |
| v0.4.0 | Draft Assistant | Draft skeleton + context pack, deeper review, Docker/Podman sandbox, categorized lessons, PR feedback, HTML reports, webhook/Telegram |

👉 **[Full Changelog](CHANGELOG.md)** | 👉 **[Upgrade Guide](docs/UPGRADE.md)**

---

## 🏆 Proven Results

Seven upstream Pull Requests produced by the reference deployment — each traceable to a Work Order under [`workorders/`](workorders/):

| Repository | PR | Focus |
| :--- | :--- | :--- |
| `cli/cli` | [#15397](https://github.com/cli/cli/pull/15397) | Validate full 40-char SHA, clarify help, add regression test |
| `ddo/fast` | [#28](https://github.com/ddo/fast/pull/28) | Fix unit flag validation, harden concurrency, add tests/CI |
| `epalmans/helpwanted` | [#2](https://github.com/epalmans/helpwanted/pull/2) | Harden dependency URL parsing, add tests/CI |
| `frozzare/helpwanted` | [#1](https://github.com/frozzare/helpwanted/pull/1) | Modernize to Go modules, fix queries, add tests/CI |
| `laurandarius/Issues-Hunt` | [#8](https://github.com/laurandarius/Issues-Hunt/pull/8) | Extract search helpers, add tests, CI, license |
| `m0nt4ld0/crucigrama` | [#61](https://github.com/m0nt4ld0/crucigrama/pull/61) | Fix print/view-answers bugs, add tests/CI/license |
| `ShinNoNoir/twitterwebsearch` | [#17](https://github.com/ShinNoNoir/twitterwebsearch/pull/17) | Modernize to Python 3, handle non-JSON, add tests/CI |

---

## 🚀 Quick Start

### Prerequisites

| Tool | Required? | Purpose |
| :--- | :---: | :--- |
| Python 3.10+ | ✅ | Runtime |
| Git | ✅ | Repository operations |
| [GitHub CLI (`gh`)](https://cli.github.com/) | ✅ | Search, auth, PR operations |
| `graphify` CLI | ⭕ | Graph-backed analysis (falls back to `git clone`) |
| Docker / Podman | ⭕ | `--container-sandbox` isolation |

### Installation

```bash
# 1. Clone
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization

# 2. Install in development mode (includes test deps)
python -m pip install -e ".[dev]"

# 3. Optional: native PQC backend + AES-256-GCM / X25519 helpers
python -m pip install -e ".[pqc,crypto]"

# 4. Verify
python -m civilization doctor
```

> **Zero mandatory runtime dependencies** (`dependencies = []` in `pyproject.toml`). Without optional extras, PQC operations use the pure-Python reference fallback.

### Run Without Installing

```bash
python -m civilization --help
```

### Safe Local Demo (No GitHub, No Push)

```bash
# Creates a synthetic repo in a throwaway workspace, applies a Work Order,
# runs tests + Reviewer, and writes HTML reports. Never configures a remote.
python -m civilization demo --workspace /tmp/civilization-demo
python -m civilization demo --workspace /tmp/civilization-demo --json

# Re-running in the same workspace is allowed only for demo-generated directories.
```

---

## 🔄 Complete Workflow (10 Steps)

### 0️⃣ Doctor — Environment Diagnostics
```bash
python -m civilization doctor
# Checks: Python, git, gh, gh auth, graphify, Docker/Podman, workspace, memory, Work Order validity, PQC backend self-test
```

### 1️⃣ Scout — Find Candidates
```bash
python -m civilization scout --query "label:help-wanted" --limit 5
# Outputs candidate repositories as JSON
```

### 2️⃣ Architect — Analyze a Target
```bash
python -m civilization analyze https://github.com/<owner>/<repo> --name <short-name>
# Clones, extracts graph (if graphify available), runs structural scan
# Writes: workspace/<short-name>-blueprint.json + workspace/<short-name>-context/
```

### 3️⃣ Draft Assistant — Work Order Skeleton (Optional)
```bash
python -m civilization draft <short-name>
# Writes: workspace/<short-name>-workorder-draft.json + <short-name>-context-pack.md
# Includes relevant lessons and stored PR feedback (unless --no-feedback)
# Human/agent then writes the final Work Order at workorders/<short-name>/workorder.json
```

### 3b) Post-Quantum Cryptography — Scan, Plan & Real Operations
```bash
# ─── Backends & Self-Test ───────────────────────────────────────────────
python -m civilization pqc backend [--json]
python -m civilization pqc selftest [--quick] [--backend auto|native|reference|pqcrypto|oqs] [--json]

# ─── Keys, Addresses, Signatures, Authenticated Envelopes ──────────────
python -m civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet [--backend auto] [--encrypt --kdf scrypt] [--json]
python -m civilization pqc keygen-ed25519 --out keys --name signer-ed [--encrypt] [--json]
python -m civilization pqc address --key keys/wallet.public.json [--hrp pqc] [--json]
python -m civilization pqc address --decode pqc1... [--json]
python -m civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig [--context wallet] [--hedged] [--json]
python -m civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig [--context wallet] [--json]
python -m civilization pqc keygen --scheme hybrid-kem-v2 --out keys --name vault [--json]
python -m civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json [--aad text] [--aead auto|aes-256-gcm|reference-dem] [--envelope-version auto|1|2] [--json]
python -m civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin [--aad text] [--json]

# ─── Signed Migration Work Orders ──────────────────────────────────────
python -m civilization pqc draft <path> [--output workorder.json] [--sign-key keys/wallet.secret.json] [--ed25519-key keys/signer-ed.secret.json] [--hedged] [--json]
python -m civilization pqc fix <path> ...                    # alias for draft
python -m civilization pqc sign-workorder workorder.json --key keys/wallet.secret.json [--ed25519-key keys/signer-ed.secret.json] [--hedged] [--json]
python -m civilization pqc verify-workorder workorder.json --key keys/wallet.public.json [--key old.public.json] [--ed25519-key keys/signer-ed.public.json] [--json]

# ─── Scan & Migration Plan ─────────────────────────────────────────────
python -m civilization pqc scan <path> [--output report.json] [--cbom cbom.json] [--sarif results.sarif] \
  [--fail-on never|any|low|medium|high|critical] [--json]
python -m civilization pqc plan <path> [--output plan.json] [--cbom cbom.json] [--sarif results.sarif] \
  [--fail-on never|any|low|medium|high|critical] [--json]
python -m civilization pqc bench [--backend auto|native|reference|pqcrypto|oqs] [--scheme <scheme> ...] \
  [--iterations 3] [--quick] [--json]
```
👉 **Deep dive:** [`docs/PQC.md`](docs/PQC.md) — backends, key files, scanner rules, planner, signed Work Orders, reference toolkit, integrations, production guidance, honest limitations.

### 4️⃣ Builder — Validate & Execute
```bash
# Validate structure and template paths without cloning or executing anything
python -m civilization workorder lint workorders/<short-name>/workorder.json [--json]

# Dry-run first (no mutations)
python -m civilization build workorders/<short-name>/workorder.json --dry-run

# Execute with sandbox (command allowlist, isolated HOME/TMP, secret scrubbing)
python -m civilization build workorders/<short-name>/workorder.json --sandbox

# Execute in network-isolated container
python -m civilization build workorders/<short-name>/workorder.json --container-sandbox --container-image python:3.12-slim
```

### 5️⃣ Reviewer — Audit & Test
```bash
python -m civilization review <short-name> --base auto --sandbox \
  --test-command "pytest -q" --test-command "ruff check ."
# Full-file audit, secret scanning, pattern checks, runs verification commands
# Returns: APPROVE (exit 0) or REQUEST_CHANGES (exit 2) with detailed report
```

### 6️⃣ Orchestrator — Full Pipeline (Analyze → Build → Review)
```bash
# Run pipeline, stops at human gate
python -m civilization orchestrate --repo-name <short-name> --base auto --sandbox

# Resume from last good stage (retry is an alias)
python -m civilization resume <short-name>
python -m civilization retry <short-name>
python -m civilization orchestrate --repo-name <short-name> --resume
```

### 7️⃣ Publisher — Gated Publication
```bash
# Inspect plan first
python -m civilization publish <short-name> --approved --dry-run

# Actually publish (requires --approved, clean APPROVE review, clean tree, expected branch)
python -m civilization publish <short-name> --approved

# Optional PR metadata
# --draft --label needs-triage --reviewer <login> --auto-rebase
# Existing open PR is updated unless --no-update-existing
```

### 7b) Feedback Loop
```bash
python -m civilization feedback <short-name>
# Pulls PR comments/reviews → workspace/<short-name>-pr-feedback.json
# Re-run analyze/draft; feedback feeds reviewer and draft assistant on next cycle
```

### 8️⃣ Status, Reports & Housekeeping
```bash
python -m civilization status                           # Overview of all targets
python -m civilization status <short-name> --json       # Machine-readable detail
python -m civilization status --watch --interval 5 --dashboard  # Live dashboard
python -m civilization report <short-name>              # <short-name>-report.html + dashboard.html
python -m civilization cleanup <short-name>             # Remove .sandbox/, stale locks, *.tmp
python -m civilization cleanup                          # Clean entire workspace
python -m civilization doccheck [--json]                # Docs links, version sync, CLI doc coverage
python -m civilization config show [--json]             # Effective .civilization.toml config (secrets masked)
```

### 9️⃣ Autonomous Sweep
```bash
# Scout → filter → analyze → (pipeline if Work Order exists)
python -m civilization loop --limit 10 --max-targets 1

# Focus on one project (persisted in workspace/focus.json)
python -m civilization focus https://github.com/<owner>/<repo>
python -m civilization focus                     # Show active focus
python -m civilization focus --clear             # Return to normal GitHub discovery
python -m civilization loop                      # Skip Scout; only process focused repo
python -m civilization loop --only owner/repo    # One-off focus without saving
python -m civilization loop --no-focus           # Ignore saved focus for this sweep
```

### 🔟 Collective Memory
```bash
python -m civilization memory summary
python -m civilization memory show <short-name>
python -m civilization memory add-lesson <short-name> "Lesson text" \
  --category security --language python --tag tokens
python -m civilization memory search "token" --category security --language python --limit 5
```

---

## ⚙️ Global Options

| Option | Description |
| :--- | :--- |
| `--workspace <dir>` | Override workspace root (default: `workspace/`) |
| `CLOUD_CIVILIZATION_WORKSPACE` | Environment variable for workspace |
| `--json` | Machine-readable JSON output |
| `--verbose` | Debug logging |
| `--log-format text\|json` | Structured log lines with timestamp + `run_id` (also `CLOUD_CIVILIZATION_LOG_FORMAT`) |
| `CLOUD_CIVILIZATION_MEMORY_DIR` | Override memory ledger location |

Artifacts are written under `workspace/` (blueprints, clones, patches, reports, pipeline state).
Collective memory lives under `memory/`.

### Configuration (`.civilization.toml`)

Optional project-root config (auto-detected from the current directory or project root):

```toml
workspace = "workspace"
base = "main"
command_timeout = 600
test_timeout = 600
log_format = "text"

[publish]
auto_rebase = false
draft = false
labels = ["automated"]

[review]
sandbox = true
container_engine = "auto"
```

- `python -m civilization config show [--json]` prints the effective configuration.
- Secrets (`token`, `secret`, `password`, `private_key`, token-like values, PEM keys) are
  **rejected** in config files and masked in output. Use environment variables or key files.
- Invalid keys, wrong types, and invalid values fail with a clear structured error and a hint.
- With `--json`, failures return `{"status":"error","ok":false,"error":...,"error_type":...,
  "hint":...,"next_action":...,"command":...,"run_id":...}`. Log JSON lines include
  `timestamp`, `level`, `component`, `message`, and `run_id`.

---

## 🔔 Optional: Notifications & Container Sandbox

### Notifications

| Variable | Purpose |
| :--- | :--- |
| `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` | JSON POST on terminal pipeline status + publication |
| `CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID` | Short Telegram message on same events |

No variables configured → no-op. Delivery failures are logged, never fatal.

### Container Sandbox

```bash
--container-sandbox                    # Enable (or "container_sandbox": true in Work Order)
--container-engine auto|docker|podman  # Engine selection (or CLOUD_CIVILIZATION_CONTAINER_ENGINE)
--container-image python:3.12-slim     # Image override (or "container_image" in Work Order)
```

Runs with `--network=none`, repo bind-mounted at `/work`, `tmpfs` `/tmp`, isolated `HOME`/`TMPDIR`. Image must already contain the project toolchain.

> **Environment scrubbing** runs on *all* Builder/Reviewer/Publisher commands (even without `--sandbox`): removes `GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`, `AWS_*`, `OPENAI_API_KEY`, `SSH_AUTH_SOCK`, `KUBECONFIG`, and any variable matching `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*API_KEY*`.

---

## 🔐 Post-Quantum Cryptography (PQC) — Deep Dive

`civilization pqc` provides a **deterministic, workspace-aware PQC toolkit** for blockchains, non-custodial wallets, custodial wallets, and smart contracts.

### 📋 Command Reference

```bash
# ─── Backends & Self-Test ────────────────────────────────────────────
civilization pqc backend [--json]
civilization pqc selftest [--quick] [--backend auto|native|reference|pqcrypto|oqs] [--json]

# ─── Keys, Addresses, Signatures ────────────────────────────────────
civilization pqc keygen --scheme ml-dsa-65 --out keys --name wallet [--backend auto] [--encrypt --kdf scrypt] [--json]
civilization pqc keygen-ed25519 --out keys --name signer-ed [--encrypt] [--json]
civilization pqc address --key keys/wallet.public.json [--hrp pqc] [--json]
civilization pqc address --decode pqc1... [--json]
civilization pqc sign --key keys/wallet.secret.json --input tx.bin --output tx.sig [--context wallet] [--hedged] [--json]
civilization pqc verify --key keys/wallet.public.json --input tx.bin --signature tx.sig [--context wallet] [--json]

# ─── Authenticated Envelopes (KEM + AEAD) ───────────────────────────
civilization pqc keygen --scheme hybrid-kem-v2 --out keys --name vault [--json]
civilization pqc encrypt --key keys/vault.public.json --input secret.bin --output envelope.json [--aad text] [--aead auto|aes-256-gcm|reference-dem] [--envelope-version auto|1|2] [--json]
civilization pqc decrypt --key keys/vault.secret.json --input envelope.json --output secret.bin [--aad text] [--json]

# ─── Signed Migration Work Orders ───────────────────────────────────
civilization pqc draft <path> [--output workorder.json] [--sign-key keys/wallet.secret.json] [--ed25519-key keys/signer-ed.secret.json] [--hedged] [--json]
civilization pqc fix <path> ...                           # alias for draft
civilization pqc sign-workorder workorder.json --key keys/wallet.secret.json [--ed25519-key keys/signer-ed.secret.json] [--hedged] [--json]
civilization pqc verify-workorder workorder.json --key keys/wallet.public.json [--key old.public.json] [--ed25519-key keys/signer-ed.public.json] [--json]

# ─── Scan & Migration Plan ──────────────────────────────────────────
civilization pqc scan <path> [--output report.json] [--cbom cbom.json] [--sarif results.sarif] [--fail-on never|any|low|medium|high|critical] [--json]
civilization pqc plan <path> [--output plan.json] [--cbom cbom.json] [--sarif results.sarif] [--fail-on never|any|low|medium|high|critical] [--json]
civilization pqc bench [--backend auto|native|reference|pqcrypto|oqs] [--scheme <scheme> ...] [--iterations 3] [--quick] [--json]
```

### 🏗️ Backend Architecture (`civilization/pqc_backend.py`)

| Backend | Source | Schemes | Notes |
| :--- | :--- | :--- | :--- |
| **reference** | `civilization/pqcrypto.py` | All (`ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87`, `pq-ots`) | Always available; pure Python; **not constant-time, not audited, not FIPS-validated** |
| **pqcrypto** | Optional `pqcrypto` package (PQClean C) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native keygen/encaps/sign; OS randomness; ML-DSA signing is hedged |
| **oqs** | Optional `oqs` package (liboqs) | `ml-kem-768`, `hybrid-kem`, `hybrid-kem-v2`, `ml-dsa-44/65/87` | Native; ML-DSA context requires adapter support |

**Selection rules (`resolve_backend`):**

- `backend="auto"` → tries permitted `pqcrypto` → `oqs` → falls back to `reference` when policy allows
- `backend="native"` → requires a permitted native backend, fails otherwise
- Explicit backend names must be available and allowed by policy; otherwise error with install hint/policy reason
- ML-KEM-768 & ML-DSA-44/65/87 keys/ciphertexts/signatures are **byte-compatible** across backends (FIPS 203/204)
- Deterministic test seeds (`seed=...`) and explicit signing randomness (`rnd=...`) → **reference-only**
- Native ML-DSA signing is **always hedged**; reference signing is deterministic by default and hedged with `--hedged` (`deterministic=False`)
- `pq-ots` → **reference-only** (`auto` resolves to `reference`; explicit native errors; disable with policy `allow_pq_ots = false`)

**PQC policy (`[pqc]` in `.civilization.toml`):** `require_native_backend`, `allowed_backends`, `require_signed_workorders`, `allow_reference_dem`, `allow_pq_ots`; override per invocation with `--require-native` / `--allow-reference`. Defaults are backward compatible (permissive). Hardening also includes strict bounded JSON/base64 parsing, atomic key writes with symlink rejection, and encrypted key files v2 (`scrypt`/Argon2id + AES-256-GCM, passphrase from `CLOUD_CIVILIZATION_KEY_PASSPHRASE`).

**Install optional extras (never required for CI):**

```bash
python -m pip install -e ".[pqc]"      # pqcrypto (PQClean)
python -m pip install -e ".[crypto]"   # cryptography: AES-256-GCM, X25519/Ed25519, encrypted keys
```

`capabilities()` reports `cryptography` (AES-256-GCM, native X25519, Ed25519) availability. Hybrid KEM combiners:
- `hybrid-kem`: `SHA3-256("cloud-civilization/hybrid-kem-v1" || x25519_ss || ml_kem_ss)`
- `hybrid-kem-v2`: `SHA3-256("cloud-civilization/hybrid-kem-v2" || x_ss || kem_ss || ephemeral_pk || mlkem_ct || recipient_x_pk || recipient_mlkem_pk)` (X-Wing-style, rejects weak X25519 outputs; address version 7)

### 🔑 Keys, Addresses, Signatures & Envelopes (`civilization/pqc_ops.py`)

#### Key Files
`pqc keygen` writes:
- `<name>.public.json` (`kind: "public"`)
- `<name>.secret.json` (`kind: "secret"`, best-effort `0600` on POSIX)

Format: `cloud-civilization/pqc-key/v1` with `scheme`, `backend`, base64 key material, versioned `pqc1...` address, SHA3-256 fingerprint (`sha3-256:<hex>`), `created_at`. Loading validates base64, scheme, key sizes, fingerprint, address. Raw binary keys accepted with `--scheme`.

`--encrypt` writes an encrypted secret key file (`cloud-civilization/pqc-key/v2`): no plaintext `secret_key`; an `encryption` object stores `aes-256-gcm`, KDF (`scrypt` or `argon2id`), salt/nonce/params and ciphertext, authenticated with the key metadata as AAD. Passphrase comes from `CLOUD_CIVILIZATION_KEY_PASSPHRASE`. `pqc keygen-ed25519` writes `cloud-civilization/ed25519-key/v1` (or encrypted `/v2`) files with `scheme: "ed25519"` via optional `cryptography`. Writes are atomic and reject symlinks; existing key files need `--force`.

#### Addresses
`pqc address --key <public.json>` derives checksummed address; `--decode` validates/decodes.
Format: `<hrp>1<version byte><20-byte SHA3-256(pk)><4-byte checksum>` (hex body).
Versions: `ml-dsa-44`=1, `ml-dsa-65`=2, `ml-dsa-87`=3, `ml-kem-768`=4, `hybrid-kem`=5, `pq-ots`=6, `hybrid-kem-v2`=7. Custom HRP via `--hrp`.

#### Signatures
`pqc sign` writes raw signature bytes over exact input file (`-` = stdin); `pqc verify` checks.
Schemes: `ml-dsa-44/65/87` (with optional `--context` up to 255 bytes) and single-use `pq-ots` (no context).
Exit `0` → `{"status": "ok", "valid": true}`; exit `1` → `{"status": "invalid", "valid": false}` for wrong message/context/key; malformed input → error exit `1`.
Reference signing is deterministic by default; `--hedged` requests randomized signing (native ML-DSA is always hedged). Reports record `hedged`, `deterministic`, `hedging_note`. Ed25519 is used only for hybrid Work Order signatures.

#### Authenticated Envelopes
`pqc encrypt` → JSON envelope to KEM public key (`hybrid-kem-v2`/`hybrid-kem`/`ml-kem-768`); `pqc decrypt` authenticates & decrypts.
- `--envelope-version auto` (default): **v2 for `hybrid-kem-v2`**, v1 otherwise; `1|2` overrides encryption (decryption auto-detects)
- `aead="auto"` (default) → `aes-256-gcm` if `cryptography` available, else `reference-dem` (policy `allow_reference_dem` can forbid it)
- `aes-256-gcm`: HKDF-SHA256 derives 32-byte key; random 12-byte nonce; AES-256-GCM ciphertext (`kdf`, `nonce`, `ciphertext`)
- `reference-dem`: `pqcrypto.seal` (SHAKE256 keystream + HMAC-SHA3-256 tag) in `sealed` — **reference construction, not standardized AEAD**
- **Envelope v1** stores `version: 1`, `scheme`, `backend`, `aead`, `kem_ciphertext`; AAD binds header + user `--aad`
- **Envelope v2** adds `kdf`, `ephemeral_public_key` (hybrids; must equal first 32 bytes of `kem_ciphertext`), `recipient_key_fingerprint` (`sha3-256:...`) and `transcript_hash` (SHA3-256 over length-prefixed version/scheme/backend/aead/kdf/fingerprint/ephemeral key/KEM ciphertext); secret/key derivation and AAD bind the transcript hash; recipient fingerprint is re-derived from the secret key on decryption
- Tampering with any field / wrong AAD / wrong key → authentication failure
- Decryption selects backend from `--backend`/`auto` (ignores untrusted `backend` label for crypto), still authenticates label via transcript/AAD. Keys/ciphertexts interoperable across backends.

### 🔍 Scanner (`pqc scan`)

Walks code files (single file or recursive directory), skips `SKIP_DIRS` (`.git`, `node_modules`, `dist`, `target`, `vendor`, virtualenvs, build output, `graphify-out`, etc.), skips binary files (NUL-byte probe) and binary extensions.

| Rule | Scheme | Category | Severity | Suggested Replacement |
| :--- | :--- | :--- | :---: | :--- |
| `secp256k1` | `secp256k1` | blockchain | 🔴 **critical** | `ml-dsa-65` |
| `ecdsa` | `ecdsa` | blockchain | 🔴 **critical** | `ml-dsa-65` |
| `ed25519` | `ed25519` | blockchain | 🔴 **critical** | `ml-dsa-65` |
| `rsa` | `rsa` | general | 🟠 **high** | `ml-dsa-65` |
| `ecdh` | `ecdh` | general | 🟠 **high** | `hybrid-kem` |
| `bip32` | `bip32` | wallet | 🟠 **high** | `derive_address (ml-dsa-65)` |
| `bip39` | `bip39` | wallet | 🟠 **high** | `derive_address (ml-dsa-65)` |
| `ecrecover` | `ecrecover` | smart_contract | 🟠 **high** | `ml-dsa-65` (off-chain / precompile migration) |
| `custodial_kms` | `custodial` | custodial_wallet | 🟠 **high** | `hybrid-kem key wrap + HSM/KMS with PQC` |
| `ecadd` | `ecadd` | smart_contract | 🟡 **medium** | `ml-dsa-65` |
| `ecmul` | `ecmul` | smart_contract | 🟡 **medium** | `ml-dsa-65` |
| `jwt` | `jwt` | general | 🟡 **medium** | `ml-dsa-65` (post-quantum JWT / hybrid JOSE) |
| `tls` | `tls` | general | 🟢 **low** | `hybrid-kem-v2` (TLS 1.3 hybrid KEM, e.g. X25519MLKEM768) |
| `tls_legacy_config` | `tls-legacy` | protocol | 🟠 **high** | `TLS 1.3 with X25519MLKEM768 hybrid key exchange` |
| `jwt_config` | `jwt` | general | 🟡 **medium** | `ml-dsa-65` (post-quantum JWT / hybrid JOSE) |
| `ssh_config` | `ssh` | protocol | 🟠 **high** | `ML-DSA-65 host keys + mlkem768x25519-sha256 KEX` |
| `manifest_dependency` | rsa/ecdsa/secp256k1/ed25519/jwt/crypto-dependency | dependency | 🟠 **high** or 🟡 **medium** | per-scheme replacement |
| `obsolete_hybrid_draft` | `obsolete-hybrid` | general | 🟡 **medium** | `X25519MLKEM768` |
| `kyber_draft` | `kyber-draft` | general | 🟡 **medium** | `ML-KEM-768 (FIPS 203) / hybrid-kem-v2` |
| `dilithium_draft` | `dilithium-draft` | general | 🟡 **medium** | `ML-DSA-65 (FIPS 204)` |

Patterns cover Python, Solidity, JavaScript/TypeScript, Go, Rust, and other text files. Beyond line regexes, file/context detectors inventory dependency manifests (`package.json`, `requirements*.txt`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`, `pom.xml`, `build.gradle*`, ...) into `manifest_packages`, flag classic SSH config/keys (`ssh-rsa`, `ssh-dss`, `diffie-hellman-group*`, `curve25519-sha256`, ...), legacy TLS/SSL (`TLSv1`, `TLS 1.0/1.1`, `SSLv2/3`), JWT `alg` values (`RS*`/`ES*`/`PS*`/`EdDSA`) and obsolete draft PQC names (`X25519Kyber768Draft00`, `Kyber768`, `Dilithium3`). Rules avoid double-counting the same scheme on one line (SSH spans and manifest dependencies take precedence over generic tokens). **Heuristic** — can flag comments/docs, can miss custom/obfuscated or compiled crypto; manifest matching is a name inventory, not a version/vulnerability audit.

Each finding: `rule`, `scheme`, `category`, `severity`, `quantum_broken`, `detail`, `file` (repo-relative), `line`, `code`, `message`, `recommendation`, `migration_target`.

Report includes: `status`, `scanned_at`, `files_scanned`, `finding_count`, `quantum_risk` (highest severity or `none`), `quantum_broken_count`, `findings`, `schemes_detected`, `categories_detected`, `manifest_packages`, `summary` (by scheme/category/severity).

**CBOM / SARIF / CI gating:** `--cbom <path>` writes a CycloneDX 1.6 CBOM (cryptographic-asset components with `cryptoProperties`/evidence, library components for manifest packages, vulnerabilities `CC-PQC-*` with severity/`affects`); `--sarif <path>` writes SARIF 2.1.0 rules/results (critical/high -> error, medium -> warning, low -> note, locations, snippet, `partialFingerprints.cloudCivilizationFindingV1`); `--fail-on {never,any,low,medium,high,critical}` exits `1` when findings meet the threshold while still writing outputs (JSON includes `fail_on`, `failed_on`, `cbom`, `sarif`, `sarif_rules`, `sarif_results`).

### 📐 Migration Planner (`pqc plan`)

Turns a scan report into an ordered migration plan:
- `migrations`: one entry per detected scheme, sorted critical → high → medium → low, with `scheme`, `replacement`, `priority`, `quantum_broken`, `finding_count`, `categories`, `description`, code `example`
- `recommended_address_scheme`: `ml-dsa-65`
- `recommended_kem`: `hybrid-kem`; `recommended_kem_v2`: `hybrid-kem-v2`; `recommended_tls_group`: `X25519MLKEM768`
- `manifest_packages`: inventoried dependency packages
- `steps`: six-step hybrid transition checklist (inventory, generate keys, parallel classical+PQC transition, derive PQ addresses, wrap custodial keys, test round-trip/tamper/determinism)

**Benchmarks (`pqc bench`):** wall-clock microbenchmark of keygen/sign/verify or keygen/encapsulate/decapsulate; `--scheme` repeatable (default `ml-dsa-65`, `ml-kem-768`, `hybrid-kem-v2`), `--iterations` 1..100 (default 3), `--quick` forces 1, `--backend` follows backend policy. Results report `mean_ms`, `total_ms`, `ops_per_second` per operation with an explicit note that this is not a side-channel/constant-time evaluation and the reference backend is not constant-time or audited.

### 🏗️ Work Order Scaffold (`pqc draft` / `pqc fix`)

Writes to `workspace/<name>-pqc/` (or next to `--output`):

| Path | Contents |
| :--- | :--- |
| `<name>-pqc-report.json` | Scan report (`record_artifacts`) |
| `<name>-pqc-plan.json` | Migration plan (`record_artifacts`) |
| `workorder.json` | Draft Work Order (`draft: true`, `pr_draft: true`, `allow_protected_files: false`) |
| `pqc_bridge.py` | **Backend-aware** bridge calling `civilization.pqc_backend` (ML-KEM, ML-DSA, hybrid KEM, addresses, seal) |
| `PQC_MIGRATION.md` | Migration notes for scanned project |
| `context-pack.md` | Human-readable PQC context pack (detected schemes, plan steps, honest limitations) |

The Work Order adds `pqc/pqc_bridge.py` and `pqc/PQC_MIGRATION.md` to target repo and verifies with:
```bash
python -c "from civilization.pqcrypto import self_test; r=self_test(); assert r['status']=='ok', r['failed']"
```

Target repo must have `civilization` importable in verification environment (e.g., `pip install -e .` or vendored).

### ✍️ Signed Work Orders

`pqc draft --sign-key` or `pqc sign-workorder` attaches:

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

**Signed payload:** `SHA-256` of canonical JSON (sorted keys, compact separators) containing:
- `format: "cloud-civilization/workorder-signing/v1"`
- Work Order with `signature` removed
- `from_digests` mapping every `from` template path → SHA-256 of its bytes

→ **Signing binds both Work Order fields and template contents.**

Only `ml-dsa-44/65/87` keys accepted for the ML-DSA component; `pq-ots` **rejected** for Work Orders (one-time, reference-only). Pass `--hedged` to request hedged ML-DSA signing.

**Hybrid v2 (optional, requires `cryptography`):** generate an Ed25519 key with `pqc keygen-ed25519` and pass `--ed25519-key <secret.json>` to `pqc draft`/`fix` or `pqc sign-workorder`. The stored signature uses `cloud-civilization/workorder-signature/v2` with the same top-level ML-DSA fields plus an `ed25519` object (`algorithm`, `backend`, `context: cloud-civilization/workorder/ed25519/v1`, `public_key_fingerprint`, `value`). Both components sign the same digest; Ed25519 signs `context + b"\0" + digest`. Without `--ed25519-key`, v1 is preserved.

**Verification:**
```bash
python -m civilization pqc verify-workorder workorder.json --key trusted.public.json --ed25519-key signer-ed.public.json --json
```
`--key` and `--ed25519-key` are repeatable for key rotation (and Ed25519 files passed via `--key` are auto-detected). A v2 signature fails closed unless both a trusted ML-DSA key and a trusted Ed25519 key verify; configuring Ed25519 trust keys makes v1 signatures fail closed. Reports include the verified `public_key_fingerprint`, `ed25519_public_key_fingerprint` (v2), and the configured `trusted_key_fingerprints` / `trusted_ed25519_key_fingerprints` lists.

**Trust anchor enforcement:** Pass repeatable `--workorder-pubkey <public.json>` and `--workorder-ed25519-pubkey <public.json>` (or set `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` / `CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY`, multiple paths joined by `os.pathsep`) to `build`, `orchestrate`, `resume`/`retry`, `publish`. When configured:
- Missing / tampered / wrong-key / wrong-scheme signature (or a hybrid downgrade) → **fail closed before any mutation/push**
- Without trust anchor → signed Work Orders accepted, reported as `unverified` in Builder/Publisher reports
- Unsigned Work Orders → behave as before; policy `[pqc] require_signed_workorders = true` forces a trust anchor
- Signing **never bypasses** Builder, Reviewer, or human approval gates

### 🧪 Reference Toolkit (`civilization/pqcrypto.py`)

| Scheme | Standard | Public Key | Secret Key | Signature / Ciphertext |
| :--- | :--- | ---: | ---: | ---: |
| `ml-kem-768` | FIPS 203 | 1184 B | 2400 B | 1088 B ct, 32 B ss |
| `ml-dsa-44` | FIPS 204 | 1312 B | 2560 B | 2420 B sig |
| `ml-dsa-65` | FIPS 204 | 1952 B | 4032 B | 3309 B sig |
| `ml-dsa-87` | FIPS 204 | 2592 B | 4896 B | 4627 B sig |
| `hybrid-kem` | X25519 (RFC 7748) + ML-KEM-768 | 1216 B | 2432 B | 1120 B ct, 32 B ss |
| `hybrid-kem-v2` | X25519 + ML-KEM-768 (X-Wing-style transcript combiner) | 1216 B | 2432 B | 1120 B ct, 32 B ss |
| `pq-ots` | WOTS+-style (Keccak-256) | 32 B | 32 B | 2144 B sig |

**API highlights:**

```python
from civilization import pqcrypto, pqc_backend, pqc_ops

# Generic backend-aware primitives (auto → native when installed, else reference)
pk, sk = pqc_backend.generate_keypair("ml-dsa-65")
sig = pqc_backend.sign("ml-dsa-65", sk, b"tx", ctx=b"wallet")
assert pqc_backend.verify("ml-dsa-65", pk, b"tx", sig, ctx=b"wallet")

# KEM + authenticated envelope
kem_pk, kem_sk = pqc_backend.generate_keypair("hybrid-kem")
envelope = pqc_backend.encrypt(b"secret", kem_pk, scheme="hybrid-kem", aad=b"vault-1")
assert pqc_backend.decrypt(envelope, kem_sk, aad=b"vault-1") == b"secret"

# File-based key files, signatures and Work Orders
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

Address format: `<hrp>1<version byte><20-byte SHA3-256(pk)><4-byte checksum>`.

`seal`/`open_sealed` = reference encrypt-then-MAC (SHAKE256 keystream + HMAC-SHA3-256 tag) — **not a standardized AEAD, not audited**. Prefer AES-256-GCM (`cryptography`) in production; envelope layer uses it by default when available.

Errors for invalid keys/lengths/seeds/parameters/addresses/tampered envelopes raise `PQCryptoError` (a `ValueError` subclass); `ml_dsa_verify`/`pq_ots_verify`/`pqc_backend.verify` return `False` for malformed signatures. ML-KEM decapsulation uses implicit rejection (tampered ciphertexts → different shared secret) and rejects corrupted secret keys.

### 🔗 Integrations

- **HTML Reports / Dashboard**: `<name>-report.html` includes "Post-quantum cryptography" section (risk badge, findings, quantum-broken count, detected schemes, migration targets, plan steps); `dashboard.html` includes PQC risk column
- **Status**: Discovers `*-pqc-report.json` / `*-pqc-plan.json` artifacts; adds `pqc_risk`, `pqc_findings`, `pqc_schemes`, `pqc_next_action`, artifact flags, a `PQC` table column, and a `[PQC]` next-action line
- **Memory**: `memory sync` records `pqc: {quantum_risk, findings, quantum_broken_count, schemes, migrations}`; `memory sync-all` discovers PQC-only targets; `memory summary` exposes `pqc_risk`; PQC/quantum keywords classify lessons as `security`
- **Doctor**: Optional `pqc` check runs `pqc_backend.self_test("auto", quick=True)` and reports selected backend + native availability
- **Draft Assistant**: When PQC artifacts exist, `draft` adds "Post-quantum cryptography" section to context pack and `context["pqc"]` (`scan`/`plan`) to draft Work Order
- **Builder/Publisher**: Optional Work Order ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2) signature verification with single/rotated trust anchors, fail-closed via flags, env vars or policy; status recorded in `workorder_signature` in reports

### ⚠️ Honest Limitations

> **The pure-Python reference fallback in `civilization/pqcrypto.py` is for tests, education, and migration scaffolding. It is NOT constant-time, has NOT been independently audited, and is NOT FIPS/ACVP certified. The test suite runs a small subset of NIST ACVP FIPS 203/204 known-answer vectors as regression checks, not full ACVP/CAVP validation. Do NOT use it to protect real funds.**

- Native backends (`pqcrypto`/PQClean, `oqs`/liboqs) are **optional**; absent from the default dependency-free CI job and exercised by a separate `native-pqc` job when installable; they are **not FIPS-validated merely by being installed**
- Native ML-DSA signing is **always hedged**; reference signing is deterministic by default and hedged with `--hedged`; test seeds and explicit randomness are **reference-only**
- `pq-ots` is **single-use only and reference-only**; reusing a secret key leaks the ability to forge signatures; Work Orders reject `pq-ots`
- `seal`/`open_sealed` and `reference-dem` envelope are **reference constructions, not standardized AEADs**
- Key files are plain v1 JSON by default; opt-in v2 encryption (`scrypt`/Argon2id + AES-256-GCM) relies on optional `cryptography` and passphrase quality; permissions, ACL/DPAPI helpers and zeroization are best-effort, not a substitute for HSM/KMS or OS key store
- Default PQC policy is backward compatible and permissive; enable `[pqc]` policy restrictions in production
- Scanner is regex-based; skips binaries/build/vendor directories; can miss custom/obfuscated/manifest-only crypto; can flag documentation/comments
- PQC artifacts are **advisory** and **never bypass** Builder, Reviewer, or human approval gates
- Work Order signature enforcement is **opt-in** via trust anchor or policy; without one, signatures reported as `unverified`
- Full `pqc selftest` on reference backend takes a few seconds (pure Python ML-DSA-65/87 & ML-KEM-768); `--quick` used by `doctor` for speed

**Production guidance:** Use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or vendor HSM/KMS with FIPS 203/204 support for real funds. Follow the hybrid migration plan.

👉 **Complete guide:** [`docs/PQC.md`](docs/PQC.md)

---

## 📁 Repository Structure

```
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
│   ├── pqcrypto.py          # pure-Python reference PQC primitives (ML-KEM, ML-DSA, hybrid KEM v1/v2, addresses)
│   ├── pqc_policy.py        # [pqc] policy validation and fail-closed backend rules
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
│   ├── WORK_ORDER.md        # Work Order schema and execution semantics
│   └── UPGRADE.md           # Version upgrade guide
├── tools/fix_workorder.py   # Helper to inline `from` file references
├── tests/                   # pytest suite (unit + end-to-end with local git repos)
├── .github/workflows/ci.yml # Lint + tests on Python 3.10 and 3.12
├── pyproject.toml           # Packaging, console script, ruff/pytest config
├── THIRD_PARTY_NOTICES.md   # Upstream licenses for Work Order templates
└── LICENSE                  # MIT
```

---

## 🛡️ Safety & Human Gate — In Depth

### 1. Environment Scrubbing (`sandbox.py`)
Builder and Reviewer test commands **always** run with credential-like variables removed:
`GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`, `AWS_*`, `OPENAI_API_KEY`, `SSH_AUTH_SOCK`, `KUBECONFIG`, and any variable matching patterns containing `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, etc.

### 2. Sandbox Mode (`--sandbox` or `"sandbox": true` in Work Order)
- Verification/test commands must match a build/test tool allowlist
- Shell redirection/pipes/command substitution rejected
- `HOME`/`TMP`/caches isolated under `workspace/.sandbox/`
- Sensitive environment assignments refused
- Allowlist extendable via `--allow-command` or `allowed_commands` in Work Order

### 3. Git Hook Isolation
All Builder, Reviewer, Publisher Git invocations pass a private empty `core.hooksPath` and disable `core.fsmonitor` — hooks from a cloned target **cannot run** during checkout, commit, rebase, or push.

### 4. Builder Guarantees
- Writes only declared relative paths inside target clone
- Runs declared verification commands
- Rolls back on failure
- Commits only after verification passes
- Refuses protected files (CI workflows, lockfiles, manifests, Dockerfiles) unless `"allow_protected_files": true`
- Rejects binary files and files above `max_file_size_kb` (default 1024)
- Emits full `git format-patch` file and build report

### 5. Reviewer Guarantees
- Scans **full contents** of every changed file (not just diff hunks) for secrets and risky patterns
- Checks scope/metadata
- Runs verification commands (all Work Order commands when invoked through Orchestrator)
- Records relevant lessons and any stored PR feedback
- Returns `APPROVE` or `REQUEST_CHANGES` (exit code `2`)

### 6. Orchestrator Guarantees
- Enforces pipeline state machine
- Holds per-target lock (`workspace/.locks/<name>.lock`) — concurrent runs cannot collide
- Supports `resume`/`retry` from last good stage
- Writes HTML reports and dashboard
- **Always stops at `awaiting_human_approval`** — never pushes or opens PRs

### 7. Publisher Gates (ALL must pass)
1. `--approved` passed
2. If trust anchor(s) configured (`--workorder-pubkey` / `--workorder-ed25519-pubkey` or the env vars): Work Order has valid ML-DSA (and Ed25519 for hybrid v2) signature(s) from a trusted key over current Work Order + `from` templates; otherwise **fail closed before push**
3. Pipeline status = `awaiting_human_approval` (if `published`, returns `already_published`)
4. Review verdict = `APPROVE` with `blocking_count == 0`, and the review report is bound to the current revision: `head_commit` == current `HEAD`, `base_commit` == local base, and `workorder_sha256` == current Work Order digest. Missing binding, changed code, edited Work Order, or a rebase invalidates approval
5. Clean working tree, on Work Order branch, branch has commits ahead of base
6. After `git fetch origin <base>`, upstream base not advanced. If it advanced and `--auto-rebase` is passed, the branch is rebased and publication then aborts with a stale-approval error — re-run `review`, then publish again (never pushes an unreviewed revision)
7. Commit-bound approval is re-checked immediately before push; the push uses `--force-with-lease`
8. Existing PRs for same head branch checked: open PR reused/updated via `gh pr edit`; merged/closed PR → refusal to avoid duplicates
9. Fork confirmed as actual fork of target upstream before pushing

### 8. Work Order Validation (before ANY mutation)
Rejects: absolute paths, `..` traversal, duplicate/conflicting paths, invalid branch names, missing template sources, binary/oversized contents, protected files without permission, malformed commands, invalid sandbox/container/PR metadata.

### 9. Collective Memory
- Classifies lessons by category
- Infers languages from text and paths
- Supports keyword/category/language/repo search
- Injects highest-scoring relevant lessons into blueprints, review reports, drafts, context packs

### 10. Doctor & Status
- **Doctor**: Python, git, gh, gh auth, graphify, optional container engine, workspace, memory, Work Order validity, backend-aware quick PQC self-test
- **Status**: Summarizes pipeline/build/review/PR/PQC state + next action per target; optional `--watch` refresh and HTML `--dashboard`

### 11. Post-Quantum Cryptography (PQC)
Scans for quantum-vulnerable schemes, emits ordered migration plan, generates buildable migration Work Order + scaffold, provides real key/address/sign/verify/encrypt/decrypt operations over optional native backends (`pqcrypto`, `oqs`) with pure-Python reference fallback. Work Orders can be ML-DSA signed and verified fail-closed by Builder/Publisher when trust anchor configured. Reference primitives are dependency-free code (not constant-time, not audited, not NIST-validated) and must not protect real funds. PQC findings are advisory artifacts and never bypass Builder, Reviewer, or human approval gates.

### 12. Focus Mode
`focus <target>` (persisted in `workspace/focus.json`) makes `loop` skip Scout and process only that one project. Each sweep re-runs Architect and launches full pipeline if `workorders/<name>/workorder.json` exists, otherwise stops at `awaiting_builder_work_order`. Targets: GitHub URL, `owner/repo`, or existing workspace target name. `loop --only <target>` overrides for one sweep, `loop --no-focus` ignores saved focus. Focus bypasses normal archived/size/known-repo and `--max-targets` discovery filters but **never bypasses human approval gate**.

---

## 📚 Documentation

| Document | Purpose |
| :--- | :--- |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Full state machine, component reference, artifacts, safety model, exit codes, extension points |
| [`docs/PQC.md`](docs/PQC.md) | Complete PQC guide: backends, commands, key files, scanner, planner, Work Order signing, reference toolkit, integrations, production guidance, honest limitations |
| [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) | Work Order schema, field reference, execution semantics, signed Work Orders, Builder/Publisher integration, PR feedback loop |
| [`docs/UPGRADE.md`](docs/UPGRADE.md) | Version upgrade guide and migration notes |

---

## ❓ FAQ

**Q: Does this replace human developers?**  
A: No. It automates the *mechanical* parts (scouting, cloning, scanning, applying declared changes, running tests, creating PRs). The *judgment* — what to fix and how — comes from a human or an agent writing the Work Order.

**Q: Can I use this without GitHub?**  
A: Currently GitHub-specific (`gh` CLI, GitHub API). The core pipeline (Builder, Reviewer, Orchestrator) is Git-agnostic and could be adapted.

**Q: Is the PQC reference implementation safe for production?**  
A: **No.** See [Limitations (Honest & Complete)](#limitations-honest-complete). Use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or vendor HSM/KMS with PQC support.

**Q: How does this differ from Dependabot / Renovate / GitHub Actions?**  
A: Those automate *dependency updates*. Cloud Civilization automates *arbitrary code repairs* declared in a Work Order, with full audit trail, sandboxing, and human gate.

**Q: Can I run multiple pipelines in parallel?**  
A: Per-target locks prevent concurrent runs on the same target. Distinct targets share one workspace and global memory. For true isolation, use separate workspaces (`--workspace` or `CLOUD_CIVILIZATION_WORKSPACE`).

**Q: What if the Reviewer misses something?**  
A: The Reviewer is a heuristic scanner + configured tests. It is not a proof of correctness. Human review of the PR remains essential — that's why the human gate exists.

**Q: How do I contribute a new PQC scheme?**  
A: Extend `_RULES`, the file/context detectors, `SCHEME_TO_REPLACEMENT`, `DEFAULT_PRIORITY`, `QUANTUM_BROKEN` (and `_CBOM_SCHEME_META` for CBOM) in `civilization/pqc.py`; add address versions/schemes in `civilization/pqcrypto.py` and backend adapters in `civilization/pqc_backend.py`. Keep the reference/not-audited labeling in docs and scaffolds.

---

## ⚠️ Limitations (Honest & Complete)

| Area | Limitation |
| :--- | :--- |
| **Reviewer** | Static heuristic scanner + configured test commands. Not a proof of correctness/security. Human PR review remains essential. |
| **Sandbox** | Defense-in-depth, NOT a container/VM. Commands run as current OS user, network not blocked. Buggy/malicious build script can still modify accessible files. Use `--container-sandbox` or dedicated low-privilege OS account/VM for adversarial repos. |
| **Container Sandbox** | Still not a VM. Runs `--network=none` with isolated `HOME`/`/tmp`, but repo bind-mounted read-write at `/work`. Image must include toolchain. `--user` only on POSIX. All commands share container network namespace. |
| **Architect Scan** | Heuristic (regex-based TODO/stub/empty-body detection). Graph signals used when `graphify` available. |
| **Repair Authorship** | Deterministic package does NOT author repairs. Agent/human must produce Work Order; repair quality depends on that Work Order. |
| **Test Auto-Detection** | Best-effort. Pass `--test-command` explicitly (Orchestrator forwards all Work Order commands) for reliable verification. |
| **Pipeline Scope** | Single-target, single-branch. Per-target locks prevent concurrent runs on same target; distinct targets share workspace and global memory. Workspace artifacts and clones are local and git-ignored. |
| **PQC Reference** | `civilization/pqcrypto.py` is pure Python for auditability, tests, scaffolding: **not constant-time, not independently audited, not FIPS/ACVP-certified (a small ACVP KAT vector subset is regression testing only). Do not use for real funds.** Optional native backends (`pqcrypto`/PQClean, `oqs`/liboqs) installable via `pip install -e ".[pqc]"`; default tests stay dependency-free and a separate `native-pqc` CI job exercises native/differential tests. Native backends not FIPS-validated merely by being installed. `pq-ots` single-use reference-only. `reference-dem` reference construction, not standardized AEAD. Bound PQC policy in `.civilization.toml [pqc]`; opt-in encrypted key files (v2). `hybrid-kem-v2` + envelope v2, hybrid ML-DSA+Ed25519 Work Order signatures and hedged signing are available. Production systems must use audited libraries (liboqs, OpenSSL 3.5+, BoringSSL) or vendor HSM/KMS with PQC support. |
| **PQC Scanner** | Heuristic line regexes plus file/context detectors for dependency manifests, SSH/TLS/JWT configuration and obsolete draft names. Skips binaries and common build/vendor dirs. Can miss custom/obfuscated/compiled crypto while flagging docs/comments; manifest matching is name-based inventory, not a version/vulnerability audit. CBOM/SARIF outputs inherit these limits. Treat as starting inventory, not complete cryptographic audit. |
| **PQC Bench** | `pqc bench` measures wall-clock Python timings only. Results are noisy, are not a side-channel or constant-time evaluation, and do not predict native library or production throughput. |
| **Focus Mode** | Pins `loop` to one repository at a time. Run separate workspaces (or `--only` / `focus --clear`) to process multiple repos. Focused target reprocessed on every sweep by design. |
| **Container Tests** | Run only if Docker/Podman installed; `doctor` warns and container runs fail closed otherwise. |
| **Memory** | `memory/` in this repo is a snapshot from reference deployment; not a hosted service/shared database. Use `CLOUD_CIVILIZATION_MEMORY_DIR` for separate ledger. |
| **Auto-Rebase** | Updates branch after review report produced; re-running Reviewer before publishing recommended when rebase non-trivial. |

---

## 🏃 Reference Deployment & Scheduled Autonomy

The repository includes Work Orders, collective memory snapshot, and lessons from the reference deployment that produced the PRs listed above.

In that deployment, an OpenCode automation ran daily:
```bash
python -m civilization loop --limit 10 --max-targets 1
```

This is **optional** and not required to use the CLI. To pin autonomy to one project:
```bash
python -m civilization focus <target>
# Schedule: python -m civilization loop
```

Targets without a Work Order stop at `awaiting_builder_work_order` for a Builder agent or human to pick up.

---

## 🤝 Contributing

1. **Install dev dependencies:** `python -m pip install -e ".[dev]"`
2. **Run checks:** `ruff check .` and `pytest -q` before opening a PR
3. **Work Orders:** Keep minimal, reproducible, free of secrets or unrelated refactors
4. **Schema changes:** Update `docs/WORK_ORDER.md` if you change the Work Order schema, and add tests for behavior changes
5. **Documentation:** Update relevant docs in `docs/` for any user-facing changes
6. **Changelog:** Add entry to `CHANGELOG.md` under "Unreleased" section

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for detailed guidelines.

---

## 📄 License

Cloud Civilization is released under the **[MIT License](LICENSE)**.

Work Orders may include source or test templates derived from upstream repositories; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for their licenses.

---

## 🔗 Links

| Resource | Link |
| :--- | :--- |
| **Repository** | https://github.com/rahimira2/cloud-civilization |
| **Issues** | https://github.com/rahimira2/cloud-civilization/issues |
| **Pull Requests** | https://github.com/rahimira2/cloud-civilization/pulls |
| **Actions (CI)** | https://github.com/rahimira2/cloud-civilization/actions |
| **Releases** | https://github.com/rahimira2/cloud-civilization/releases |
| **PyPI** | [cloud-civilization](https://pypi.org/project/cloud-civilization/) — published on `v*` tags via [Trusted Publishing](.github/workflows/release.yml) or the `PYPI_API_TOKEN` repository secret |
| **Changelog** | [CHANGELOG.md](CHANGELOG.md) |
| **Contributing** | [CONTRIBUTING.md](CONTRIBUTING.md) |

---

*Built with deterministic automation, human judgment, and a healthy dose of post-quantum paranoia.* 🔐
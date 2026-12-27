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
- Path traversal, symlink attacks, protected-file bypass, or command injection in sandbox mode.
- Credential leakage through logs, reports, environment scrubbing, or workspace artifacts.
- Signature verification bypass or downgrade in Work Order signing (v1/v2).
- PQC policy bypass (e.g. silently falling back to the reference backend when
  `require_native_backend = true`).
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
- Sandbox mode is defense-in-depth, not a VM. Container sandboxing is still not a VM.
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

- The CLI never pushes without explicit `--approved` and a commit-bound `APPROVE` review.
- Secrets are rejected in `.civilization.toml` and scrubbed from Builder/Reviewer command
  environments.
- Workflows use least-privilege permissions, pin third-party Actions to commit SHAs, and run
  CodeQL, OpenSSF Scorecard, and a scheduled `pip-audit`.
- See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full safety model and
  [`docs/PQC.md`](docs/PQC.md) for PQC-specific boundaries.

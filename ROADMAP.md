# Roadmap

This roadmap is aspirational and may change based on feedback, security findings, and
maintainer capacity. It does not promise dates. Items are ordered by theme, not strict release
order.

## v0.10 — Trust, quality, and ergonomics

- [x] Property-based/fuzz tests and bundle-size regression checks
- [x] Real container-sandbox CI job and coverage configuration
- [x] `civilization init`, `civilization version`/`--version`, `doctor --fix`
- [x] Work Order JSON Schema + `workorder schema`, `workorder new`, `workorder diff`
- [x] `civilization explain <target>` and `status --prometheus` metrics
- [x] Shell completion (`completion bash|zsh|powershell`) without mandatory dependencies
- [x] Stable structured error codes (`error_code`) alongside `error_type`
- [x] Plugin interface for custom Reviewer/Scanner rules
- [x] Improved test auto-detection (pytest, npm/pnpm/yarn, go, cargo, etc.)
- [x] Parallel loop execution (`loop --parallel N`) with per-target lock safety

## v0.11 — PQC depth and integrations

- [x] More scanner detectors (X.509 certificates, SSH key material)
- [ ] SBOM input ingestion (e.g., CycloneDX SBOM inventories)
- [x] Migration plan Markdown/HTML renderers and effort estimates
- [x] CycloneDX dependency graph + SARIF `codeFlows`
- [x] Work Order key rotation helper (`pqc rekey-workorder`)
- [x] Expanded ACVP KAT coverage and Wycheproof-style edge vectors
- [x] Official GitHub Action for `pqc scan --fail-on`
- [ ] Optional `slh-dsa`/`fn-dsa` adapters (behind optional dependencies; never required)

## v1.0 — Stable contracts

- [ ] Freeze Work Order schema v1, PQC key/envelope/Work Order signature formats, and CLI JSON
      envelopes with explicit deprecation policy
- [ ] GitHub App / comment-trigger automation examples hardened for least privilege
- [ ] Published compatibility and security audit documentation
- [ ] At least one external security review of the deterministic pipeline and parser boundaries

## Non-goals

- Autonomous pushing without human approval.
- Replacing human judgment about *what* to change.
- Claiming the pure-Python reference PQC toolkit is production-grade, constant-time, audited, or
  FIPS/ACVP certified.
- Becoming a general-purpose sandbox/VM or hosted service.

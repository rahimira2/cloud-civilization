# Comparison with related tools

Cloud Civilization sits between dependency-update bots and general coding agents. It is a
deterministic executor for declared, auditable Work Orders with explicit human gates, plus a
dependency-free PQC inventory/migration toolkit. It is **not** an autonomous software engineer.

| Capability | Cloud Civilization | Dependabot / Renovate | Coding agents (OpenHands, Aider, etc.) | GitHub Actions | PQC scanners / CBOM tools |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Primary job | Execute declared repair Work Orders; review, test, prepare PR | Update dependencies | Generate/edit code with an LLM | Run arbitrary CI jobs | Inventory cryptography |
| Deterministic execution | ✅ | ✅ | ⚠️ LLM-dependent | ✅ | ✅ |
| Human approval gate before push | ✅ mandatory | ✅ via PR review | ⚠️ varies | ⚠️ depends on workflow | N/A |
| Auditable change contract | ✅ `workorder.json` + digest + reports | ⚠️ dependency manifests | ❌ free-form prompts | ⚠️ YAML workflows | ⚠️ scan reports |
| Resumable pipeline + per-target locks | ✅ | ❌ | ❌ | ❌ | ❌ |
| Sandboxed verification | ✅ allowlist sandbox + optional container | N/A | ⚠️ varies | ⚠️ container jobs | N/A |
| Full-file review scan + tests | ✅ heuristic + commands | ❌ | ⚠️ varies | ❌ | ❌ |
| Collective memory / lessons | ✅ local JSON ledger | ❌ | ❌ | ❌ | ❌ |
| PQC scanner + CBOM/SARIF + migration Work Order | ✅ | ❌ | ❌ | ❌ | ✅ (varies) |
| PQC key/signature/envelope operations | ✅ reference + optional native | ❌ | ❌ | ❌ | ❌ (inventory only) |
| Runtime dependency | None (`dependencies = []`) | Hosted service | Varies (LLM API) | Platform | Varies |
| PQC reference audited/FIPS-certified | ❌ intentionally not claimed | N/A | N/A | N/A | N/A |

## When to use which

- **Use Dependabot/Renovate** for routine dependency version bumps and lockfile maintenance.
  Cloud Civilization complements it; it is not a package-update bot.
- **Use a coding agent** to investigate and *author* a repair. Cloud Civilization can consume the
  resulting Work Order, execute it deterministically, verify it, and prepare a PR.
- **Use GitHub Actions** to run CI. Cloud Civilization can run inside Actions (see
  [`action.yml`](../action.yml) for PQC scanning) or locally.
- **Use a dedicated cryptographic audit** when regulatory or production assurance is required.
  The PQC toolkit is an inventory/migration aid; the pure-Python reference implementation is
  explicitly not constant-time, audited, or FIPS/ACVP certified.

## Differentiators

1. **Contract-first repairs:** every change is declared in `workorder.json` with path/size/
   protected-file validation, optional templates, and optional ML-DSA/hybrid signatures.
2. **Human gate by construction:** the Orchestrator has no code path that pushes or opens PRs;
   Publisher requires `--approved` plus a commit-bound `APPROVE` review.
3. **Traceability:** blueprint → draft/context pack → Work Order → build report → review report →
   publish report, all bound to commits and Work Order digests.
4. **Offline PQC workflow:** scanner, planner, CBOM (CycloneDX 1.6), SARIF 2.1.0, signed migration
   Work Orders, and reference/native operations without mandatory dependencies.

See the [README](../README.md) for the full workflow and honest limitations, and
[`SECURITY.md`](../SECURITY.md) for security boundaries.

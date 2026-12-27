## Summary

<!-- What changed and why? Link related issues with "Closes #123". -->

## Type of change

- [ ] Bug fix
- [ ] Feature / new command / new scanner rule
- [ ] Documentation
- [ ] CI / release / security hardening
- [ ] Refactor (no behavior change)

## Checklist

- [ ] `python -m ruff check .` passes
- [ ] `python -m civilization doccheck` passes
- [ ] `pytest -q` passes without optional extras (`pqcrypto`, `cryptography`, `oqs`)
- [ ] Tests added/updated for behavior changes (including CLI exit codes and JSON shapes)
- [ ] Documentation updated (`README.md`, `docs/`, `CHANGELOG.md` under `[Unreleased]`)
- [ ] Work Order schema changes update `docs/WORK_ORDER.md` and `schema/workorder.schema.json`
- [ ] PQC security wording remains honest (reference toolkit is not constant-time/audited/FIPS-certified)
- [ ] No secrets, tokens, or private keys are included
- [ ] Builder, Reviewer, and human approval gates are not bypassed

## Notes for reviewers

<!-- Any security impact, migration notes, or follow-up work? -->

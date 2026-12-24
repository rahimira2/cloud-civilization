# Upgrade Guide

This guide covers upgrade notes between Cloud Civilization versions. For the full history see
[`CHANGELOG.md`](../CHANGELOG.md).

## Upgrading to 0.8.0 (from 0.7.0)

0.8.0 hardens trust and reproducibility. All 0.7.0 commands keep working.

1. **Review approval is now commit-bound**: existing review reports created before 0.8.0 lack
   `head_commit` / `base_commit` / `workorder_sha256` and are rejected by `publish`. Re-run
   `civilization review <repo>` (or the Orchestrator) before publishing.
2. **Auto-rebase requires re-review**: `publish --auto-rebase` still rebases onto the updated
   upstream base, but then aborts because the reviewed commit changed. Re-run `review`, then
   `publish --approved` again. Use `--dry-run` to inspect the plan; it never rewrites history.
3. **New commands**: `workorder lint`, `doccheck`, `demo`, `config show`. Additive.
4. **Structured output**: `--json` errors now include `error_type`, `hint`, `next_action`,
   `command`, and `run_id` in addition to `status` and `error`; existing fields are unchanged.
   `--log-format json` (or `CLOUD_CIVILIZATION_LOG_FORMAT=json`) emits JSON log lines on stderr
   with `timestamp` and `run_id`.
5. **Optional config**: `.civilization.toml` in the project root applies defaults for
   `workspace` and `log_format` to CLI runs; inspect with `civilization config show`.
   Secrets are rejected in config files — keep using environment variables/key files.
6. **Release workflow**: tagging `v0.8.0` runs verify/build/install-smoke tests before any
   PyPI publish. PyPI Trusted Publishing still requires the `pypi` environment/repository
   configuration on PyPI and GitHub.

## Upgrading to 0.7.0 (from 0.6.0)

0.7.0 adds real PQC operations and signed Work Orders. All 0.6.0 commands keep working.

1. **No required changes** for existing Work Orders: unsigned Work Orders behave as before.
2. **Install optional extras** for native operations (optional):

   ```bash
   python -m pip install -e ".[pqc,crypto]"
   python -m civilization pqc backend   # confirms selected backend
   ```

3. **PQC scaffold bridge changed**: generated `pqc_bridge.py` now imports
   `civilization.pqc_backend` (using `backend="auto"`) instead of calling `pqcrypto` directly.
   Regenerate scaffolds with a fresh `pqc draft`/`pqc fix` if you want the new bridge.
4. **Signed Work Orders are opt-in**: pass `--workorder-pubkey <public.json>` (or set
   `CLOUD_CIVILIZATION_WORKORDER_PUBKEY`) to `build`, `orchestrate`, `resume`/`retry` or
   `publish`. When configured, an unsigned/tampered/wrong-key Work Order fails closed. Without
   a trust anchor, signed Work Orders are reported as `unverified` in reports.
5. **`doctor` output**: the PQC check now reports the selected backend and native availability.
6. **New PQC commands**: `pqc backend`, `pqc keygen`, `pqc address`, `pqc sign`, `pqc verify`,
   `pqc encrypt`, `pqc decrypt`, `pqc sign-workorder`, `pqc verify-workorder`,
   `pqc selftest --backend`.

## Upgrading to 0.6.0 (from 0.5.0)

1. PQC commands are additive: `pqc scan`, `pqc plan`, `pqc draft`, `pqc fix`, `pqc selftest`.
2. `status`, `memory`, reports and the draft assistant automatically detect
   `*-pqc-report.json` / `*-pqc-plan.json` workspace artifacts when present.
3. No runtime dependency was added; the reference toolkit is pure Python.

## Upgrading to 0.5.0 (from 0.4.0)

1. Focus mode is additive: `focus`, `focus --clear`, `loop --only`, `loop --no-focus`.
2. `loop` without focus arguments behaves as before (normal GitHub discovery).

## Upgrading to 0.4.0 (from 0.3.0)

1. New commands: `draft`, `cleanup`, `report`, `feedback`, `resume`/`retry`, `status --watch`,
   `status --dashboard`.
2. Work Order schema gained optional fields: `sandbox`, `allowed_commands`, `container_sandbox`,
   `container_image`, `container_engine`, `allow_protected_files`, `max_file_size_kb`,
   `pr_draft`, `pr_labels`, `pr_reviewers`. Existing Work Orders remain valid.
3. Per-target locks are created under `workspace/.locks/`. Use `--force-unlock` if a run was
   interrupted in a way that leaves a stale lock.

## Upgrading to 0.3.0 (from 0.1.0)

1. Environment scrubbing is always applied to Builder/Reviewer/Publisher commands.
2. `--sandbox` enforces the command allowlist; extend it with `--allow-command` or the Work Order
   `allowed_commands` field.
3. `doctor` and `status` commands were added.

## Compatibility Policy

- Backward-compatible entry points (`core/loop.py`, `core/memory.py`,
  `agents/*/*_prototype.py`) are preserved.
- Existing CLI flags and JSON output shapes are kept unless a breaking change is explicitly
  documented in `CHANGELOG.md` and a major version.

# Work Order Reference

A **Work Order** is the contract between an agent/human and the deterministic Builder. It
describes exactly which files to write or delete in a target repository, which commands must
pass before committing, and the metadata used for the commit, review and Pull Request.

Work Orders live at:

```text
workorders/<repo_name>/workorder.json
```

`workorders/<repo_name>/` may also contain template files referenced by `"from"` entries.
By default every template must be a relative path that resolves inside the Work Order
directory; out-of-directory templates require an explicit operator opt-in (see
[File entries](#file-entries)).

## Schema

| Field | Required | Type | Rules |
| :--- | :---: | :--- | :--- |
| `repo_name` | yes | string | Workspace directory name of the cloned target. Must not contain `/` or `\`, and must not be `.` or `..`. |
| `branch` | yes | string | Git branch name to create/check out. Must match `^(?!/)(?!-)(?!.*\.\.)(?!.*\s)[A-Za-z0-9._/-]+(?<!/)$` (no leading `/` or `-`, no `..`, no whitespace). |
| `commit_message` | yes | string | Non-empty commit message. The first line is also the fallback PR title. |
| `target_repo` | no | string | Upstream GitHub URL. Used by the Publisher to resolve `owner/repo`; falls back to the pipeline's `repo_url`. |
| `fork_name` | no | string | Fork repository name under the authenticated GitHub account. Defaults to the upstream repository name. |
| `pr_title` | no | string | Pull Request title. Defaults to the first line of `commit_message`. |
| `pr_body` | no | string | Explicit Pull Request body. When omitted, the Publisher generates a summary/verification body from the Work Order and review report. |
| `files` | no* | list | File entries. Each entry is an object with `path` and exactly one of `content` or `from`. |
| `delete` | no* | list | Repository-relative paths to remove with `git rm -r`. Must not overlap with `files[].path`. |
| `commands` | no | list | Non-empty shell command strings executed in the target repository. Default `[]`. |
| `command_timeout` | no | integer | Positive timeout in seconds per command. Default `600`. Also forwarded as the Reviewer's test timeout by the Orchestrator. |
| `sandbox` | no | boolean | When `true`, force sandbox mode for Builder and Reviewer commands (same as `--sandbox`). Default `false`. |
| `allowed_commands` | no | list | Extra executable names allowed by the sandbox command policy (in addition to the built-in allowlist and any `--allow-command` flags). Each entry must be a non-empty string. |
| `allow_protected_files` | no | boolean | Permit writing or deleting protected files (`.github/workflows/*`, `.github/actions/*`, `package.json`, `package-lock.json`, `go.mod`, `go.sum`, `pyproject.toml`, requirements files, `Dockerfile*`, `Makefile*`). Default `false`; protected paths are rejected unless this is `true`. |
| `max_file_size_kb` | no | integer | Maximum size in KiB for each written file (inline content and `from` templates). Must be a positive integer. Default `1024` (1 MiB). Binary content is always rejected. |
| `container_sandbox` | no | boolean | When `true`, run Builder verification and Reviewer test commands inside Docker/Podman with `--network=none` (same as `--container-sandbox` or the Orchestrator flag). Default `false`. |
| `container_image` | no | string | Non-empty container image used when `container_sandbox` is enabled and no `--container-image` flag overrides it. Default `python:3.12-slim`. |
| `container_engine` | no | string | One of `auto`, `docker`, `podman` (default `auto`). CLI `--container-engine` and env `CLOUD_CIVILIZATION_CONTAINER_ENGINE` also influence engine resolution (`auto` prefers docker then podman available on `PATH`). |
| `pr_draft` | no | boolean | Create the Pull Request as a draft. Default `false`; `publish --draft` overrides to `true`. |
| `pr_labels` | no | list | Labels to add when creating a new Pull Request. Each entry must be a non-empty string; merged with `publish --label`. |
| `pr_reviewers` | no | list | GitHub logins to request review from when creating a new Pull Request. Each entry must be a non-empty string; merged with `publish --reviewer`. |
| `signature` | no | object | Optional ML-DSA (v1) or hybrid ML-DSA + Ed25519 (v2) Work Order signature written by `pqc sign-workorder` or `pqc draft --sign-key` (optionally with `--ed25519-key`). Schema validation allows it; Builder/Publisher verify it fail-closed when a trust anchor (`--workorder-pubkey`, `--workorder-ed25519-pubkey`, their env vars, policy `require_signed_workorders`, `pqc` policy profile `strict`, or `require_verified_signatures`) is configured. |

\* At least one entry in `files` or `delete` is required; an empty Work Order is rejected.

### File entries

| Key | Rules |
| :--- | :--- |
| `path` | Required, non-empty relative path inside the repository. Absolute paths, drive paths, `.` / `..` segments, and duplicates are rejected. |
| `content` | Inline UTF-8 text. Mutually exclusive with `from`. |
| `from` | Relative path to a template file resolved against the Work Order directory. Must exist and be a regular file. Absolute paths, drive/UNC paths, `..` segments, and symlink escapes are rejected by default. Mutually exclusive with `content`. |

Paths are normalized for duplicate/conflict checks. Backslashes and forward slashes are both
accepted as separators and must stay inside the repository.

**Template containment (opt-in for legacy templates):** if a trusted legacy workflow needs a
template outside the Work Order directory, the operator must explicitly pass
`--allow-external-templates` or set `[security] allow_external_templates = true` in
`.civilization.toml`. The opt-in permits absolute paths and relative escapes including symlink
targets, is never
enabled implicitly for signed or remote Work Orders, emits a warning, and is recorded as
`allow_external_templates` / `external_templates` in Builder/Reviewer reports. Template reads
are bounded by `max_file_size_kb`. `workorder_digest()` records external templates as
`<unsafe>` when the opt-in is not active.

### Validation errors

`civilization.workorder.load_work_order()` loads the JSON and runs `validate_work_order()`.
Invalid Work Orders raise `WorkOrderError` (a `CivilizationError`) with a list of all errors,
for example:

- `missing or invalid required field: branch`
- `repo_name must be a plain directory name`
- `files[0].path escapes repository: ../outside.py`
- `files[1] must define exactly one of 'content' or 'from'`
- `files[0].from not found: template.py`
- `files[0].from escapes the Work Order directory: <path>`
- `files[0].from must be a relative path inside the Work Order directory: <path>`
- `files[0].from must not contain '..' path segments: <path>`
- `delete[0] conflicts with a written file: src/app.py`
- `Work Order has no files or deletions`
- `commands must be a list of non-empty strings`
- `command_timeout must be a positive integer`
- `sandbox must be a boolean`
- `allow_protected_files must be a boolean`
- `files[0].path is protected (...); set allow_protected_files to true to permit it`
- `delete[0] is protected (...); set allow_protected_files to true to permit it`
- `files[0] exceeds max_file_size_kb=1024`
- `files[0].content is binary (contains NUL bytes)` / `files[0].from is binary (contains NUL bytes)`
- `max_file_size_kb must be a positive integer`
- `container_sandbox must be a boolean`
- `container_image must be a non-empty string`
- `container_engine must be one of auto, docker, podman`
- `pr_draft must be a boolean`
- `allowed_commands must be a list of non-empty strings`
- `pr_labels must be a list of non-empty strings`
- `pr_reviewers must be a list of non-empty strings`

The CLI prints the aggregated error and exits `1`. `build --dry-run` performs the same
validation and also requires the target clone to exist (it prints the plan without creating a
branch, writing files, running commands, or writing a report).

### Linting without executing

`python -m civilization workorder lint <workorder.json> [--json] [--no-check-sources]
[--allow-external-templates]` runs the same structural and path validation without cloning,
executing commands, or mutating any repository. It returns exit code `0` when the Work Order is
valid and `1` otherwise. `--allow-external-templates` applies the explicit legacy template
opt-in described above. With `--json` the report has this shape:

```json
{
  "workorder": "workorders/ddo-fast/workorder.json",
  "ok": true,
  "valid": true,
  "errors": [],
  "warnings": [],
  "error_count": 0,
  "warning_count": 0,
  "schema": "cloud-civilization/workorder/v1",
  "repo_name": "ddo-fast",
  "branch": "civilization/tests-ci-flags"
}
```

`--no-check-sources` skips verifying that `"from"` template files exist on disk (useful in
editors or CI before templates are generated). `warnings` lists non-blocking recommendations
such as a missing `target_repo` or `pr_title`.

### JSON Schema and lookup helpers

- **JSON Schema**: [`schema/workorder.schema.json`](../schema/workorder.schema.json) (draft 2020-12)
  mirrors this field reference for editors and generic validators. Regenerate it with
  `python -m civilization workorder schema --output schema/workorder.schema.json` or
  `python -m civilization workorder schema` (stdout). Structural rules (for example the
  `files`/`delete` non-empty requirement, path safety, protected paths, and template existence)
  are still enforced by `civilization.workorder.validate_work_order` during lint/build; the
  schema is a convenience contract, not a replacement for validation.
- **Scaffold**: `python -m civilization workorder new <repo_name> [--repo-url URL]
  [--branch NAME] [--commit-message TEXT] [--output PATH] [--force]` writes a starter JSON
  skeleton (empty `files`/`commands`, `branch` default `civilization/draft-<repo_name>`) to
  `workorders/<repo_name>/workorder.json` or `--output`. It refuses to overwrite an existing
  file without `--force` and is intentionally not buildable until completed.
- **Diff**: `python -m civilization workorder diff <a.json> <b.json> [--json]` prints a
  deterministic recursive field diff (`path`, `change` = `added|removed|changed`, `old`/`new`),
  plus Work Order digests. It exits `0` when equal and `1` when different (or invalid). JSON
  keys are sorted so output is stable.

## Examples

### Minimal inline Work Order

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
      "content": "import unittest\nfrom src.app import greet\n\nclass T(unittest.TestCase):\n    def test_greet(self):\n        self.assertEqual(greet(), 'hello')\n"
    }
  ],
  "commands": [
    "python -m unittest discover -s tests -q"
  ],
  "command_timeout": 300
}
```

### Template-based Work Order

```json
{
  "repo_name": "ddo-fast",
  "target_repo": "https://github.com/ddo/fast",
  "fork_name": "fast-ddo",
  "branch": "civilization/tests-ci-flags",
  "commit_message": "Fix unit flag validation, harden output concurrency, add tests and CI",
  "files": [
    { "path": "fast.go", "from": "fast.go" },
    { "path": "fast_test.go", "from": "fast_test.go" },
    { "path": ".github/workflows/ci.yml", "from": ".github/workflows/ci.yml" }
  ],
  "commands": ["go build ./...", "go vet ./...", "go test ./..."],
  "command_timeout": 600
}
```

Here `from` paths resolve to files next to `workorders/ddo-fast/workorder.json`.

### Delete-only Work Order

```json
{
  "repo_name": "example",
  "branch": "civilization/remove-vendor",
  "commit_message": "Remove legacy vendor directory",
  "delete": ["vendor"]
}
```

### Inlining templates

To turn a template-based Work Order into a self-contained one (for example before archiving or
sharing it), use the helper:

```bash
python tools/fix_workorder.py workorders/ddo-fast/workorder.json
```

It replaces every `"from"` entry with inline `"content"` and fails if a source file is missing.

### Signed Work Orders (post-quantum)

A Work Order may carry an optional ML-DSA signature (or a hybrid ML-DSA + Ed25519 signature):

```json
"signature": {
  "format": "cloud-civilization/workorder-signature/v1",
  "scheme": "ml-dsa-65",
  "backend": "pqcrypto",
  "context": "cloud-civilization/workorder/v1",
  "public_key_fingerprint": "sha3-256:...",
  "value": "<base64>",
  "signed_at": "..."
}
```

Create it with:

```bash
python -m civilization pqc draft <path> --sign-key keys/signer.secret.json
python -m civilization pqc sign-workorder workorder.json --key keys/signer.secret.json
```

The signed payload is `SHA-256` of canonical JSON (sorted keys, compact separators) containing
`format: "cloud-civilization/workorder-signing/v1"`, the Work Order with `signature` removed,
and `from_digests` mapping every `from` template path to the SHA-256 of its bytes. Signing binds
both the Work Order fields and template contents. Only `ml-dsa-44/65/87` keys are accepted;
`pq-ots` is rejected for Work Orders.

For hybrid post-quantum + classical signatures, generate an Ed25519 key with
`pqc keygen-ed25519 --out keys --name signer-ed` (requires optional `cryptography`) and pass
`--ed25519-key keys/signer-ed.secret.json` to `pqc draft`/`fix` or `pqc sign-workorder`. The
signature then uses `format: "cloud-civilization/workorder-signature/v2"` with the same top-level
ML-DSA fields plus an `ed25519` object (`algorithm`, `backend: "cryptography"`, `context:
"cloud-civilization/workorder/ed25519/v1"`, `public_key_fingerprint`, `value`). Both components
sign the same digest (Ed25519 signs `context + b"\0" + digest`). Without `--ed25519-key`, v1 is
unchanged. Pass `--hedged` to request hedged ML-DSA signing.

Verify explicitly with:

```bash
python -m civilization pqc verify-workorder workorder.json \
  --key trusted.public.json [--key old.public.json] \
  --ed25519-key signer-ed.public.json
```

`--key` and `--ed25519-key` are repeatable for key rotation; Ed25519 key files passed via
`--key` are auto-detected. A v2 signature fails closed unless at least one trusted ML-DSA key and
one trusted Ed25519 key verify; configuring Ed25519 trust keys makes v1 signatures fail closed.
Verification results report the verified `public_key_fingerprint` (and
`ed25519_public_key_fingerprint` for v2) plus the configured `trusted_key_fingerprints` and
`trusted_ed25519_key_fingerprints` lists.

To rotate the signing key (or upgrade v1 to hybrid v2) use `pqc rekey-workorder`:

```bash
python -m civilization pqc rekey-workorder workorder.json \
  --key new-signer.secret.json --ed25519-key new-signer-ed.secret.json \
  --old-key signer.public.json --old-ed25519-key signer-ed.public.json
```

An existing signature must verify against `--old-key` (and `--old-ed25519-key` for hybrid v2)
before it is replaced; `--force` allows replacing a signature without supplying old keys (old
keys, if also supplied, are still verified), and `--output` writes a copy (it must be in the same
directory when `files[].from` uses relative templates). Unsigned Work Orders are simply signed.

To enforce signatures on execution/publication, pass repeatable `--workorder-pubkey <public.json>`
and `--workorder-ed25519-pubkey <public.json>` to `build`, `orchestrate`, `resume`/`retry`, or
`publish`, or set `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` and
`CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY` (multiple paths separated by `os.pathsep`). When a
trust anchor is configured, missing, tampered, wrong-key, wrong-scheme, or hybrid-downgraded
signatures fail closed before any mutation or push. Without a trust anchor, signed Work Orders are
accepted and recorded as `unverified` in reports; unsigned Work Orders behave as before. The
`[pqc] require_signed_workorders = true` policy makes a trust anchor mandatory, and
`require_verified_signatures = true` rejects a signed-but-unverified Work Order unless
`allow_unverified_signatures = true` is also set (or `--allow-unverified-signatures` is passed,
which is recorded in the report). The `[pqc] profile = "strict"` preset enforces native backend
only, signed + verified Work Orders, and disables `reference-dem`/`pq-ots`. Reports include
`pqc_policy`, `workorder_signature`, `workorder_signature_status`, and
`workorder_signature_summary`.

### Builder Execution Semantics

`python -m civilization build <workorder.json>` runs `civilization.builder.build()`:

1. **Load and validate** the Work Order (including template containment and existence,
   protected paths, size limits, and binary content), verify that `workspace/<repo_name>` is a
   git repository, and enforce the PQC Work Order signature policy (trust anchor, policy profile,
   required signatures/verification, explicit unverified acknowledgment) failing closed before
   any mutation.
2. **Execution isolation policy** (`[security] execution_policy` / `--security-policy` /
   `--require-sandbox`): `default` keeps legacy host execution with a warning when isolation is
   not requested; `require-sandbox` fails closed unless the hardened container sandbox is active
   or the operator passes `--acknowledge-legacy-host`; `strict` requires `--container-sandbox`
   (host execution is never permitted). Validation happens before any repository mutation.
3. **Container policy** (when container sandbox is active): resolve the container engine
   (`--container-engine` / Work Order `container_engine` / env
   `CLOUD_CIVILIZATION_CONTAINER_ENGINE` / auto-detect `docker` then `podman`) before any
   repository mutation. Missing engine fails closed.
4. **Command policy** (when sandbox or container mode is active): validate every command against
   the allowlist before any repository mutation. The allowlist applies in **both** host-sandbox
   and container modes.
5. **Dry run** (if `--dry-run`): return `{ "status": "dry_run", ... }` with the resolved plan,
   including `sandbox`, `env_scrubbed`, `allowed_commands` (when isolated), the effective
   container fields (`container_sandbox`, `container_image`, `container_engine`), the security
   policy/isolation fields, `pqc_policy`, signature status, and external-template fields.
6. **Environment**: every Git and verification command runs with credential-like environment
   variables removed. In sandbox mode, `HOME`, `USERPROFILE`, `TMP`/`TEMP`, XDG dirs and
   npm/pip/Go caches are redirected to `workspace/.sandbox/<repo_name>/`. All Git commands use
   an empty private hooks path and `core.fsmonitor=false`, so target-controlled hooks cannot
   run.
7. **Branch**: if already on `branch`, keep it; otherwise check out the existing branch, or
   create it with `git checkout -b`.
8. **Write files**: resolve each path with `safe_target()`, reject binary content and files
   above `max_file_size_kb` (defense-in-depth check at write time), then write UTF-8 with `\n`
   newlines, creating parent directories as needed.
9. **Delete paths**: for each existing path, run `git rm -r --quiet -- <path>`.
10. **Verify**: run each command in `commands` in the repository directory (via the shell, or
    inside the container when `container_sandbox` is enabled), with `command_timeout` per
    command. The first failure stops verification.
11. **Rollback on failure**: `git reset --hard HEAD` restores tracked files and staged deletions,
    and newly created untracked files declared by the Work Order are removed along with empty
    parent directories. Other untracked files created by commands are **not** deleted; they are
    listed in `untracked_after_rollback`. Status becomes `failed` or `failed_verification`; no
    commit is made.
12. **Commit**: stage written files with `git add -- <written files>` (deletions were already
    staged by `git rm`). If nothing is staged, status is `no_changes` and the existing patch path
    is preserved if present. Otherwise commit with `-m commit_message` using the local identity
    `Cloud Civilization <civilization@localhost>` (via `git -c` overrides, without changing the
    repository's configured identity).
13. **Patch**: write the full `git format-patch -1 --stdout` output to
    `workspace/<repo_name>-<branch-with-slashes-replaced>.patch` without truncation.
14. **Report**: write `workspace/<repo_name>-build-report.json` and return exit code `0` for
    `committed` / `no_changes` or `1` for failures (including sandbox/container/isolation policy
    rejection).

Build report fields include: `work_order`, `target_repo`, `repo_dir`, `branch`, `started_at`,
`finished_at`, `status`, `sandbox`, `env_scrubbed`, `container_sandbox`, `container_image`,
`container_engine`, `workorder_signature`, `workorder_signature_status`,
`workorder_signature_summary`, `pqc_policy`, `security_policy`, `execution_policy`, `isolation`,
`legacy_host_execution`, `legacy_host_acknowledged`, `isolation_warnings`,
`allow_external_templates`, `external_templates`, `steps` (command, exit code, stdout/stderr
tails, seconds, timed_out, and container metadata when applicable), `files_written`,
`files_removed`, `commit`, `patch`, `rolled_back`, and `untracked_after_rollback` when
applicable.

### Draft assistant

`python -m civilization draft <repo_name>` reads `workspace/<repo_name>-blueprint.json` and
(unless `--no-feedback`) `workspace/<repo_name>-pr-feedback.json`, then writes:

- `workspace/<repo_name>-workorder-draft.json` (or `--output <path>`): a Work Order skeleton
  with `repo_name`, `target_repo`, a draft `branch` (`civilization/followup-<repo>` when stored
  feedback has `changes_requested`, otherwise `civilization/draft-<repo>`), `commit_message`
  from the first proposed step, `files: []`, `commands: []`, `draft: true`, `pr_draft: true`,
  and a `context` object (summary, gaps, steps, evidence, relevant lessons, PR feedback).
- `workspace/<repo_name>-context-pack.md`: a Markdown context pack for the Work Order author
  (gaps, proposed steps, evidence samples, relevant collective lessons, stored PR feedback,
  and next steps including `allow_protected_files` guidance).

The draft is never executed directly: `files` and `commands` are empty, so `build` refuses it
as an empty Work Order until an agent or human fills in the repair and verification commands.
Missing blueprint raises an error; the draft does not modify the target clone.

## Sandbox Limits (Important)

Sandbox mode is **defense-in-depth**, not a security boundary equivalent to a container or
virtual machine:

- Commands still execute as the current OS user with that user's filesystem and network access.
- The allowlist restricts which executables may be launched and rejects shell composition
  (`|`, `;`, `&`, redirection, command substitution, newlines) and sensitive env assignments,
  but an allowed interpreter (`python`, `node`, `npm`, `go`) can still run arbitrary code
  contained in its arguments or in repository files.
- Environment scrubbing removes known sensitive variables and names matching credential
  patterns; it cannot scrub values read from files or credentials hard-coded in commands.
- Git hooks are disabled for Builder/Reviewer/Publisher commands, but repository-controlled
  scripts invoked by allowed tools (for example `npm test`) run their own code.

For adversarial or untrusted repositories, run inside a dedicated low-privilege account,
container, or VM with restricted network access.

### Container sandbox (`--container-sandbox`)

The optional container sandbox runs verification/test commands in Docker or Podman instead of
directly on the host:

```text
docker|podman run --rm --network=none \
  --cap-drop=ALL --security-opt=no-new-privileges --read-only \
  --pids-limit=256 --memory=2g --cpus=2 --pull=never \
  -v <repo>:/work --workdir /work \
  --tmpfs /tmp \
  -e HOME=/tmp -e TMPDIR=/tmp -e CI=true \
  [--user <uid>:<gid> on POSIX] \
  <image> sh -lc <command>
```

Selection and limits:

- Engine: explicit `--container-engine docker|podman`, or env
  `CLOUD_CIVILIZATION_CONTAINER_ENGINE`, or `auto` which picks `docker` then `podman` from
  `PATH`. If none is found, the run fails closed before repository mutation.
- Image: `--container-image` (highest priority), else Work Order `container_image`, else
  `python:3.12-slim`. The image must already include the project toolchain and be present
  locally: `--pull=never` prevents implicit registry pulls, and the pipeline does not build
  images or install dependencies inside them.
- The container root filesystem is read-only (`--read-only`) with writable `/tmp` and `/work`;
  the repository directory is bind-mounted read-write at `/work` (so verification can write
  build artifacts and Builder can clean up on rollback). All Linux capabilities are dropped, privilege
  escalation is blocked (`no-new-privileges`), and resource limits cap PIDs, memory, and CPUs.
- The same command allowlist as host-sandbox mode is enforced before any command runs; container
  mode no longer skips `validate_commands`.
- `--network=none` blocks outbound network access for commands in the container, but it is not
  a VM, the container shares the host kernel, `--user` is skipped on Windows, and engines that
  do not support a hardening flag will fail the run rather than silently drop it. Do not treat
  it as a substitute for reviewing untrusted code in a dedicated VM when the threat model
  requires kernel isolation.

### Execution isolation policy

`[security] execution_policy` (or `--security-policy default|require-sandbox|strict`):

- `default` — backward compatible. If neither sandbox nor container mode is active and the Work
  Order has commands, commands run on the host with an `isolation_warnings` entry and
  `legacy_host_execution: true` recorded in reports.
- `require-sandbox` (alias `--require-sandbox`) — fail closed unless the hardened container
  sandbox is active. Host execution is allowed only with an explicit
  `--acknowledge-legacy-host` / `[security] legacy_host_acknowledged = true`, which is warned
  and recorded. Host-sandbox-only mode is not sufficient for this policy.
- `strict` — commands must run in the container sandbox; host and host-sandbox-only execution
  are rejected. Work Orders without commands resolve as `isolation: "none"`.

`CLOUD_CIVILIZATION_SECURITY_POLICY` sets the policy for an invocation; explicit CLI flags win.
The Orchestrator validates the policy up front and forwards security/PQC/plugin flags to its
Builder and Reviewer children.

## Reviewer and Orchestrator Integration

When the Orchestrator runs the Builder and Reviewer for a Work Order, it passes:

- `--sandbox` when either `orchestrate --sandbox` was set or the Work Order sets
  `"sandbox": true`
- `--allow-command <name>` for every `allowed_commands` entry and every orchestrate
  `--allow-command` flag
- `--container-sandbox` and `--container-image` / `--container-engine` when
  `orchestrate --container-sandbox` was set or the Work Order sets
  `"container_sandbox": true`
- `--base <resolved base branch>`
- `--workorder-pubkey <path>` when `orchestrate`/`resume`/`retry` was given `--workorder-pubkey`
  (the environment variable `CLOUD_CIVILIZATION_WORKORDER_PUBKEY` is inherited automatically)
- `--test-timeout <command_timeout>`
- one `--test-command <command>` for every entry in `commands`

If `commands` is empty, the Reviewer falls back to auto-detecting a test command (for example
`npm test`, `go test ./...`, `pytest -q`, or `python -m unittest discover ...`), and records
tests as skipped if nothing is detected. The Reviewer always scrubs the environment for test
and Git commands and writes `sandbox`, `env_scrubbed`, `container_sandbox`, `container_engine`,
`container_image`, execution-isolation fields (`security_policy`, `execution_policy`,
`isolation`, `legacy_host_execution`, `legacy_host_acknowledged`, `isolation_warnings`),
`workorder_signature_status`, `pqc_policy`, `plugins` (plugin load report), and
`untracked_files` into `workspace/<repo_name>-review-report.json`. The Reviewer enforces the
same execution isolation policy and command allowlist (including in container mode) as the
Builder, and its security-gate JSON reads are bounded.

The Reviewer also:

- scans the full contents of every existing changed file (up to 512 KiB, skipping binary
  files) in addition to added diff lines, reporting each finding once and listing scanned files
  in `full_scan_files`;
- injects the top `relevant_lessons` for the repository/languages/categories;
- loads `workspace/<repo_name>-pr-feedback.json` (if present) into the report as `pr_feedback`.

The Reviewer returns `APPROVE` (exit `0`) when there are no `critical` or `high` findings,
otherwise `REQUEST_CHANGES` (exit `2`). The Orchestrator maps `REQUEST_CHANGES` to the
`changes_requested` pipeline status.

### Locks, resume, reports and notifications

- Orchestrator runs hold `workspace/.locks/<repo_name>.lock`; conflicts raise
  `WorkspaceLockedError`. Stale locks (older than `--lock-stale-seconds`, corrupt older than 30s,
  or dead pid) are taken over automatically; `--force-unlock` breaks a live lock.
- `resume <repo_name>` (alias `retry`, or `orchestrate --resume`) reuses existing artifacts:
  blueprint (unless `--force-analyze`), committed build, and prior review, recording
  `resumed_from`.
- Terminal outcomes write `workspace/<repo_name>-report.html` and `workspace/dashboard.html`,
  and send notifications when `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` and/or
  `CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID` are set.
- `cleanup [repo_name]` removes `.sandbox/<repo>` (or all sandboxes), stale `.locks/*.lock`,
  and `*.tmp` files; `doctor` warns (optional, not fatal) when no container engine is found.

## Publisher Integration

The Publisher reads `workorders/<repo_name>/workorder.json` (not a custom `--workorder` path)
and uses:

- `branch` — must match the currently checked-out branch in `workspace/<repo_name>`
- `target_repo` — upstream `owner/repo` (falls back to `pipeline.repo_url`)
- `fork_name` — optional fork name (falls back to the upstream repository name)
- `commit_message` — fallback PR title and generated PR body content
- `pr_title` / `pr_body` — optional overrides
- `pr_draft` — open the PR as a draft (also enabled by `publish --draft`)
- `pr_labels` / `pr_reviewers` — metadata applied on PR creation, merged with `--label` /
  `--reviewer`

Publication is refused unless all gates pass:

1. `--approved` was passed.
2. The PQC Work Order signature policy is satisfied: when a trust anchor is configured
   (`--workorder-pubkey` / `--workorder-ed25519-pubkey`, their env vars, policy
   `require_signed_workorders`, `require_verified_signatures`, or the `strict` profile), the Work
   Order has valid ML-DSA (and Ed25519 for hybrid v2) signature(s) from a trusted key over the
   current Work Order and `from` templates; otherwise publication fails closed before pushing.
   Unverified signatures in a verified-signature policy require the explicit
   `allow_unverified_signatures` acknowledgment and are recorded in the report.
3. Pipeline status is `awaiting_human_approval` (if already `published`, the Publisher returns
   `already_published` with the existing report instead of publishing again). Pipeline and review
   gate artifacts are read with bounded strict JSON parsing; missing, malformed, oversized, or
   deeply nested gate JSON fails closed.
4. Review verdict is `APPROVE` with `blocking_count == 0`. The review report must be bound to
   the exact revision: `head_commit` matches current `HEAD`, `base_commit` matches the local base
   branch, and `workorder_sha256` matches the current Work Order digest (including `from`
   templates). If code or the Work Order changed after review, or the branch was rebased, the old
   approval is stale and publication fails before any push; re-run the Reviewer.
5. The working tree has no uncommitted tracked changes and is on the Work Order branch.
   Untracked files are not pushed and do not block publication, but they are recorded in
   `untracked_files` and a warning is logged so leftovers are visible.
6. The branch has commits ahead of the base branch and the base exists.
7. After `git fetch origin <base>`, the upstream base has not advanced relative to the local
   base. If it advanced, publication fails with both SHAs unless `--auto-rebase` is passed.
   With `--auto-rebase` (never during `--dry-run`), the Publisher rebases the branch onto
   `origin/<base>` and aborts cleanly on conflict; the rebase changes `HEAD`, so the existing
   approval is invalidated and publication aborts with a stale-approval message. Re-run the
   Reviewer on the rebased commit, then `publish --approved` again. A successful publish
   report records `reviewed_commit`, `reviewed_base_commit`, `workorder_sha256`,
   `approval` (commit/base/Work-Order digest + timestamps), and `"rebased": false`.
8. Existing PRs for the same head branch are checked with `gh pr list --state all`: an existing
   open PR is reused and updated with `gh pr edit <number> --repo <upstream> --title <title>
   --body-file <pr-body.md>` plus `--add-label` / `--add-reviewer` for the Work Order and CLI
   metadata (pass `publish --no-update-existing` to leave its title/body/labels/reviewers
   untouched). A merged PR, or a closed PR with no open PR, causes a refusal to avoid duplicates.
9. Any existing repository named `<fork_owner>/<fork_name>` is confirmed to be a fork of the
   target upstream before pushing.

The Publisher pushes the branch to the `fork` remote (never to `origin`) with
`--force-with-lease` and Git hooks disabled, reuses an existing open PR if present, otherwise
opens a PR with `gh pr create` plus optional `--draft`, `--label`, and `--reviewer`, then writes
`workspace/<repo_name>-publish-report.json` (including `draft`, `labels`, `reviewers`,
`updated_existing`, `rebased`, `reviewed_commit`, `reviewed_base_commit`, `workorder_sha256`,
`approval`, `force_with_lease`, `workorder_signature`, `workorder_signature_status`,
`workorder_signature_summary`, `pqc_policy`, `security_policy`, `allow_external_templates`,
`untracked_files`, `notifications`), generates the HTML report
and dashboard, appends a publish stage to the pipeline state, transitions the pipeline to
`published`, sends configured notifications, and syncs collective memory.

### PR feedback loop

`python -m civilization feedback <repo_name>` (with optional `--upstream owner/repo`,
`--pr-number N`) reads the previous publish report or accepts explicit values, runs
`gh pr view <pr_number> --repo <upstream> --json number,url,title,state,comments,reviews`,
and writes `workspace/<repo_name>-pr-feedback.json`:

- `upstream`, `pr_number`, `pr_url`, `title`, `state`, `fetched_at`
- `comments_count`, `reviews_count`
- `changes_requested`: `true` when any review state is `CHANGES_REQUESTED`
- `items`: comments then reviews, each with `source` (`comment`/`review`), `author`, `state`,
  `body`, `url`, `created_at`

The Reviewer includes this file as `pr_feedback`; the Draft assistant includes it and switches
its branch prefix to `civilization/followup-<repo>` when `changes_requested` is set. Run
`feedback`, then `analyze`/`draft` and the next pipeline cycle.

## Existing Work Orders

The repository includes seven reference Work Orders, one per upstream repository:

| Directory | Target | Branch | Verification commands |
| :--- | :--- | :--- | :--- |
| `workorders/cli-cli` | `cli/cli` | `civilization/fix-match-head-commit-validation` | `go test -v ./pkg/cmd/pr/merge/...` |
| `workorders/ddo-fast` | `ddo/fast` | `civilization/tests-ci-flags` | `go build ./...`, `go vet ./...`, `go test ./...` |
| `workorders/epalmans-helpwanted` | `epalmans/helpwanted` | `civilization/hardening` | `npm install ...`, `npm test` |
| `workorders/frozzare-helpwanted` | `frozzare/helpwanted` | `civilization/modernize-go-modules` | `go build ./...`, `go test ./...` |
| `workorders/laurandarius-Issues-Hunt` | `laurandarius/Issues-Hunt` | `civilization/tests-ci-license` | `npm install ...`, `npm test`, `npm run build` |
| `workorders/m0nt4ld0-crucigrama` | `m0nt4ld0/crucigrama` | `civilization/fix-print-answers-tests` | `npm ci ...`, `npm run lint`, `npm test`, `npm run build` |
| `workorders/ShinNoNoir-twitterwebsearch` | `ShinNoNoir/twitterwebsearch` | `civilization/python3-modernization` | `pip install -e . ...`, `python -m compileall ...`, `python -m unittest discover ...` |

Their template files are derived from the respective upstream repositories; see
[`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md). The reference Work Orders whose
templates touch protected files (CI workflows, package manifests) set
`"allow_protected_files": true` explicitly so `doctor` validates all seven.

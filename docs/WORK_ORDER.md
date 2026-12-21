# Work Order Reference

A **Work Order** is the contract between an agent/human and the deterministic Builder. It
describes exactly which files to write or delete in a target repository, which commands must
pass before committing, and the metadata used for the commit, review and Pull Request.

Work Orders live at:

```text
workorders/<repo_name>/workorder.json
```

`workorders/<repo_name>/` may also contain template files referenced by `"from"` entries.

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
| `pr_draft` | no | boolean | Create the Pull Request as a draft. Default `false`; `publish --draft` overrides to `true`. |
| `pr_labels` | no | list | Labels to add when creating a new Pull Request. Each entry must be a non-empty string; merged with `publish --label`. |
| `pr_reviewers` | no | list | GitHub logins to request review from when creating a new Pull Request. Each entry must be a non-empty string; merged with `publish --reviewer`. |

\* At least one entry in `files` or `delete` is required; an empty Work Order is rejected.

### File entries

| Key | Rules |
| :--- | :--- |
| `path` | Required, non-empty relative path inside the repository. Absolute paths, drive paths, `.` / `..` segments, and duplicates are rejected. |
| `content` | Inline UTF-8 text. Mutually exclusive with `from`. |
| `from` | Path to a template file, resolved relative to the Work Order directory (or absolute). Must exist and be a file. Mutually exclusive with `content`. |

Paths are normalized for duplicate/conflict checks. Backslashes and forward slashes are both
accepted as separators and must stay inside the repository.

### Validation errors

`civilization.workorder.load_work_order()` loads the JSON and runs `validate_work_order()`.
Invalid Work Orders raise `WorkOrderError` (a `CivilizationError`) with a list of all errors,
for example:

- `missing or invalid required field: branch`
- `repo_name must be a plain directory name`
- `files[0].path escapes repository: ../outside.py`
- `files[1] must define exactly one of 'content' or 'from'`
- `files[0].from not found: template.py`
- `delete[0] conflicts with a written file: src/app.py`
- `Work Order has no files or deletions`
- `commands must be a list of non-empty strings`
- `command_timeout must be a positive integer`
- `sandbox must be a boolean`
- `pr_draft must be a boolean`
- `allowed_commands must be a list of non-empty strings`
- `pr_labels must be a list of non-empty strings`
- `pr_reviewers must be a list of non-empty strings`

The CLI prints the aggregated error and exits `1`. `build --dry-run` performs the same
validation and also requires the target clone to exist (it prints the plan without creating a
branch, writing files, running commands, or writing a report).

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

### Builder Execution Semantics

`python -m civilization build <workorder.json>` runs `civilization.builder.build()`:

1. **Load and validate** the Work Order (including checking `from` sources exist) and verify
   that `workspace/<repo_name>` is a git repository.
2. **Sandbox policy** (if `--sandbox` was passed or the Work Order sets `"sandbox": true`):
   validate every command against the sandbox allowlist before any repository mutation.
3. **Dry run** (if `--dry-run`): return `{ "status": "dry_run", ... }` with the resolved plan,
   including `sandbox`, `env_scrubbed`, and (when sandboxed) the effective `allowed_commands`.
4. **Environment**: every Git and verification command runs with credential-like environment
   variables removed. In sandbox mode, `HOME`, `USERPROFILE`, `TMP`/`TEMP`, XDG dirs and
   npm/pip/Go caches are redirected to `workspace/.sandbox/<repo_name>/`. All Git commands use
   an empty private hooks path and `core.fsmonitor=false`, so target-controlled hooks cannot
   run.
5. **Branch**: if already on `branch`, keep it; otherwise check out the existing branch, or
   create it with `git checkout -b`.
6. **Write files**: resolve each path with `safe_target()` and write UTF-8 with `\n` newlines,
   creating parent directories as needed.
7. **Delete paths**: for each existing path, run `git rm -r --quiet -- <path>`.
8. **Verify**: run each command in `commands` in the repository directory via the shell, with
   `command_timeout` per command. The first failure stops verification.
9. **Rollback on failure**: `git reset --hard HEAD` restores tracked files and staged deletions,
   and newly created untracked files from the Work Order are removed along with empty parent
   directories. Status becomes `failed` or `failed_verification`; no commit is made.
10. **Commit**: stage written files with `git add -- <written files>` (deletions were already
    staged by `git rm`). If nothing is staged, status is `no_changes` and the existing patch path
    is preserved if present. Otherwise commit with `-m commit_message` using the local identity
    `Cloud Civilization <civilization@localhost>` (via `git -c` overrides, without changing the
    repository's configured identity).
11. **Patch**: write the full `git format-patch -1 --stdout` output to
    `workspace/<repo_name>-<branch-with-slashes-replaced>.patch` without truncation.
12. **Report**: write `workspace/<repo_name>-build-report.json` and return exit code `0` for
    `committed` / `no_changes` or `1` for failures (including sandbox policy rejection).

Build report fields include: `work_order`, `target_repo`, `repo_dir`, `branch`, `started_at`,
`finished_at`, `status`, `sandbox`, `env_scrubbed`, `steps` (command, exit code, stdout/stderr
tails, seconds, timed_out), `files_written`, `files_removed`, `commit`, `patch`, and
`rolled_back` when applicable.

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

## Reviewer and Orchestrator Integration

When the Orchestrator runs the Builder and Reviewer for a Work Order, it passes:

- `--sandbox` when either `orchestrate --sandbox` was set or the Work Order sets
  `"sandbox": true`
- `--allow-command <name>` for every `allowed_commands` entry and every orchestrate
  `--allow-command` flag
- `--base <resolved base branch>`
- `--test-timeout <command_timeout>`
- one `--test-command <command>` for every entry in `commands`

If `commands` is empty, the Reviewer falls back to auto-detecting a test command (for example
`npm test`, `go test ./...`, `pytest -q`, or `python -m unittest discover ...`), and records
tests as skipped if nothing is detected. The Reviewer always scrubs the environment for test
and Git commands and writes `sandbox` / `env_scrubbed` fields into
`workspace/<repo_name>-review-report.json`.

The Reviewer returns `APPROVE` (exit `0`) when there are no `critical` or `high` findings,
otherwise `REQUEST_CHANGES` (exit `2`). The Orchestrator maps `REQUEST_CHANGES` to the
`changes_requested` pipeline status.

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
2. Pipeline status is `awaiting_human_approval` (if already `published`, the Publisher returns
   `already_published` with the existing report instead of publishing again).
3. Review verdict is `APPROVE` with `blocking_count == 0`.
4. The working tree has no uncommitted tracked changes and is on the Work Order branch.
5. The branch has commits ahead of the base branch and the base exists.
6. After `git fetch origin <base>`, the upstream base has not advanced relative to the local
   base. If it advanced, publication fails with both SHAs unless `--auto-rebase` is passed, in
   which case the Publisher rebases the branch onto `origin/<base>`, aborts cleanly on conflict,
   and records `"rebased": true`. Because the existing review report predates the rebase,
   re-running the Reviewer before publishing is recommended.
7. Existing PRs for the same head branch are checked with `gh pr list --state all`: an existing
   open PR is reused (metadata flags are not applied to it); a merged PR, or a closed PR with no
   open PR, causes a refusal to avoid duplicates.
8. Any existing repository named `<fork_owner>/<fork_name>` is confirmed to be a fork of the
   target upstream before pushing.

The Publisher pushes the branch to the `fork` remote (never to `origin`) with
`--force-with-lease` and Git hooks disabled, reuses an existing open PR if present, otherwise
opens a PR with `gh pr create` plus optional `--draft`, `--label`, and `--reviewer`, then writes
`workspace/<repo_name>-publish-report.json` (including `draft`, `labels`, `reviewers`,
`rebased`, and `force_with_lease`), appends a publish stage to the pipeline state, transitions
the pipeline to `published`, and syncs collective memory.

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
[`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).

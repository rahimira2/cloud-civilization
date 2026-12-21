# Architecture

Cloud Civilization is a small Python package (`civilization/`) that coordinates a
human-gated repair pipeline for GitHub repositories. The legacy prototype scripts under
`agents/` and `core/` are thin wrappers that forward to the unified CLI.

## Component Map

```mermaid
flowchart TD
    CLI["civilization.cli<br/>python -m civilization"] --> Scout
    CLI --> Architect
    CLI --> Builder
    CLI --> Reviewer
    CLI --> Orchestrator
    CLI --> Publisher
    CLI --> Loop
    CLI --> Focus["focus.py<br/>saved single-project focus"]
    CLI --> Memory
    CLI --> Doctor["doctor.py<br/>toolchain + auth checks"]
    CLI --> Status["status.py<br/>workspace overview + watch"]
    CLI --> Drafter["drafter.py<br/>Work Order draft + context pack"]
    CLI --> Cleanup["cleanup.py<br/>sandbox/lock/tmp cleanup"]
    CLI --> Report["report.py<br/>HTML report + dashboard"]

    Scout["scout.py<br/>gh search"] -->|candidate repos| Loop
    Focus -->|saved focus / --only| Loop
    Focus --> Status
    Loop -->|analyze subprocess| Architect
    Loop --> Memory

    Architect["architect.py<br/>clone + graphify + scan"] -->|blueprint.json| Orchestrator
    Orchestrator["orchestrator.py<br/>state machine + lock + resume"] -->|subprocess build| Builder
    Orchestrator -->|subprocess review| Reviewer
    Orchestrator --> Memory
    Orchestrator --> Lock["lock.py<br/>workspace/.locks"]
    Orchestrator --> Report
    Orchestrator --> Notify["notify.py<br/>webhook + Telegram"]

    Architect --> Drafter
    Drafter -->|draft + context pack| Disk
    Memory --> Drafter

    Builder["builder.py<br/>apply Work Order + container"] -->|branch + patch + report| Orchestrator
    Reviewer["reviewer.py<br/>full-file audit + tests"] -->|review report| Orchestrator

    Publisher["publisher.py<br/>gated fork/PR + feedback"] --> Memory
    Publisher --> Report
    Publisher --> Notify
    Memory["memory.py<br/>ledger + lessons + graph sync"] -->|memory/*.json| Disk[(memory/)]
    Report --> Disk
```

### Modules

| Module | Responsibility |
| :--- | :--- |
| `civilization/cli.py` | Argparse CLI, common flags (`--workspace`, `--json`, `--verbose`), command dispatch, user-facing error handling |
| `civilization/common.py` | Root/workspace resolution, atomic JSON I/O, safe relative paths, subprocess runner with timeout, Git hook disabling args, base-branch detection, GitHub URL parsing, logger, JSON emitter, `CivilizationError` |
| `civilization/sandbox.py` | Credential environment scrubbing, isolated HOME/TMP layout, executable allowlist and shell-operator policy, Docker/Podman container command builder (`--network=none`, `/work` bind mount, tmpfs `/tmp`) |
| `civilization/state.py` | `PipelineStatus` enum and validated state transitions |
| `civilization/workorder.py` | Work Order schema validation (protected files, size/binary limits, container fields), safe path checks, loading |
| `civilization/scout.py` | GitHub repository search through `gh search repos` |
| `civilization/architect.py` | Acquire target (graphify clone or git fallback), optional graph extraction, structural scan, Completion Blueprint (with injected relevant lessons) |
| `civilization/builder.py` | Execute a Work Order: branch, write/delete files, verify commands under env scrub/sandbox/container, size+binary+protected-path guards, rollback, commit, patch, report |
| `civilization/reviewer.py` | Diff parsing, full-file secret/code scan, hygiene/scope/metadata findings, scrubbed/sandboxed/containerized test command execution, relevant lessons + PR feedback, verdict |
| `civilization/orchestrator.py` | Analyze -> Build -> Review -> human gate, per-target workspace locks, resume/retry from last good stage, forwarding sandbox/allowlist/container options, persistent pipeline state, memory sync, HTML reports + notifications |
| `civilization/publisher.py` | Publication gates, duplicate PR state checks, existing open PR update (`gh pr edit`), optional auto-rebase, fork management, force-with-lease branch push to fork, PR creation with draft/labels/reviewers, PR feedback fetch, reports + notifications |
| `civilization/lock.py` | Per-target lock files with pid/token, live/dead/corrupt/stale detection, force unlock |
| `civilization/cleanup.py` | Remove `.sandbox/*`, stale `.locks/*`, and stray `*.tmp` files (all or one target), report freed bytes |
| `civilization/drafter.py` | Draft Work Order skeleton (`files: []`, `commands: []`, `draft: true`) + Markdown context pack from a Blueprint, lessons and PR feedback |
| `civilization/report.py` | Escaped static HTML target report (`<repo>-report.html`) and workspace `dashboard.html` |
| `civilization/notify.py` | Optional webhook / Telegram delivery on terminal pipeline status and publish; never raises |
| `civilization/focus.py` | Persisted single-project focus (`workspace/focus.json`): target normalization, validation, set/show/clear helpers |
| `civilization/loop.py` | One Scout -> filter -> Architect sweep, or a focused-project sweep that skips Scout and processes only the selected repository (and its pipeline when a Work Order exists) |
| `civilization/memory.py` | Collective memory ledger, per-target artifact sync, categorized/language-tagged lessons, search and relevance ranking, optional graphify global graph mirror |
| `civilization/doctor.py` | Environment diagnostics: Python, git, gh, gh auth, graphify, optional container engine, workspace, memory, Work Orders |
| `civilization/status.py` | Collect and print pipeline/build/review/publish status, active focus, and next actions per target; `--watch` refresh, `--dashboard` HTML |

## Pipeline State Machine

Pipeline state is stored in `workspace/<repo>-pipeline.json` and validated by
`civilization/state.py` before every transition.

```mermaid
stateDiagram-v2
    [*] --> running
    running --> analyze_failed
    running --> awaiting_builder_work_order
    running --> build_failed
    running --> changes_requested
    running --> review_failed
    running --> awaiting_human_approval
    analyze_failed --> running: retry
    awaiting_builder_work_order --> running: retry
    build_failed --> running: retry
    changes_requested --> running: retry
    review_failed --> running: retry
    awaiting_human_approval --> published: publish --approved
    awaiting_human_approval --> running: re-run
    published --> running: re-run
```

Allowed transitions:

| From | To |
| :--- | :--- |
| *(new pipeline)* | `running` |
| `running` | `analyze_failed`, `awaiting_builder_work_order`, `build_failed`, `changes_requested`, `review_failed`, `awaiting_human_approval` |
| `analyze_failed`, `awaiting_builder_work_order`, `build_failed`, `changes_requested`, `review_failed` | `running` |
| `awaiting_human_approval` | `published`, `running` |
| `published` | `running` |

Setting the same status again is treated as idempotent. Any other transition raises
`InvalidTransition`.

### Stage outcomes

- `analyze_failed`: no repository URL or the Architect subprocess failed/did not produce a blueprint.
- `awaiting_builder_work_order`: no Work Order exists at `workorders/<repo_name>/workorder.json` (or `--workorder`).
- `build_failed`: Work Order validation failed, `repo_name` did not match, or the Builder exited non-zero / did not produce `committed` or `no_changes`.
- `changes_requested`: Reviewer returned `REQUEST_CHANGES` (exit code `2`) or a blocking finding.
- `review_failed`: Reviewer crashed or exited with an unexpected code and no `REQUEST_CHANGES` verdict.
- `awaiting_human_approval`: analyze, build and review succeeded. This is the normal stopping point of the Orchestrator.
- `published`: set only by the Publisher after all gates pass and a PR is created or reused.

The Orchestrator exits `0` only when the pipeline reaches `awaiting_human_approval`; all other
outcomes exit `1`.

### Focus mode

- `focus <target>` resolves a GitHub URL, `owner/repo`, or an existing workspace target name
  (using its blueprint/pipeline `repo_url`) and writes `workspace/focus.json` with `repo_name`,
  `repo_url`, `full_name`, and `created_at`. URL forms normalize to `https://github.com/<owner>/<repo>`
  and default target name `<owner>-<repo>`. `focus` shows the active focus and `focus --clear`
  removes it; malformed or corrupt focus files fail loudly.
- When focus is set, `loop` logs the focus, skips Scout entirely, and feeds that one repository
  (as an in-memory candidate, without an `isArchived`/size/known-repo filter) into the normal
  Architect step, then runs the full pipeline if `workorders/<name>/workorder.json` exists or
  records `awaiting_builder_work_order` otherwise. A focused repository is intentionally
  reprocessed on every sweep.
- `loop --only <target>` sets an unsaved one-sweep override (without overwriting `focus.json`).
  `loop --no-focus` ignores the saved focus for that sweep and runs normal GitHub discovery.
  `loop --max-targets` still caps how many candidates are processed in a normal sweep; because
  focus yields a single candidate it always gets processed when `max_targets >= 1`.
- `status` prints `Focus    : <label> (target: <name>)` and includes `focus` in its JSON;
  `dashboard.html` shows the active focus next to the target count. Focus never bypasses any
  Builder/Reviewer/Publisher gate.

### Locks, resume and cleanup

- **Workspace lock**: `orchestrate`/`resume` acquire `<workspace>/.locks/<repo_name>.lock`
  (JSON with `pid`, `token`, `command`, `acquired_at`, created with `O_CREAT|O_EXCL`) before
  reading or writing pipeline state and release it in a `finally` block. A conflicting live
  lock raises `WorkspaceLockedError` without touching the pipeline. A lock is considered stale
  when it is older than `--lock-stale-seconds` (default 21600), a corrupt lock is older than
  30 seconds, or its recorded pid is no longer alive; `--force-unlock` breaks any lock. A
  handle only deletes the lock file if its own token still matches.
- **Resume / retry**: `resume <repo>` (alias `retry`) reads the existing pipeline state and
  reuses stages that completed before the failure: an existing blueprint is reused instead of
  re-running Architect (unless `--force-analyze`), a committed build is reused instead of
  re-running Builder, and `resumed` stages are recorded in `stages`. The state records
  `resumed_from`. Missing pipeline state raises an error.
- **Cleanup**: `cleanup [repo_name]` removes `workspace/.sandbox/<repo_name>` (or every sandbox
  when no repo is given), `.locks/*.lock` files that are stale, and `*.tmp` files (`<repo>*.tmp`
  when scoped). `repo_name` is validated as a plain directory name so scoped cleanup cannot
  escape the workspace. Paths in the report are workspace-relative and include `repo_name`,
  `removed`, `removed_count`, `freed_bytes`, and `workspace`.
- **HTML reports/dashboard**: `report.py` renders escaped static HTML from the workspace
  artifacts; the Orchestrator and Publisher regenerate `<repo>-report.html` and
  `dashboard.html` on terminal outcomes, and `status --dashboard`/`report` can do the same on
  demand. Only `http(s)` URLs become links.
- **Notifications**: on every terminal `orchestrate` outcome and on `publish`, `notify.py` sends
  the status payload to `CLOUD_CIVILIZATION_NOTIFY_WEBHOOK` and/or Telegram
  (`CLOUD_CIVILIZATION_TELEGRAM_BOT_TOKEN` + `CLOUD_CIVILIZATION_TELEGRAM_CHAT_ID`). Without
  configuration it is a no-op; request failures are recorded and logged, not raised.

## Workspace Artifacts

All generated state lives under the workspace (default: `<repo>/workspace`, or the value of
`--workspace` / `CLOUD_CIVILIZATION_WORKSPACE`):

| Path | Producer | Contents |
| :--- | :--- | :--- |
| `<name>/` | Architect | Cloned target repository (working branch created by Builder) |
| `<name>/graphify-out/graph.json` | graphify (optional) | Structural code graph |
| `<name>-blueprint.json` | Architect | Summary, statistics, gaps, proposed steps, evidence, graph nodes/cycles, relevant lessons |
| `<name>-build-report.json` | Builder | Status, steps with command results, written/removed files, commit, patch path, rollback flag, sandbox/container metadata |
| `<name>-<branch>.patch` | Builder | Full `git format-patch` output for the commit (slashes in branch replaced with `-`) |
| `<name>-review-report.json` | Reviewer | Changed files, stats, findings, blocking count, test results, verdict, resolved base, full-scan files, relevant lessons, PR feedback |
| `<name>-workorder-draft.json` | Draft assistant | Blueprint-derived Work Order skeleton (`files: []`, `commands: []`, `draft: true`, `pr_draft: true`, `context`) |
| `<name>-context-pack.md` | Draft assistant | Human-readable Markdown context pack (gaps, steps, evidence, lessons, PR feedback, next steps) |
| `<name>-pr-feedback.json` | Publisher (`feedback`) | PR number/title/state, comments/reviews with author/state/source/body/url, `changes_requested`, counts |
| `<name>-report.html` | Report / Orchestrator / Publisher | Escaped static HTML report for one target |
| `dashboard.html` | Report / Orchestrator / Publisher / Status | Workspace-wide dashboard linking each target report |
| `<name>-pipeline.json` | Orchestrator / Publisher | Status, repo URL, base, timestamps, stage history, `resumed_from` |
| `<name>-publish-report.json` | Publisher | Upstream, fork, branch, base, PR URL/number, approval/publication time, `updated_existing`, labels, reviewers, notifications |
| `<name>-pr-body.md` | Publisher | PR body written when creating a PR (or updating an existing open PR) |
| `.locks/<name>.lock` | Lock | Active per-target pipeline lock (pid, token, command, acquired_at) |
| `.sandbox/<name>/` | Builder / Reviewer | Isolated `home/`, `tmp/`, `cache/`, and Go cache directories used when `--sandbox` is enabled |
| `focus.json` | Focus (`focus <target>`) | Active single-project focus: `repo_name`, `repo_url`, `full_name`, `created_at` |
| `last-sweep.json` | Loop | Last Scout or focused sweep summary (`focus`, `candidates_seen`, `fresh_candidates`, `selected`) |

Reports store repository-relative paths via `relpath()` where possible so they remain portable.

## Collective Memory

`civilization/memory.py` maintains `memory/civilization-memory.json` (version 1) with:

- `targets`: one record per repository name, including `repo_url`, `status`, `blueprint`,
  `build`, `review`, `publish`, `pipeline_runs`, `last_pipeline_started_at`, `lessons`,
  `last_run`, and `graph_synced`.
- `events`: append-only (capped at the last 200) sync, lesson, and loop events.

`sync_target()` derives fields from the workspace artifacts above. `pipeline_runs` increments
only when `pipeline.started_at` changes; re-syncing the same run does not inflate the count.
Legacy records without `last_pipeline_started_at` adopt the current run marker without an
extra increment. `tests_passed` is `true`/`false` only when tests actually ran, otherwise `null`.

Lessons are appended to both the target record/events and `memory/LESSONS.md`. If
`graphify-out/graph.json` exists and the `graphify` CLI is available, the graph is mirrored
into graphify's global graph with `graphify global add <graph> --as <repo_name>`.

Each lesson is enriched on write and on read (legacy string/plain lessons included) with
`category`, `language`, and `tags`:

- `category` is inferred by keywords (`security`, `tests`, `build`, `ci`, `docs`, `git`,
  `performance`, `review`, `general`) unless explicitly provided (`memory add-lesson --category`).
- `language` is inferred from the lesson text and target repository file suffixes unless
  provided (`--language`); `tags` includes category, language, and any `--tag` values
  (deduplicated).
- `memory search [query]` filters by `--repo`, `--category`, `--language`, and ranks lessons by
  keyword overlap (`--limit`, default 10). The CLI plain output shows `[category] (repo)` and
  JSON includes the full enriched lesson records.
- `relevant_lessons(repo_name, text=..., languages=..., categories=..., limit=...)` ranks the
  ledger for a target: same repository `+3`, matching language `+2`, matching category `+2`,
  token overlap up to `+2`. The top matches are injected into blueprints
  (`architect.py`), review reports (`reviewer.py`), and the draft assistant's draft/context
  pack (`drafter.py`). `memory summary` includes `lessons_count`.

Set `CLOUD_CIVILIZATION_MEMORY_DIR` to redirect the ledger (used by the test suite to avoid
touching the real memory files).

## Deterministic vs. Agent Boundary

The package contains deterministic tooling:

- GitHub search and git operations.
- Graphify invocation and fallback behavior.
- Regex-based structural scanning and heuristic review rules.
- Work Order validation, file application, command execution, rollback, commit and patch.
- Work Order validation, `<name>-workorder-draft.json` skeletons, context packs, HTML reports
  and dashboards, and notifications.
- State transitions, memory sync, fork/PR mechanics, PR feedback retrieval, and locks.

The package does **not** call an LLM. Producing a Work Order (choosing a repair, writing the
new file contents, selecting verification commands, writing the commit message and PR body) is
the job of an agent or human. `draft` only derives a skeleton (empty `files`/`commands` plus
blueprint/lessons/feedback context) to make that authoring step easier. The Work Orders under
`workorders/` are checked-in artifacts from the reference deployment and can be replayed
against their targets.

## Safety Model

1. **Path safety** (`workorder.py`): every written or deleted path must be relative, must not
   contain `.`/`..` segments or NUL bytes, and must resolve inside the target repository.
2. **Declared scope** (`builder.py`): only paths listed in the Work Order are written, deleted
   and staged. New untracked files are removed on rollback; tracked files are restored with
   `git reset --hard HEAD`. Protected files (CI workflows under `.github/workflows` and
   `.github/actions`, `package.json`, `package-lock.json`, `go.mod`, `go.sum`, `pyproject.toml`,
   requirements files, `Dockerfile*`, `Makefile*`) are refused for both writes and deletions
   unless the Work Order sets `"allow_protected_files": true`.
3. **Content limits** (`workorder.py` / `builder.py`): binary content (NUL bytes) is refused for
   inline content and `from` templates. Every file must stay within `max_file_size_kb` (default
   `1024`), enforced at validation and again at write time before mutation; violations fail and
   roll back.
4. **Environment scrubbing** (`sandbox.py`): Builder and Reviewer commands always receive a
   copy of the environment with credential-like variables removed (GitHub, npm, PyPI, AWS,
   Azure, OpenAI/Anthropic/Gemini, SSH agent, kubeconfig, and `TOKEN`/`SECRET`/`PASSWORD`/
   `API_KEY`/`AUTH` token patterns).
5. **Sandbox mode** (`--sandbox` or Work Order `"sandbox": true`): commands are split on
   unquoted `&&` and each executable must be in the allowlist (extendable via
   `--allow-command` / `allowed_commands`). Redirection, pipes, command substitution,
   background `&`, `;`, and newlines are rejected; sensitive env assignments are refused;
   `HOME`/`USERPROFILE`, `TMP`/`TEMP`, XDG, npm/pip/Go caches are redirected under
   `workspace/.sandbox/<repo>/`. This is defense-in-depth, not OS/container isolation.
6. **Container sandbox** (`--container-sandbox` or Work Order `"container_sandbox": true`):
   verification/test commands run in Docker or Podman (`--container-engine auto|docker|podman`,
   default `python:3.12-slim`) with `--rm --network=none`, the repo bind-mounted at `/work`,
   `--tmpfs /tmp`, `HOME=/tmp`, `TMPDIR=/tmp`, `CI=true`, and `--user uid:gid` on POSIX. The
   engine is resolved up front so a missing engine fails closed before any mutation. The
   repository mount stays read-write and the container shares one network namespace; it is not
   a VM.
7. **Git hook isolation** (`common.hooks_disabled_args`): Builder, Reviewer and Publisher Git
   commands pass `-c core.hooksPath=<empty dir inside .git>` and `-c core.fsmonitor=false`,
   preventing untrusted repository hooks or fsmonitor commands from executing.
8. **Fail closed** (`builder.py`): verification failure aborts before commit; if the commit is
   not produced the report status is `failed` or `failed_verification` and the exit code is `1`.
9. **Review gate** (`reviewer.py`): critical/high findings block approval. Secrets, sensitive
   files, `eval`/shell injection patterns, disabled TLS verification, and failing test commands
   are treated as blocking. The Reviewer scans the **full contents** of every existing changed
   file (up to `512 KiB`, skipping binary files), not just added diff hunks, so pre-existing
   secrets in touched files are caught too.
10. **Human gate** (`orchestrator.py`): the pipeline stops at `awaiting_human_approval` and has
    no code path that pushes or opens PRs.
11. **Publication gates** (`publisher.py`): `--approved` is required; pipeline status must be
    `awaiting_human_approval`; review must be `APPROVE` with `blocking_count == 0`; the current
    branch and clean working tree must match. Existing PRs for the same head branch are checked
    across open/closed/merged states before any fork or push: an open PR is reused and updated
    (`gh pr edit` for title/body/labels/reviewers) unless `--no-update-existing`, while merged
    or closed PRs cause a refusal. The base branch must exist, be ahead-checked, and either match
    `origin` or be rebased with `--auto-rebase` (conflicts abort the rebase and fail closed). An
    existing fork must actually be a fork of the target upstream. The Publisher pushes with
    `--force-with-lease` to the `fork` remote (never to `origin`) and can create draft PRs with
    labels and reviewers. Reports and notifications are emitted on success.
12. **Concurrency** (`lock.py`): a per-target lock blocks concurrent `orchestrate`/`resume` runs
    on the same repository name; live locks require `--force-unlock`, stale locks are taken
    over automatically.

## Error Handling and Exit Codes

| Command | Exit codes |
| :--- | :--- |
| `scout`, `analyze`, `loop`, `status`, `focus` | `0` on success (Scout failures are logged and return an empty result); `1` on unexpected user-facing error or invalid focus file |
| `doctor` | `0` when all required checks pass (warnings/degraded allowed); `1` when a required check fails |
| `build` | `0` for `committed`, `no_changes`, or `dry_run`; `1` for validation, sandbox/container policy, runtime, size/binary or verification failures |
| `review` | `0` for `APPROVE`; `2` for `REQUEST_CHANGES`; `1` for fatal errors or sandbox/container policy rejection |
| `orchestrate`, `resume`, `retry` | `0` only for `awaiting_human_approval`; `1` for any other terminal pipeline status or a live lock conflict |
| `publish` | `0` for a published/dry-run/already-published result; `1` when a gate refuses, a base advanced without `--auto-rebase`, a duplicate PR exists, or a command fails |
| `draft`, `cleanup`, `report`, `feedback` | `0` on success; `1` on error (missing blueprint, invalid repo name, failed `gh pr view`, etc.) |
| `memory` | `0` on success; `1` on error (for example, showing an unknown target) |

With `--json`, structured results are printed to stdout. Log lines go to stderr in JSON mode
so stdout stays machine-readable. User-facing errors are reported as
`{"status": "error", "error": "..."}` when `--json` is active.

## Extension Points

- **New Work Orders**: add `workorders/<repo_name>/workorder.json` plus optional template
  files (see [`WORK_ORDER.md`](WORK_ORDER.md)).
- **New review rules**: extend `SECRET_PATTERNS`, `CODE_PATTERNS`, `HYGIENE_PATTERNS`, or
  `SENSITIVE_FILE_PATTERNS` in `civilization/reviewer.py`.
- **New analysis signals**: extend `scan_files()` / `build_blueprint()` in
  `civilization/architect.py`.
- **Sandbox policy**: extend `DEFAULT_ALLOWED_COMMANDS` / `SENSITIVE_EXACT` /
  `SENSITIVE_TOKEN_RE` in `civilization/sandbox.py`, or add `allowed_commands` to a Work Order.
- **PR feedback**: `publish` writes `workspace/<repo>-pr-feedback.json`; the Reviewer surfaces
  it as `pr_feedback`, the Draft assistant includes it (and switches to
  `civilization/followup-*` when `changes_requested` is true), and `draft --no-feedback`
  excludes it.
- **Scheduling**: run `python -m civilization loop` from cron, Task Scheduler, or an agent
  automation; use `--workspace` to isolate runs. Pin the loop to one repository with
  `python -m civilization focus <target>` (or a one-off `loop --only <target>`). Notifications
  let you watch `status --watch` or receive webhook/Telegram pushes instead of polling.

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
    CLI --> Memory
    CLI --> Doctor["doctor.py<br/>toolchain + auth checks"]
    CLI --> Status["status.py<br/>workspace overview"]

    Scout["scout.py<br/>gh search"] -->|candidate repos| Loop
    Loop -->|analyze subprocess| Architect
    Loop --> Memory

    Architect["architect.py<br/>clone + graphify + scan"] -->|blueprint.json| Orchestrator
    Orchestrator["orchestrator.py<br/>state machine"] -->|subprocess build| Builder
    Orchestrator -->|subprocess review| Reviewer
    Orchestrator --> Memory

    Builder["builder.py<br/>apply Work Order"] -->|branch + patch + report| Orchestrator
    Reviewer["reviewer.py<br/>diff audit + tests"] -->|review report| Orchestrator

    Publisher["publisher.py<br/>gated fork/PR"] --> Memory
    Memory["memory.py<br/>ledger + graph sync"] -->|memory/*.json| Disk[(memory/)]
```

### Modules

| Module | Responsibility |
| :--- | :--- |
| `civilization/cli.py` | Argparse CLI, common flags (`--workspace`, `--json`, `--verbose`), command dispatch, user-facing error handling |
| `civilization/common.py` | Root/workspace resolution, atomic JSON I/O, safe relative paths, subprocess runner with timeout, Git hook disabling args, base-branch detection, GitHub URL parsing, logger, JSON emitter, `CivilizationError` |
| `civilization/sandbox.py` | Credential environment scrubbing, isolated HOME/TMP layout, executable allowlist and shell-operator policy for untrusted commands |
| `civilization/state.py` | `PipelineStatus` enum and validated state transitions |
| `civilization/workorder.py` | Work Order schema validation, safe path checks, loading |
| `civilization/scout.py` | GitHub repository search through `gh search repos` |
| `civilization/architect.py` | Acquire target (graphify clone or git fallback), optional graph extraction, structural scan, Completion Blueprint |
| `civilization/builder.py` | Execute a Work Order: branch, write/delete files, verify commands under env scrub/sandbox, rollback, commit, patch, report |
| `civilization/reviewer.py` | Diff parsing, secret/risky-code/hygiene/scope/metadata findings, scrubbed/sandboxed test command execution, verdict |
| `civilization/orchestrator.py` | Analyze -> Build -> Review -> human gate, forwarding sandbox/allowlist options, persistent pipeline state, memory sync |
| `civilization/publisher.py` | Publication gates, duplicate PR state checks, optional auto-rebase, fork management, force-with-lease branch push to fork, PR creation with draft/labels/reviewers, publication report |
| `civilization/loop.py` | One Scout -> filter -> Architect sweep (and optional pipeline for targets with a Work Order) |
| `civilization/memory.py` | Collective memory ledger, per-target artifact sync, lessons, optional graphify global graph mirror |
| `civilization/doctor.py` | Environment diagnostics: Python, git, gh, gh auth, graphify, workspace, memory, Work Orders |
| `civilization/status.py` | Collect and print pipeline/build/review/publish status and next actions per target |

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

## Workspace Artifacts

All generated state lives under the workspace (default: `<repo>/workspace`, or the value of
`--workspace` / `CLOUD_CIVILIZATION_WORKSPACE`):

| Path | Producer | Contents |
| :--- | :--- | :--- |
| `<name>/` | Architect | Cloned target repository (working branch created by Builder) |
| `<name>/graphify-out/graph.json` | graphify (optional) | Structural code graph |
| `<name>-blueprint.json` | Architect | Summary, statistics, gaps, proposed steps, evidence, graph nodes/cycles |
| `<name>-build-report.json` | Builder | Status, steps with command results, written/removed files, commit, patch path, rollback flag |
| `<name>-<branch>.patch` | Builder | Full `git format-patch` output for the commit (slashes in branch replaced with `-`) |
| `<name>-review-report.json` | Reviewer | Changed files, stats, findings, blocking count, test results, verdict, resolved base |
| `<name>-pipeline.json` | Orchestrator / Publisher | Status, repo URL, base, timestamps, stage history |
| `<name>-publish-report.json` | Publisher | Upstream, fork, branch, base, PR URL/number, approval and publication time |
| `<name>-pr-body.md` | Publisher | PR body written when creating a PR (unless an open PR already exists) |
| `.sandbox/<name>/` | Builder / Reviewer | Isolated `home/`, `tmp/`, `cache/`, and Go cache directories used when `--sandbox` is enabled |
| `last-sweep.json` | Loop | Last Scout sweep summary and selected targets |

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

Set `CLOUD_CIVILIZATION_MEMORY_DIR` to redirect the ledger (used by the test suite to avoid
touching the real memory files).

## Deterministic vs. Agent Boundary

The package contains deterministic tooling:

- GitHub search and git operations.
- Graphify invocation and fallback behavior.
- Regex-based structural scanning and heuristic review rules.
- Work Order validation, file application, command execution, rollback, commit and patch.
- State transitions, memory sync, fork/PR mechanics.

The package does **not** call an LLM. Producing a Work Order (choosing a repair, writing the
new file contents, selecting verification commands, writing the commit message and PR body) is
the job of an agent or human. The Work Orders under `workorders/` are checked-in artifacts from
the reference deployment and can be replayed against their targets.

## Safety Model

1. **Path safety** (`workorder.py`): every written or deleted path must be relative, must not
   contain `.`/`..` segments or NUL bytes, and must resolve inside the target repository.
2. **Declared scope** (`builder.py`): only paths listed in the Work Order are written, deleted
   and staged. New untracked files are removed on rollback; tracked files are restored with
   `git reset --hard HEAD`.
3. **Environment scrubbing** (`sandbox.py`): Builder and Reviewer commands always receive a
   copy of the environment with credential-like variables removed (GitHub, npm, PyPI, AWS,
   Azure, OpenAI/Anthropic/Gemini, SSH agent, kubeconfig, and `TOKEN`/`SECRET`/`PASSWORD`/
   `API_KEY`/`AUTH` token patterns).
4. **Sandbox mode** (`--sandbox` or Work Order `"sandbox": true`): commands are split on
   unquoted `&&` and each executable must be in the allowlist (extendable via
   `--allow-command` / `allowed_commands`). Redirection, pipes, command substitution,
   background `&`, `;`, and newlines are rejected; sensitive env assignments are refused;
   `HOME`/`USERPROFILE`, `TMP`/`TEMP`, XDG, npm/pip/Go caches are redirected under
   `workspace/.sandbox/<repo>/`. This is defense-in-depth, not OS/container isolation.
5. **Git hook isolation** (`common.hooks_disabled_args`): Builder, Reviewer and Publisher Git
   commands pass `-c core.hooksPath=<empty dir inside .git>` and `-c core.fsmonitor=false`,
   preventing untrusted repository hooks or fsmonitor commands from executing.
6. **Fail closed** (`builder.py`): verification failure aborts before commit; if the commit is
   not produced the report status is `failed` or `failed_verification` and the exit code is `1`.
7. **Review gate** (`reviewer.py`): critical/high findings block approval. Secrets, sensitive
   files, `eval`/shell injection patterns, disabled TLS verification, and failing test commands
   are treated as blocking.
8. **Human gate** (`orchestrator.py`): the pipeline stops at `awaiting_human_approval` and has
   no code path that pushes or opens PRs.
9. **Publication gates** (`publisher.py`): `--approved` is required; pipeline status must be
   `awaiting_human_approval`; review must be `APPROVE` with `blocking_count == 0`; the current
   branch and clean working tree must match. Existing PRs for the same head branch are checked
   across open/closed/merged states before any fork or push: an open PR is reused, while merged
   or closed PRs cause a refusal. The base branch must exist, be ahead-checked, and either match
   `origin` or be rebased with `--auto-rebase` (conflicts abort the rebase and fail closed). An
   existing fork must actually be a fork of the target upstream. The Publisher pushes with
   `--force-with-lease` to the `fork` remote (never to `origin`) and can create draft PRs with
   labels and reviewers.

## Error Handling and Exit Codes

| Command | Exit codes |
| :--- | :--- |
| `scout`, `analyze`, `loop`, `status` | `0` on success (Scout failures are logged and return an empty result); `1` on unexpected user-facing error |
| `doctor` | `0` when all required checks pass (warnings/degraded allowed); `1` when a required check fails |
| `build` | `0` for `committed`, `no_changes`, or `dry_run`; `1` for validation, sandbox policy, runtime, or verification failures |
| `review` | `0` for `APPROVE`; `2` for `REQUEST_CHANGES`; `1` for fatal errors or sandbox policy rejection |
| `orchestrate` | `0` only for `awaiting_human_approval`; `1` for any other terminal pipeline status |
| `publish` | `0` for a published/dry-run/already-published result; `1` when a gate refuses, a base advanced without `--auto-rebase`, a duplicate PR exists, or a command fails |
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
- **Scheduling**: run `python -m civilization loop` from cron, Task Scheduler, or an agent
  automation; use `--workspace` to isolate runs.

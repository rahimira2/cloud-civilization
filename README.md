# Cloud Civilization

> A human-gated autonomous repair pipeline for GitHub repositories.
>
> یک خط لوله‌ی ترمیم خودکار و انسان‌محور برای مخازن گیت‌هاب

Cloud Civilization is an experimental multi-agent system that finds unfinished open-source
projects, maps their structure, applies small targeted repairs on isolated branches, reviews
the resulting diff, and stops for explicit human approval before opening a Pull Request.

**The civilization never pushes to an upstream repository on its own.** The Publisher only
runs with `--approved` after the pipeline reaches `awaiting_human_approval` and the Reviewer
returns `APPROVE` with zero blocking findings.

## How It Works

```mermaid
flowchart LR
    S[Scout<br/>gh search] -->|candidate repos| A[Architect<br/>clone + graphify + scan]
    A -->|Completion Blueprint| H[Builder agent / human<br/>writes Work Order]
    H -->|workorder.json| B[Builder<br/>apply + verify + commit]
    B -->|branch + patch| R[Reviewer<br/>diff scan + test commands]
    R -->|REQUEST_CHANGES| B
    R -->|APPROVE| G{Human gate<br/>awaiting_human_approval}
    G -->|publish --approved| P[Publisher<br/>fork + push + PR]
    P --> PR[Pull Request]
    A -.-> M[(Collective memory)]
    B -.-> M
    R -.-> M
    P -.-> M
    L[Loop / scheduler] -.-> S
    L -.-> A
```

### Deterministic Python vs. agent work

This repository separates deterministic automation from model-driven decisions:

| Layer | What it does | Where it lives |
| :--- | :--- | :--- |
| **Deterministic pipeline** | Scouting via `gh search`, cloning, graph extraction, structural scanning, Work Order execution, test runs, diff auditing, state transitions, memory updates, fork/PR publication | `civilization/` (Python package + CLI) |
| **Agent / human work** | Reading a Blueprint and deciding what to repair, writing the Work Order (`files`, `commands`, commit message, PR body), responding to review feedback | OpenCode agents or a human; the resulting Work Order is a JSON file |

The Python package does **not** generate code by itself. It executes and audits a declared
Work Order. The `workorders/` directory contains the concrete Work Orders from the reference
repairs below, so every published result is reproducible from the repository.

## Results

Seven upstream Pull Requests were produced by the reference deployment of this pipeline:

| Upstream repository | Pull Request | Focus |
| :--- | :--- | :--- |
| `cli/cli` | [#15397](https://github.com/cli/cli/pull/15397) | Validate full 40-character SHA for `--match-head-commit`, clarify help text, add regression test |
| `ddo/fast` | [#28](https://github.com/ddo/fast/pull/28) | Fix unit flag validation, harden output concurrency, add tests and CI |
| `epalmans/helpwanted` | [#2](https://github.com/epalmans/helpwanted/pull/2) | Harden dependency URL parsing, add tests and CI |
| `frozzare/helpwanted` | [#1](https://github.com/frozzare/helpwanted/pull/1) | Modernize to Go modules, fix query building, add tests and CI |
| `laurandarius/Issues-Hunt` | [#8](https://github.com/laurandarius/Issues-Hunt/pull/8) | Extract search URL helpers, add tests, CI and license |
| `m0nt4ld0/crucigrama` | [#61](https://github.com/m0nt4ld0/crucigrama/pull/61) | Fix print and view-answers bugs, add tests, CI and license |
| `ShinNoNoir/twitterwebsearch` | [#17](https://github.com/ShinNoNoir/twitterwebsearch/pull/17) | Modernize to Python 3, handle non-JSON responses, add tests and CI |

Each row corresponds to a Work Order under [`workorders/`](workorders/) and an entry in the
collective memory ledger (`memory/civilization-memory.json`).

## Quick Start

### Requirements

- Python 3.10+
- Git
- [GitHub CLI](https://cli.github.com/) (`gh`), authenticated with `gh auth login`
- Optional: `graphify` CLI on `PATH` for graph-backed analysis and global graph sync. Without
  it, the Architect still works: it falls back to `git clone` and skips graph extraction.

### Install

```bash
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization
python -m pip install -e ".[dev]"
```

You can also run the package without installing it from the repository root:

```bash
python -m civilization --help
```

After installation, the `civilization` console script is available and equivalent to
`python -m civilization`.

### Typical workflow

```bash
# 0) Doctor: verify Python, git, gh, gh auth, optional graphify, workspace and memory
python -m civilization doctor

# 1) Scout: find candidate repositories
python -m civilization scout --query "label:help-wanted" --limit 5

# 2) Architect: clone, map and analyze one target into a Completion Blueprint
python -m civilization analyze https://github.com/<owner>/<repo> --name <short-name>

# 3) Write a Work Order (by an agent or a human) at workorders/<short-name>/workorder.json
#    See docs/WORK_ORDER.md for the schema.

# 4) Builder: validate first, then execute on an isolated branch
#    --sandbox enforces the command allowlist, isolates HOME/TMP, scrubs secrets and disables Git hooks
python -m civilization build workorders/<short-name>/workorder.json --dry-run
python -m civilization build workorders/<short-name>/workorder.json --sandbox

# 5) Reviewer: audit the branch against its base and run verification commands
python -m civilization review <short-name> --base auto --sandbox \
  --test-command "pytest -q" --test-command "ruff check ."

# 6) Orchestrator: analyze -> build -> review, stopping at the human gate
python -m civilization orchestrate --repo-name <short-name> --base auto --sandbox

# 7) Publisher: inspect the plan, then publish after explicit human approval
python -m civilization publish <short-name> --approved --dry-run
python -m civilization publish <short-name> --approved
#    Optional PR metadata and base handling:
#    --draft --label needs-triage --reviewer <login> --auto-rebase

# 8) Status: inspect pipeline, build, review and publish state for all targets
python -m civilization status
python -m civilization status <short-name> --json

# 9) Autonomous sweep: scout -> filter -> analyze -> (pipeline if a Work Order exists)
python -m civilization loop --limit 10 --max-targets 1

# 10) Collective memory
python -m civilization memory summary
python -m civilization memory show <short-name>
python -m civilization memory add-lesson <short-name> "Lesson text"
```

Every command accepts `--workspace <dir>` (or the `CLOUD_CIVILIZATION_WORKSPACE` environment
variable), `--json` for machine-readable output, and `--verbose`. Blueprints, clones, patches,
reports and pipeline state are written under `workspace/`. Collective memory lives under
`memory/` (override with `CLOUD_CIVILIZATION_MEMORY_DIR`).

Commands that run repository-controlled build/test scripts (`build`, `review`, and
`orchestrate`) always scrub credential-like variables such as `GITHUB_TOKEN`, `GH_TOKEN`,
`NPM_TOKEN`, `AWS_*`, `OPENAI_API_KEY`, and `SSH_AUTH_SOCK` from the command environment, even
without `--sandbox`. Pass `--allow-command <name>` (repeatable) or set `allowed_commands` in a
Work Order to extend the sandbox allowlist.

### Backward-compatible entry points

The original prototype scripts are kept as thin wrappers around the unified CLI:

```bash
python agents/scout/scout_prototype.py --limit 5
python agents/architect/architect_prototype.py https://github.com/<owner>/<repo> --name <short-name>
python agents/builder/builder_prototype.py workorders/<short-name>/workorder.json
python agents/reviewer/reviewer_prototype.py <short-name> --base auto
python agents/orchestrator/orchestrator_prototype.py --repo-name <short-name> --base auto
python agents/publisher/publisher_prototype.py <short-name> --approved --base auto
python core/loop.py --limit 10 --max-targets 1
python core/memory.py summary
```

New integrations should prefer `python -m civilization <command>`.

## Repository Structure

```text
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
│   ├── reviewer.py          # diff audit, secret/code heuristics, test runner, verdict
│   ├── orchestrator.py      # analyze -> build -> review -> human gate
│   ├── publisher.py         # gated fork/push/PR creation with duplicate checks
│   ├── loop.py              # one Scout -> Architect sweep
│   ├── memory.py            # collective memory ledger + graph sync
│   ├── doctor.py            # local toolchain/auth/workspace diagnostics
│   └── status.py            # workspace-wide pipeline status overview
├── agents/                  # Role identities + legacy prototype wrappers
├── core/                    # Legacy loop/memory wrappers
├── workorders/              # Reproducible Work Orders from the reference repairs
├── memory/                  # Collective memory ledger and LESSONS.md
├── docs/
│   ├── ARCHITECTURE.md      # Components, state machine, artifacts, safety model
│   └── WORK_ORDER.md        # Work Order schema and execution semantics
├── tools/fix_workorder.py   # Helper to inline `from` file references
├── tests/                   # pytest suite (unit + end-to-end with local git repos)
├── .github/workflows/ci.yml # Lint + tests on Python 3.10 and 3.12
├── pyproject.toml           # Packaging, console script, ruff/pytest config
├── THIRD_PARTY_NOTICES.md   # Upstream licenses for Work Order templates
└── LICENSE                  # MIT
```

## Safety and Human Gate

- **Environment scrubbing** (`sandbox.py`): Builder and Reviewer test commands always run with
  credential-like environment variables removed (`GITHUB_TOKEN`, `GH_TOKEN`, `NPM_TOKEN`,
  `AWS_*`, `OPENAI_API_KEY`, `SSH_AUTH_SOCK`, `KUBECONFIG`, and name patterns containing
  `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY`, etc.).
- **Sandbox mode** (`--sandbox`, or `"sandbox": true` in a Work Order): verification/test
  commands must match a build/test tool allowlist, shell redirection/pipes/command
  substitution are rejected, `HOME`/`TMP`/caches are isolated under `workspace/.sandbox/`, and
  sensitive environment assignments are refused. The allowlist can be extended with
  `--allow-command` or `allowed_commands`.
- **Git hook isolation**: all Builder, Reviewer and Publisher Git invocations pass a private
  empty `core.hooksPath` and disable `core.fsmonitor`, so hooks from a cloned target cannot run
  during checkout, commit, rebase, or push.
- **Builder** writes only declared relative paths inside the target clone, runs the declared
  verification commands, rolls back on failure, and commits only after verification passes.
  It emits a full `git format-patch` file and a build report.
- **Reviewer** scans added lines for secrets and risky patterns, checks scope/metadata, runs
  the verification commands (all Work Order commands when invoked through the Orchestrator),
  and returns `APPROVE` or `REQUEST_CHANGES` (exit code `2`).
- **Orchestrator** enforces the pipeline state machine and always stops at
  `awaiting_human_approval`; it never pushes or opens Pull Requests.
- **Publisher** refuses to run without `--approved`, requires pipeline status
  `awaiting_human_approval`, a clean `APPROVE` review with zero blocking findings, a clean
  working tree, and the expected branch. Before pushing it checks existing PRs for the same
  head branch: an open PR is reused, while merged or closed PRs cause a refusal to avoid
  duplicates. It uses `--force-with-lease`, verifies the base has not advanced (or rebases with
  `--auto-rebase`), verifies an existing repository is actually a fork of the target upstream,
  pushes the branch to the `fork` remote (never `origin`), and opens a Pull Request with
  optional `--draft`, `--label`, and `--reviewer` metadata.
- **Work Order validation** rejects absolute paths, `..` traversal, duplicate/conflicting
  paths, invalid branch names, missing template sources, malformed commands, and invalid
  sandbox/PR metadata before any repository mutation.
- **Doctor** checks the local runtime, `git`, `gh`, GitHub authentication, optional `graphify`,
  workspace writability, collective memory, and Work Order validity. **Status** summarizes
  pipeline/build/review/PR state and the next action per target.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full state machine and artifact
reference, and [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) for the Work Order contract.

## Limitations

- The Reviewer is a static heuristic scanner plus the configured test commands. It is not a
  proof of correctness or security; human review of the PR remains essential.
- **Sandbox mode is defense-in-depth, not a container or virtual machine.** Commands still run
  as the current OS user, network access is not blocked, and a buggy or malicious build script
  can still modify files the current user can access. Use a dedicated low-privilege OS account,
  container, or VM for adversarial repositories.
- The Architect's structural scan is heuristic (regex-based TODO/stub/empty-body detection).
  Graph-based signals are used when `graphify` is available.
- The deterministic package does not author repairs. An agent or human must produce the Work
  Order; the quality of the repair depends on that Work Order.
- Test command auto-detection in the Reviewer is best-effort. Pass `--test-command` explicitly
  (the Orchestrator forwards every Work Order command) for reliable verification.
- The pipeline is single-target and single-branch, with no locking for concurrent runs on the
  same workspace. Workspace artifacts and clones are local and git-ignored.
- `memory/` in this repository is a snapshot from the reference deployment; it is not a hosted
  service or shared database. Use `CLOUD_CIVILIZATION_MEMORY_DIR` to point at a separate ledger.
- `--auto-rebase` updates the branch after the review report was produced; re-running the
  Reviewer before publishing is recommended when the rebase is non-trivial.

## Reference Deployment and Scheduled Autonomy

The repository includes the Work Orders, collective memory snapshot, and lessons from the
reference deployment that produced the Pull Requests listed above. In that deployment an
OpenCode automation ran `python -m civilization loop --limit 10 --max-targets 1` daily; this is
optional and not required to use the CLI. Targets without a Work Order stop at
`awaiting_builder_work_order` for a Builder agent or human to pick up.

## Contributing

1. Install development dependencies: `python -m pip install -e ".[dev]"`.
2. Run `ruff check .` and `pytest -q` before opening a Pull Request.
3. Keep Work Orders minimal, reproducible, and free of secrets or unrelated refactors.
4. Update `docs/WORK_ORDER.md` if you change the Work Order schema, and add tests for behavior
   changes.

## License

Cloud Civilization is released under the [MIT License](LICENSE). Work Orders may include
source or test templates derived from upstream repositories; see
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for their licenses.

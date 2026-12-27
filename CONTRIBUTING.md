# Contributing to Cloud Civilization

Thanks for your interest in contributing. This project is a **human-gated** automation
pipeline, so every contribution must respect the safety model: deterministic automation for the
mechanical parts, human/agent judgment for repairs, and **no autonomous pushes**.

## Development Setup

```bash
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Optional extras for PQC and native crypto work:

```bash
python -m pip install -e ".[pqc,crypto]"
```

The package must keep **zero mandatory runtime dependencies** (`dependencies = []` in
`pyproject.toml`). Optional features must work through lazy imports and fall back cleanly when
an optional package is missing.

## Running Checks

Before opening a Pull Request, run:

```bash
ruff check .
pytest -q
python -m civilization doccheck
```

The default `test` CI job runs the same checks on Python 3.10, 3.12, 3.13, and 3.14 across
Ubuntu, Windows, and macOS with **only** the core/dev tools installed (no `pqcrypto`,
`cryptography` or `oqs`). It runs pytest under `coverage` and uploads a coverage XML report. Your
change must pass in that minimal environment. `doccheck` verifies internal Markdown links,
version consistency between `pyproject.toml` and `civilization/__init__.py`, and that every
top-level CLI command is documented.

Separate jobs cover optional native PQC backends (`.[dev,pqc,crypto]`), and a real Docker
container sandbox integration test (`tests/test_container_integration.py`, gated by
`CIVILIZATION_TEST_CONTAINERS=1`). Scheduled workflows run CodeQL, OpenSSF Scorecard, and
`pip-audit`; Dependabot updates pinned Actions and Python dev dependencies.

To simulate a dependency-free environment locally:

```bash
pytest -q
```

Tests that need optional dependencies use `pytest.importorskip` and skip automatically.
Property-based tests in `tests/test_properties.py` use optional `hypothesis` and skip when it is
not installed; `tests/test_fuzz_deterministic.py`, `tests/test_bundle_size.py` and
`tests/test_rule_coverage.py` always run with the core toolchain.

## Project Layout

| Path | Contents |
| :--- | :--- |
| `civilization/` | Python package and CLI (`cli.py` is the argparse entry point) |
| `agents/`, `core/` | Backward-compatible wrapper entry points (keep them working) |
| `workorders/` | Reproducible Work Orders from reference repairs |
| `memory/` | Collective memory ledger snapshot |
| `docs/` | Architecture, PQC and Work Order documentation |
| `tests/` | pytest suite (unit, property/fuzz, bundle-size, rule-coverage and end-to-end with local git repos) |

## Coding Guidelines

- **Preserve backward-compatible entry points**: `core/loop.py`, `core/memory.py`,
  `agents/*/*_prototype.py`, and existing CLI/JSON output shapes.
- **No new required dependencies.** Add optional extras in `pyproject.toml` if needed.
- **Use `CivilizationError` subclasses** for user-facing errors so the CLI can report them
  consistently (exit code `1`, JSON `{"status": "error", ...}` when `--json` is used).
- **Keep `ruff check .` clean** (line length 120, rules `E`, `F`, `I`, `W`, `B`).
- **Avoid non-ASCII output in Python prints** where possible (Windows consoles default to
  cp1252); files are UTF-8.
- **Do not add pipeline stages** that would change the Orchestrator status list expected by
  `tests/test_orchestrator.py` unless you update the tests and documentation together.
- **Honesty about cryptography**: any PQC code or docs must keep the reference implementation
  labeled as not constant-time, not independently audited, and not NIST ACVP-validated. Never
  present it as safe for real funds.

## Tests

- Add tests for every behavior change, bug fix, and new CLI command.
- CLI tests should assert both exit codes and JSON shapes.
- Prefer synthetic fixture repos (under `tmp_path`) for scanner/pipeline tests.
- Tests must pass without `pqcrypto`, `cryptography` or `oqs` installed.
- Add a positive sample to `tests/test_rule_coverage.py` when adding a built-in Reviewer or PQC
  scanner pattern, and keep `civilization/` within the budgets in `tests/test_bundle_size.py`
  (raise a budget deliberately with a comment if a change genuinely needs more room).

## Documentation

Update the relevant documentation when behavior or interfaces change:

- [`README.md`](README.md) for user-facing commands and capabilities
- [`docs/WORK_ORDER.md`](docs/WORK_ORDER.md) for Work Order schema/execution changes
- [`docs/PQC.md`](docs/PQC.md) for PQC commands, backends, and limitations
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for modules, state machine, artifacts
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) for compatibility and deprecation policy
- [`ROADMAP.md`](ROADMAP.md) and [`CHANGELOG.md`](CHANGELOG.md) under `## [Unreleased]`
- [`SECURITY.md`](SECURITY.md) for vulnerability reporting and trust boundaries
- [`action.yml`](action.yml) and [`examples/`](examples/) for Action/workflow examples
- [`docs/fa/README.md`](docs/fa/README.md) for the Persian overview (keep links and claims in sync)

Follow [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all project spaces.

## Work Orders

- Keep Work Orders minimal, reproducible, and free of secrets or unrelated refactors.
- Templates live next to `workorder.json` under `workorders/<name>/`.
- Use `tools/fix_workorder.py` to inline `from` references when needed.

## Security

- Never commit real tokens, secrets, or private keys.
- Do not weaken the environment scrubber, sandbox allowlist, or human approval gate.
- Report security issues responsibly by opening a private security advisory rather than a
  public issue.

## Commit and Pull Request Style

- Keep commits focused and use clear messages (the repository uses `feat:`, `fix:`, `docs:`
  prefixes).
- Describe the motivation and behavior change in the PR body.
- Confirm that CI is green before requesting review.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).

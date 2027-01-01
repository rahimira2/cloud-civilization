"""Command-line interface for the Cloud Civilization."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import (
    __version__,
    architect,
    attestations,
    builder,
    cleanup,
    completion,
    config,
    demo,
    doctor,
    drafter,
    governance,
    identity,
    ledger,
    loop,
    memory,
    orchestrator,
    plugins,
    pqc,
    pqc_backend,
    pqc_ops,
    pqc_policy,
    publisher,
    report,
    reviewer,
    sandbox,
    scout,
    signing,
    status,
)
from . import focus as focus_module
from .common import (
    CivilizationError,
    Logger,
    emit_json,
    error_payload,
    new_run_id,
    suggest_next_action,
    write_json,
)
from .pqcrypto import SCHEME_INFO, PQCryptoError

PQC_BACKENDS = ("auto", "native", "reference", "pqcrypto", "oqs")
PQC_AEAD_MODES = ("auto", "aes-256-gcm", "reference-dem")


def _add_common_flags(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    workspace_default = argparse.SUPPRESS if suppress else None
    json_default = argparse.SUPPRESS if suppress else False
    verbose_default = argparse.SUPPRESS if suppress else False
    log_format_default = argparse.SUPPRESS if suppress else None
    require_native_default = argparse.SUPPRESS if suppress else False
    allow_reference_default = argparse.SUPPRESS if suppress else False
    parser.add_argument(
        "--workspace",
        default=workspace_default,
        help="Workspace directory for cloned targets and artifacts (env: CLOUD_CIVILIZATION_WORKSPACE)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=json_default,
        help="Emit machine-readable JSON output",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=verbose_default,
        help="Enable verbose logging",
    )
    parser.add_argument(
        "--log-format",
        choices=("text", "json"),
        default=log_format_default,
        help="Log line format: text or json (env: CLOUD_CIVILIZATION_LOG_FORMAT; config: log_format)",
    )
    parser.add_argument(
        "--require-native",
        action="store_true",
        default=require_native_default,
        help=(
            "Require a native PQC backend and fail closed instead of falling back to "
            "pure Python (config: pqc.require_native_backend)"
        ),
    )
    parser.add_argument(
        "--allow-reference",
        action="store_true",
        default=allow_reference_default,
        help=(
            "Allow the pure-Python reference PQC backend even when config policy disables it "
            "(override for one invocation)"
        ),
    )
    parser.add_argument(
        "--pqc-profile",
        choices=pqc_policy.POLICY_PROFILES,
        default=argparse.SUPPRESS if suppress else None,
        help="PQC policy profile: default or strict (config: pqc.profile)",
    )
    parser.add_argument(
        "--require-signed-workorders",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="Require signed Work Orders (config: pqc.require_signed_workorders)",
    )
    parser.add_argument(
        "--require-verified-signatures",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help=(
            "Require cryptographically verified Work Order signatures; unverified signatures "
            "fail closed (config: pqc.require_verified_signatures)"
        ),
    )
    parser.add_argument(
        "--allow-unverified-signatures",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help=(
            "Explicitly acknowledge unverified Work Order signatures in governed/strict "
            "policy (recorded in reports)"
        ),
    )
    parser.add_argument(
        "--security-policy",
        choices=sandbox.EXECUTION_POLICIES,
        default=argparse.SUPPRESS if suppress else None,
        help=(
            "Execution isolation policy: default, require-sandbox, or strict "
            "(config: security.execution_policy)"
        ),
    )
    parser.add_argument(
        "--require-sandbox",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help="Alias for --security-policy require-sandbox",
    )
    parser.add_argument(
        "--allow-external-templates",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help=(
            "Allow Work Order files[].from templates outside the Work Order directory "
            "(explicit opt-in, recorded in reports)"
        ),
    )
    parser.add_argument(
        "--enable-plugins",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help=(
            "Enable third-party reviewer/scanner plugins (disabled by default; requires "
            "--plugin-allowlist or config security.plugin_allowlist)"
        ),
    )
    parser.add_argument(
        "--plugin-allowlist",
        action="append",
        metavar="DIST[==VERSION]",
        default=argparse.SUPPRESS if suppress else None,
        help=(
            "Allowlist a plugin distribution (optionally version-pinned as name==version); "
            "repeatable"
        ),
    )
    parser.add_argument(
        "--acknowledge-legacy-host",
        action="store_true",
        default=argparse.SUPPRESS if suppress else False,
        help=(
            "Explicitly acknowledge running repository commands on the host without isolation "
            "under require-sandbox policy (recorded in reports)"
        ),
    )
    parser.add_argument(
        "--actor",
        default=argparse.SUPPRESS if suppress else None,
        metavar="ACTOR",
        help="Registered actor id used for signed reviews, approvals, or identity administration",
    )
    parser.add_argument(
        "--signing-key",
        default=argparse.SUPPRESS if suppress else None,
        metavar="PATH",
        help=(
            "Secret key JSON for signing attestations, ledger events, or checkpoints "
            "(passphrase via CLOUD_CIVILIZATION_KEY_PASSPHRASE)"
        ),
    )
    parser.add_argument(
        "--governance-mode",
        choices=governance.GOVERNANCE_MODES,
        default=argparse.SUPPRESS if suppress else None,
        help="Governance mode override: legacy, governed, or governed-strict (config: governance.mode)",
    )
    parser.add_argument(
        "--approval-policy-version",
        default=argparse.SUPPRESS if suppress else None,
        help="Approval policy version override (config: governance.approval_policy_version)",
    )
    parser.add_argument(
        "--checkpoint-interval",
        type=int,
        default=argparse.SUPPRESS if suppress else None,
        help="Signed ledger checkpoint interval override (config: governance.checkpoint_interval)",
    )
    parser.add_argument(
        "--allow-reference-signatures",
        action="store_true",
        default=argparse.SUPPRESS if suppress else None,
        help=(
            "Allow non-production reference ML-DSA signatures for attestations/ledger "
            "(forbidden in governed-strict; config: governance.allow_reference_signatures)"
        ),
    )
    parser.add_argument(
        "--approval-ttl-seconds",
        type=int,
        default=argparse.SUPPRESS if suppress else None,
        help=(
            "Default approval expiry in seconds (config: governance.approval_ttl_seconds; "
            "0 disables the default and requires explicit expires_at/ttl)"
        ),
    )


def _add_container_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--container-sandbox",
        action="store_true",
        help="Run verification commands inside a network-isolated Docker/Podman container",
    )
    parser.add_argument(
        "--container-image",
        help="Container image used with --container-sandbox (default: python:3.12-slim)",
    )
    parser.add_argument(
        "--container-engine",
        default="auto",
        choices=("auto", "docker", "podman"),
        help="Container engine for --container-sandbox (default: auto)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="civilization",
        description="Cloud Civilization: a human-gated autonomous repair pipeline for GitHub repositories.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"civilization {__version__}",
    )
    _add_common_flags(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("version", help="Print the Cloud Civilization package version")
    _add_common_flags(p, suppress=True)

    p = sub.add_parser("init", help="Create a starter .civilization.toml and workspace directories")
    _add_common_flags(p, suppress=True)
    p.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Project directory to initialize (default: current directory)",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .civilization.toml",
    )

    p = sub.add_parser("completion", help="Generate shell completion scripts (bash, zsh, powershell)")
    _add_common_flags(p, suppress=True)
    p.add_argument("shell", choices=completion.SHELLS, help="Target shell")
    p.add_argument("--output", help="Write the completion script to this file instead of stdout")

    p = sub.add_parser("scout", help="Search GitHub for ripe repositories")
    _add_common_flags(p, suppress=True)
    p.add_argument("--limit", type=int, default=5, help="Number of repositories to fetch (default: 5)")
    p.add_argument("--query", default=scout.DEFAULT_QUERY, help="GitHub repository search query")

    p = sub.add_parser("analyze", help="Clone and analyze a repository into a Completion Blueprint")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_url", help="GitHub repository URL")
    p.add_argument("--name", help="Short name for the workspace directory")

    p = sub.add_parser("build", help="Execute a Work Order on a cloned repository")
    _add_common_flags(p, suppress=True)
    p.add_argument("workorder", help="Path to a Work Order JSON file")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate the Work Order and print the plan without changing files",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run verification commands under the sandbox allowlist with an isolated home/tmp",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)
    p.add_argument(
        "--workorder-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted ML-DSA public key JSON; require and verify the Work Order signature "
            "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_PUBKEY)"
        ),
    )
    p.add_argument(
        "--workorder-ed25519-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted Ed25519 public key JSON for hybrid Work Order signatures (repeatable; "
            "env: CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY)"
        ),
    )

    p = sub.add_parser("review", help="Audit a Builder branch against its base branch")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--base", default="auto", help="Base branch to diff against (default: auto-detect)")
    p.add_argument(
        "--workorder",
        help="Work Order JSON to bind the review to (default: workorders/<repo>/workorder.json)",
    )
    p.add_argument(
        "--test-command",
        action="append",
        help="Test/verification command to run (repeatable)",
    )
    p.add_argument(
        "--test-timeout",
        type=int,
        default=600,
        help="Timeout per test command in seconds (default: 600)",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run test commands under the sandbox allowlist with an isolated home/tmp",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)

    p = sub.add_parser("orchestrate", help="Run analyze -> build -> review and stop at the human gate")
    _add_common_flags(p, suppress=True)
    p.add_argument("--repo-name", required=True, help="Workspace directory name of the target repository")
    p.add_argument("--repo-url", help="GitHub repository URL (auto-detected from blueprint or git remote)")
    p.add_argument("--base", default="auto", help="Base branch for review (default: auto-detect)")
    p.add_argument("--workorder", help="Path to a Builder Work Order JSON")
    p.add_argument(
        "--force-analyze",
        action="store_true",
        help="Re-run the Architect even if a Blueprint exists",
    )
    p.add_argument(
        "--sandbox",
        action="store_true",
        help="Run Builder and Reviewer commands under the sandbox allowlist",
    )
    p.add_argument(
        "--allow-command",
        action="append",
        default=[],
        metavar="NAME",
        help="Extra executable name to allow in sandbox mode (repeatable)",
    )
    _add_container_flags(p)
    p.add_argument("--resume", action="store_true", help="Reuse the last good pipeline stages")
    p.add_argument(
        "--force-unlock",
        action="store_true",
        help="Break an existing workspace lock even if its owner appears alive",
    )
    p.add_argument(
        "--lock-stale-seconds",
        type=int,
        default=6 * 60 * 60,
        help="Consider a lock abandoned after this many seconds without updates (default: 21600)",
    )
    p.add_argument(
        "--workorder-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted ML-DSA public key JSON for Work Order signature verification "
            "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_PUBKEY)"
        ),
    )
    p.add_argument(
        "--workorder-ed25519-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted Ed25519 public key JSON for hybrid Work Order signatures "
            "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY)"
        ),
    )

    for resume_name in ("resume", "retry"):
        rp = sub.add_parser(
            resume_name,
            help="Resume an interrupted/failed pipeline for a target from its last good stage",
        )
        _add_common_flags(rp, suppress=True)
        rp.add_argument("repo_name", help="Workspace directory name of the target repository")
        rp.add_argument("--repo-url", help="GitHub repository URL (auto-detected)")
        rp.add_argument("--base", default="auto", help="Base branch for review (default: auto-detect)")
        rp.add_argument("--workorder", help="Path to a Builder Work Order JSON")
        rp.add_argument(
            "--sandbox",
            action="store_true",
            help="Run Builder and Reviewer commands under the sandbox allowlist",
        )
        rp.add_argument(
            "--allow-command",
            action="append",
            default=[],
            metavar="NAME",
            help="Extra executable name to allow in sandbox mode (repeatable)",
        )
        _add_container_flags(rp)
        rp.add_argument(
            "--force-unlock",
            action="store_true",
            help="Break an existing workspace lock even if its owner appears alive",
        )
        rp.add_argument(
            "--lock-stale-seconds",
            type=int,
            default=6 * 60 * 60,
            help="Consider a lock abandoned after this many seconds (default: 21600)",
        )

        rp.add_argument(
            "--workorder-pubkey",
            action="append",
            default=[],
            metavar="PATH",
            help=(
                "Trusted ML-DSA public key JSON for Work Order signature verification "
                "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_PUBKEY)"
            ),
        )
        rp.add_argument(
            "--workorder-ed25519-pubkey",
            action="append",
            default=[],
            metavar="PATH",
            help=(
                "Trusted Ed25519 public key JSON for hybrid Work Order signatures "
                "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY)"
            ),
        )

    p = sub.add_parser("draft", help="Generate a draft Work Order and context pack from a Blueprint")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--output", help="Where to write the draft Work Order JSON")
    p.add_argument(
        "--no-feedback",
        action="store_true",
        help="Do not include stored Pull Request feedback in the draft/context pack",
    )

    p = sub.add_parser("cleanup", help="Remove isolated sandboxes, stale locks, and temp files")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Limit cleanup to one target repository")
    p.add_argument(
        "--stale-seconds",
        type=int,
        default=6 * 60 * 60,
        help="Only remove locks older than this many seconds (default: 21600)",
    )

    p = sub.add_parser("publish", help="Publish a reviewed branch as a PR after explicit human approval")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--approved", action="store_true", help="Explicit human approval to publish (required)")
    p.add_argument("--base", default="auto", help="Upstream base branch (default: auto-detect)")
    p.add_argument("--fork-name", help="Override the fork repository name")
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and print the plan without pushing or opening a PR",
    )
    p.add_argument("--draft", action="store_true", help="Create the Pull Request as a draft")
    p.add_argument(
        "--label",
        action="append",
        dest="labels",
        default=[],
        metavar="LABEL",
        help="Label to add to a new Pull Request (repeatable)",
    )
    p.add_argument(
        "--reviewer",
        action="append",
        dest="reviewers",
        default=[],
        metavar="LOGIN",
        help="GitHub login to request review from on a new Pull Request (repeatable)",
    )
    p.add_argument(
        "--auto-rebase",
        action="store_true",
        help="Rebase the branch onto origin/<base> if the upstream base advanced",
    )
    p.add_argument(
        "--no-update-existing",
        dest="update_existing",
        action="store_false",
        default=True,
        help="Leave an existing open PR's title/body/labels/reviewers untouched",
    )
    p.add_argument(
        "--workorder-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted ML-DSA public key JSON; require and verify the Work Order signature "
            "(repeatable; env: CLOUD_CIVILIZATION_WORKORDER_PUBKEY)"
        ),
    )
    p.add_argument(
        "--workorder-ed25519-pubkey",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Trusted Ed25519 public key JSON for hybrid Work Order signatures (repeatable; "
            "env: CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY)"
        ),
    )

    p = sub.add_parser("feedback", help="Read PR comments/reviews from GitHub for the next cycle")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--upstream", help="Upstream owner/repo (auto-detected from publish report)")
    p.add_argument("--pr-number", type=int, help="Pull Request number (auto-detected from publish report)")

    p = sub.add_parser("report", help="Generate HTML report and workspace dashboard")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Target repository name (omit for dashboard only)")

    p = sub.add_parser("loop", help="Run one autonomous Scout sweep")
    _add_common_flags(p, suppress=True)
    p.add_argument("--limit", type=int, default=10, help="How many candidates to fetch from GitHub")
    p.add_argument("--max-targets", type=int, default=1, help="How many new targets to analyze per sweep")
    p.add_argument("--max-size-kb", type=int, default=15000, help="Skip repositories larger than this (KB)")
    p.add_argument("--query", default=scout.DEFAULT_QUERY, help="GitHub repository search query")
    p.add_argument(
        "--only",
        metavar="REPO",
        help="Focus this sweep on one project (GitHub URL, owner/repo, or workspace target name)",
    )
    p.add_argument(
        "--no-focus",
        action="store_true",
        help="Ignore the saved project focus and run a normal Scout sweep",
    )
    p.add_argument(
        "--parallel",
        type=int,
        default=1,
        metavar="N",
        help="Process up to N fresh candidates concurrently (1-16; default: 1)",
    )

    p = sub.add_parser("focus", help="Restrict autonomous loop sweeps to one specific project")
    _add_common_flags(p, suppress=True)
    p.add_argument(
        "target",
        nargs="?",
        help="GitHub URL, owner/repo, or workspace target name (omit to show current focus)",
    )
    p.add_argument("--name", help="Workspace target directory name (default: owner-repo)")
    p.add_argument("--clear", action="store_true", help="Clear the focused project")

    p = sub.add_parser("pqc", help="Post-quantum cryptography scan, plan, and migration scaffold")
    _add_common_flags(p, suppress=True)
    pqc_sub = p.add_subparsers(dest="pqc_command", required=True)

    pqc_scan = pqc_sub.add_parser("scan", help="Scan a path for quantum-vulnerable cryptography")
    _add_common_flags(pqc_scan, suppress=True)
    pqc_scan.add_argument("path", help="Directory or file to scan")
    pqc_scan.add_argument("--output", help="Write the scan report JSON to this path")
    pqc_scan.add_argument("--cbom", help="Write a CycloneDX 1.6 CBOM JSON to this path")
    pqc_scan.add_argument("--sarif", help="Write a SARIF 2.1.0 results file to this path")
    pqc_scan.add_argument(
        "--fail-on",
        choices=pqc.FAIL_ON_LEVELS,
        default="never",
        help="Exit 1 when any finding meets or exceeds this severity (default: never)",
    )

    pqc_plan = pqc_sub.add_parser("plan", help="Scan a path and emit a post-quantum migration plan")
    _add_common_flags(pqc_plan, suppress=True)
    pqc_plan.add_argument("path", help="Directory or file to scan")
    pqc_plan.add_argument("--output", help="Write the migration plan JSON to this path")
    pqc_plan.add_argument("--cbom", help="Write a CycloneDX 1.6 CBOM JSON to this path")
    pqc_plan.add_argument("--sarif", help="Write a SARIF 2.1.0 results file to this path")
    pqc_plan.add_argument("--markdown", help="Write a Markdown migration plan report to this path")
    pqc_plan.add_argument("--html", help="Write a self-contained HTML migration plan report to this path")
    pqc_plan.add_argument(
        "--fail-on",
        choices=pqc.FAIL_ON_LEVELS,
        default="never",
        help="Exit 1 when any finding meets or exceeds this severity (default: never)",
    )

    pqc_draft = pqc_sub.add_parser("draft", help="Scan + plan and generate a buildable Work Order + context pack")
    _add_common_flags(pqc_draft, suppress=True)
    pqc_draft.add_argument("path", help="Directory to scan and scaffold")
    pqc_draft.add_argument("--output", help="Where to write the draft Work Order JSON")
    pqc_draft.add_argument("--sign-key", help="Secret key JSON used to ML-DSA sign the draft Work Order")
    pqc_draft.add_argument(
        "--ed25519-key",
        help="Ed25519 secret key JSON; produces a hybrid v2 Work Order signature",
    )
    pqc_draft.add_argument(
        "--hedged",
        action="store_true",
        help="Request hedged (randomized) ML-DSA signing instead of deterministic signing",
    )
    pqc_draft.add_argument(
        "--sign-backend",
        default="auto",
        choices=PQC_BACKENDS,
        help="Backend for Work Order signing (default: auto)",
    )

    pqc_fix = pqc_sub.add_parser("fix", help="Alias for pqc draft (generates migration Work Order)")
    _add_common_flags(pqc_fix, suppress=True)
    pqc_fix.add_argument("path", help="Directory to scan and scaffold")
    pqc_fix.add_argument("--output", help="Where to write the draft Work Order JSON")
    pqc_fix.add_argument("--sign-key", help="Secret key JSON used to ML-DSA sign the draft Work Order")
    pqc_fix.add_argument(
        "--ed25519-key",
        help="Ed25519 secret key JSON; produces a hybrid v2 Work Order signature",
    )
    pqc_fix.add_argument(
        "--hedged",
        action="store_true",
        help="Request hedged (randomized) ML-DSA signing instead of deterministic signing",
    )
    pqc_fix.add_argument(
        "--sign-backend",
        default="auto",
        choices=PQC_BACKENDS,
        help="Backend for Work Order signing (default: auto)",
    )

    pqc_selftest = pqc_sub.add_parser("selftest", help="Run the PQC toolkit self-test")
    _add_common_flags(pqc_selftest, suppress=True)
    pqc_selftest.add_argument(
        "--quick",
        action="store_true",
        help="Run only the fast hash/X25519/address/DEM checks",
    )
    pqc_selftest.add_argument(
        "--backend",
        default="auto",
        choices=PQC_BACKENDS,
        help="Backend to self-test (default: auto selects a native backend when available)",
    )

    pqc_bench = pqc_sub.add_parser(
        "bench", help="Microbenchmark PQC operations on a backend (wall-clock only)"
    )
    _add_common_flags(pqc_bench, suppress=True)
    pqc_bench.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_bench.add_argument(
        "--scheme",
        action="append",
        choices=sorted(SCHEME_INFO),
        help="Scheme to benchmark (repeatable; default: ml-dsa-65, ml-kem-768, hybrid-kem-v2)",
    )
    pqc_bench.add_argument(
        "--iterations",
        type=int,
        default=3,
        help="Measured iterations per operation (1..100; default: 3)",
    )
    pqc_bench.add_argument(
        "--quick", action="store_true", help="Run a single iteration per operation"
    )

    pqc_backends_parser = pqc_sub.add_parser(
        "backend", help="List PQC backends (native pqcrypto/oqs and reference fallback) and capabilities"
    )
    _add_common_flags(pqc_backends_parser, suppress=True)

    pqc_keygen = pqc_sub.add_parser(
        "keygen", help="Generate a PQC keypair, address, and public/secret key files"
    )
    _add_common_flags(pqc_keygen, suppress=True)
    pqc_keygen.add_argument("--scheme", required=True, choices=sorted(SCHEME_INFO), help="PQC scheme")
    pqc_keygen.add_argument("--out", required=True, help="Output directory for the key files")
    pqc_keygen.add_argument("--name", help="Base filename (default: scheme name)")
    pqc_keygen.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_keygen.add_argument("--hrp", default="pqc", help="Address human-readable prefix (default: pqc)")
    pqc_keygen.add_argument("--force", action="store_true", help="Overwrite existing key files")
    pqc_keygen.add_argument(
        "--encrypt",
        action="store_true",
        help=(
            "Encrypt the secret key file (v2) with AES-256-GCM; passphrase is read from "
            f"{pqc_ops.KEY_PASSPHRASE_ENV}"
        ),
    )
    pqc_keygen.add_argument(
        "--kdf",
        default="scrypt",
        choices=pqc_ops.KEY_KDF_MODES,
        help="KDF for encrypted secret key files (default: scrypt)",
    )

    pqc_keygen_ed = pqc_sub.add_parser(
        "keygen-ed25519",
        help="Generate an Ed25519 keypair for hybrid Work Order signatures (optional cryptography)",
    )
    _add_common_flags(pqc_keygen_ed, suppress=True)
    pqc_keygen_ed.add_argument("--out", required=True, help="Output directory for the key files")
    pqc_keygen_ed.add_argument("--name", default="ed25519", help="Base filename (default: ed25519)")
    pqc_keygen_ed.add_argument("--force", action="store_true", help="Overwrite existing key files")
    pqc_keygen_ed.add_argument(
        "--encrypt",
        action="store_true",
        help=(
            "Encrypt the secret key file (v2) with AES-256-GCM; passphrase is read from "
            f"{pqc_ops.KEY_PASSPHRASE_ENV}"
        ),
    )
    pqc_keygen_ed.add_argument(
        "--kdf",
        default="scrypt",
        choices=pqc_ops.KEY_KDF_MODES,
        help="KDF for encrypted secret key files (default: scrypt)",
    )

    pqc_address = pqc_sub.add_parser("address", help="Derive or decode a versioned PQC address")
    _add_common_flags(pqc_address, suppress=True)
    pqc_address_group = pqc_address.add_mutually_exclusive_group(required=True)
    pqc_address_group.add_argument("--key", help="Public key JSON or raw key file")
    pqc_address_group.add_argument("--decode", help="Decode an existing address")
    pqc_address.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (required for raw keys)")
    pqc_address.add_argument("--hrp", default="pqc", help="Address human-readable prefix (default: pqc)")

    pqc_sign = pqc_sub.add_parser("sign", help="Sign a file with an ML-DSA or pq-ots secret key")
    _add_common_flags(pqc_sign, suppress=True)
    pqc_sign.add_argument("--key", required=True, help="Secret key JSON or raw key file")
    pqc_sign.add_argument("--input", required=True, help="File to sign, or '-' for stdin")
    pqc_sign.add_argument("--output", required=True, help="Output raw signature file")
    pqc_sign.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (inferred from key JSON)")
    pqc_sign.add_argument("--context", default="", help="ML-DSA context string (default: empty)")
    pqc_sign.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_sign.add_argument(
        "--hedged",
        action="store_true",
        help="Request hedged (randomized) ML-DSA signing instead of deterministic signing",
    )

    pqc_verify = pqc_sub.add_parser("verify", help="Verify a raw signature file with a public key")
    _add_common_flags(pqc_verify, suppress=True)
    pqc_verify.add_argument("--key", required=True, help="Public key JSON or raw key file")
    pqc_verify.add_argument("--input", required=True, help="Signed file, or '-' for stdin")
    pqc_verify.add_argument("--signature", required=True, help="Raw signature file")
    pqc_verify.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (inferred from key JSON)")
    pqc_verify.add_argument("--context", default="", help="ML-DSA context string (default: empty)")
    pqc_verify.add_argument("--backend", default="auto", choices=PQC_BACKENDS)

    pqc_encrypt = pqc_sub.add_parser("encrypt", help="Encrypt a file to a KEM public key as a JSON envelope")
    _add_common_flags(pqc_encrypt, suppress=True)
    pqc_encrypt.add_argument("--key", required=True, help="KEM public key JSON or raw key file")
    pqc_encrypt.add_argument("--input", required=True, help="Plaintext file to encrypt, or '-' for stdin")
    pqc_encrypt.add_argument("--output", required=True, help="Output envelope JSON file")
    pqc_encrypt.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (inferred from key JSON)")
    pqc_encrypt.add_argument("--aad", default="", help="Additional authenticated data text")
    pqc_encrypt.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_encrypt.add_argument("--aead", default="auto", choices=PQC_AEAD_MODES)
    pqc_encrypt.add_argument(
        "--envelope-version",
        default="auto",
        choices=("auto", "1", "2"),
        help="Envelope format version (auto: 2 for hybrid-kem-v2, 1 otherwise)",
    )

    pqc_decrypt = pqc_sub.add_parser("decrypt", help="Decrypt a JSON envelope with a KEM secret key")
    _add_common_flags(pqc_decrypt, suppress=True)
    pqc_decrypt.add_argument("--key", required=True, help="KEM secret key JSON or raw key file")
    pqc_decrypt.add_argument("--input", required=True, help="Envelope JSON file")
    pqc_decrypt.add_argument("--output", required=True, help="Output plaintext file")
    pqc_decrypt.add_argument("--aad", default="", help="Additional authenticated data text")
    pqc_decrypt.add_argument("--backend", default="auto", choices=PQC_BACKENDS)

    pqc_sign_wo = pqc_sub.add_parser("sign-workorder", help="ML-DSA sign a Work Order (and its templates) in place")
    _add_common_flags(pqc_sign_wo, suppress=True)
    pqc_sign_wo.add_argument("workorder", help="Path to the Work Order JSON file")
    pqc_sign_wo.add_argument("--key", required=True, help="ML-DSA secret key JSON or raw key file")
    pqc_sign_wo.add_argument(
        "--ed25519-key",
        help="Ed25519 secret key JSON; produces a hybrid v2 Work Order signature",
    )
    pqc_sign_wo.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (inferred from key JSON)")
    pqc_sign_wo.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_sign_wo.add_argument(
        "--hedged",
        action="store_true",
        help="Request hedged (randomized) ML-DSA signing instead of deterministic signing",
    )

    pqc_rekey_wo = pqc_sub.add_parser(
        "rekey-workorder",
        help="Rotate a Work Order's signing key (verifies the old signature before replacing it)",
    )
    _add_common_flags(pqc_rekey_wo, suppress=True)
    pqc_rekey_wo.add_argument("workorder", help="Path to the Work Order JSON file")
    pqc_rekey_wo.add_argument("--key", required=True, help="New ML-DSA secret key JSON or raw key file")
    pqc_rekey_wo.add_argument(
        "--ed25519-key",
        help="New Ed25519 secret key JSON; produces a hybrid v2 Work Order signature",
    )
    pqc_rekey_wo.add_argument(
        "--old-key",
        action="append",
        default=[],
        metavar="PATH",
        help="Old trusted ML-DSA public key JSON used to verify the previous signature (repeatable)",
    )
    pqc_rekey_wo.add_argument(
        "--old-ed25519-key",
        action="append",
        default=[],
        metavar="PATH",
        help="Old trusted Ed25519 public key JSON for a previous hybrid v2 signature (repeatable)",
    )
    pqc_rekey_wo.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="New key scheme (inferred from key JSON)")
    pqc_rekey_wo.add_argument("--backend", default="auto", choices=PQC_BACKENDS)
    pqc_rekey_wo.add_argument(
        "--hedged",
        action="store_true",
        help="Request hedged (randomized) ML-DSA signing instead of deterministic signing",
    )
    pqc_rekey_wo.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing signature without verifying it with --old-key",
    )
    pqc_rekey_wo.add_argument(
        "--output",
        help="Write the rekeyed Work Order to this path instead of updating it in place",
    )

    pqc_verify_wo = pqc_sub.add_parser(
        "verify-workorder",
        help="Verify a signed Work Order with trusted ML-DSA (and Ed25519) public key(s)",
    )
    _add_common_flags(pqc_verify_wo, suppress=True)
    pqc_verify_wo.add_argument("workorder", help="Path to the Work Order JSON file")
    pqc_verify_wo.add_argument(
        "--key",
        action="append",
        required=True,
        metavar="PATH",
        help="Trusted ML-DSA public key JSON (repeatable; Ed25519 files are auto-detected)",
    )
    pqc_verify_wo.add_argument(
        "--ed25519-key",
        action="append",
        default=[],
        metavar="PATH",
        help="Trusted Ed25519 public key JSON for hybrid Work Order signatures (repeatable)",
    )
    pqc_verify_wo.add_argument("--scheme", choices=sorted(SCHEME_INFO), help="Scheme (inferred from key JSON)")
    pqc_verify_wo.add_argument("--backend", default="auto", choices=PQC_BACKENDS)

    p = sub.add_parser("memory", help="Inspect or update the collective memory")
    _add_common_flags(p, suppress=True)
    mem_sub = p.add_subparsers(dest="memory_command", required=True)

    for name, help_text in (
        ("sync", "Record workspace artifacts for one target"),
        ("sync-all", "Sync every target found in workspace"),
        ("summary", "Print the civilization ledger"),
    ):
        mp = mem_sub.add_parser(name, help=help_text)
        _add_common_flags(mp, suppress=True)
        if name == "sync":
            mp.add_argument("repo_name", help="Target repository name")

    mp = mem_sub.add_parser("show", help="Show the full memory record for one target")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("repo_name", help="Target repository name")

    mp = mem_sub.add_parser("search", help="Search collective lessons")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("query", nargs="?", help="Free-text query")
    mp.add_argument("--repo", help="Only lessons from this target repository")
    mp.add_argument("--category", help="Filter by lesson category (security, tests, build, ...)")
    mp.add_argument("--language", help="Filter by programming language")
    mp.add_argument("--limit", type=int, default=20, help="Maximum lessons to print (default: 20)")

    mp = mem_sub.add_parser("add-lesson", help="Record a collective lesson")
    _add_common_flags(mp, suppress=True)
    mp.add_argument("repo_name", help="Target repository name")
    mp.add_argument("text", help="Lesson text")
    mp.add_argument("--category", help="Lesson category (auto-detected when omitted)")
    mp.add_argument("--language", help="Programming language for this lesson")
    mp.add_argument(
        "--tag",
        action="append",
        default=[],
        dest="tags",
        metavar="TAG",
        help="Extra tag for the lesson (repeatable)",
    )

    p = sub.add_parser("doctor", help="Check the local toolchain, authentication, and workspace")
    _add_common_flags(p, suppress=True)
    p.add_argument(
        "--fix",
        action="store_true",
        help="Apply safe fixes (create workspace/memory directories, initialize missing memory)",
    )

    p = sub.add_parser("explain", help="Explain the current state and next steps for one target")
    _add_common_flags(p, suppress=True)
    p.add_argument("target", help="Workspace target name to explain")

    p = sub.add_parser("status", help="Show pipeline status for all targets")
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", nargs="?", help="Limit output to one target")
    p.add_argument("--watch", action="store_true", help="Refresh status periodically")
    p.add_argument("--interval", type=float, default=5, help="Watch refresh interval in seconds (default: 5)")
    p.add_argument(
        "--iterations",
        type=int,
        default=0,
        help="Stop after this many refreshes; 0 means run until interrupted",
    )
    p.add_argument(
        "--dashboard",
        action="store_true",
        help="Also write the workspace dashboard.html",
    )
    p.add_argument(
        "--prometheus",
        action="store_true",
        help="Print Prometheus text exposition metrics instead of the status table",
    )

    p = sub.add_parser("workorder", help="Lint, scaffold, diff, and schema-check Work Orders")
    _add_common_flags(p, suppress=True)
    wo_sub = p.add_subparsers(
        dest="workorder_command", required=True, help="Work Order inspection command"
    )
    wo_lint = wo_sub.add_parser("lint", help="Validate a Work Order structure and paths")
    _add_common_flags(wo_lint, suppress=True)
    wo_lint.add_argument("workorder", help="Path to a Work Order JSON file")
    wo_lint.add_argument(
        "--no-check-sources",
        action="store_true",
        help="Skip checking that 'from' template sources exist on disk",
    )
    wo_new = wo_sub.add_parser("new", help="Create a starter Work Order skeleton")
    _add_common_flags(wo_new, suppress=True)
    wo_new.add_argument("repo_name", help="Target repository name (plain directory name)")
    wo_new.add_argument("--repo-url", help="Upstream GitHub repository URL")
    wo_new.add_argument("--branch", help="Branch name (default: civilization/draft-<repo>)")
    wo_new.add_argument("--commit-message", help="Commit message")
    wo_new.add_argument(
        "--output",
        help="Write the skeleton to this path (default: workorders/<repo_name>/workorder.json)",
    )
    wo_new.add_argument("--force", action="store_true", help="Overwrite an existing Work Order")
    wo_diff = wo_sub.add_parser("diff", help="Show field differences between two Work Orders")
    _add_common_flags(wo_diff, suppress=True)
    wo_diff.add_argument("workorder_a", help="First Work Order JSON")
    wo_diff.add_argument("workorder_b", help="Second Work Order JSON")
    wo_schema = wo_sub.add_parser("schema", help="Print or write the Work Order JSON Schema")
    _add_common_flags(wo_schema, suppress=True)
    wo_schema.add_argument("--output", help="Write the schema JSON to this path")

    p = sub.add_parser(
        "doccheck", help="Check documentation links, version consistency, and CLI coverage"
    )
    _add_common_flags(p, suppress=True)
    p.add_argument(
        "root",
        nargs="?",
        default=".",
        help="Repository root to check (default: current directory)",
    )

    p = sub.add_parser(
        "demo", help="Run a safe local end-to-end demo on a synthetic repository (no push)"
    )
    _add_common_flags(p, suppress=True)

    p = sub.add_parser("config", help="Inspect effective configuration and secret policy")
    _add_common_flags(p, suppress=True)
    config_sub = p.add_subparsers(dest="config_command", required=True)
    cfg_show = config_sub.add_parser("show", help="Show effective configuration (secrets masked)")
    _add_common_flags(cfg_show, suppress=True)
    cfg_show.add_argument(
        "--config",
        dest="config_path",
        help=f"Path to a TOML config file (default: {config.CONFIG_FILENAME})",
    )

    p = sub.add_parser(
        "approve", help="Sign a human approval attestation for a reviewed branch (governed modes)"
    )
    _add_common_flags(p, suppress=True)
    p.add_argument("repo_name", help="Workspace directory name of the target repository")
    p.add_argument("--base", default="auto", help="Base branch the review was bound to (default: auto)")
    p.add_argument(
        "--workorder",
        help="Work Order JSON bound by the review (default: workorders/<repo>/workorder.json)",
    )
    p.add_argument(
        "--review-attestation",
        help="Path to the signed review attestation JSON (default: discover matching attestation)",
    )
    p.add_argument("--note", help="Optional human note stored with the approval attestation")
    p.add_argument(
        "--ttl",
        dest="ttl_seconds",
        type=int,
        help="Approval lifetime in seconds (override governance.approval_ttl_seconds)",
    )
    p.add_argument(
        "--expires-at",
        help="Explicit approval expiry (ISO-8601 timestamp with timezone offset)",
    )
    p.add_argument(
        "--nonce",
        help="Explicit one-time approval nonce (default: generated; must be unique)",
    )

    p = sub.add_parser(
        "ledger", help="Verify, inspect, and checkpoint the append-only hash-chained audit ledger"
    )
    _add_common_flags(p, suppress=True)
    ledger_sub = p.add_subparsers(dest="ledger_command", required=True)
    lp = ledger_sub.add_parser("verify", help="Verify the ledger hash chain, signatures, and checkpoints")
    _add_common_flags(lp, suppress=True)
    lp.add_argument(
        "--require-signatures", action="store_true", help="Fail if any ledger entry is unsigned"
    )
    lp.add_argument(
        "--require-signed-checkpoint",
        action="store_true",
        help="Fail unless a signed checkpoint covers the current ledger head",
    )
    lp.add_argument(
        "--anchor",
        metavar="PATH",
        help=(
            "Verify a signed external anchor JSON file and confirm the local ledger matches it "
            "(detects tamper, truncation, and history rewrites)"
        ),
    )
    lp = ledger_sub.add_parser(
        "anchor-export",
        help="Export a signed external anchor over the latest (or chosen) signed checkpoint",
    )
    _add_common_flags(lp, suppress=True)
    lp.add_argument("--output", required=True, help="File path to write the signed anchor JSON")
    lp.add_argument(
        "--seq",
        type=int,
        help="Anchor the signed checkpoint at this sequence instead of the latest",
    )
    lp = ledger_sub.add_parser(
        "anchor-verify",
        help="Independently verify a signed external anchor and its consistency with the local ledger",
    )
    _add_common_flags(lp, suppress=True)
    lp.add_argument("anchor", help="Path to the anchor JSON file")
    lp = ledger_sub.add_parser("anchor-show", help="Inspect an anchor document without trusting it")
    _add_common_flags(lp, suppress=True)
    lp.add_argument("anchor", help="Path to the anchor JSON file")
    lp = ledger_sub.add_parser("head", help="Show ledger entry, head hash, and checkpoint counts")
    _add_common_flags(lp, suppress=True)
    lp = ledger_sub.add_parser("show", help="List ledger entries with optional filters")
    _add_common_flags(lp, suppress=True)
    lp.add_argument("--action", help="Filter by action name")
    lp.add_argument("--entry-actor", dest="entry_actor", help="Filter by entry actor id")
    lp.add_argument("--seq-from", type=int, help="First sequence number to include")
    lp.add_argument("--seq-to", type=int, help="Last sequence number to include")
    lp.add_argument("--limit", type=int, help="Maximum entries to return")
    lp = ledger_sub.add_parser("checkpoint", help="Append a signed ledger checkpoint at the head")
    _add_common_flags(lp, suppress=True)

    p = sub.add_parser(
        "governance",
        help="Inspect and migrate governance configuration (legacy -> governed)",
    )
    _add_common_flags(p, suppress=True)
    gov_sub = p.add_subparsers(dest="governance_command", required=True)
    gp = gov_sub.add_parser(
        "migrate",
        help="Plan or apply a safe legacy -> governed migration (idempotent, non-destructive)",
    )
    _add_common_flags(gp, suppress=True)
    gp.add_argument(
        "--target-mode",
        choices=("governed", "governed-strict"),
        default="governed",
        help="Target governance mode (default: governed)",
    )
    gp.add_argument(
        "--apply",
        action="store_true",
        help="Apply the migration (default is a non-destructive dry run)",
    )
    gp.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicitly request a dry run (default behavior)",
    )
    gp.add_argument("--admin", help="Bootstrap the first human administrator actor id on apply")
    gp.add_argument("--name", help="Display name for the bootstrap administrator")
    gp.add_argument(
        "--config",
        dest="config_path",
        help=f"Path to the TOML config file (default: {config.CONFIG_FILENAME})",
    )

    p = sub.add_parser(
        "identity",
        help="Manage local principals, agents, roles, permissions, trust anchors, and quotas",
    )
    _add_common_flags(p, suppress=True)
    id_sub = p.add_subparsers(dest="identity_command", required=True)
    ip = id_sub.add_parser("init", help="Initialize built-in roles/permissions and trust store")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("--admin", help="Bootstrap the first human administrator actor id")
    ip.add_argument("--name", help="Display name for the bootstrap administrator")
    ip = id_sub.add_parser("create-principal", help="Create a human principal (pass --actor as caller)")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="New human principal actor id")
    ip.add_argument("--name", help="Display name")
    ip.add_argument("--role", action="append", default=[], help="Role to grant (repeatable)")
    ip.add_argument("--scope", action="append", default=[], help="Scope tag (repeatable)")
    ip = id_sub.add_parser("create-agent", help="Create an agent/service owned by a human principal")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="New agent actor id")
    ip.add_argument("--owner", required=True, help="Owning human principal actor id")
    ip.add_argument("--name", help="Display name")
    ip.add_argument("--kind", choices=("agent", "service"), default="agent", help="Agent kind")
    ip.add_argument("--role", action="append", default=[], help="Role to grant (repeatable)")
    ip.add_argument("--scope", action="append", default=[], help="Scope tag (repeatable)")
    ip = id_sub.add_parser("assign-role", help="Grant or remove a role on an actor")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Target actor id")
    ip.add_argument("role_id", help="Role id")
    ip.add_argument("--remove", action="store_true", help="Remove the role instead of granting it")
    ip = id_sub.add_parser("set-status", help="Change an actor lifecycle status")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Target actor id")
    ip.add_argument("status", choices=identity.IDENTITY_STATUSES, help="Lifecycle status")
    ip = id_sub.add_parser("set-quotas", help="Replace an actor's quotas")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Target actor id")
    ip.add_argument("--max-actions-per-day", type=int)
    ip.add_argument("--max-publishes-per-day", type=int)
    ip.add_argument("--max-reviews-per-day", type=int)
    ip.add_argument("--max-concurrent-runs", type=int)
    ip.add_argument("--clear", action="store_true", help="Remove all quotas from the actor")
    ip = id_sub.add_parser("add-key", help="Register public-key metadata on an actor")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Target actor id")
    ip.add_argument("public_key", help="Public key JSON file")
    ip.add_argument("--key-id", help="Optional key identifier")
    ip = id_sub.add_parser("trust-add", help="Add an active trust anchor in the separate trust store")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Actor that owns the key")
    ip.add_argument("public_key", help="Public key JSON file")
    ip.add_argument("--key-id", help="Optional key identifier")
    ip = id_sub.add_parser("trust-revoke", help="Revoke an active trust anchor by fingerprint")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("fingerprint", help="Key fingerprint to revoke")
    ip.add_argument("--target-actor", help="Only revoke anchors for this actor id")
    ip.add_argument("--reason", help="Optional revocation reason")
    ip = id_sub.add_parser("trust-list", help="List trust anchors (including revoked)")
    _add_common_flags(ip, suppress=True)
    ip = id_sub.add_parser("list", help="List registered actors")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("--kind", choices=identity.ACTOR_KINDS, help="Filter by actor kind")
    ip = id_sub.add_parser("show", help="Show one actor record")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("actor_id", help="Actor id")
    ip = id_sub.add_parser("validate", help="Validate built-ins, actors, trust anchors, and references")
    _add_common_flags(ip, suppress=True)
    ip = id_sub.add_parser("keygen", help="Generate an identity keypair (Ed25519 or ML-DSA)")
    _add_common_flags(ip, suppress=True)
    ip.add_argument("--out-dir", required=True, help="Directory for public/secret key files")
    ip.add_argument(
        "--scheme",
        default="auto",
        choices=("auto", "ed25519", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"),
        help="Key scheme (default: auto prefers Ed25519 when available)",
    )
    ip.add_argument("--name", default="identity", help="Key file base name")
    ip.add_argument("--overwrite", action="store_true", help="Overwrite existing key files")
    ip.add_argument("--encrypt", action="store_true", help="Encrypt the secret key file with a passphrase")

    return parser


def _cmd_version(args, logger: Logger) -> int:
    import platform

    info = {
        "status": "ok",
        "name": "cloud-civilization",
        "version": __version__,
        "python": platform.python_version(),
    }
    if args.json:
        emit_json(info)
    else:
        print(f"civilization {__version__}")
    return 0


def _cmd_init(args, logger: Logger) -> int:
    from .common import resolve_workspace

    result = config.init_project(args.directory, force=args.force)
    workspace_path = resolve_workspace(args.workspace)
    memory_dir = memory.resolve_memory_dir()
    try:
        workspace_path.mkdir(parents=True, exist_ok=True)
        memory_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CivilizationError(f"cannot create workspace/memory directories: {exc}") from exc
    result["workspace"] = _display_path(workspace_path)
    result["memory_dir"] = _display_path(memory_dir)
    if args.json:
        emit_json(result)
    else:
        action = "Updated" if result.get("overwritten") else "Created"
        logger.info(f"{action} config: {result['config_path']}")
        logger.info(f"Workspace: {result['workspace']}")
        logger.info(f"Memory dir: {result['memory_dir']}")
        for step in result.get("next_steps", []):
            logger.info(f"Next: {step}")
    return 0


def _cmd_completion(args, logger: Logger) -> int:
    script = completion.generate_completion(args.shell, build_parser())
    if args.output:
        out_path = Path(args.output).expanduser().resolve()
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(script, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise CivilizationError(f"cannot write completion script: {exc}") from exc
        if args.json:
            emit_json(
                {
                    "status": "ok",
                    "action": "completion",
                    "shell": args.shell,
                    "output": _display_path(out_path),
                    "bytes": len(script.encode("utf-8")),
                }
            )
        else:
            logger.info(f"{args.shell} completion written to {_display_path(out_path)}")
    else:
        sys.stdout.write(script)
    return 0


def _cmd_scout(args, logger: Logger) -> int:
    projects = scout.scout_search(args.query, args.limit, logger=logger)
    findings = []
    for index, repo in enumerate(projects, 1):
        findings.append(
            {
                "id": index,
                "name": repo.get("fullName", "Unknown"),
                "url": repo.get("url", ""),
                "description": repo.get("description") or "",
                "language": repo.get("language"),
                "stars": repo.get("stargazersCount"),
            }
        )
    if args.json:
        emit_json({"status": "ok", "query": args.query, "count": len(findings), "projects": findings})
    elif findings:
        logger.info(f"SUCCESS: Scout has discovered {len(findings)} potential targets:")
        for finding in findings:
            logger.info(f"{finding['id']}. REPO: {finding['name']}")
            logger.info(f"   DESC: {finding['description'] or 'No description provided'}")
            logger.info(f"   URL: {finding['url']}")
        logger.info("Next Step for the Civilization: Hand these to the Architect.")
    else:
        logger.info("The digital void is empty. No ripe projects found.")
    return 0


def _cmd_analyze(args, logger: Logger) -> int:
    blueprint = architect.analyze(args.repo_url, name=args.name, workspace=args.workspace, logger=logger)
    if args.json:
        emit_json(blueprint)
    return 0


def _cmd_build(args, logger: Logger) -> int:
    code, report = builder.build(
        args.workorder,
        workspace=args.workspace,
        dry_run=args.dry_run,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        workorder_pubkey=getattr(args, "workorder_pubkey", None),
        workorder_ed25519_pubkey=getattr(args, "workorder_ed25519_pubkey", None),
        logger=logger,
        actor_id=getattr(args, "actor", None),
        signing_key=getattr(args, "signing_key", None),
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_review(args, logger: Logger) -> int:
    code, report = reviewer.review(
        args.repo_name,
        base=args.base,
        test_commands=args.test_command,
        timeout=args.test_timeout,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        workorder=getattr(args, "workorder", None),
        workspace=args.workspace,
        logger=logger,
        actor_id=getattr(args, "actor", None),
        signing_key=getattr(args, "signing_key", None),
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_orchestrate(args, logger: Logger) -> int:
    code, state = orchestrator.orchestrate(
        args.repo_name,
        repo_url=args.repo_url,
        base=args.base,
        workorder=args.workorder,
        force_analyze=getattr(args, "force_analyze", False),
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        resume=getattr(args, "resume", False),
        force_unlock=getattr(args, "force_unlock", False),
        lock_stale_seconds=getattr(args, "lock_stale_seconds", 6 * 60 * 60),
        workorder_pubkey=getattr(args, "workorder_pubkey", None),
        workorder_ed25519_pubkey=getattr(args, "workorder_ed25519_pubkey", None),
        actor_id=getattr(args, "actor", None),
        signing_key=getattr(args, "signing_key", None),
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(state)
    return code


def _cmd_resume(args, logger: Logger) -> int:
    code, state = orchestrator.resume(
        args.repo_name,
        repo_url=args.repo_url,
        base=args.base,
        workorder=args.workorder,
        sandbox=args.sandbox,
        allowed_commands=args.allow_command,
        container_sandbox=args.container_sandbox,
        container_image=args.container_image,
        container_engine=args.container_engine,
        force_unlock=args.force_unlock,
        lock_stale_seconds=args.lock_stale_seconds,
        workorder_pubkey=getattr(args, "workorder_pubkey", None),
        workorder_ed25519_pubkey=getattr(args, "workorder_ed25519_pubkey", None),
        actor_id=getattr(args, "actor", None),
        signing_key=getattr(args, "signing_key", None),
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(state)
    return code


def _cmd_draft(args, logger: Logger) -> int:
    code, report_data = drafter.create_draft(
        args.repo_name,
        workspace=args.workspace,
        output=args.output,
        include_feedback=not args.no_feedback,
        logger=logger,
    )
    if args.json:
        emit_json(report_data)
    return code


def _cmd_cleanup(args, logger: Logger) -> int:
    code, report_data = cleanup.cleanup_workspace(
        workspace=args.workspace,
        repo_name=args.repo_name,
        stale_seconds=args.stale_seconds,
        logger=logger,
    )
    if args.json:
        emit_json(report_data)
    return code


def _cmd_feedback(args, logger: Logger) -> int:
    code, feedback = publisher.fetch_feedback(
        args.repo_name,
        upstream=args.upstream,
        pr_number=args.pr_number,
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(feedback)
    return code


def _cmd_report(args, logger: Logger) -> int:
    if args.repo_name:
        code, report_data = report.generate_report(
            args.repo_name,
            workspace=args.workspace,
            logger=logger,
        )
    else:
        path = report.write_dashboard(workspace=args.workspace, logger=logger)
        code, report_data = 0, {
            "status": "ok",
            "repo_name": None,
            "dashboard_html": _display_path(path),
        }
    if args.json:
        emit_json(report_data)
    return code


def _cmd_publish(args, logger: Logger) -> int:
    code, report = publisher.publish(
        args.repo_name,
        approved=args.approved,
        base=args.base,
        fork_name=args.fork_name,
        dry_run=args.dry_run,
        draft=args.draft,
        labels=args.labels,
        reviewers=args.reviewers,
        auto_rebase=args.auto_rebase,
        update_existing=args.update_existing,
        workorder_pubkey=getattr(args, "workorder_pubkey", None),
        workorder_ed25519_pubkey=getattr(args, "workorder_ed25519_pubkey", None),
        workspace=args.workspace,
        logger=logger,
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_approve(args, logger: Logger) -> int:
    actor_id = getattr(args, "actor", None)
    signing_key = getattr(args, "signing_key", None)
    if not actor_id or not signing_key:
        raise CivilizationError(
            "approve requires --actor <human-principal> and --signing-key <secret-key> "
            "in governed modes"
        )
    result = attestations.approve_repo(
        args.repo_name,
        actor_id=actor_id,
        signing_key=signing_key,
        base=args.base,
        workorder=getattr(args, "workorder", None),
        workspace=args.workspace,
        state_dir=None,
        review_attestation=getattr(args, "review_attestation", None),
        note=getattr(args, "note", None),
        ttl_seconds=getattr(args, "ttl_seconds", None),
        expires_at=getattr(args, "expires_at", None),
        nonce=getattr(args, "nonce", None),
        logger=logger,
    )
    if args.json:
        emit_json(result)
    else:
        logger.info(
            f"Approved {result['repo_name']} at {result['head_commit'][:12]} "
            f"(attestation {result['attestation']['attestation_id']}, "
            f"expires {result.get('expires_at')})"
        )
    return 0


def _cmd_ledger(args, logger: Logger) -> int:
    command = args.ledger_command
    audit = ledger.AuditLedger()
    policy = governance.current_policy()
    allow_reference = bool(policy["allow_reference_signatures"])
    if command == "verify":
        keys = identity.trusted_keys()
        report = audit.verify(
            keys,
            allow_reference=allow_reference,
            require_signatures=bool(getattr(args, "require_signatures", False)),
            require_signed_checkpoints=bool(getattr(args, "require_signed_checkpoint", False)),
            anchor=getattr(args, "anchor", None),
        )
        if args.json:
            emit_json(report)
        elif report["ok"]:
            logger.info(
                f"Ledger OK: entries={report['entries']} last_seq={report['last_seq']} "
                f"checkpoints={report['checkpoints']} signed_entries={report['signed_entries']} "
                f"signed_checkpoints={report['signed_checkpoints']}"
            )
        else:
            logger.error(f"Ledger verification FAILED ({len(report['errors'])} error(s)):")
            for error in report["errors"]:
                logger.error(f"  - [{error.get('code')}] {error.get('message')}")
        return 0 if report["ok"] else 1
    if command == "head":
        entries = audit.list_entries()
        report = {
            "status": "ok",
            "entries": len(entries),
            "last_seq": entries[-1].get("seq") if entries else 0,
            "last_hash": entries[-1].get("entry_hash") if entries else None,
            "checkpoints": len(audit.list_checkpoints()),
        }
        if report["checkpoints"]:
            checkpoints = audit.list_checkpoints()
            report["last_checkpoint_seq"] = checkpoints[-1].get("seq")
        if args.json:
            emit_json(report)
        else:
            logger.info(
                f"Ledger head: entries={report['entries']} last_seq={report['last_seq']} "
                f"checkpoints={report['checkpoints']}"
            )
        return 0
    if command == "show":
        entries = audit.list_entries(
            action=getattr(args, "action", None),
            actor_id=getattr(args, "entry_actor", None),
            seq_from=getattr(args, "seq_from", None),
            seq_to=getattr(args, "seq_to", None),
            limit=getattr(args, "limit", None),
        )
        if args.json:
            emit_json({"status": "ok", "count": len(entries), "entries": entries})
        else:
            for entry in entries:
                logger.info(
                    f"#{entry['seq']} {entry['timestamp']} {entry['actor_id']} "
                    f"{entry['action']} {entry['entry_hash'][:12]}"
                )
            logger.info(f"{len(entries)} ledger entr{'y' if len(entries) == 1 else 'ies'}")
        return 0
    if command == "checkpoint":
        signing_key = getattr(args, "signing_key", None)
        if not signing_key:
            raise CivilizationError("ledger checkpoint requires --signing-key <secret-key>")
        actor_id = getattr(args, "actor", None) or "system:cli"
        checkpoint = audit.append_checkpoint(
            actor_id,
            signing_key=signing_key,
            allow_reference=allow_reference,
        )
        if args.json:
            emit_json(checkpoint)
        else:
            logger.info(
                f"Checkpoint recorded at seq {checkpoint['seq']} "
                f"({checkpoint['entry_hash'][:12]})"
            )
        return 0
    if command == "anchor-export":
        signing_key = getattr(args, "signing_key", None)
        if not signing_key:
            raise CivilizationError("ledger anchor-export requires --signing-key <secret-key>")
        actor_id = getattr(args, "actor", None) or "system:cli"
        anchor = audit.export_anchor(
            signing_key=signing_key,
            actor_id=actor_id,
            allow_reference=allow_reference,
            output=args.output,
            seq=getattr(args, "seq", None),
        )
        result = {
            "status": "exported",
            "output": str(args.output),
            "anchored_seq": anchor["checkpoint"]["seq"],
            "anchored_hash": anchor["checkpoint"]["entry_hash"],
            "signer_actor_id": anchor.get("signer_actor_id"),
            "anchor": anchor,
        }
        if args.json:
            emit_json(result)
        else:
            logger.info(
                f"Exported signed anchor at seq {result['anchored_seq']} "
                f"({result['anchored_hash'][:12]}) -> {result['output']}"
            )
        return 0
    if command == "anchor-verify":
        keys = identity.trusted_keys()
        report = audit.verify(
            keys,
            allow_reference=allow_reference,
            anchor=args.anchor,
        )
        if args.json:
            emit_json(report)
        elif report["ok"]:
            info = report.get("anchor") or {}
            logger.info(
                f"Anchor OK: seq={info.get('anchored_seq')} "
                f"hash={str(info.get('anchored_hash'))[:12]} matches the local ledger"
            )
        else:
            logger.error(f"Anchor verification FAILED ({len(report['errors'])} error(s)):")
            for error in report["errors"]:
                logger.error(f"  - [{error.get('code')}] {error.get('message')}")
        return 0 if report["ok"] else 1
    if command == "anchor-show":
        anchor_path = Path(args.anchor).expanduser()
        try:
            raw = anchor_path.read_bytes()
        except OSError as exc:
            raise CivilizationError(f"cannot read anchor file {anchor_path}: {exc}") from exc
        if len(raw) > ledger.MAX_ANCHOR_BYTES:
            raise CivilizationError(
                f"anchor file exceeds {ledger.MAX_ANCHOR_BYTES} bytes: {anchor_path}"
            )
        try:
            document = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CivilizationError(f"anchor file is not valid JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise CivilizationError("anchor document must be a JSON object")
        checkpoint = document.get("checkpoint") if isinstance(document.get("checkpoint"), dict) else {}
        result = {
            "status": "ok",
            "path": str(anchor_path),
            "schema_version": document.get("schema_version"),
            "signer_actor_id": document.get("signer_actor_id"),
            "signed_at": document.get("signed_at"),
            "anchored_seq": checkpoint.get("seq"),
            "anchored_hash": checkpoint.get("entry_hash"),
            "checkpoint_signer_actor_id": checkpoint.get("signer_actor_id"),
            "has_checkpoint_signature": isinstance(checkpoint.get("signature"), dict),
            "has_anchor_signature": isinstance(document.get("signature"), dict),
            "verified": False,
        }
        if args.json:
            emit_json(result)
        else:
            logger.info(
                f"Anchor {anchor_path}: seq={result['anchored_seq']} "
                f"hash={str(result['anchored_hash'])[:12]} signer={result['signer_actor_id']} "
                f"(not verified; run 'ledger anchor-verify')"
            )
        return 0
    logger.error("unknown ledger subcommand")
    return 1


def _cmd_governance(args, logger: Logger) -> int:
    command = args.governance_command
    if command == "migrate":
        if getattr(args, "apply", False) and getattr(args, "dry_run", False):
            raise CivilizationError("governance migrate: --apply and --dry-run are mutually exclusive")
        result = governance.migrate_governance(
            target_mode=args.target_mode,
            apply=bool(getattr(args, "apply", False)),
            config_path=getattr(args, "config_path", None),
            admin_id=getattr(args, "admin", None),
            admin_name=getattr(args, "name", None),
        )
        if args.json:
            emit_json(result)
        elif result.get("applied"):
            logger.info(
                f"Migration applied: governance {result['from_mode']} -> {result['target_mode']} "
                f"(config: {result['config_path']})"
            )
            for step in result["steps"]:
                logger.info(f"  [{step['status']}] {step['step']}: {step['detail']}")
            for tip in result.get("next_steps", []):
                logger.info(f"Next: {tip}")
        else:
            logger.info(
                f"Dry run: governance {result['from_mode']} -> {result['target_mode']} "
                f"(config: {result['config_path']})"
            )
            for step in result["steps"]:
                logger.info(f"  [{step['status']}] {step['step']}: {step['detail']}")
            for tip in result.get("next_steps", []):
                logger.info(f"Next: {tip}")
        return 0
    logger.error("unknown governance subcommand")
    return 1


def _cmd_identity(args, logger: Logger) -> int:
    command = args.identity_command
    caller = getattr(args, "actor", None)
    if command == "init":
        result = identity.initialize(admin_id=getattr(args, "admin", None), admin_name=getattr(args, "name", None))
    elif command == "create-principal":
        result = identity.create_principal(
            args.actor_id,
            caller_id=caller,
            display_name=getattr(args, "name", None),
            roles=getattr(args, "role", None),
            scopes=getattr(args, "scope", None),
        )
    elif command == "create-agent":
        result = identity.create_agent(
            args.actor_id,
            owner=args.owner,
            caller_id=caller or "",
            display_name=getattr(args, "name", None),
            kind=getattr(args, "kind", "agent"),
            roles=getattr(args, "role", None),
            scopes=getattr(args, "scope", None),
        )
    elif command == "assign-role":
        result = identity.assign_role(
            caller or "",
            args.actor_id,
            args.role_id,
            remove=bool(getattr(args, "remove", False)),
        )
    elif command == "set-status":
        result = identity.set_status(caller or "", args.actor_id, args.status)
    elif command == "set-quotas":
        quotas: dict[str, object] = {}
        if not getattr(args, "clear", False):
            for field, attr in (
                ("max_actions_per_day", "max_actions_per_day"),
                ("max_publishes_per_day", "max_publishes_per_day"),
                ("max_reviews_per_day", "max_reviews_per_day"),
                ("max_concurrent_runs", "max_concurrent_runs"),
            ):
                value = getattr(args, attr, None)
                if value is not None:
                    quotas[field] = value
        result = identity.set_quotas(caller or "", args.actor_id, quotas)
    elif command == "add-key":
        result = identity.add_key_ref(
            caller or "",
            args.actor_id,
            args.public_key,
            key_id=getattr(args, "key_id", None),
        )
    elif command == "trust-add":
        result = identity.add_trust_anchor(
            caller or "",
            args.actor_id,
            args.public_key,
            key_id=getattr(args, "key_id", None),
        )
    elif command == "trust-revoke":
        result = identity.revoke_trust_anchor(
            caller or "",
            args.fingerprint,
            actor_id=getattr(args, "target_actor", None),
            reason=getattr(args, "reason", None),
        )
    elif command == "trust-list":
        store = identity.load_trust_store()
        result = {"status": "ok", "trust_store": store, "count": len(store.get("anchors", []))}
    elif command == "list":
        actors = identity.list_actors(kind=getattr(args, "kind", None))
        result = {"status": "ok", "count": len(actors), "actors": actors}
    elif command == "show":
        result = {"status": "ok", "actor": identity.require_actor(args.actor_id)}
    elif command == "validate":
        result = identity.validate_registry()
    elif command == "keygen":
        result = signing.keygen(
            Path(args.out_dir).expanduser().resolve(),
            scheme=getattr(args, "scheme", "auto"),
            name=getattr(args, "name", "identity"),
            overwrite=bool(getattr(args, "overwrite", False)),
            encrypt=bool(getattr(args, "encrypt", False)),
        )
    else:
        logger.error("unknown identity subcommand")
        return 1
    if args.json:
        emit_json(result)
    elif command == "validate":
        if result.get("ok"):
            logger.info(
                f"Identity registry OK: actors={result['actors']} "
                f"trust_anchors={result['trust_anchors']}"
            )
        else:
            logger.error("Identity registry validation failed:")
            for error in result.get("errors", []):
                logger.error(f"  - {error}")
    elif command == "list":
        for actor in result["actors"]:
            logger.info(
                f"{actor['id']} ({actor['kind']}, {actor['status']}) roles={','.join(actor.get('roles') or []) or '-'}"
            )
    elif command == "keygen":
        logger.info(
            f"Key generated: scheme={result['scheme']} fingerprint={result['fingerprint']} "
            f"public={result['public_key_path']} secret={result['secret_key_path']}"
        )
    else:
        logger.info(f"Identity {command}: ok")
    if command == "validate" and not result.get("ok"):
        return 1
    return 0


def _cmd_loop(args, logger: Logger) -> int:
    code, sweep = loop.run_loop(
        limit=args.limit,
        max_targets=args.max_targets,
        max_size_kb=args.max_size_kb,
        query=args.query,
        only=args.only,
        use_focus=not args.no_focus,
        workspace=args.workspace,
        logger=logger,
        parallel=getattr(args, "parallel", 1),
    )
    if args.json:
        emit_json(sweep)
    return code


def _cmd_focus(args, logger: Logger) -> int:
    if args.clear:
        if args.target:
            raise CivilizationError("focus --clear does not take a target")
        cleared = focus_module.clear_focus(workspace=args.workspace)
        if args.json:
            emit_json({"status": "ok", "action": "cleared", "cleared": cleared, "focus": None})
        elif cleared:
            logger.info("Focus cleared. Loop sweeps will scan GitHub normally again.")
        else:
            logger.info("No focus was set.")
        return 0

    if args.target:
        record = focus_module.set_focus(
            args.target, name=args.name, workspace=args.workspace, logger=logger
        )
        logger.info("Loop sweeps will only process this project.")
        if args.json:
            emit_json({"status": "ok", "action": "set", "focus": record})
        return 0

    if args.name:
        raise CivilizationError("focus --name requires a target")
    record = focus_module.get_focus(workspace=args.workspace)
    if args.json:
        emit_json({"status": "ok", "action": "show", "focus": record})
    elif record:
        logger.info(f"Focus: {focus_module.describe(record)}")
    else:
        logger.info("No focus set. Loop sweeps scan GitHub normally.")
    return 0


def _cmd_pqc(args, logger: Logger) -> int:
    from pathlib import Path

    exit_code = 0
    if args.pqc_command == "scan":
        report = pqc.scan_path(args.path, logger=logger)
        if getattr(args, "cbom", None):
            cbom_info = pqc.write_cbom(report, args.cbom)
            report["cbom"] = _display_path(Path(cbom_info["path"]))
            logger.info(
                f"PQC CBOM: {cbom_info['components']} component(s), "
                f"{cbom_info['vulnerabilities']} finding(s) -> {report['cbom']}"
            )
        if getattr(args, "sarif", None):
            sarif_info = pqc.write_sarif(report, args.sarif)
            report["sarif"] = _display_path(Path(sarif_info["path"]))
            report["sarif_rules"] = sarif_info["rules"]
            report["sarif_results"] = sarif_info["results"]
            logger.info(
                f"PQC SARIF: {sarif_info['results']} result(s), "
                f"{sarif_info['rules']} rule(s) -> {report['sarif']}"
            )
        fail_on = getattr(args, "fail_on", "never")
        failed_on = pqc.fail_on_triggered(report, fail_on)
        report["fail_on"] = fail_on
        report["failed_on"] = failed_on
        if failed_on:
            logger.warn(
                f"PQC scan failed --fail-on {fail_on}: "
                f"{report['finding_count']} finding(s), risk={report['quantum_risk']}"
            )
            exit_code = 1
        if getattr(args, "output", None):
            out_path = Path(args.output).expanduser().resolve()
            write_json(out_path, report)
            report["output"] = _display_path(out_path)
    elif args.pqc_command == "plan":
        combined = pqc.scan_and_plan(args.path, logger=logger)
        scan_report = combined["scan"]
        plan = combined["plan"]
        logger.info(
            f"PQC plan: {len(plan['migrations'])} migration(s), quantum risk={plan['quantum_risk']}"
        )
        for migration in plan["migrations"]:
            logger.info(
                f"  [{migration['priority']}] {migration['scheme']} -> "
                f"{migration['replacement']} ({migration['finding_count']} hit(s))"
            )
        report = {"status": "ok", "scan": scan_report, "plan": plan}
        if getattr(args, "markdown", None):
            markdown_info = pqc.write_plan_markdown(plan, args.markdown)
            report["markdown"] = _display_path(Path(markdown_info["path"]))
            logger.info(
                f"PQC plan Markdown: {markdown_info['bytes']} bytes -> {report['markdown']}"
            )
        if getattr(args, "html", None):
            html_info = pqc.write_plan_html(plan, args.html)
            report["html"] = _display_path(Path(html_info["path"]))
            logger.info(
                f"PQC plan HTML: {html_info['bytes']} bytes -> {report['html']}"
            )
        if getattr(args, "cbom", None):
            cbom_info = pqc.write_cbom(scan_report, args.cbom)
            report["cbom"] = _display_path(Path(cbom_info["path"]))
            logger.info(
                f"PQC CBOM: {cbom_info['components']} component(s) -> {report['cbom']}"
            )
        if getattr(args, "sarif", None):
            sarif_info = pqc.write_sarif(scan_report, args.sarif)
            report["sarif"] = _display_path(Path(sarif_info["path"]))
            report["sarif_rules"] = sarif_info["rules"]
            report["sarif_results"] = sarif_info["results"]
            logger.info(
                f"PQC SARIF: {sarif_info['results']} result(s) -> {report['sarif']}"
            )
        fail_on = getattr(args, "fail_on", "never")
        failed_on = pqc.fail_on_triggered(scan_report, fail_on)
        report["fail_on"] = fail_on
        report["failed_on"] = failed_on
        if failed_on:
            logger.warn(
                f"PQC plan failed --fail-on {fail_on}: "
                f"{scan_report['finding_count']} finding(s), risk={scan_report['quantum_risk']}"
            )
            exit_code = 1
        if getattr(args, "output", None):
            out_path = Path(args.output).expanduser().resolve()
            write_json(out_path, plan)
            report["output"] = _display_path(out_path)
    elif args.pqc_command in ("draft", "fix"):
        report = pqc.draft_work_order(
            args.path,
            output=args.output,
            workspace=args.workspace,
            logger=logger,
            sign_key=getattr(args, "sign_key", None),
            sign_backend=getattr(args, "sign_backend", "auto"),
            ed25519_key=getattr(args, "ed25519_key", None),
            hedged=getattr(args, "hedged", False),
        )
    elif args.pqc_command == "selftest":
        report = pqc_backend.self_test(args.backend, quick=args.quick)
        logger.info(
            f"PQC self-test: {report['status']} (backend={report['backend']}, "
            f"{len(report['checks'])} check(s))"
        )
        for item in report["checks"]:
            logger.info(f"  [{'ok' if item['ok'] else 'FAIL'}] {item['name']}")
        if report["status"] != "ok":
            exit_code = 1
    elif args.pqc_command == "bench":
        report = pqc_backend.benchmark(
            args.backend,
            schemes=getattr(args, "scheme", None),
            iterations=args.iterations,
            quick=getattr(args, "quick", False),
        )
        for result in report["results"]:
            ops = ", ".join(
                f"{op['operation']}={op['mean_ms']}ms ({op['ops_per_second']} ops/s)"
                for op in result["operations"]
            )
            logger.info(f"PQC bench {result['scheme']} ({result['backend']}): {ops}")
    elif args.pqc_command == "backend":
        backends = pqc_backend.list_backends()
        available = [item["name"] for item in backends if item["available"]]
        default_backend = pqc_backend.resolve_backend("auto")
        report = {
            "status": "ok",
            "default_backend": default_backend,
            "available_backends": available,
            "backends": backends,
            "capabilities": pqc_backend.capabilities(),
        }
        for item in backends:
            state = "available" if item["available"] else "unavailable"
            logger.info(
                f"PQC backend {item['name']}: {state} "
                f"(kind={item['kind']}, version={item['version']})"
            )
        logger.info(f"Default PQC backend: {default_backend}")
    elif args.pqc_command == "keygen":
        if args.kdf != "scrypt" and not args.encrypt:
            raise CivilizationError("--kdf requires --encrypt")
        report = pqc_ops.write_keypair(
            args.out,
            args.scheme,
            backend=args.backend,
            name=args.name,
            hrp=args.hrp,
            overwrite=args.force,
            encrypt=args.encrypt,
            kdf=args.kdf,
        )
        logger.info(
            f"PQC keygen: {report['scheme']} with backend={report['backend']} "
            f"(public={report['public_key_size']} bytes, secret={report['secret_key_size']} bytes)"
        )
        if report.get("encrypted"):
            logger.info(f"  secret key file encrypted with {report.get('kdf')} + aes-256-gcm")
        logger.info(f"  public key: {report['public_key_path']}")
        logger.info(f"  secret key: {report['secret_key_path']} (keep private)")
        logger.info(f"  address   : {report['address']}")
    elif args.pqc_command == "keygen-ed25519":
        if args.kdf != "scrypt" and not args.encrypt:
            raise CivilizationError("--kdf requires --encrypt")
        report = pqc_ops.write_ed25519_keypair(
            args.out,
            name=args.name,
            overwrite=args.force,
            encrypt=args.encrypt,
            kdf=args.kdf,
        )
        logger.info(
            f"PQC keygen-ed25519: scheme=ed25519 backend={report['backend']} "
            f"(public={report['public_key_size']} bytes, secret={report['secret_key_size']} bytes)"
        )
        if report.get("encrypted"):
            logger.info(f"  secret key file encrypted with {report.get('kdf')} + aes-256-gcm")
        logger.info(f"  public key: {report['public_key_path']}")
        logger.info(f"  secret key: {report['secret_key_path']} (keep private)")
    elif args.pqc_command == "address":
        if args.decode:
            report = pqc_ops.decode_address_info(args.decode, hrp=args.hrp)
            logger.info(
                f"PQC address decoded: scheme={report['scheme']}, hrp={report['hrp']}, "
                f"version={report['decoded']['version']}"
            )
        else:
            report = pqc_ops.address_for_key(args.key, scheme=args.scheme, hrp=args.hrp)
            logger.info(f"PQC address ({report['scheme']}): {report['address']}")
    elif args.pqc_command == "sign":
        report = pqc_ops.sign_file(
            args.input,
            args.output,
            args.key,
            scheme=args.scheme,
            context=args.context,
            backend=args.backend,
            hedged=getattr(args, "hedged", False),
        )
        logger.info(
            f"PQC signature: {report['scheme']} with backend={report['backend']} "
            f"({report['signature_size']} bytes, hedged={report.get('hedged', False)}) -> "
            f"{report['signature_path']}"
        )
    elif args.pqc_command == "verify":
        report = pqc_ops.verify_file(
            args.input,
            args.signature,
            args.key,
            scheme=args.scheme,
            context=args.context,
            backend=args.backend,
        )
        if report["valid"]:
            logger.info(
                f"PQC signature valid: {report['scheme']} with backend={report['backend']}"
            )
        else:
            logger.warn(
                f"PQC signature INVALID: {report['scheme']} with backend={report['backend']}"
            )
            exit_code = 1
    elif args.pqc_command == "encrypt":
        report = pqc_ops.encrypt_file(
            args.input,
            args.output,
            args.key,
            scheme=args.scheme,
            aad=args.aad,
            backend=args.backend,
            aead=args.aead,
            envelope_version=getattr(args, "envelope_version", "auto"),
        )
        logger.info(
            f"PQC envelope v{report.get('envelope_version', 1)}: {report['scheme']} "
            f"with backend={report['backend']} and aead={report['aead']} -> {report['output']}"
        )
    elif args.pqc_command == "decrypt":
        report = pqc_ops.decrypt_file(
            args.input,
            args.output,
            args.key,
            aad=args.aad,
            backend=args.backend,
        )
        logger.info(
            f"PQC decrypted: {report['scheme']} ({report['plaintext_size']} bytes) -> {report['output']}"
        )
    elif args.pqc_command == "sign-workorder":
        report = pqc_ops.sign_workorder_file(
            args.workorder,
            args.key,
            scheme=args.scheme,
            backend=args.backend,
            ed25519_key_path=getattr(args, "ed25519_key", None),
            hedged=getattr(args, "hedged", False),
        )
        logger.info(
            f"PQC Work Order signed: {report['scheme']} with backend={report['backend']} "
            f"fingerprint={report['public_key_fingerprint']} format={report.get('format')} "
            f"hybrid={report.get('hybrid', False)}"
        )
    elif args.pqc_command == "rekey-workorder":
        report = pqc_ops.rekey_workorder_file(
            args.workorder,
            args.key,
            scheme=args.scheme,
            backend=args.backend,
            ed25519_key_path=getattr(args, "ed25519_key", None),
            hedged=getattr(args, "hedged", False),
            old_key_paths=getattr(args, "old_key", None),
            old_ed25519_key_paths=getattr(args, "old_ed25519_key", None),
            force=getattr(args, "force", False),
            output=getattr(args, "output", None),
        )
        logger.info(
            f"PQC Work Order rekeyed: {report['scheme']} with backend={report['backend']} "
            f"fingerprint={report['public_key_fingerprint']} format={report.get('format')} "
            f"old_verified={report.get('old_signature_verified')} -> {report['output']}"
        )
    elif args.pqc_command == "verify-workorder":
        try:
            report = pqc_ops.verify_workorder_file(
                args.workorder,
                args.key,
                scheme=args.scheme,
                backend=args.backend,
                ed25519_key_path=getattr(args, "ed25519_key", None) or None,
            )
        except PQCryptoError as exc:
            report = {
                "status": "invalid",
                "action": "verify-workorder",
                "valid": False,
                "workorder": str(Path(args.workorder).expanduser().resolve()),
                "error": str(exc),
            }
            logger.warn(f"PQC Work Order signature INVALID: {exc}")
            exit_code = 1
        else:
            report["valid"] = True
            logger.info(
                f"PQC Work Order signature valid: {report['scheme']} "
                f"with backend={report['backend']} fingerprint={report['public_key_fingerprint']}"
            )
    else:
        return 1
    if args.json:
        emit_json(report)
    return exit_code


def _cmd_memory(args, logger: Logger) -> int:
    sub = args.memory_command
    if sub == "sync":
        entry = memory.sync_target(args.repo_name, workspace=args.workspace, logger=logger)
        if args.json:
            emit_json({"status": "ok", "repo": args.repo_name, "entry": entry})
        else:
            logger.info(
                f"Synced {args.repo_name}: status={entry.get('status')}, "
                f"graph_synced={entry.get('graph_synced')}"
            )
        return 0
    if sub == "sync-all":
        synced = memory.sync_all(workspace=args.workspace, logger=logger)
        if args.json:
            emit_json({"status": "ok", "synced": synced})
        else:
            logger.info(f"Synced {len(synced)} target(s): {', '.join(synced) if synced else 'none'}")
        return 0
    if sub == "summary":
        data = memory.summary()
        if args.json:
            emit_json(data)
        else:
            logger.info("=== Cloud Civilization - Collective Memory ===")
            logger.info(f"Memory file : {data['memory_file']}")
            logger.info(f"Targets     : {data['targets_count']}")
            logger.info(f"Events      : {data['events_count']}")
            for target in data["targets"]:
                gaps = target["gaps"] if target["gaps"] is not None else "-"
                verdict = target["review"] or "-"
                logger.info(
                    f"  {target['name']:28} {target['status']:28} gaps={gaps}  review={verdict}"
                )
        return 0
    if sub == "show":
        entry = memory.show(args.repo_name)
        if args.json:
            emit_json(entry)
        else:
            print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0
    if sub == "add-lesson":
        memory.add_lesson(
            args.repo_name,
            args.text,
            category=args.category,
            tags=args.tags,
            language=args.language,
        )
        if args.json:
            emit_json(
                {
                    "status": "ok",
                    "repo": args.repo_name,
                    "lesson": args.text,
                    "category": args.category,
                    "language": args.language,
                    "tags": args.tags,
                }
            )
        else:
            logger.info(f"Lesson recorded for {args.repo_name}.")
        return 0
    if sub == "search":
        results = memory.search_lessons(
            query=args.query,
            repo_name=args.repo,
            category=args.category,
            language=args.language,
        )[: max(0, args.limit)]
        if args.json:
            emit_json({"status": "ok", "count": len(results), "lessons": results})
        else:
            if not results:
                logger.info("No matching lessons found.")
            for item in results:
                logger.info(
                    f"[{item['category']}] ({item['repo_name']}) "
                    f"{item['text']}  (score={item['score']})"
                )
        return 0
    return 1


def _cmd_doctor(args, logger: Logger) -> int:
    code, report = doctor.run_doctor(
        workspace=args.workspace, logger=logger, fix=bool(getattr(args, "fix", False))
    )
    if args.json:
        emit_json(report)
    return code


def _cmd_explain(args, logger: Logger) -> int:
    info = status.explain_target(args.target, workspace=args.workspace)
    if args.json:
        emit_json(info)
        return 0
    logger.info(f"=== Explain: {info['repo_name']} ===")
    logger.info(f"Workspace : {info['workspace']}")
    logger.info(f"Status    : {info['current_status']}")
    logger.info(f"Next      : {info['next_action']}")
    logger.info(f"WorkOrder : {info['workorder']['path']} (exists={info['workorder']['exists']}, valid={info['workorder']['valid']})")
    for error in info["workorder"].get("errors", []):
        logger.info(f"  ! {error}")
    lock = info["lock"]
    logger.info(
        f"Lock      : present={lock['present']} stale={lock['stale']}"
        + (f" holder={lock['holder'].get('pid') if isinstance(lock['holder'], dict) else lock['holder']}" if lock["present"] else "")
    )
    logger.info(f"Artifacts : present={', '.join(info['artifacts']['present']) or '-'}")
    if info["artifacts"]["missing"]:
        logger.info(f"            missing={', '.join(info['artifacts']['missing'])}")
    pqc_info = info["pqc"]
    if pqc_info.get("risk"):
        logger.info(
            f"PQC       : risk={pqc_info['risk']} findings={pqc_info.get('findings')} "
            f"schemes={', '.join(pqc_info.get('schemes') or []) or '-'}"
        )
    logger.info(f"Summary   : {info['explanation']}")
    if info["suggested_commands"]:
        logger.info("Suggested commands:")
        for command in info["suggested_commands"]:
            logger.info(f"  $ {command}")
    return 0


def _display_path(path) -> str:
    from .common import relpath

    return relpath(path)


def _cmd_status(args, logger: Logger) -> int:
    if getattr(args, "prometheus", False):
        if args.watch:
            raise CivilizationError("--prometheus cannot be combined with --watch")
        report_data = status.collect_status(
            workspace=args.workspace, repo_name=args.repo_name
        )
        if args.json:
            emit_json(report_data)
        else:
            sys.stdout.write(status.render_prometheus(report_data))
        return 0
    if args.watch:
        code, report_data = status.run_watch(
            workspace=args.workspace,
            repo_name=args.repo_name,
            interval=args.interval,
            iterations=args.iterations,
            logger=logger,
            dashboard=args.dashboard,
        )
    else:
        code, report_data = status.run_status(
            workspace=args.workspace,
            repo_name=args.repo_name,
            logger=logger,
            dashboard=args.dashboard,
        )
    if args.json:
        emit_json(report_data)
    return code


def _cmd_workorder(args, logger: Logger) -> int:
    from . import workorder as workorder_module

    command = getattr(args, "workorder_command", None)
    if command == "new":
        result = workorder_module.new_work_order(
            args.repo_name,
            repo_url=args.repo_url,
            branch=args.branch,
            commit_message=args.commit_message,
            output=args.output,
            force=args.force,
        )
        if args.json:
            emit_json(result)
        else:
            logger.info(f"Work Order skeleton written: {result['path']}")
            for warning in result.get("warnings", []):
                logger.info(f"  ! {warning}")
        return 0

    if command == "diff":
        result = workorder_module.diff_work_orders(args.workorder_a, args.workorder_b)
        if args.json:
            emit_json(result)
        elif result["equal"]:
            logger.info(f"Work Orders are identical (digest {result['digest_a'][:12]}).")
        else:
            logger.info(f"{result['change_count']} difference(s):")
            for change in result["changes"]:
                if change["change"] == "changed":
                    logger.info(
                        f"  ~ {change['path']}: {change.get('old')!r} -> {change.get('new')!r}"
                    )
                elif change["change"] == "added":
                    logger.info(f"  + {change['path']}: {change.get('new')!r}")
                else:
                    logger.info(f"  - {change['path']}: {change.get('old')!r}")
            if result["digest_a"] != result["digest_b"]:
                logger.info(
                    f"Digest: {result['digest_a'][:12]} -> {result['digest_b'][:12]}"
                )
        return 0 if result["equal"] else 1

    if command == "schema":
        schema = workorder_module.workorder_schema()
        if args.output:
            out_path = Path(args.output).expanduser().resolve()
            write_json(out_path, schema)
            report = {
                "status": "ok",
                "action": "workorder schema",
                "schema": workorder_module.WORKORDER_SCHEMA_ID,
                "output": _display_path(out_path),
                "path": str(out_path),
            }
            if args.json:
                emit_json(report)
            else:
                logger.info(f"Work Order JSON Schema written: {report['output']}")
        else:
            print(json.dumps(schema, indent=2, ensure_ascii=False))
        return 0

    if command != "lint":
        logger.error("unknown workorder subcommand")
        return 1

    result = workorder_module.lint_work_order(
        args.workorder,
        check_sources=not getattr(args, "no_check_sources", False),
        allow_external_templates=bool(getattr(args, "allow_external_templates", False)),
    )
    if args.json:
        emit_json({k: v for k, v in result.items() if k != "message"})
    elif result.get("errors"):
        logger.error(f"Work Order lint failed ({len(result['errors'])} error(s)):")
        for error in result["errors"]:
            logger.error(f"  - {error}")
        for warning in result.get("warnings", []):
            logger.info(f"  ! {warning}")
    else:
        logger.info(f"Work Order is valid: {result['workorder']}")
        for warning in result.get("warnings", []):
            logger.info(f"  ! {warning}")
    return 0 if result.get("ok") else 1


def _cmd_doccheck(args, logger: Logger) -> int:
    from . import doccheck

    root = Path(args.root)
    problems = doccheck.run_doc_checks(root)
    if args.json:
        emit_json(
            {
                "status": "ok" if not problems else "failed",
                "root": str(root),
                "ok": not problems,
                "problem_count": len(problems),
                "problems": problems,
            }
        )
    elif problems:
        logger.error(f"doccheck failed with {len(problems)} problem(s):")
        for problem in problems:
            logger.error(f"  - {problem}")
    else:
        logger.info(f"doccheck: OK ({root})")
    return 0 if not problems else 1


def _cmd_demo(args, logger: Logger) -> int:
    code, summary = demo.run_demo(workspace=args.workspace, logger=logger)
    if args.json:
        emit_json(summary)
    else:
        logger.info(
            f"Demo summary: build={summary['build_status']} "
            f"review={summary['review_verdict']} commit={summary['commit']}"
        )
        logger.info(f"Open the HTML report: {summary['html_report']}")
    return code


def _cmd_config(args, logger: Logger) -> int:
    config_path = getattr(args, "config_path", None)
    data = config.load_config(path=config_path)
    payload = {
        "status": "ok",
        "command": "config show",
        "path": data["path"],
        "found": data["found"],
        "config": config.redact(data["effective"]),
        "values": config.redact(data["values"]),
        "defaults": data["defaults"],
        "secret_policy": (
            "Secrets are rejected in .civilization.toml and masked in output; "
            "use environment variables or key files."
        ),
        "next_steps": [
            f"Create {config.CONFIG_FILENAME} in the project root to override defaults.",
            "Run 'civilization doctor' to verify tools and authentication.",
        ],
    }
    if args.json:
        emit_json(payload)
    else:
        state = "loaded" if data["found"] else "not found (defaults active)"
        logger.info(f"Config {state}: {data['path']}")
        for section, value in payload["config"].items():
            if isinstance(value, dict):
                rendered = ", ".join(f"{k}={v}" for k, v in value.items())
                logger.info(f"  {section}: {rendered}")
            else:
                logger.info(f"  {section}: {value}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    prefix = {
        "version": "VERSION",
        "init": "INIT",
        "completion": "COMPLETION",
        "scout": "SCOUT",
        "analyze": "ARCHITECT",
        "build": "BUILDER",
        "review": "REVIEWER",
        "orchestrate": "ORCHESTRATOR",
        "resume": "ORCHESTRATOR",
        "retry": "ORCHESTRATOR",
        "draft": "DRAFT",
        "cleanup": "CLEANUP",
        "publish": "PUBLISHER",
        "feedback": "PUBLISHER",
        "report": "REPORT",
        "loop": "LOOP",
        "focus": "FOCUS",
        "memory": "MEMORY",
        "doctor": "DOCTOR",
        "explain": "EXPLAIN",
        "status": "STATUS",
        "workorder": "WORKORDER",
        "doccheck": "DOCCHECK",
        "demo": "DEMO",
        "config": "CONFIG",
        "pqc": "PQC",
        "identity": "IDENTITY",
        "ledger": "LEDGER",
        "approve": "APPROVAL",
        "governance": "GOVERNANCE",
    }.get(args.command, "CIVILIZATION")
    run_id = new_run_id()
    logger = Logger(
        prefix=prefix,
        json_mode=args.json,
        verbose=args.verbose,
        log_format=getattr(args, "log_format", None),
        run_id=run_id,
    )

    handlers = {
        "version": _cmd_version,
        "init": _cmd_init,
        "completion": _cmd_completion,
        "scout": _cmd_scout,
        "analyze": _cmd_analyze,
        "build": _cmd_build,
        "review": _cmd_review,
        "orchestrate": _cmd_orchestrate,
        "resume": _cmd_resume,
        "retry": _cmd_resume,
        "draft": _cmd_draft,
        "cleanup": _cmd_cleanup,
        "publish": _cmd_publish,
        "feedback": _cmd_feedback,
        "report": _cmd_report,
        "loop": _cmd_loop,
        "focus": _cmd_focus,
        "memory": _cmd_memory,
        "doctor": _cmd_doctor,
        "explain": _cmd_explain,
        "status": _cmd_status,
        "workorder": _cmd_workorder,
        "doccheck": _cmd_doccheck,
        "demo": _cmd_demo,
        "config": _cmd_config,
        "pqc": _cmd_pqc,
        "identity": _cmd_identity,
        "ledger": _cmd_ledger,
        "approve": _cmd_approve,
        "governance": _cmd_governance,
    }
    try:
        if args.command in ("version", "init", "completion"):
            return handlers[args.command](args, logger)
        config_data = config.load_config(path=getattr(args, "config_path", None))
        config.apply_cli_defaults(args, config_data)
        if getattr(args, "log_format", None):
            logger.log_format = args.log_format
            if args.log_format == "json" and not args.json and logger.stream is sys.stdout:
                logger.stream = sys.stderr
        effective_config = config_data.get("effective") or {}
        policy = pqc_policy.policy_from_config(
            effective_config.get("pqc"),
            require_native=bool(getattr(args, "require_native", False)),
            allow_reference=bool(getattr(args, "allow_reference", False)),
            profile=getattr(args, "pqc_profile", None),
            require_signed_workorders=bool(getattr(args, "require_signed_workorders", False)),
            require_verified_signatures=bool(
                getattr(args, "require_verified_signatures", False)
            ),
            allow_unverified_signatures=bool(
                getattr(args, "allow_unverified_signatures", False)
            ),
        )
        security_policy = sandbox.security_policy_from_config(
            effective_config.get("security"),
            execution_policy=getattr(args, "security_policy", None),
            require_sandbox=True if getattr(args, "require_sandbox", False) else None,
            allow_external_templates=(
                True if getattr(args, "allow_external_templates", False) else None
            ),
            plugins_enabled=True if getattr(args, "enable_plugins", False) else None,
            plugin_allowlist=getattr(args, "plugin_allowlist", None),
            legacy_host_acknowledged=(
                True if getattr(args, "acknowledge_legacy_host", False) else None
            ),
            allow_unverified_signatures=(
                True if policy["allow_unverified_signatures"] else None
            ),
        )
        env_plugin_policy = plugins.policy_from_env()
        if env_plugin_policy["enabled"] and not security_policy["plugins_enabled"]:
            security_policy["plugins_enabled"] = True
        if not security_policy["plugin_allowlist"] and env_plugin_policy["allowlist"]:
            security_policy["plugin_allowlist"] = list(env_plugin_policy["allowlist"])
        plugin_policy = {
            "enabled": security_policy["plugins_enabled"],
            "allowlist": security_policy["plugin_allowlist"],
        }
        allow_reference_signatures = getattr(args, "allow_reference_signatures", None)
        governance_policy = governance.policy_from_config(
            effective_config.get("governance"),
            mode=getattr(args, "governance_mode", None),
            approval_policy_version=getattr(args, "approval_policy_version", None),
            checkpoint_interval=getattr(args, "checkpoint_interval", None),
            allow_reference_signatures=(
                True if allow_reference_signatures else None
            ),
            approval_ttl_seconds=getattr(args, "approval_ttl_seconds", None),
        )
        with (
            pqc_policy.policy_scope(policy),
            sandbox.security_scope(security_policy),
            plugins.policy_scope(plugin_policy),
            governance.governance_scope(governance_policy),
        ):
            return handlers[args.command](args, logger)
    except (CivilizationError, OSError, PQCryptoError) as exc:
        hint = suggest_next_action(exc)
        logger.error(str(exc), hint=hint, next_action=hint)
        if hint and not args.json:
            logger.info(f"Next step: {hint}")
        if args.json:
            emit_json(error_payload(exc, command=args.command, run_id=run_id))
        return 1

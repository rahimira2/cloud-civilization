# Trust, Identity, and Audit Ledger

Phase 2 adds the local trust foundation behind governed publication: versioned contracts,
an atomic file storage layer, a local identity/permission registry with separate trust
anchors, an append-only hash-chained audit ledger, signed review/approval attestations, and
a governance policy that ties them together. Phase 2.5 adds signed external checkpoint
anchors, a safe `governance migrate` helper for legacy → governed transitions, and
approval TTL/nonce replay protection.

> **Scope and honesty:** everything here is **local and file-backed**. The ledger is
> tamper-evident, not tamper-proof: anyone with write access to the state directory can
> delete or rewrite every file, including checkpoints. Signatures and external anchoring are
> the only ways to detect that. There is no blockchain, no distributed consensus, no HSM/KMS
> integration, and no multi-host replication. The pure-Python reference ML-DSA backend is
> non-production and is rejected in `governed-strict` mode.

## State directory layout

All trust artifacts live under the state directory: `CLOUD_CIVILIZATION_STATE_DIR` when set,
otherwise `<repo>/.civilization` (ignored by git). Legacy `workspace/`, `.civilization.toml`,
and `memory/` files remain readable and are not moved.

```text
.civilization/
  identity/
    trust/anchors.json          # active/revoked trust anchors (separate from actor metadata)
    roles/*.json                # built-in and custom roles
    permissions/*.json          # built-in permission grants
    principals/*.json           # human actors
    agents/*.json               # agent/service actors (owned by a human principal)
  ledger/
    ledger.jsonl                # append-only hash-chained events
    checkpoints.jsonl           # signed/unsigned checkpoint records
  attestations/
    reviews/<attestation_id>.json
    approvals/<attestation_id>.json
  policies/
    approval-policy.json        # versioned approval policy record
    decisions/<decision_id>.json
  governance/
    proposals/*.json
    votes/*.json
```

Writes use atomic temp-file + replace and a per-path lock file (with timeout and stale-lock
recovery) so concurrent processes do not corrupt records. Paths are confined to the state
directory; symlink escapes are rejected.

## Versioned contracts

`civilization/contracts.py` provides dependency-free canonical JSON (sorted keys, compact
separators, UTF-8) and `record_digest` (SHA-256 hex over canonical bytes). Each contract type
has a JSON Schema under `schema/<type>.schema.json`:

`agent`, `approval_attestation`, `audit_event`, `benchmark_run`, `benchmark_task`, `event`,
`memory_record`, `permission`, `plugin_manifest`, `policy`, `policy_decision`, `principal`,
`proposal`, `review_attestation`, `role`, `vote`, and the existing `workorder`.

Schema versions use the form `cloud-civilization/<name>/v<N>`. v1 changes are
additive-compatible only. `migrate_record` / `migrate_legacy_artifact` /
`migrate_legacy_lesson` provide explicit, deterministic upgrades for legacy artifacts; they
never rewrite files in place.

## Identity, roles, permissions, and quotas

`civilization/identity.py` keeps a local actor registry:

- **Actor kinds:** `human` (`principal`), `agent`/`service` (owned by a human principal).
- **Lifecycle status:** `active`, `suspended`, `retired`. Only active actors can act.
- **Roles:** built-in roles are `builder`, `reviewer`, `human_approver`,
  `governance_voter`, `administrator`, and `auditor`; roles map to permissions such as
  `review.submit`, `approval.sign`, `publish.execute`, `governance.vote`,
  `build.execute`, `workorder.create`, `identity.manage`, `trust.manage`,
  `policy.manage`, `ledger.read`, `ledger.verify`, and `ledger.checkpoint`.
- **Permissions:** deterministic `evaluate_authorization(actor_id, permission, ...)` returns
  allow/deny with a reason code (`ok`, `unknown_permission`, `actor_not_found`,
  `actor_inactive:<status>`, `human_required`, `separation_of_duties`,
  `self_approval_denied`, `missing_permission`, `quota_exceeded:<field>`, ...).
  `require_authorization` raises `AuthorizationError` on denial.
- **Separation of duties:** `APPROVAL_ROLES = ("builder", "reviewer")`; a reviewer or a
  builder actor for a change cannot approve it.
- **Quotas:** optional per-actor caps (`max_actions_per_day`, `max_publishes_per_day`,
  `max_reviews_per_day`, `max_concurrent_runs`), enforced against ledger usage.
- **Trust anchors:** public keys are stored separately in `identity/trust/anchors.json`
  with owner actor id, fingerprint, backend/scheme, status, and revocation metadata. Actor
  records hold key references only; private keys are never stored in the registry or ledger.

Key generation for identities reuses the hardened writers in `pqc_ops` via
`signing.keygen`: `auto` prefers Ed25519 when the optional `cryptography` package is
available and otherwise falls back to reference ML-DSA-44, which is explicitly flagged
`non_production` and rejected by governed-strict/key policies.

## Audit ledger

`civilization/ledger.py` implements an append-only JSONL ledger (`ledger/ledger.jsonl`):

Each entry contains `seq`, `timestamp`, `actor_id`, `actor_kind`, `action`, `subject_ids`,
`payload`, `payload_hash`, `prev_hash`, `entry_hash`, and an optional `signature`
(`scheme`, `key_fingerprint`, `signature_b64`). `entry_hash` is SHA-256 over the canonical
entry body, chaining to `prev_hash` (genesis is 64 zeros). Signing covers the entry hash
with a domain-separated context.

Guarantees:

- Verification detects edits, deletions, reordering, and truncation relative to checkpoints,
  and can require every entry or checkpoint to be signed by an active trust anchor.
- Per-append lock plus atomic append prevent interleaved/corrupted lines; a test appends
  concurrently from multiple processes and verifies all entries.
- `python -m civilization ledger verify|head|show|checkpoint` verifies the chain, inspects
  entries (filters `--action`, `--entry-actor`, `--seq-from`, `--seq-to`, `--limit`), and
  appends a checkpoint. `--require-signatures` and `--require-signed-checkpoint` fail closed.
- Verification requires selected actions to be signed by the expected actor/anchor where
  the attestation flow asks for it.
- `ledger.record_event` is the shared helper for pipeline and command events.

### External checkpoint anchors (Phase 2.5)

`AuditLedger.export_anchor` (CLI `ledger anchor-export --output <file> --signing-key <key>`)
wraps the latest (or `--seq`-selected) signed checkpoint in a
`cloud-civilization/ledger_anchor/v1` document and signs it with a domain-separated
anchor context. The anchor file is meant to live **outside** the state directory (for
example a CI secret, release artifact, or separate host) so rewriting the local state
directory alone cannot forge a matching anchor.

`ledger anchor-verify <file>` / `ledger verify --anchor <file>` fail closed: the anchor
document and the embedded checkpoint signatures must verify against active trust anchors,
signer actor ids must match key owners, and the anchored `seq`/`entry_hash` must match the
local ledger and a locally present signed checkpoint. Tampering with the anchor, truncating
the ledger, rewriting the local checkpoint log, or removing local checkpoints is detected
(`ledger_anchor_*` / `ledger_truncated` errors). `ledger anchor-show <file>` only inspects
an anchor document and is explicitly unverified.

Limitations: anchoring is manual (export/verify); there is no automatic publication of
anchors to an external store and no multi-host consensus. If an attacker controls both the
local state directory and every external anchor copy, they can still rewrite history.
Reference signatures remain non-production.

## Signed review and approval attestations

`civilization/attestations.py` binds artifacts to registered actors:

- **Review attestation** (`review_attestation`): reviewer signs a record containing the
  review report digest, `target_repo`, `branch`, `head_commit`, `base_commit`,
  `workorder_sha256`, verdict, and blocking count. Created by `reviewer.review(...,
  actor_id=..., signing_key=...)` in governed modes, or via
  `attestations.create_review_attestation`.
- **Approval attestation** (`approval_attestation`): a human approver signs a record
  referencing the review attestation digest and report digest, the same commit/base/Work
  Order bindings, actor id, policy version, timestamp, a one-time `nonce`, and an
  `expires_at` timestamp. Created with
  `civilization approve <repo> --actor <human> --signing-key <secret>` or
  `attestations.create_approval_attestation` / `approve_repo`.
- **Approval TTL and one-time use (Phase 2.5):** `expires_at` defaults to
  `governance.approval_ttl_seconds` (86400s) and can be overridden with `--ttl <seconds>`
  or an explicit `--expires-at` ISO-8601 timestamp (a zero default requires an explicit
  expiry). The `nonce` is generated automatically unless `--nonce` is supplied and must be
  unique across persisted approvals and `approval.attested` ledger events. Both fields are
  part of the signed record and the ledger payload. Verification rejects expired approvals
  (`attestation_expired`) and approvals already consumed by a `publish.completed` ledger
  event (`attestation_replayed`); missing fields on historical v1 approvals remain
  accepted for backward compatibility.
- **Verification** checks: actor exists/active/authorized; signing key is an active trust
  anchor; signature verifies under the active governance policy; bindings match expected
  commit/base/Work Order/report/branch; a matching signed `review.attested` or
  `approval.attested` ledger event exists; the ledger hash chain verifies; separation of
  duties holds (approver is not the reviewer or a builder actor for the change and must be
  human); the approval is unexpired and not already consumed; and (when required) a signed
  checkpoint covers the approval. `governed-strict` forbids reference/non-production
  signatures and requires the signed checkpoint.

## Governance modes

Configured under `[governance]` in `.civilization.toml` or per-invocation flags
(`--governance-mode`, `--approval-policy-version`, `--checkpoint-interval`,
`--allow-reference-signatures`, `--approval-ttl-seconds`):

| Mode | Publication authorization |
| :--- | :--- |
| `legacy` (default) | Historical `--approved` flag; accepted with a deprecation warning. Password-only local flow. |
| `governed` | Verified signed review **and** signed human approval attestations plus a verified ledger. `--approved` is ignored with a warning. |
| `governed-strict` | As `governed`, plus reference/non-production signatures are rejected and a signed ledger checkpoint must cover the approval. |

Governance policy:

```toml
[governance]
mode = "governed"                    # "legacy", "governed", or "governed-strict"
approval_policy_version = "cloud-civilization/approval-policy/v1"
checkpoint_interval = 25             # signed checkpoint interval (0 disables periodic)
allow_reference_signatures = false   # forbidden in governed-strict
approval_ttl_seconds = 86400         # default approval expiry (0 requires explicit expiry)
```

`governance.py` records the versioned approval policy (`policies/approval-policy.json`),
signed policy decisions (`policies/decisions/<id>.json` + `policy.decision` ledger event),
and local proposals/votes with signed `governance.vote` ledger events. Proposals and votes
are local artifacts for future governance features; there is no token weighting or
distributed consensus.

### Legacy → governed migration (Phase 2.5)

`civilization governance migrate [--target-mode governed|governed-strict] --dry-run|--apply`
(or `governance.migrate_governance`) provides a safe, auditable transition:

- **Dry run is the default** and writes nothing (no config, identity, policy, or ledger
  changes); it returns the planned steps and next actions.
- **Apply** verifies the existing ledger first (aborting on a tampered ledger), initializes
  identity built-ins (and an optional `--admin` first human administrator), writes the
  versioned approval policy record, and updates only the `[governance]` keys in
  `.civilization.toml` (creating the section if missing). Other config sections, keys, and
  comments are preserved; the write is atomic. It then appends a `governance.migrated`
  ledger event. In `governed-strict` target mode reference signatures are forced off.
- Re-running apply when everything already matches is a no-op (`status: up_to_date`, no
  config rewrite, no extra ledger event). Invalid existing configs and bad target modes
  fail closed without mutation.
- Existing attestations, ledger entries, and legacy files are never deleted or rewritten.

## Governed publish gate

`publisher.publish` validates attestations **before** any network/git-push/`gh` action:

1. In governed modes, `--approved` is ignored (warning); the publisher calls
   `attestations.verify_publish_authorization` against the current HEAD, base commit, Work
   Order digest, branch, and review report.
2. Any failure raises `PublisherError` with code `approval_invalid` / `attestation_*`; no
   push, fork, or PR call is made.
3. On success the publisher records an unsigned `policy.decision` allow event (system
   actor `system:publisher`) and a `publish.dry_run` or `publish.completed` event, and
   includes the review/approval attestation ids, hashes, actors, ledger sequence numbers,
   and checkpoint verification in the publish report.
4. Legacy mode still requires `--approved` and warns that it is deprecated.

## CLI summary

```bash
# Identity and trust administration
python -m civilization identity init --admin alice
python -m civilization identity create-principal bob --actor alice --role reviewer
python -m civilization identity create-agent buildo --owner alice --role builder
python -m civilization --actor alice identity keygen --out-dir keys/bob --name bob
python -m civilization --actor alice identity trust-add bob keys/bob/public_key.json
python -m civilization identity trust-list
python -m civilization identity validate

# Governed publication flow
python -m civilization review target --actor bob --signing-key keys/bob/secret_key.json
python -m civilization --actor alice approve target --signing-key keys/alice/secret_key.json \
  --ttl 3600
python -m civilization publish target --dry-run
python -m civilization ledger verify --require-signatures

# Migration from legacy to governed (dry run by default; add --apply to change)
python -m civilization governance migrate --target-mode governed --dry-run
python -m civilization governance migrate --target-mode governed --apply --admin alice

# Ledger inspection and external anchoring
python -m civilization ledger head
python -m civilization ledger show --action approval.attested
python -m civilization ledger checkpoint --signing-key keys/alice/secret_key.json
python -m civilization ledger anchor-export --output /secure/anchors/repo.json \
  --signing-key keys/alice/secret_key.json
python -m civilization ledger anchor-verify /secure/anchors/repo.json
python -m civilization ledger verify --anchor /secure/anchors/repo.json
python -m civilization ledger anchor-show /secure/anchors/repo.json
```

Global flags relevant to governance: `--actor`, `--signing-key`, `--governance-mode`,
`--approval-policy-version`, `--checkpoint-interval`, `--allow-reference-signatures`,
`--approval-ttl-seconds`. Private key files are never printed; key paths are passed
explicitly.

## Threat assumptions and limitations

- **Trusted local operator:** the host, the Python environment, and the state directory
  are trusted. Malware or an operator with full filesystem access can rewrite ledger,
  checkpoints, and reviews together; signed checkpoints stored externally are required to
  detect that scenario, and are not yet automated.
- **No HSM/KMS:** keys are files on disk (best-effort permissions; optional passphrase
  encryption via `CLOUD_CIVILIZATION_KEY_PASSPHRASE`). Production deployments need a real
  key store (planned Phase 6).
- **Reference cryptography:** pure-Python ML-DSA is non-production; governed-strict
  rejects it. Ed25519 via optional `cryptography` is preferred when installed.
- **Local-only ledger:** no multi-host consensus or replication. Signed external anchors
  can be exported and verified (`ledger anchor-export` / `ledger verify --anchor`), but
  anchor storage/rotation/publication is the operator's responsibility and is not
  automated.
- **Quotas** are evaluated from local ledger state; concurrent bypass is bounded by file
  locking, not by a distributed rate limiter.
- **Migration:** legacy artifacts remain readable via contract migrations; the legacy
  `--approved` publisher path is preserved for backward compatibility and emits warnings.
  `governance migrate` can bootstrap governed mode safely and idempotently. Legacy mode
  itself still does not provide non-repudiation or tamper evidence.
- **Approval expiry/replay:** expiry is checked against the local clock, and one-time use
  relies on the append-only `publish.completed` ledger event (plus nonce uniqueness);
  an attacker with full control of the local state directory and clock is out of scope,
  as with the rest of the local trust model.
- **Existing limits apply:** Reviewer is a heuristic scanner plus configured tests; the
  container sandbox is not a VM; see [`SECURITY.md`](../SECURITY.md) and
  [`../SECURITY_AUDIT.md`](../SECURITY_AUDIT.md).

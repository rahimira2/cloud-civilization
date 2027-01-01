from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_phase2_attestations import BRANCH, HEAD, REPO, Env, _report

from civilization import attestations, config, contracts, governance, identity, ledger, signing
from civilization.cli import build_parser
from civilization.cli import main as cli_main
from civilization.storage import resolve_state_dir


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path, mode="governed")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _signed_ledger(tmp_path: Path):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    pub = signing.load_public_key(keys["public_key_path"])
    trusted = [
        {
            "public_key": pub["public_key"],
            "scheme": pub.get("scheme", "ed25519"),
            "actor_id": "signer-1",
        }
    ]
    audit = ledger.AuditLedger(tmp_path / "state", checkpoint_interval=0)
    for i in (1, 2):
        audit.append(
            "signer-1",
            "test.event",
            actor_kind="agent",
            payload={"n": i},
            signing_key=keys["secret_key_path"],
            scheme="auto",
            allow_reference=True,
        )
    audit.append_checkpoint(
        "signer-1",
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    return audit, keys, trusted


# ---------------------------------------------------------------------------
# External checkpoint anchoring
# ---------------------------------------------------------------------------


def test_list_checkpoints_and_signed_only_filter(tmp_path):
    audit, _keys, _trusted = _signed_ledger(tmp_path)
    checkpoints = audit.list_checkpoints()
    assert len(checkpoints) == 1
    assert checkpoints[0]["seq"] == 2
    assert audit.list_checkpoints(signed_only=True) == checkpoints
    audit.append("signer-1", "test.event", actor_kind="agent", payload={"n": 3})
    audit.append_checkpoint("signer-1")  # unsigned checkpoint at seq 3
    assert len(audit.list_checkpoints()) == 2
    signed = audit.list_checkpoints(signed_only=True)
    assert len(signed) == 1 and signed[0]["seq"] == 2


def test_anchor_export_and_verify_matches_ledger(tmp_path):
    audit, keys, trusted = _signed_ledger(tmp_path)
    anchor_path = tmp_path / "anchor.json"
    anchor = audit.export_anchor(
        signing_key=keys["secret_key_path"],
        scheme="auto",
        actor_id="signer-1",
        allow_reference=True,
        output=anchor_path,
    )
    assert anchor["schema_version"] == ledger.ANCHOR_SCHEMA_VERSION
    assert anchor_path.is_file()
    on_disk = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert on_disk == anchor

    # Independent anchor verification.
    independent = ledger.AuditLedger.verify_anchor(
        anchor_path, trusted_keys=trusted, allow_reference=True
    )
    assert independent["ok"] is True
    assert independent["anchored_seq"] == 2
    assert independent["anchored_hash"] == audit.head()["entry_hash"]

    # Combined ledger + anchor consistency check.
    report = audit.verify(trusted, allow_reference=True, anchor=anchor_path)
    assert report["ok"] is True
    assert report["anchor"]["ok"] is True
    assert report["anchor"]["anchored_seq"] == 2


def test_anchor_export_requires_signed_checkpoint(tmp_path):
    audit = ledger.AuditLedger(tmp_path / "state", checkpoint_interval=0)
    audit.append("signer-1", "test.event", actor_kind="agent", payload={"n": 1})
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    with pytest.raises(ledger.LedgerError) as exc:
        audit.export_anchor(
            signing_key=keys["secret_key_path"],
            scheme="auto",
            allow_reference=True,
            output=tmp_path / "anchor.json",
        )
    assert exc.value.code == "ledger_anchor_empty"


def test_anchor_tamper_is_rejected(tmp_path):
    audit, keys, trusted = _signed_ledger(tmp_path)
    anchor_path = tmp_path / "anchor.json"
    audit.export_anchor(
        signing_key=keys["secret_key_path"],
        scheme="auto",
        actor_id="signer-1",
        allow_reference=True,
        output=anchor_path,
    )
    document = json.loads(anchor_path.read_text(encoding="utf-8"))
    document["checkpoint"]["entry_hash"] = "f" * 64
    anchor_path.write_text(json.dumps(document), encoding="utf-8")
    independent = ledger.AuditLedger.verify_anchor(
        anchor_path, trusted_keys=trusted, allow_reference=True
    )
    assert independent["ok"] is False
    codes = {err["code"] for err in independent["errors"]}
    assert codes
    report = audit.verify(trusted, allow_reference=True, anchor=anchor_path)
    assert report["ok"] is False
    assert any(err["code"] == "ledger_anchor_invalid" for err in report["errors"])


def test_anchor_unknown_key_fails_closed(tmp_path):
    audit, keys, _trusted = _signed_ledger(tmp_path)
    anchor_path = tmp_path / "anchor.json"
    audit.export_anchor(
        signing_key=keys["secret_key_path"],
        scheme="auto",
        actor_id="signer-1",
        allow_reference=True,
        output=anchor_path,
    )
    other = signing.keygen(tmp_path / "other", name="other", scheme="auto")
    pub = signing.load_public_key(other["public_key_path"])
    wrong_trusted = [
        {
            "public_key": pub["public_key"],
            "scheme": pub.get("scheme", "ed25519"),
            "actor_id": "signer-1",
        }
    ]
    independent = ledger.AuditLedger.verify_anchor(
        anchor_path, trusted_keys=wrong_trusted, allow_reference=True
    )
    assert independent["ok"] is False
    codes = {err["code"] for err in independent["errors"]}
    assert "ledger_anchor_checkpoint_unknown_key" in codes
    assert "ledger_anchor_unknown_key" in codes
    report = audit.verify(wrong_trusted, allow_reference=True, anchor=anchor_path)
    assert report["ok"] is False


def test_anchor_detects_truncation_and_rewrite(tmp_path):
    audit, keys, trusted = _signed_ledger(tmp_path)
    anchor_path = tmp_path / "anchor.json"
    audit.export_anchor(
        signing_key=keys["secret_key_path"],
        scheme="auto",
        actor_id="signer-1",
        allow_reference=True,
        output=anchor_path,
    )
    # Truncate the local ledger below the anchored head.
    lines = audit.ledger_path.read_text(encoding="utf-8").splitlines()
    audit.ledger_path.write_text(lines[0] + "\n", encoding="utf-8")
    report = audit.verify(trusted, allow_reference=True, anchor=anchor_path)
    assert report["ok"] is False
    codes = {err["code"] for err in report["errors"]}
    assert "ledger_truncated" in codes
    assert "ledger_anchor_mismatch" in codes or "ledger_anchor_truncated" in codes

    # If the local ledger and local checkpoints are removed/rewritten but the
    # off-box anchor remains, consistency still fails closed.
    audit2, keys2, trusted2 = _signed_ledger(tmp_path / "second")
    anchor2 = tmp_path / "second" / "anchor.json"
    audit2.export_anchor(
        signing_key=keys2["secret_key_path"],
        scheme="auto",
        actor_id="signer-1",
        allow_reference=True,
        output=anchor2,
    )
    audit2.checkpoints_path.unlink()
    report2 = audit2.verify(trusted2, allow_reference=True, anchor=anchor2)
    assert report2["ok"] is False
    assert any(err["code"] == "ledger_anchor_mismatch" for err in report2["errors"])


def test_cli_ledger_anchor_export_verify_show(tmp_path, capsys):
    keys = signing.keygen(tmp_path / "keys", name="signer", scheme="auto")
    from civilization import identity as identity_module

    state = resolve_state_dir()
    identity_module.initialize(state, admin_id="admin")
    identity_module.create_principal("signer-1", roles=["reviewer"], caller_id="admin", state_dir=state)
    identity_module.add_trust_anchor(
        "admin", "signer-1", str(keys["public_key_path"]), state_dir=state
    )
    audit = ledger.AuditLedger(state, checkpoint_interval=0)
    audit.append("signer-1", "test.event", actor_kind="agent", payload={"n": 1})
    audit.append_checkpoint(
        "signer-1",
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    extra = ["--allow-reference-signatures"]
    anchor_path = tmp_path / "cli-anchor.json"
    code = cli_main(
        [
            "--json",
            *extra,
            "ledger",
            "anchor-export",
            "--signing-key",
            str(keys["secret_key_path"]),
            "--actor",
            "signer-1",
            "--output",
            str(anchor_path),
        ]
    )
    assert code == 0, capsys.readouterr().out
    exported = json.loads(capsys.readouterr().out)
    assert exported["status"] == "exported"
    assert exported["anchored_seq"] == 1

    code = cli_main(["--json", *extra, "ledger", "anchor-show", str(anchor_path)])
    assert code == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["anchored_seq"] == 1
    assert shown["verified"] is False

    code = cli_main(["--json", *extra, "ledger", "anchor-verify", str(anchor_path)])
    assert code == 0, capsys.readouterr().out
    verified = json.loads(capsys.readouterr().out)
    assert verified["ok"] is True

    code = cli_main(["--json", *extra, "ledger", "verify", "--anchor", str(anchor_path)])
    assert code == 0, capsys.readouterr().out
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # ledger head should now work (list_checkpoints was missing before Phase 2.5).
    code = cli_main(["--json", "ledger", "head"])
    assert code == 0
    head = json.loads(capsys.readouterr().out)
    assert head["checkpoints"] == 1


# ---------------------------------------------------------------------------
# Governance migration
# ---------------------------------------------------------------------------


def test_governance_policy_ttl_validation():
    policy = governance.policy_from_config({"mode": "governed", "approval_ttl_seconds": 120})
    assert policy["approval_ttl_seconds"] == 120
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"approval_ttl_seconds": -1})
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"approval_ttl_seconds": True})
    assert governance.validate_governance_section({"approval_ttl_seconds": "soon"})
    assert governance.validate_governance_section({"approval_ttl_seconds": -1})
    assert governance.validate_governance_section({"approval_ttl_seconds": 60}) == []


def test_migrate_dry_run_is_non_destructive(tmp_path):
    cfg = tmp_path / ".civilization.toml"
    original = '# keep this comment\nbase = "main"\n'
    cfg.write_text(original, encoding="utf-8")
    state = tmp_path / "state"
    result = governance.migrate_governance(
        target_mode="governed", apply=False, config_path=cfg, state_dir=state
    )
    assert result["status"] == "dry_run"
    assert result["dry_run"] is True
    assert result["applied"] is False
    assert result["from_mode"] == "legacy"
    assert result["target_mode"] == "governed"
    assert result["config_changed"] is True
    assert result["steps"]
    assert any(step["step"] == "switch_governance_mode" for step in result["steps"])
    assert cfg.read_text(encoding="utf-8") == original
    assert not (state / "identity").exists()
    assert not (state / "policies").exists()


def test_migrate_apply_is_safe_idempotent_and_audited(tmp_path):
    cfg = tmp_path / ".civilization.toml"
    original = '# keep this comment\nbase = "main"\n\n[governance]\nmode = "legacy"\n'
    cfg.write_text(original, encoding="utf-8")
    state = resolve_state_dir(str(tmp_path / "state"))
    result = governance.migrate_governance(
        target_mode="governed",
        apply=True,
        config_path=cfg,
        state_dir=state,
        admin_id="admin",
    )
    assert result["status"] == "migrated"
    assert result["applied"] is True
    assert result["bootstrap_admin"] == "admin"
    assert result["policy_record_version"] == governance.DEFAULT_APPROVAL_POLICY_VERSION
    text = cfg.read_text(encoding="utf-8")
    assert "# keep this comment" in text
    assert 'base = "main"' in text
    assert 'mode = "governed"' in text
    assert "approval_ttl_seconds = 86400" in text
    loaded = config.load_config(path=cfg)
    assert loaded["effective"]["governance"]["mode"] == "governed"
    assert identity.get_actor("admin", state) is not None
    assert (state / "policies" / f"{governance.APPROVAL_POLICY_ID}.json").is_file()
    entries = ledger.AuditLedger(state).list_entries()
    assert any(e["action"] == "governance.migrated" for e in entries)
    report = ledger.AuditLedger(state).verify()
    assert report["ok"] is True

    # Second apply must be a no-op (no config rewrite, no extra ledger event).
    before_text = cfg.read_text(encoding="utf-8")
    before_entries = len(ledger.AuditLedger(state).list_entries())
    again = governance.migrate_governance(
        target_mode="governed", apply=True, config_path=cfg, state_dir=state
    )
    assert again["status"] == "up_to_date"
    assert again["applied"] is False
    assert again["changed"] is False
    assert again["ledger_entry"] is None
    assert cfg.read_text(encoding="utf-8") == before_text
    assert len(ledger.AuditLedger(state).list_entries()) == before_entries


def test_migrate_strict_forces_reference_signatures_false(tmp_path):
    cfg = tmp_path / ".civilization.toml"
    cfg.write_text(
        '[governance]\nmode = "legacy"\nallow_reference_signatures = true\n', encoding="utf-8"
    )
    state = resolve_state_dir(str(tmp_path / "state"))
    result = governance.migrate_governance(
        target_mode="governed-strict", apply=True, config_path=cfg, state_dir=state
    )
    assert result["policy"]["strict"] is True
    assert result["policy"]["allow_reference_signatures"] is False
    loaded = config.load_config(path=cfg)
    assert loaded["effective"]["governance"]["mode"] == "governed-strict"
    assert loaded["effective"]["governance"]["allow_reference_signatures"] is False


def test_migrate_rejects_invalid_target_and_config(tmp_path):
    cfg = tmp_path / ".civilization.toml"
    cfg.write_text("this is not toml = = =\n", encoding="utf-8")
    with pytest.raises(governance.GovernanceError):
        governance.migrate_governance(target_mode="legacy", apply=False, config_path=cfg)
    with pytest.raises(governance.GovernanceError):
        governance.migrate_governance(target_mode="governed", apply=False, config_path=cfg)


def test_cli_governance_migrate_dry_run_and_apply(tmp_path, capsys):
    cfg = tmp_path / ".civilization.toml"
    cfg.write_text('base = "main"\n', encoding="utf-8")
    code = cli_main(
        ["--json", "governance", "migrate", "--config", str(cfg), "--dry-run"]
    )
    assert code == 0, capsys.readouterr().out
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "dry_run"
    assert 'base = "main"' == cfg.read_text(encoding="utf-8").strip()

    code = cli_main(
        [
            "--json",
            "governance",
            "migrate",
            "--config",
            str(cfg),
            "--apply",
            "--admin",
            "admin",
        ]
    )
    assert code == 0, capsys.readouterr().out
    applied = json.loads(capsys.readouterr().out)
    assert applied["status"] == "migrated"
    assert applied["applied"] is True
    loaded = config.load_config(path=cfg)
    assert loaded["effective"]["governance"]["mode"] == "governed"

    code = cli_main(["--json", "governance", "migrate", "--config", str(cfg), "--apply", "--dry-run"])
    assert code == 1
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Approval TTL and nonce / one-time-use
# ---------------------------------------------------------------------------


def test_approval_has_nonce_and_default_expiry(env):
    review = env.review()
    approval = env.approve(review=review)
    assert "nonce" in approval and len(approval["nonce"]) >= 8
    assert approval["nonce"] != approval["attestation_id"]
    assert "expires_at" in approval
    issued = datetime.fromisoformat(approval["issued_at"])
    expires = datetime.fromisoformat(approval["expires_at"])
    assert timedelta(seconds=86000) < (expires - issued) <= timedelta(
        seconds=governance.DEFAULT_APPROVAL_TTL_SECONDS
    )
    details = attestations.verify_approval_attestation(
        approval, review_attestation=review, policy=env.policy, state_dir=env.state_dir
    )
    assert details["attestation"]["nonce"] == approval["nonce"]
    # Both fields are recorded in the signed ledger event.
    entries = ledger.AuditLedger(env.state_dir).list_entries(action="approval.attested")
    assert len(entries) == 1
    payload = entries[0]["payload"]
    assert payload["nonce"] == approval["nonce"]
    assert payload["expires_at"] == approval["expires_at"]


def test_approval_custom_ttl_and_explicit_expiry(env):
    review = env.review()
    short = env.approve(review=review, ttl_seconds=120)
    issued = datetime.fromisoformat(short["issued_at"])
    expires = datetime.fromisoformat(short["expires_at"])
    assert expires - issued == timedelta(seconds=120)

    explicit = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0)
    other = env.approve(review=review, expires_at=explicit.isoformat())
    assert other["expires_at"] == explicit.isoformat()

    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(review=review, ttl_seconds=0)
    assert exc.value.code == "attestation_expiry_required"

    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with pytest.raises(attestations.AttestationError) as exc2:
        env.approve(review=review, expires_at=past)
    assert exc2.value.code == "attestation_invalid"


def test_approval_nonce_reuse_rejected(env):
    review = env.review()
    first = env.approve(review=review, nonce="fixed-nonce-0001")
    assert first["nonce"] == "fixed-nonce-0001"
    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(review=review, nonce="fixed-nonce-0001")
    assert exc.value.code == "attestation_nonce_reused"
    # Even if the on-disk attestation file is removed, the ledger remembers the nonce.
    path = env.state_dir / "attestations" / "approvals" / f"{first['attestation_id']}.json"
    assert path.is_file()
    path.unlink()
    with pytest.raises(attestations.AttestationError) as exc2:
        env.approve(review=review, nonce="fixed-nonce-0001")
    assert exc2.value.code == "attestation_nonce_reused"
    with pytest.raises(attestations.AttestationError):
        env.approve(review=review, nonce="bad")


def test_expired_approval_is_rejected_at_verify(env, monkeypatch):
    review = env.review()
    approval = env.approve(review=review, ttl_seconds=60)
    future = datetime.now(timezone.utc) + timedelta(seconds=120)
    monkeypatch.setattr(attestations, "_now_utc", lambda: future)
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_approval_attestation(
            approval, review_attestation=review, policy=env.policy, state_dir=env.state_dir
        )
    assert exc.value.code == "attestation_expired"


def test_approval_replay_after_publish_completed_is_rejected(env):
    review = env.review()
    approval = env.approve(review=review)
    digest = contracts.record_digest(approval)
    audit = ledger.AuditLedger(env.state_dir, checkpoint_interval=0)
    audit.append(
        "system:publisher",
        "publish.completed",
        actor_kind="system",
        subject_ids=[REPO, BRANCH],
        payload={
            "repo_name": REPO,
            "branch": BRANCH,
            "head_commit": HEAD,
            "attestations": {
                "approval_attestation_id": approval["attestation_id"],
                "approval_attestation_sha256": digest,
                "approval_nonce": approval["nonce"],
            },
        },
        allow_reference=bool(env.policy["allow_reference_signatures"]),
    )
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_approval_attestation(
            approval, review_attestation=review, policy=env.policy, state_dir=env.state_dir
        )
    assert exc.value.code == "attestation_replayed"
    with pytest.raises(attestations.AttestationError) as auth_exc:
        env.authorize(report=_report(), approval_attestation=approval)
    assert auth_exc.value.code in ("attestation_replayed", "approval_invalid")


def test_publish_authorization_exposes_nonce_and_expiry(env):
    review = env.review()
    approval = env.approve(review=review)
    auth = env.authorize(report=_report())
    assert auth["approval_nonce"] == approval["nonce"]
    assert auth["approval_expires_at"] == approval["expires_at"]
    assert auth["approval_attestation_id"] == approval["attestation_id"]


def test_approval_contract_allows_legacy_records_without_ttl_fields(env):
    review = env.review()
    approval = env.approve(review=review)
    legacy = {k: v for k, v in approval.items() if k not in ("nonce", "expires_at")}
    contracts.validate_contract("approval_attestation", legacy)
    # Fields are optional in the shipped schema too.
    schema = contracts.schema_for("approval_attestation")
    assert "nonce" not in schema["required"]
    assert "expires_at" not in schema["required"]


def test_cli_approve_parser_accepts_ttl_flags():
    parser = build_parser()
    args = parser.parse_args(
        ["approve", "target", "--ttl", "300", "--expires-at", "2030-01-01T00:00:00+00:00", "--nonce", "abcdefgh"]
    )
    assert args.ttl_seconds == 300
    assert args.expires_at == "2030-01-01T00:00:00+00:00"
    assert args.nonce == "abcdefgh"

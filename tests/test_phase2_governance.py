from __future__ import annotations

import json

import pytest

from civilization import contracts, governance, identity, ledger, signing
from civilization.storage import resolve_state_dir


@pytest.fixture
def state_dir(tmp_path):
    path = resolve_state_dir(str(tmp_path / "state"))
    identity.initialize(path, admin_id="admin")
    return path


def _keypair(tmp_path, name="signer"):
    return signing.keygen(tmp_path / "keys" / name, name=name, scheme="auto")


def _voter(state_dir, voter_id="vera", roles=("governance_voter",)):
    return identity.create_principal(
        voter_id, roles=list(roles), caller_id="admin", state_dir=state_dir
    )


def test_default_policy_is_legacy():
    policy = governance.policy_from_config(None)
    assert policy == {
        "mode": "legacy",
        "approval_policy_version": governance.DEFAULT_APPROVAL_POLICY_VERSION,
        "checkpoint_interval": governance.DEFAULT_CHECKPOINT_INTERVAL,
        "allow_reference_signatures": False,
        "approval_ttl_seconds": governance.DEFAULT_APPROVAL_TTL_SECONDS,
    }
    assert governance.requires_attestations(policy) is False
    summary = governance.governance_summary(policy)
    assert summary["mode"] == "legacy"
    assert summary["governed"] is False
    assert summary["strict"] is False


def test_policy_from_config_modes_and_validation():
    governed = governance.policy_from_config({"mode": "governed"})
    assert governed["mode"] == "governed"
    assert governance.requires_attestations(governed) is True
    strict = governance.policy_from_config({"mode": "governed-strict"})
    assert governance.governance_summary(strict)["strict"] is True
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"mode": "anarchy"})
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"mode": "governed-strict", "allow_reference_signatures": True})
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"unknown": 1})
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"checkpoint_interval": -1})
    with pytest.raises(governance.GovernanceError):
        governance.policy_from_config({"approval_policy_version": "   "})
    # governed-strict with reference crypto false is valid
    ok = governance.policy_from_config(
        {"mode": "governed-strict", "allow_reference_signatures": False, "checkpoint_interval": 0}
    )
    assert ok["checkpoint_interval"] == 0


def test_validate_governance_section_errors():
    assert governance.validate_governance_section({"mode": "legacy"}) == []
    assert governance.validate_governance_section("nope")
    assert governance.validate_governance_section({"mode": "bad"})
    assert governance.validate_governance_section({"mode": 7})
    assert governance.validate_governance_section({"checkpoint_interval": True})
    assert governance.validate_governance_section(
        {"mode": "governed-strict", "allow_reference_signatures": True}
    )


def test_governance_scope_sets_and_restores_policy():
    assert governance.current_policy()["mode"] == "legacy"
    policy = governance.policy_from_config({"mode": "governed", "checkpoint_interval": 3})
    with governance.governance_scope(policy) as active:
        assert active["mode"] == "governed"
        assert governance.current_policy()["mode"] == "governed"
        assert governance.current_policy()["checkpoint_interval"] == 3
    assert governance.current_policy()["mode"] == "legacy"
    with pytest.raises(governance.GovernanceError):
        with governance.governance_scope({"mode": "invalid"}):
            pass


def test_approval_policy_record_persists_and_is_idempotent(state_dir):
    policy = governance.policy_from_config({"mode": "governed"})
    record = governance.approval_policy_record(policy, state_dir=state_dir)
    contracts.validate_contract("policy", record)
    assert record["id"] == governance.APPROVAL_POLICY_ID
    assert record["version"] == governance.DEFAULT_APPROVAL_POLICY_VERSION
    assert any(rule["rule"] == "human_approval_required" and rule["value"] is True for rule in record["rules"])
    by_rule = {rule["rule"]: rule["value"] for rule in record["rules"]}
    assert by_rule["signed_attestations_required"] is True
    assert by_rule["reviewer_must_differ_from_approver"] is True
    assert by_rule["builder_reviewer_cannot_approve"] is True
    assert by_rule["reference_signatures_allowed"] is False
    assert record["digest"] == contracts.record_digest(record["rules"])
    path = state_dir / "policies" / f"{governance.APPROVAL_POLICY_ID}.json"
    assert path.exists()
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk == record
    again = governance.approval_policy_record(policy, state_dir=state_dir)
    assert again["created_at"] == record["created_at"]
    assert again["digest"] == record["digest"]


def test_approval_policy_record_not_persisted_when_disabled(state_dir):
    policy = governance.policy_from_config({"mode": "legacy"})
    record = governance.approval_policy_record(policy, state_dir=state_dir, persist=False)
    assert not (state_dir / "policies" / f"{governance.APPROVAL_POLICY_ID}.json").exists()
    assert record["governance_mode"] == "legacy"


def test_record_policy_decision_allow_persists_and_ledgers(state_dir):
    policy = governance.policy_from_config({"mode": "governed"})
    result = governance.record_policy_decision(
        policy,
        actor_id="admin",
        subject_ids=["branch:feat/x"],
        decision="allow",
        input_data={"head": "a" * 40},
        rationale="reviewed",
        state_dir=state_dir,
    )
    record = result["record"]
    contracts.validate_contract("policy_decision", record)
    assert record["decision"] == "allow"
    assert record["policy_version"] == governance.DEFAULT_APPROVAL_POLICY_VERSION
    assert record["input_hash"] == contracts.record_digest({"head": "a" * 40})
    assert record["rationale"] == "reviewed"
    path = state_dir / "policies" / "decisions" / f"{record['id']}.json"
    assert path.exists()
    entry = result["ledger_entry"]
    assert entry["action"] == "policy.decision"
    assert entry["actor_kind"] == "system"
    assert entry["subject_ids"] == ["branch:feat/x"]
    assert entry["payload"]["decision"] == "allow"
    assert entry["payload"]["record_sha256"] == contracts.record_digest(record)
    assert entry["payload"]["requested_actor_id"] is None
    audit = ledger.AuditLedger(state_dir, checkpoint_interval=0)
    assert audit.verify()["ok"] is True


def test_record_policy_decision_deny_and_type_validation(state_dir):
    policy = governance.policy_from_config({"mode": "governed"})
    deny = governance.record_policy_decision(
        policy,
        actor_id="admin",
        subject_ids=["x"],
        decision="deny",
        input_data=None,
        state_dir=state_dir,
    )
    assert deny["record"]["decision"] == "deny"
    assert deny["record"]["input_hash"] == contracts.record_digest({})
    with pytest.raises(governance.GovernanceError):
        governance.record_policy_decision(
            policy, actor_id="admin", subject_ids=["x"], decision="maybe", input_data={}, state_dir=state_dir
        )
    with pytest.raises(governance.GovernanceError):
        governance.record_policy_decision(
            policy, actor_id="admin", subject_ids=[], decision="allow", input_data={}, state_dir=state_dir
        )


def test_record_policy_decision_unsafe_actor_id_sanitized(state_dir):
    policy = governance.policy_from_config({"mode": "governed"})
    result = governance.record_policy_decision(
        policy,
        actor_id="../../etc/passwd",
        subject_ids=["x"],
        decision="allow",
        input_data={},
        state_dir=state_dir,
    )
    assert result["record"]["actor_id"] == "system:anonymous"
    assert result["ledger_entry"]["payload"]["requested_actor_id"] == "../../etc/passwd"


def test_record_policy_decision_signed(tmp_path, state_dir):
    keys = _keypair(tmp_path, "decision-signer")
    policy = governance.policy_from_config({"mode": "governed"})
    result = governance.record_policy_decision(
        policy,
        actor_id="admin",
        subject_ids=["x"],
        decision="allow",
        input_data={"k": 1},
        state_dir=state_dir,
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    record = result["record"]
    assert "signature" in record
    message = contracts.canonical_bytes(
        {key: value for key, value in record.items() if key != "signature"}
    )
    verified = signing.verify_bytes(
        message,
        record["signature"],
        keys["public_key_path"],
        allow_reference=True,
    )
    assert verified["valid"] is True


def test_create_proposal_requires_authorized_voter(state_dir):
    with pytest.raises(identity.AuthorizationError):
        governance.create_proposal("ghost", "Title", state_dir=state_dir)
    _voter(state_dir)
    proposal = governance.create_proposal("vera", "Adopt policy", description="d", subject_ids=["p1"], state_dir=state_dir)
    contracts.validate_contract("proposal", proposal)
    assert proposal["status"] == "open"
    assert proposal["proposer"] == "vera"
    assert governance.get_proposal(proposal["id"], state_dir) == proposal
    assert governance.get_proposal("prop-missing", state_dir) is None
    audit = ledger.AuditLedger(state_dir, checkpoint_interval=0)
    entries = audit.list_entries()
    assert entries[-1]["action"] == "governance.proposal"
    assert entries[-1]["subject_ids"] == [proposal["id"]]
    with pytest.raises(governance.GovernanceError):
        governance.create_proposal("vera", "   ", state_dir=state_dir)


def test_proposal_corrupt_file_fails_closed(state_dir):
    _voter(state_dir)
    proposal = governance.create_proposal("vera", "Title", state_dir=state_dir)
    path = state_dir / "governance" / "proposals" / f"{proposal['id']}.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(governance.GovernanceError):
        governance.get_proposal(proposal["id"], state_dir)


def test_cast_vote_and_tally(state_dir):
    _voter(state_dir, "vera")
    _voter(state_dir, "victor")
    proposal = governance.create_proposal("vera", "Adopt", state_dir=state_dir)
    first = governance.cast_vote("vera", proposal["id"], "yes", rationale="ok", state_dir=state_dir)
    governance.cast_vote("victor", proposal["id"], "no", weight=2, state_dir=state_dir)
    contracts.validate_contract("vote", first["vote"])
    assert first["vote"]["choice"] == "yes"
    assert first["vote"]["rationale"] == "ok"
    assert first["ledger_entry"]["action"] == "governance.vote"
    tally = governance.tally_votes(proposal["id"], state_dir)
    assert tally == {"yes": 1, "no": 2, "abstain": 0, "voters": 2}
    # A later vote by the same voter replaces their earlier vote.
    governance.cast_vote("vera", proposal["id"], "abstain", state_dir=state_dir)
    tally = governance.tally_votes(proposal["id"], state_dir)
    assert tally == {"yes": 0, "no": 2, "abstain": 1, "voters": 2}


def test_cast_vote_validation_and_unknown_proposal(state_dir):
    _voter(state_dir, "vera")
    proposal = governance.create_proposal("vera", "Adopt", state_dir=state_dir)
    with pytest.raises(governance.GovernanceError):
        governance.cast_vote("vera", "prop-missing", "yes", state_dir=state_dir)
    with pytest.raises(governance.GovernanceError):
        governance.cast_vote("vera", proposal["id"], "maybe", state_dir=state_dir)
    with pytest.raises(governance.GovernanceError):
        governance.cast_vote("vera", proposal["id"], "yes", weight=-1, state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        governance.cast_vote("ghost", proposal["id"], "yes", state_dir=state_dir)


def test_closed_proposal_rejects_votes(state_dir):
    _voter(state_dir, "vera")
    proposal = governance.create_proposal("vera", "Adopt", state_dir=state_dir)
    path = state_dir / "governance" / "proposals" / f"{proposal['id']}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["status"] = "accepted"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(governance.GovernanceError) as exc_info:
        governance.cast_vote("vera", proposal["id"], "yes", state_dir=state_dir)
    assert exc_info.value.code == "governance_closed"


def test_vote_signed_in_ledger(tmp_path, state_dir):
    _voter(state_dir, "vera")
    keys = _keypair(tmp_path, "voter-key")
    identity.add_trust_anchor("admin", "vera", str(keys["public_key_path"]), state_dir=state_dir)
    proposal = governance.create_proposal("vera", "Adopt", state_dir=state_dir)
    result = governance.cast_vote(
        "vera",
        proposal["id"],
        "yes",
        state_dir=state_dir,
        signing_key=keys["secret_key_path"],
        scheme="auto",
        allow_reference=True,
    )
    assert "signature" in result["vote"]
    verified = signing.verify_bytes(
        contracts.canonical_bytes(
            {key: value for key, value in result["vote"].items() if key != "signature"}
        ),
        result["vote"]["signature"],
        keys["public_key_path"],
        allow_reference=True,
    )
    assert verified["valid"] is True
    assert "signature" in result["ledger_entry"]
    report = ledger.AuditLedger(state_dir, checkpoint_interval=0).verify(
        identity.trusted_keys(state_dir), allow_reference=True
    )
    assert report["ok"] is True
    assert report["signed_entries"] >= 1


def test_tally_ignores_corrupt_vote_files(state_dir):
    _voter(state_dir, "vera")
    proposal = governance.create_proposal("vera", "Adopt", state_dir=state_dir)
    governance.cast_vote("vera", proposal["id"], "yes", state_dir=state_dir)
    votes_dir = state_dir / "governance" / "votes"
    (votes_dir / "corrupt.json").write_text("{bad", encoding="utf-8")
    tally = governance.tally_votes(proposal["id"], state_dir)
    assert tally["yes"] == 1
    assert tally["voters"] == 1

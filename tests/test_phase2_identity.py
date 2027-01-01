from __future__ import annotations

import json

import pytest

from civilization import contracts, identity, ledger, signing
from civilization.storage import resolve_state_dir


@pytest.fixture
def state_dir(tmp_path):
    path = resolve_state_dir(str(tmp_path / "state"))
    identity.initialize(path, admin_id="admin")
    return path


def _keypair(tmp_path, name):
    return signing.keygen(tmp_path / "keys" / name, name=name, scheme="auto")


def test_initialize_creates_roles_permissions_and_trust(state_dir):
    stores = identity._stores(state_dir)
    for perm_id in identity.PERMISSION_DEFINITIONS:
        assert stores["permission"].get(perm_id) is not None
    for role_id in identity.ROLE_DEFINITIONS:
        assert stores["role"].get(role_id) is not None
    store = identity.load_trust_store(state_dir)
    assert store["anchors"] == []
    assert identity.get_actor("admin", state_dir)["roles"] == ["administrator"]


def test_initialize_cannot_bootstrap_second_admin(state_dir):
    with pytest.raises(identity.IdentityError):
        identity.initialize(state_dir, admin_id="admin2")


def test_initialize_rejects_non_admin_existing_actor(state_dir):
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    with pytest.raises(identity.IdentityError):
        identity.initialize(state_dir, admin_id="alice")


def test_create_principal_requires_human_admin_caller(state_dir):
    with pytest.raises(identity.AuthorizationError):
        identity.create_principal("nobody", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.create_principal("alice", caller_id="alice", state_dir=state_dir)
    rec = identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    assert rec["id"] == "alice"
    assert rec["kind"] == "human"
    assert rec["status"] == "active"
    contracts.validate_contract("principal", rec)


def test_create_agent_requires_human_owner_and_admin_caller(state_dir):
    with pytest.raises(identity.IdentityError):
        identity.create_agent("svc-1", owner="missing", caller_id="admin", state_dir=state_dir)
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.create_agent("svc-1", owner="alice", caller_id="alice", state_dir=state_dir)
    rec = identity.create_agent(
        "svc-1", owner="alice", caller_id="admin", roles=["builder"], state_dir=state_dir
    )
    assert rec["owner"] == "alice"
    assert rec["kind"] == "agent"
    contracts.validate_contract("agent", rec)


def test_agent_cannot_hold_human_only_role(state_dir):
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    with pytest.raises(identity.IdentityError):
        identity.create_agent(
            "svc-bad",
            owner="alice",
            caller_id="admin",
            roles=["human_approver"],
            state_dir=state_dir,
        )


def test_human_cannot_hold_builder_role(state_dir):
    with pytest.raises(identity.IdentityError):
        identity.create_principal("alice", roles=["builder"], caller_id="admin", state_dir=state_dir)


def test_assign_role_self_modification_denied(state_dir):
    identity.create_principal("alice", roles=["reviewer", "governance_voter"], caller_id="admin", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.assign_role("admin", "admin", "human_approver", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.assign_role("alice", "alice", "reviewer", state_dir=state_dir)
    updated = identity.assign_role("admin", "alice", "human_approver", state_dir=state_dir)
    assert "human_approver" in updated["roles"]
    updated = identity.assign_role("admin", "alice", "human_approver", remove=True, state_dir=state_dir)
    assert "human_approver" not in updated["roles"]


def test_agent_cannot_change_own_role_or_status(state_dir):
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    identity.create_agent("svc-1", owner="alice", caller_id="admin", roles=["builder"], state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.assign_role("svc-1", "svc-1", "reviewer", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.set_status("svc-1", "svc-1", "active", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.set_quotas("svc-1", "svc-1", {"max_actions_per_day": 1}, state_dir=state_dir)


def test_set_status_lifecycle(state_dir):
    identity.create_principal("bob", caller_id="admin", state_dir=state_dir)
    for status in ("suspended", "retired", "active"):
        rec = identity.set_status("admin", "bob", status, state_dir=state_dir)
        assert rec["status"] == status
    with pytest.raises(identity.IdentityError):
        identity.set_status("admin", "bob", "zombie", state_dir=state_dir)
    # Self-status change denied
    with pytest.raises(identity.AuthorizationError):
        identity.set_status("admin", "admin", "suspended", state_dir=state_dir)


def test_set_quotas_self_modification_denied(state_dir):
    identity.create_principal("erin", caller_id="admin", state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.set_quotas("erin", "erin", {"max_publishes_per_day": 5}, state_dir=state_dir)
    updated = identity.set_quotas(
        "admin", "erin", {"max_publishes_per_day": 5}, state_dir=state_dir
    )
    assert updated["quotas"] == {"max_publishes_per_day": 5}
    with pytest.raises(identity.IdentityError):
        identity.set_quotas("admin", "erin", {"unknown_quota": 1}, state_dir=state_dir)


def test_key_ref_registers_public_metadata_only(tmp_path, state_dir):
    identity.create_principal("frank", caller_id="admin", state_dir=state_dir)
    keys = _keypair(tmp_path, "frank")
    rec = identity.add_key_ref("admin", "frank", str(keys["public_key_path"]), state_dir=state_dir)
    assert rec["key_refs"][0]["fingerprint"] == keys["fingerprint"]
    stored = json.dumps(rec)
    assert "secret" not in stored.lower()
    assert "public_key_b64" not in stored
    # Refuses a secret key file
    with pytest.raises(identity.IdentityError):
        identity.add_key_ref("admin", "frank", str(keys["secret_key_path"]), state_dir=state_dir)
    # Duplicate rejected
    with pytest.raises(identity.IdentityError):
        identity.add_key_ref("admin", "frank", str(keys["public_key_path"]), state_dir=state_dir)


def test_trust_anchor_separate_from_actor_record(tmp_path, state_dir):
    identity.create_principal("grace", caller_id="admin", state_dir=state_dir)
    keys = _keypair(tmp_path, "grace")
    identity.add_trust_anchor("admin", "grace", str(keys["public_key_path"]), state_dir=state_dir)
    trusted = identity.trusted_keys(state_dir, actor_id="grace")
    assert any(a["fingerprint"] == keys["fingerprint"] for a in trusted)
    # Trust anchor is not stored inside the actor record.
    actor = identity.get_actor("grace", state_dir)
    assert "public_key_b64" not in json.dumps(actor)
    # Only administrators may mutate trust anchors.
    with pytest.raises(identity.AuthorizationError):
        identity.add_trust_anchor("grace", "grace", str(keys["public_key_path"]), state_dir=state_dir)
    # Agent cannot manage trust root.
    identity.create_agent("svc-t", owner="grace", caller_id="admin", roles=["builder"], state_dir=state_dir)
    with pytest.raises(identity.AuthorizationError):
        identity.revoke_trust_anchor("svc-t", keys["fingerprint"], state_dir=state_dir)


def test_trust_revoke(tmp_path, state_dir):
    identity.create_principal("heidi", caller_id="admin", state_dir=state_dir)
    keys = _keypair(tmp_path, "heidi")
    identity.add_trust_anchor("admin", "heidi", str(keys["public_key_path"]), state_dir=state_dir)
    result = identity.revoke_trust_anchor("admin", keys["fingerprint"], state_dir=state_dir)
    assert result["count"] == 1
    assert identity.trusted_keys(state_dir, actor_id="heidi") == []
    # Revoked anchors still listed when requested, flagged revoked
    all_keys = identity.trusted_keys(state_dir, actor_id="heidi", include_revoked=True)
    assert all_keys and all_keys[0]["status"] == "revoked"
    with pytest.raises(identity.IdentityError):
        identity.revoke_trust_anchor("admin", keys["fingerprint"], state_dir=state_dir)


def test_approval_roles_denied_separation_of_duties(state_dir):
    identity.create_principal(
        "rebecca",
        roles=["reviewer", "human_approver"],
        caller_id="admin",
        state_dir=state_dir,
    )
    dec = identity.evaluate_authorization("rebecca", "approval.sign", state_dir=state_dir)
    assert not dec["allowed"]
    assert dec["reason"] == "separation_of_duties"


def test_self_approval_denied_by_context(state_dir):
    identity.create_principal("zoe", roles=["human_approver"], caller_id="admin", state_dir=state_dir)
    ok = identity.evaluate_authorization("zoe", "approval.sign", state_dir=state_dir)
    assert ok["allowed"], ok
    dec = identity.evaluate_authorization(
        "zoe",
        "approval.sign",
        state_dir=state_dir,
        context={"builder_actor_id": "zoe"},
    )
    assert not dec["allowed"]
    assert dec["reason"] == "self_approval_denied"
    dec2 = identity.evaluate_authorization(
        "zoe",
        "publish.execute",
        state_dir=state_dir,
        context={"reviewer_actor_id": "zoe"},
    )
    assert not dec2["allowed"]
    assert dec2["reason"] == "self_approval_denied"


def test_agent_denied_approval_permissions(state_dir):
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    identity.create_agent("svc-1", owner="alice", caller_id="admin", roles=["reviewer"], state_dir=state_dir)
    dec = identity.evaluate_authorization("svc-1", "approval.sign", state_dir=state_dir)
    assert not dec["allowed"]


def test_inactive_actor_denied(state_dir):
    identity.create_principal("bob", roles=["human_approver"], caller_id="admin", state_dir=state_dir)
    identity.set_status("admin", "bob", "suspended", state_dir=state_dir)
    dec = identity.evaluate_authorization("bob", "approval.sign", state_dir=state_dir)
    assert not dec["allowed"]
    assert dec["reason"].startswith("actor_inactive")


def test_quota_exceeded_denies_publish(state_dir):
    identity.create_principal(
        "lea",
        roles=["human_approver"],
        quotas={"max_publishes_per_day": 1},
        caller_id="admin",
        state_dir=state_dir,
    )
    assert identity.evaluate_authorization("lea", "publish.execute", state_dir=state_dir)["allowed"]
    audit = ledger.AuditLedger(state_dir, checkpoint_interval=0)
    audit.append("lea", "publish.completed", actor_kind="human", payload={"repo": "demo"})
    dec = identity.evaluate_authorization("lea", "publish.execute", state_dir=state_dir)
    assert not dec["allowed"]
    assert dec["reason"] == "quota_exceeded:max_publishes_per_day"
    assert dec["quota_limit"] == 1


def test_quota_usage_counts_only_recent_actions(state_dir):
    identity.create_principal("mike", caller_id="admin", state_dir=state_dir)
    audit = ledger.AuditLedger(state_dir, checkpoint_interval=0)
    for i in range(3):
        audit.append("mike", "run.started", actor_kind="human", payload={"i": i})
    audit.append("mike", "run.completed", actor_kind="human", payload={"i": 0})
    usage = identity.quota_usage("mike", state_dir=state_dir)
    assert usage["max_actions_per_day"] == 4
    assert usage["max_concurrent_runs"] == 2


def test_unknown_actor_authorization_denied(state_dir):
    dec = identity.evaluate_authorization("ghost", "ledger.read", state_dir=state_dir)
    assert not dec["allowed"]
    assert dec["reason"] == "actor_not_found"
    with pytest.raises(identity.IdentityError):
        identity.require_actor("ghost", state_dir)


def test_validate_registry_ok_and_detects_bad_anchor(tmp_path, state_dir):
    identity.create_principal("karl", caller_id="admin", state_dir=state_dir)
    result = identity.validate_registry(state_dir)
    assert result["ok"] is True
    assert result["actors"] == 2
    # Corrupt an anchor reference
    store = identity.load_trust_store(state_dir)
    keys = _keypair(tmp_path, "karl")
    identity.add_trust_anchor("admin", "karl", str(keys["public_key_path"]), state_dir=state_dir)
    store = identity.load_trust_store(state_dir)
    store["anchors"][0]["actor_id"] = "ghost"
    identity._save_trust_store(store, state_dir)
    result = identity.validate_registry(state_dir)
    assert result["ok"] is False
    assert any("unknown actor" in err for err in result["errors"])


def test_key_ref_self_registration_allowed_for_human_but_not_agent(tmp_path, state_dir):
    identity.create_principal("nina", roles=["administrator"], caller_id="admin", state_dir=state_dir)
    keys = _keypair(tmp_path, "nina")
    # Humans may register their own public key metadata.
    rec = identity.add_key_ref("nina", "nina", str(keys["public_key_path"]), state_dir=state_dir)
    assert rec["key_refs"][0]["fingerprint"] == keys["fingerprint"]
    # Agents may not register their own key metadata.
    identity.create_agent("svc-k", owner="nina", caller_id="nina", roles=["builder"], state_dir=state_dir)
    keys2 = _keypair(tmp_path, "svc-k")
    with pytest.raises(identity.AuthorizationError):
        identity.add_key_ref("svc-k", "svc-k", str(keys2["public_key_path"]), state_dir=state_dir)


def test_list_actors_and_filters(state_dir):
    identity.create_principal("alice", caller_id="admin", state_dir=state_dir)
    identity.create_agent("svc-1", owner="alice", caller_id="admin", roles=["builder"], state_dir=state_dir)
    all_actors = identity.list_actors(state_dir)
    ids = {a["id"] for a in all_actors}
    assert {"admin", "alice", "svc-1"} <= ids
    humans = identity.list_actors(state_dir, kind="human")
    assert {a["id"] for a in humans} == {"admin", "alice"}
    agents = identity.list_actors(state_dir, kind="agent")
    assert {a["id"] for a in agents} == {"svc-1"}

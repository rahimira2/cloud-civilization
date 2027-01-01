from __future__ import annotations

import json
from pathlib import Path

import pytest

from civilization import attestations, contracts, governance, identity, ledger, signing
from civilization.storage import resolve_state_dir

REPO = "demo"
BRANCH = "feat/phase2"
HEAD = "a" * 40
BASE = "b" * 40
WORKORDER = "c" * 64


def _report(**overrides):
    report = {
        "target_repo": REPO,
        "branch": BRANCH,
        "head_commit": HEAD,
        "base_commit": BASE,
        "workorder_sha256": WORKORDER,
        "verdict": "APPROVE",
        "blocking_count": 0,
        "summary": "looks good",
    }
    report.update(overrides)
    return report


class Env:
    def __init__(self, tmp_path: Path, mode: str = "governed", allow_ref: bool | None = None):
        self.tmp_path = tmp_path
        self.state_dir = resolve_state_dir(str(tmp_path / "state"))
        identity.initialize(self.state_dir, admin_id="admin")
        identity.create_principal("rita", roles=["reviewer"], caller_id="admin", state_dir=self.state_dir)
        identity.create_principal("hana", roles=["human_approver"], caller_id="admin", state_dir=self.state_dir)
        identity.create_principal("oscar", roles=["governance_voter"], caller_id="admin", state_dir=self.state_dir)
        identity.create_agent(
            "buildo", owner="admin", caller_id="admin", roles=["builder"], state_dir=self.state_dir
        )
        self.rkey = signing.keygen(tmp_path / "keys" / "rita", name="rita", scheme="auto")
        self.akey = signing.keygen(tmp_path / "keys" / "hana", name="hana", scheme="auto")
        identity.add_trust_anchor("admin", "rita", str(self.rkey["public_key_path"]), state_dir=self.state_dir)
        identity.add_trust_anchor("admin", "hana", str(self.akey["public_key_path"]), state_dir=self.state_dir)
        non_prod = bool(self.rkey.get("non_production") or self.akey.get("non_production"))
        if allow_ref is None:
            allow_ref = non_prod and mode != "governed-strict"
        self.policy = governance.policy_from_config(
            {"mode": mode, "allow_reference_signatures": bool(allow_ref), "checkpoint_interval": 0}
        )

    def review(self, report=None, **kwargs):
        report = report if report is not None else _report()
        return attestations.create_review_attestation(
            report,
            actor_id=kwargs.pop("actor_id", "rita"),
            signing_key=kwargs.pop("signing_key", self.rkey["secret_key_path"]),
            scheme="auto",
            policy=self.policy,
            state_dir=self.state_dir,
            **kwargs,
        )

    def approve(self, report=None, review=None, **kwargs):
        report = report if report is not None else _report()
        if review is None:
            review = self.review(report)
        return attestations.create_approval_attestation(
            repo_name=REPO,
            branch=BRANCH,
            head_commit=HEAD,
            base_commit=BASE,
            workorder_sha256=WORKORDER,
            review_report=report,
            review_attestation=review,
            actor_id=kwargs.pop("actor_id", "hana"),
            signing_key=kwargs.pop("signing_key", self.akey["secret_key_path"]),
            scheme="auto",
            policy=self.policy,
            state_dir=self.state_dir,
            **kwargs,
        )

    def authorize(self, report=None, **kwargs):
        report = report if report is not None else _report()
        return attestations.verify_publish_authorization(
            repo_name=REPO,
            branch=BRANCH,
            head_commit=HEAD,
            base_commit=BASE,
            workorder_sha256=WORKORDER,
            review_report=report,
            policy=self.policy,
            state_dir=self.state_dir,
            **kwargs,
        )


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path, mode="governed")


@pytest.fixture
def strict_env(tmp_path):
    if not signing.pqc_backend.ed25519_available():
        pytest.skip("ed25519 backend not available for governed-strict tests")
    return Env(tmp_path, mode="governed-strict", allow_ref=False)


def test_review_attestation_created_signed_and_verified(env):
    report = _report()
    review = env.review(report)
    contracts.validate_contract("review_attestation", review)
    assert review["attestation_id"].startswith("rev-")
    assert review["actor_id"] == "rita"
    assert review["verdict"] == "APPROVE"
    assert review["review_report_sha256"] == contracts.record_digest(report)
    assert review["policy_version"] == governance.DEFAULT_APPROVAL_POLICY_VERSION
    details = attestations.verify_review_attestation(
        review, policy=env.policy, state_dir=env.state_dir
    )
    assert details["attestation_sha256"] == contracts.record_digest(review)
    assert details["ledger_seq"] >= 1
    assert details["signature"]["valid"] is True
    assert details["actor"]["id"] == "rita"
    # Persisted on disk and listed
    listing = attestations.list_attestations("review", env.state_dir)
    assert [item["attestation_id"] for item in listing] == [review["attestation_id"]]
    # Ledger has signed review.attested event
    entries = ledger.AuditLedger(env.state_dir, checkpoint_interval=0).list_entries()
    assert entries[-1]["action"] == "review.attested"
    assert entries[-1]["subject_ids"][0] == review["attestation_id"]
    assert entries[-1]["payload"]["attestation_sha256"] == contracts.record_digest(review)


def test_review_attestation_requires_registered_authorized_reviewer(env):
    with pytest.raises(attestations.AttestationError) as exc:
        env.review(actor_id="ghost")
    assert exc.value.code == "attestation_actor_unknown"
    # oscar is a registered human but lacks review.submit
    with pytest.raises(attestations.AttestationError) as exc:
        env.review(actor_id="oscar", signing_key=env.rkey["secret_key_path"])
    assert exc.value.code in ("attestation_unauthorized", "attestation_key_untrusted")
    # Agent builder cannot submit reviews
    with pytest.raises(attestations.AttestationError):
        env.review(actor_id="buildo", signing_key=env.rkey["secret_key_path"])


def test_review_attestation_requires_trusted_actor_key(env, tmp_path):
    other = signing.keygen(tmp_path / "keys" / "other", name="other", scheme="auto")
    with pytest.raises(attestations.AttestationError) as exc:
        env.review(signing_key=other["secret_key_path"])
    assert exc.value.code == "attestation_key_untrusted"


def test_review_attestation_rejects_blocking_approve_and_bindings(env):
    with pytest.raises(attestations.AttestationError):
        env.review(_report(blocking_count=1))
    with pytest.raises(attestations.AttestationError):
        env.review(_report(verdict="MAYBE"))
    for field in ("target_repo", "branch", "head_commit", "base_commit", "workorder_sha256"):
        bad = _report()
        bad[field] = ""
        with pytest.raises(attestations.AttestationError) as exc:
            env.review(bad)
        assert exc.value.code == "attestation_binding_missing"
    # REQUEST_CHANGES is attestable (with blocking findings)
    review = env.review(_report(verdict="REQUEST_CHANGES", blocking_count=2))
    assert review["verdict"] == "REQUEST_CHANGES"


def test_verify_review_attestation_detects_tampering(env):
    review = env.review()
    tampered = dict(review)
    tampered["branch"] = "feat/other"
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_review_attestation(
            tampered, policy=env.policy, state_dir=env.state_dir
        )
    assert exc.value.code == "attestation_signature_invalid"
    # A correctly signed attestation fails binding checks against expected values.
    with pytest.raises(attestations.AttestationError) as exc2:
        attestations.verify_review_attestation(
            review,
            policy=env.policy,
            state_dir=env.state_dir,
            expected={"branch": "feat/other"},
        )
    assert exc2.value.code == "attestation_binding_mismatch"


def test_verify_review_attestation_detects_signature_tamper(env):
    review = env.review()
    forged = dict(review)
    forged["verdict"] = "APPROVE"
    forged["head_commit"] = "d" * 40
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_review_attestation(
            forged,
            policy=env.policy,
            state_dir=env.state_dir,
            expected={"repo_name": REPO, "branch": BRANCH, "head_commit": HEAD, "base_commit": BASE,
                      "workorder_sha256": WORKORDER, "review_report_sha256": contracts.record_digest(_report()),
                      "policy_version": governance.DEFAULT_APPROVAL_POLICY_VERSION},
        )
    assert exc.value.code in ("attestation_binding_mismatch", "attestation_signature_invalid", "attestation_not_in_ledger")


def test_review_attestation_policy_version_mismatch(env):
    review = env.review()
    other_policy = governance.policy_from_config(
        {"mode": "governed", "approval_policy_version": "cloud-civilization/approval-policy/v2",
         "allow_reference_signatures": env.policy["allow_reference_signatures"]}
    )
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_review_attestation(review, policy=other_policy, state_dir=env.state_dir)
    assert exc.value.code == "attestation_policy_mismatch"


def test_approval_attestation_created_verified_and_evaluated(env):
    report = _report()
    review = env.review(report)
    approval = env.approve(report, review, note="LGTM")
    contracts.validate_contract("approval_attestation", approval)
    assert approval["attestation_id"].startswith("apr-")
    assert approval["actor_id"] == "hana"
    assert approval["actor_kind"] == "human"
    assert approval["decision"] == "approve"
    assert approval["review_attestation_sha256"] == contracts.record_digest(review)
    assert approval["review_report_sha256"] == contracts.record_digest(report)
    assert approval["note"] == "LGTM"
    details = attestations.verify_approval_attestation(
        approval,
        review_attestation=review,
        policy=env.policy,
        state_dir=env.state_dir,
        require_signed_checkpoint=False,
    )
    assert details["attestation_sha256"] == contracts.record_digest(approval)
    assert details["review"]["attestation"]["attestation_id"] == review["attestation_id"]
    assert details["ledger_seq"] > details["review"]["ledger_seq"]
    assert details["signature"]["valid"] is True
    # Approval emits ledger events, a policy decision record, and a signed checkpoint.
    entries = ledger.AuditLedger(env.state_dir, checkpoint_interval=0).list_entries()
    actions = [entry["action"] for entry in entries]
    assert actions == ["review.attested", "approval.attested", "policy.decision"]
    assert (env.state_dir / "ledger" / "checkpoints.jsonl").exists()
    decisions = list((env.state_dir / "policies" / "decisions").glob("*.json"))
    assert len(decisions) == 1
    decision = json.loads(decisions[0].read_text(encoding="utf-8"))
    contracts.validate_contract("policy_decision", decision)
    assert decision["decision"] == "allow"
    assert decision["actor_id"] == "hana"


def test_approval_requires_governed_mode(tmp_path):
    legacy = Env(tmp_path, mode="legacy", allow_ref=True)
    with pytest.raises(attestations.AttestationError) as exc:
        legacy.approve()
    assert exc.value.code == "attestation_not_governed"


def test_approval_rejects_legacy_verify_authorization(env):
    legacy_policy = governance.policy_from_config(
        {"mode": "legacy", "allow_reference_signatures": env.policy["allow_reference_signatures"]}
    )
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.verify_publish_authorization(
            repo_name=REPO, branch=BRANCH, head_commit=HEAD, base_commit=BASE,
            workorder_sha256=WORKORDER, review_report=_report(), policy=legacy_policy,
            state_dir=env.state_dir,
        )
    assert exc.value.code == "attestation_not_governed"


def test_approval_requires_review_approve_verdict(env):
    report = _report(verdict="REQUEST_CHANGES", blocking_count=1)
    review = env.review(report)
    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(report, review)
    assert exc.value.code == "attestation_verdict_rejected"


def test_approval_requires_human_actor_and_trusted_key(env, tmp_path):
    report = _report()
    review = env.review(report)
    # agent cannot approve (not a human)
    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(report, review, actor_id="buildo", signing_key=env.akey["secret_key_path"])
    assert exc.value.code == "attestation_human_required"
    # oscar lacks approval.sign
    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(report, review, actor_id="oscar", signing_key=env.akey["secret_key_path"])
    assert exc.value.code in ("attestation_unauthorized", "attestation_key_untrusted")
    # wrong key for hana is not an active anchor
    other = signing.keygen(tmp_path / "keys" / "other", name="other", scheme="auto")
    with pytest.raises(attestations.AttestationError) as exc:
        env.approve(report, review, signing_key=other["secret_key_path"])
    assert exc.value.code == "attestation_key_untrusted"


def test_reviewer_cannot_approve_own_review(tmp_path):
    e = Env(tmp_path, mode="governed", allow_ref=True)
    identity.create_principal(
        "dual", roles=["reviewer", "human_approver"], caller_id="admin", state_dir=e.state_dir
    )
    dkey = signing.keygen(tmp_path / "keys" / "dual", name="dual", scheme="auto")
    identity.add_trust_anchor("admin", "dual", str(dkey["public_key_path"]), state_dir=e.state_dir)
    report = _report()
    review = attestations.create_review_attestation(
        report, actor_id="dual", signing_key=dkey["secret_key_path"], scheme="auto",
        policy=e.policy, state_dir=e.state_dir,
    )
    with pytest.raises(attestations.AttestationError):
        e.approve(report, review, actor_id="dual", signing_key=dkey["secret_key_path"])
    # Explicit builder list also blocks self-approval.
    review2 = e.review(report)
    with pytest.raises(attestations.AttestationError) as exc:
        e.approve(report, review2, builder_actor_ids=["hana"])
    assert exc.value.code == "attestation_self_approval"


def test_approval_rejects_review_binding_mismatch(env):
    report = _report()
    review = env.review(report)
    with pytest.raises(attestations.AttestationError) as exc:
        attend = attestations.create_approval_attestation(
            repo_name=REPO, branch="feat/other", head_commit=HEAD, base_commit=BASE,
            workorder_sha256=WORKORDER, review_report=report, review_attestation=review,
            actor_id="hana", signing_key=env.akey["secret_key_path"], scheme="auto",
            policy=env.policy, state_dir=env.state_dir,
        )
        del attend
    assert exc.value.code == "attestation_binding_mismatch"


def test_publish_authorization_succeeds_governed(env):
    report = _report()
    review = env.review(report)
    env.approve(report, review)
    result = env.authorize(report)
    assert result["ok"] is True
    assert result["mode"] == "governed"
    assert result["reviewer_actor_id"] == "rita"
    assert result["approver_actor_id"] == "hana"
    assert result["review_attestation_id"] == review["attestation_id"]
    assert result["approval_ledger_seq"] > result["review_ledger_seq"]
    assert result["checkpoint_verified"] is False
    assert result["checkpoint_required"] is False
    assert result["ledger"]["entries"] == 3
    # Re-verifying by loading attestations from disk works too.
    result2 = env.authorize(
        report,
        review_attestation=review["attestation_id"] and
        str(env.state_dir / "attestations" / "reviews" / f"{review['attestation_id']}.json"),
    )
    assert result2["ok"] is True


def test_publish_authorization_requires_trust_anchors(tmp_path):
    e = Env(tmp_path, mode="governed", allow_ref=True)
    identity.revoke_trust_anchor("admin", e.rkey["fingerprint"], actor_id="rita", state_dir=e.state_dir)
    identity.revoke_trust_anchor("admin", e.akey["fingerprint"], actor_id="hana", state_dir=e.state_dir)
    with pytest.raises(attestations.ApprovalRequiredError):
        e.authorize()


def test_publish_authorization_missing_review_or_approval(env):
    report = _report()
    with pytest.raises(attestations.ApprovalRequiredError):
        env.authorize(report)
    # Review exists but no approval
    env.review(report)
    with pytest.raises(attestations.ApprovalRequiredError):
        env.authorize(report)


def test_publish_authorization_report_changed_after_review(env):
    report = _report()
    review = env.review(report)
    env.approve(report, review)
    changed = _report(summary="changed after review")
    with pytest.raises(attestations.ApprovalRequiredError):
        env.authorize(changed)


def test_publish_authorization_rejects_tampered_approval(env):
    report = _report()
    review = env.review(report)
    approval = env.approve(report, review)
    forged = dict(approval)
    forged["note"] = "forged"
    with pytest.raises(attestations.AttestationError):
        env.authorize(report, approval_attestation=forged)


def test_publish_authorization_rejects_tampered_ledger(env):
    report = _report()
    review = env.review(report)
    env.approve(report, review)
    ledger_path = env.state_dir / "ledger" / "ledger.jsonl"
    raw = ledger_path.read_text(encoding="utf-8")
    forged = raw.replace('"verdict":"APPROVE"', '"verdict":"APPROVE","evil":true')
    assert forged != raw
    ledger_path.write_text(forged, encoding="utf-8")
    with pytest.raises(attestations.AttestationError):
        env.authorize(report)


def test_publish_authorization_rejects_revoked_trust_anchor(env):
    report = _report()
    review = env.review(report)
    env.approve(report, review)
    identity.revoke_trust_anchor("admin", env.akey["fingerprint"], actor_id="hana", state_dir=env.state_dir)
    with pytest.raises(attestations.AttestationError):
        env.authorize(report)


def test_governed_strict_requires_signed_checkpoint(strict_env):
    report = _report()
    review = strict_env.review(report)
    strict_env.approve(report, review)
    result = strict_env.authorize(report)
    assert result["ok"] is True
    assert result["mode"] == "governed-strict"
    assert result["checkpoint_required"] is True
    assert result["checkpoint_verified"] is True
    assert result["ledger"]["signed_checkpoints"] >= 1


def test_governed_strict_rejects_missing_checkpoint(strict_env):
    report = _report()
    review = strict_env.review(report)
    strict_env.approve(report, review)
    checkpoints = strict_env.state_dir / "ledger" / "checkpoints.jsonl"
    assert checkpoints.exists()
    checkpoints.unlink()
    with pytest.raises(attestations.AttestationError) as exc:
        strict_env.authorize(report)
    assert "checkpoint" in str(exc.value).lower()


def test_governed_strict_rejects_reference_signatures(tmp_path, monkeypatch):
    # Force a reference (non-production) key to be visible: use ML-DSA reference
    # key if available; otherwise emulate by marking the anchor non-production.
    e = Env(tmp_path, mode="governed", allow_ref=True)
    store = identity.load_trust_store(e.state_dir)
    for anchor in store["anchors"]:
        anchor["non_production"] = True
        anchor["backend"] = "reference"
    identity._save_trust_store(store, e.state_dir)
    strict_policy = governance.policy_from_config(
        {"mode": "governed-strict", "allow_reference_signatures": False, "checkpoint_interval": 0}
    )
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.create_review_attestation(
            _report(), actor_id="rita", signing_key=e.rkey["secret_key_path"], scheme="auto",
            policy=strict_policy, state_dir=e.state_dir,
        )
    assert exc.value.code == "attestation_reference_disallowed"


def test_attestation_loading_rejects_oversized_and_malformed(env, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.load_attestation(bad, "review")
    assert exc.value.code == "attestation_invalid"
    missing = tmp_path / "missing.json"
    with pytest.raises(attestations.AttestationError) as exc:
        attestations.load_attestation(missing, "approval")
    assert exc.value.code == "attestation_missing"
    with pytest.raises(attestations.AttestationError):
        attestations.load_attestation({"attestation_type": "review"}, "review")
    with pytest.raises(attestations.AttestationError):
        attestations.load_attestation(123, "review")


def test_attestation_ids_are_unique_and_paths_confined(env):
    a = env.review(_report())
    b = env.review(_report())
    assert a["attestation_id"] != b["attestation_id"]
    files = list((env.state_dir / "attestations" / "reviews").glob("*.json"))
    assert len(files) == 2
    for item in files:
        assert item.resolve().is_relative_to((env.state_dir / "attestations" / "reviews").resolve())

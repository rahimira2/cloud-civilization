from __future__ import annotations

import io
import json

import pytest
from conftest import run_git
from test_publisher import make_publish_setup

from civilization import attestations, governance, identity, ledger, publisher, reviewer, signing
from civilization.cli import main as cli_main
from civilization.common import Logger
from civilization.storage import resolve_state_dir


def _governed_policy(mode: str = "governed", *, allow_reference: bool = False) -> dict:
    return governance.policy_from_config(
        {
            "mode": mode,
            "checkpoint_interval": 0,
            "allow_reference_signatures": allow_reference,
        }
    )


def _setup_identity(tmp_path):
    state_dir = resolve_state_dir()
    identity.initialize(state_dir, admin_id="admin")
    identity.create_principal("rita", roles=["reviewer"], caller_id="admin", state_dir=state_dir)
    identity.create_principal("hana", roles=["human_approver"], caller_id="admin", state_dir=state_dir)
    identity.create_principal("oscar", roles=["governance_voter"], caller_id="admin", state_dir=state_dir)
    identity.create_agent(
        "buildo", owner="admin", caller_id="admin", roles=["builder"], state_dir=state_dir
    )
    rkey = signing.keygen(tmp_path / "keys" / "rita", name="rita", scheme="auto")
    akey = signing.keygen(tmp_path / "keys" / "hana", name="hana", scheme="auto")
    identity.add_trust_anchor("admin", "rita", str(rkey["public_key_path"]), state_dir=state_dir)
    identity.add_trust_anchor("admin", "hana", str(akey["public_key_path"]), state_dir=state_dir)
    non_prod = bool(rkey.get("non_production") or akey.get("non_production"))
    return state_dir, rkey, akey, non_prod


def _fake_gh(real_run):
    def fake_run(cmd, cwd=None, timeout=300):
        if cmd[:3] == ["gh", "api", "user"]:
            return 0, "tester\n", ""
        if cmd[:3] == ["gh", "pr", "list"]:
            return 0, "[]\n", ""
        if cmd and cmd[0] == "gh":
            raise AssertionError(f"unexpected gh command in dry run: {cmd}")
        return real_run(cmd, cwd=cwd, timeout=timeout)

    return fake_run


def test_governed_publish_denied_without_attestations(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    _setup_identity(tmp_path)
    stream = io.StringIO()
    policy = _governed_policy()
    with governance.governance_scope(policy):
        with pytest.raises(publisher.PublisherError) as exc:
            publisher.publish(
                "target",
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=stream),
            )
    assert "governed publication denied" in str(exc.value)
    assert "governed publication denied" in str(exc.value).lower()


def test_governed_publish_ignores_approved_flag_with_warning(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    _setup_identity(tmp_path)
    stream = io.StringIO()
    policy = _governed_policy()
    with governance.governance_scope(policy):
        with pytest.raises(publisher.PublisherError):
            publisher.publish(
                "target",
                approved=True,
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=stream),
            )
    assert "--approved is ignored in governance mode 'governed'" in stream.getvalue()


def test_governed_dry_run_after_signed_review_and_approval(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    state_dir, rkey, akey, non_prod = _setup_identity(tmp_path)
    workorder = tmp_path / "workorders" / "target" / "workorder.json"
    policy = _governed_policy(allow_reference=non_prod)
    monkeypatch.setattr(publisher, "_run", _fake_gh(publisher._run))
    stream = io.StringIO()
    with governance.governance_scope(policy):
        code, review_report = reviewer.review(
            "target",
            workorder=str(workorder),
            workspace=workspace,
            logger=Logger(prefix="REVIEWER", stream=stream),
            actor_id="rita",
            signing_key=rkey["secret_key_path"],
            scheme="auto",
            state_dir=state_dir,
        )
        assert code == 0
        assert review_report["verdict"] == "APPROVE"
        assert review_report["blocking_count"] == 0

        approval = attestations.approve_repo(
            "target",
            actor_id="hana",
            signing_key=akey["secret_key_path"],
            scheme="auto",
            workorder=workorder,
            workspace=workspace,
            state_dir=state_dir,
            policy=policy,
            logger=Logger(prefix="APPROVE", stream=stream),
        )
        assert approval["status"] == "approved"
        assert approval["attestation"]["actor_id"] == "hana"

        code, plan = publisher.publish(
            "target",
            dry_run=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=stream),
            state_dir=state_dir,
        )

    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["governance_mode"] == "governed"
    summary = plan["attestations"]
    assert summary is not None
    assert summary["reviewer_actor_id"] == "rita"
    assert summary["approver_actor_id"] == "hana"
    assert summary["approval_attestation_id"] == approval["attestation"]["attestation_id"]
    assert summary["approval_ledger_seq"] > summary["review_ledger_seq"]
    assert summary["checkpoint_verified"] is False

    audit = ledger.AuditLedger(state_dir, checkpoint_interval=0)
    actions = [entry["action"] for entry in audit.list_entries()]
    for expected in (
        "review.attested",
        "review.completed",
        "approval.attested",
        "policy.decision",
        "publish.dry_run",
    ):
        assert expected in actions, f"missing ledger action {expected}"
    report = audit.verify(identity.trusted_keys(state_dir), allow_reference=non_prod)
    assert report["ok"] is True
    assert "Governed approval verified" in stream.getvalue()


def test_governed_dry_run_denied_after_review_only(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    state_dir, rkey, _akey, non_prod = _setup_identity(tmp_path)
    workorder = tmp_path / "workorders" / "target" / "workorder.json"
    policy = _governed_policy(allow_reference=non_prod)
    with governance.governance_scope(policy):
        code, report = reviewer.review(
            "target",
            workorder=str(workorder),
            workspace=workspace,
            actor_id="rita",
            signing_key=rkey["secret_key_path"],
            scheme="auto",
            state_dir=state_dir,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
        assert code == 0 and report["verdict"] == "APPROVE"
        with pytest.raises(publisher.PublisherError) as exc:
            publisher.publish(
                "target",
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
                state_dir=state_dir,
            )
    assert "governed publication denied" in str(exc.value)


def test_governed_dry_run_denied_when_reviewer_also_approves(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    state_dir, rkey, _akey, non_prod = _setup_identity(tmp_path)
    identity.create_principal(
        "dual", roles=["reviewer", "human_approver"], caller_id="admin", state_dir=state_dir
    )
    dkey = signing.keygen(tmp_path / "keys" / "dual", name="dual", scheme="auto")
    identity.add_trust_anchor("admin", "dual", str(dkey["public_key_path"]), state_dir=state_dir)
    workorder = tmp_path / "workorders" / "target" / "workorder.json"
    policy = _governed_policy(allow_reference=non_prod or bool(dkey.get("non_production")))
    with governance.governance_scope(policy):
        code, _report = reviewer.review(
            "target",
            workorder=str(workorder),
            workspace=workspace,
            actor_id="dual",
            signing_key=dkey["secret_key_path"],
            scheme="auto",
            state_dir=state_dir,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
        assert code == 0
        with pytest.raises(attestations.AttestationError):
            attestations.approve_repo(
                "target",
                actor_id="dual",
                signing_key=dkey["secret_key_path"],
                scheme="auto",
                workorder=workorder,
                workspace=workspace,
                state_dir=state_dir,
                policy=policy,
                logger=Logger(prefix="APPROVE", stream=io.StringIO()),
            )


def test_legacy_publish_requires_approved_and_warns(tmp_path, make_repo, monkeypatch):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    monkeypatch.setattr(publisher, "_run", _fake_gh(publisher._run))
    legacy = governance.policy_from_config({"mode": "legacy"})
    stream = io.StringIO()
    with governance.governance_scope(legacy):
        with pytest.raises(publisher.PublisherError) as exc:
            publisher.publish(
                "target",
                dry_run=True,
                workspace=workspace,
                logger=Logger(prefix="PUBLISHER", stream=stream),
            )
        assert "requires explicit human approval" in str(exc.value)
        code, plan = publisher.publish(
            "target",
            approved=True,
            dry_run=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=stream),
        )
    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["governance_mode"] == "legacy"
    assert plan["attestations"] is None
    assert "--approved is deprecated" in stream.getvalue()


def test_cli_identity_and_ledger_smoke(tmp_path, capsys):
    assert cli_main(["--json", "identity", "init", "--admin", "admin"]) == 0
    capsys.readouterr()
    assert (
        cli_main(
            [
                "--json",
                "--actor",
                "admin",
                "identity",
                "create-principal",
                "rita",
                "--role",
                "reviewer",
            ]
        )
        == 0
    )
    capsys.readouterr()
    keys = signing.keygen(tmp_path / "cli-keys", name="rita", scheme="auto")
    assert (
        cli_main(
            [
                "--json",
                "--actor",
                "admin",
                "identity",
                "trust-add",
                "rita",
                str(keys["public_key_path"]),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert cli_main(["--json", "identity", "validate"]) == 0
    capsys.readouterr()
    assert cli_main(["--json", "identity", "list", "--kind", "human"]) == 0
    capsys.readouterr()
    assert cli_main(["--json", "ledger", "verify"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["entries"] == 0


def test_cli_governed_strict_rejects_allow_reference_flag(capsys):
    code = cli_main(
        ["--json", "--governance-mode", "governed-strict", "--allow-reference-signatures", "ledger", "verify"]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"


def test_cli_governed_review_approve_publish_dry_run(tmp_path, make_repo, monkeypatch, capsys):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    state_dir, rkey, akey, non_prod = _setup_identity(tmp_path)
    workorder = tmp_path / "workorders" / "target" / "workorder.json"
    extra = ["--allow-reference-signatures"] if non_prod else []
    monkeypatch.setattr(publisher, "_run", _fake_gh(publisher._run))

    code = cli_main(
        [
            "--json",
            "--workspace",
            str(workspace),
            "--governance-mode",
            "governed",
            *extra,
            "review",
            "target",
            "--workorder",
            str(workorder),
            "--actor",
            "rita",
            "--signing-key",
            str(rkey["secret_key_path"]),
            "--base",
            "main",
        ]
    )
    assert code == 0, capsys.readouterr().out
    review_payload = json.loads(capsys.readouterr().out)
    assert review_payload["verdict"] == "APPROVE"

    code = cli_main(
        [
            "--json",
            "--workspace",
            str(workspace),
            "--governance-mode",
            "governed",
            *extra,
            "approve",
            "target",
            "--workorder",
            str(workorder),
            "--actor",
            "hana",
            "--signing-key",
            str(akey["secret_key_path"]),
            "--base",
            "main",
        ]
    )
    assert code == 0, capsys.readouterr().out
    approve_payload = json.loads(capsys.readouterr().out)
    assert approve_payload["status"] == "approved"

    code = cli_main(
        [
            "--json",
            "--workspace",
            str(workspace),
            "--governance-mode",
            "governed",
            *extra,
            "publish",
            "target",
            "--dry-run",
        ]
    )
    assert code == 0, capsys.readouterr().out
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "dry_run"
    assert plan["governance_mode"] == "governed"
    assert plan["attestations"]["approver_actor_id"] == "hana"

    code = cli_main(["--json", *extra, "ledger", "verify"])
    assert code == 0
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["ok"] is True
    assert verify_payload["signed_entries"] >= 2

    code = cli_main(["--json", "ledger", "show", "--action", "publish.dry_run"])
    assert code == 0
    show_payload = json.loads(capsys.readouterr().out)
    assert show_payload["count"] == 1
    assert show_payload["entries"][0]["actor_id"] == "system:publisher"


def test_cli_legacy_publish_dry_run_requires_approved(tmp_path, make_repo, monkeypatch, capsys):
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    monkeypatch.setattr(publisher, "_run", _fake_gh(publisher._run))
    code = cli_main(["--json", "--workspace", str(workspace), "publish", "target", "--dry-run"])
    assert code == 1
    capsys.readouterr()
    code = cli_main(
        ["--json", "--workspace", str(workspace), "publish", "target", "--approved", "--dry-run"]
    )
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "dry_run"
    assert plan["governance_mode"] == "legacy"


def test_cli_approve_requires_actor_and_key(capsys):
    assert cli_main(["--json", "identity", "init", "--admin", "admin"]) == 0
    capsys.readouterr()
    code = cli_main(["--json", "approve", "target"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "requires --actor" in json.dumps(payload)


def test_governed_publish_report_records_attestation_summary_after_success(tmp_path, make_repo, monkeypatch):
    # Full success path is out of scope for tests (would need network); verify that
    # dry-run plan includes review/approval binding summaries and ledger snapshot.
    workspace = make_publish_setup(tmp_path, make_repo, monkeypatch)
    state_dir, rkey, akey, non_prod = _setup_identity(tmp_path)
    workorder = tmp_path / "workorders" / "target" / "workorder.json"
    policy = _governed_policy(allow_reference=non_prod)
    monkeypatch.setattr(publisher, "_run", _fake_gh(publisher._run))
    with governance.governance_scope(policy):
        code, _report = reviewer.review(
            "target",
            workorder=str(workorder),
            workspace=workspace,
            actor_id="rita",
            signing_key=rkey["secret_key_path"],
            scheme="auto",
            state_dir=state_dir,
            logger=Logger(prefix="REVIEWER", stream=io.StringIO()),
        )
        assert code == 0
        attestations.approve_repo(
            "target",
            actor_id="hana",
            signing_key=akey["secret_key_path"],
            scheme="auto",
            workorder=workorder,
            workspace=workspace,
            state_dir=state_dir,
            policy=policy,
            logger=Logger(prefix="APPROVE", stream=io.StringIO()),
        )
        code, plan = publisher.publish(
            "target",
            dry_run=True,
            workspace=workspace,
            logger=Logger(prefix="PUBLISHER", stream=io.StringIO()),
            state_dir=state_dir,
        )
    assert code == 0
    assert plan["governance"]["governed"] is True
    assert plan["governance"]["strict"] is False
    assert plan["attestations"]["review_attestation_sha256"]
    assert plan["attestations"]["approval_attestation_sha256"]
    assert plan["workorder_sha256"]
    assert run_git(workspace / "target", "rev-parse", "HEAD").stdout.strip() == plan["reviewed_commit"]

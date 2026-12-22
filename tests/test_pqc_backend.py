from __future__ import annotations

import io
import json
import sys
import types

import pytest

from civilization import builder, cli, pqc, pqc_backend, pqc_ops, pqcrypto, publisher
from civilization.common import CivilizationError, Logger, write_json
from civilization.pqcrypto import PQCryptoError
from civilization.workorder import load_work_order


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def test_backend_probe_resolution_and_fallback(monkeypatch):
    backends = {item["name"]: item for item in pqc_backend.list_backends()}
    assert set(backends) == {"reference", "pqcrypto", "oqs"}
    assert backends["reference"]["available"] is True
    assert backends["reference"]["kind"] == "pure-python-reference"
    capabilities = pqc_backend.capabilities()
    assert set(capabilities) >= {
        "cryptography",
        "aead",
        "aead_backend",
        "x25519_native",
        "openssl",
    }

    def unavailable_native(name):
        return {
            "name": name,
            "available": name == "reference",
            "kind": "test",
            "version": None,
            "schemes": [],
            "standards": [],
            "notes": "simulated unavailable backend",
        }

    monkeypatch.setattr(pqc_backend, "_probe_backend", unavailable_native)
    assert pqc_backend.resolve_backend("auto") == "reference"
    assert pqc_backend.resolve_backend("auto", scheme="ml-dsa-65") == "reference"
    with pytest.raises(PQCryptoError, match="no native PQC backend"):
        pqc_backend.resolve_backend("native")
    with pytest.raises(PQCryptoError, match="Unknown PQC backend"):
        pqc_backend.resolve_backend("bogus")


def test_reference_backend_wrapper_roundtrip():
    seed = bytes(range(32))
    assert pqc_backend.resolve_backend("auto", scheme="ml-dsa-65", seed=seed) == "reference"
    public_key, secret_key = pqc_backend.generate_keypair(
        "ml-dsa-65", seed=seed, backend="auto"
    )
    signature = pqc_backend.sign(
        "ml-dsa-65", secret_key, b"message", ctx=b"wallet", backend="reference"
    )
    assert pqc_backend.verify(
        "ml-dsa-65", public_key, b"message", signature, ctx=b"wallet", backend="reference"
    )
    assert not pqc_backend.verify(
        "ml-dsa-65", public_key, b"message", signature, ctx=b"other", backend="reference"
    )
    signature2 = pqc_backend.sign(
        "ml-dsa-65", secret_key, b"message", ctx=b"wallet", backend="reference"
    )
    assert signature == signature2

    ots_public, ots_secret = pqc_backend.generate_keypair(
        "pq-ots", seed=seed, backend="auto"
    )
    ots_signature = pqc_backend.sign("pq-ots", ots_secret, b"once", backend="auto")
    assert pqc_backend.verify("pq-ots", ots_public, b"once", ots_signature, backend="auto")
    with pytest.raises(PQCryptoError, match="does not support a signature context"):
        pqc_backend.sign("pq-ots", ots_secret, b"once", ctx=b"x", backend="auto")
    assert pqc_backend.verify(
        "pq-ots", ots_public, b"once", ots_signature, ctx=b"x", backend="auto"
    ) is False
    with pytest.raises(PQCryptoError, match="reference-only"):
        pqc_backend.resolve_backend("native", scheme="pq-ots")
    assert pqc_backend.resolve_backend("auto", scheme="pq-ots") == "reference"


def test_envelope_reference_dem_and_aes_gcm_when_available():
    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem", seed=bytes(range(96)), backend="reference"
    )
    envelope = pqc_backend.encrypt(
        b"top secret",
        public_key,
        scheme="hybrid-kem",
        aad=b"context",
        backend="reference",
        aead="reference-dem",
    )
    assert envelope["aead"] == "reference-dem"
    assert envelope["backend"] == "reference"
    assert pqc_backend.decrypt(envelope, secret_key, aad=b"context", backend="reference") == b"top secret"
    with pytest.raises(PQCryptoError, match="authentication failed"):
        pqc_backend.decrypt(envelope, secret_key, aad=b"wrong", backend="reference")
    tampered_backend = dict(envelope)
    tampered_backend["backend"] = "pqcrypto"
    with pytest.raises(PQCryptoError, match="authentication failed"):
        pqc_backend.decrypt(tampered_backend, secret_key, aad=b"context", backend="reference")

    if pqc_backend.capabilities()["aead"]:
        envelope2 = pqc_backend.encrypt(
            b"native aead",
            public_key,
            scheme="hybrid-kem",
            aad=b"context",
            backend="reference",
            aead="aes-256-gcm",
        )
        assert envelope2["aead"] == "aes-256-gcm"
        assert envelope2["kdf"] == "hkdf-sha256"
        assert pqc_backend.decrypt(
            envelope2, secret_key, aad=b"context", backend="reference"
        ) == b"native aead"
        tampered = dict(envelope2)
        raw = bytearray(pqc_backend._b64decode(tampered["ciphertext"], "ciphertext"))
        raw[0] ^= 0x01
        tampered["ciphertext"] = pqc_backend._b64encode(bytes(raw))
        with pytest.raises(PQCryptoError, match="authentication failed"):
            pqc_backend.decrypt(tampered, secret_key, aad=b"context", backend="reference")


def test_native_pqcrypto_backend_and_reference_interoperate():
    pytest.importorskip("pqcrypto")
    resolved = pqc_backend.resolve_backend("auto", scheme="ml-dsa-65")
    assert resolved in ("pqcrypto", "oqs")
    report = pqc_backend.self_test("auto")
    assert report["status"] == "ok"
    assert report["failed"] == []
    assert report["backend"] == resolved
    assert any(check["name"] == "ml-dsa-65-reference-interop" for check in report["checks"])

    native_public, native_secret = pqc_backend.generate_keypair("ml-dsa-65", backend="auto")
    message = b"post-quantum interop"
    context = b"wallet"
    native_signature = pqc_backend.sign(
        "ml-dsa-65", native_secret, message, ctx=context, backend="auto"
    )
    assert pqc_backend.verify(
        "ml-dsa-65", native_public, message, native_signature, ctx=context, backend="reference"
    )
    reference_public, reference_secret = pqc_backend.generate_keypair(
        "ml-dsa-65", seed=bytes(range(32)), backend="reference"
    )
    reference_signature = pqc_backend.sign(
        "ml-dsa-65", reference_secret, message, ctx=context, backend="reference"
    )
    assert pqc_backend.verify(
        "ml-dsa-65", reference_public, message, reference_signature, ctx=context, backend="auto"
    )

    reference_kem_public, reference_kem_secret = pqc_backend.generate_keypair(
        "hybrid-kem", seed=bytes(range(96)), backend="reference"
    )
    shared, ciphertext = pqc_backend.encapsulate(
        "hybrid-kem", reference_kem_public, backend="auto"
    )
    assert pqc_backend.decapsulate(
        "hybrid-kem", reference_kem_secret, ciphertext, backend="auto"
    ) == shared

    native_kem_public, native_kem_secret = pqc_backend.generate_keypair(
        "hybrid-kem", backend="auto"
    )
    envelope = pqc_backend.encrypt(
        b"native envelope", native_kem_public, scheme="hybrid-kem", aad=b"a", backend="auto"
    )
    assert pqc_backend.decrypt(envelope, native_kem_secret, aad=b"a", backend="reference") == b"native envelope"


def test_fake_oqs_backend_adapter(monkeypatch):
    scheme_by_name = {
        "ML-DSA-44": "ml-dsa-44",
        "ML-DSA-65": "ml-dsa-65",
        "ML-DSA-87": "ml-dsa-87",
    }

    class FakeKEM:
        def __init__(self, name, secret_key=None):
            assert name == "ML-KEM-768"
            self.secret_key = bytes(secret_key) if secret_key is not None else None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def generate_keypair(self):
            public_key, secret_key = pqcrypto.ml_kem_keygen()
            self.secret_key = secret_key
            return public_key

        def export_secret_key(self):
            return self.secret_key

        def encap_secret(self, public_key):
            shared, ciphertext = pqcrypto.ml_kem_encaps(bytes(public_key))
            return ciphertext, shared

        def decap_secret(self, ciphertext):
            return pqcrypto.ml_kem_decaps(self.secret_key, bytes(ciphertext))

    class FakeSignature:
        def __init__(self, name, secret_key=None):
            self.scheme = scheme_by_name[name]
            self.secret_key = bytes(secret_key) if secret_key is not None else None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def generate_keypair(self):
            public_key, secret_key = pqcrypto.generate_keypair(self.scheme)
            self.secret_key = secret_key
            return public_key

        def export_secret_key(self):
            return self.secret_key

        def sign(self, message, context=None):
            ctx = b"" if context is None else bytes(context)
            return pqcrypto.sign(self.scheme, self.secret_key, bytes(message), ctx=ctx)

        def verify(self, message, signature, public_key, context=None):
            ctx = b"" if context is None else bytes(context)
            return pqcrypto.verify(
                self.scheme, bytes(public_key), bytes(message), bytes(signature), ctx=ctx
            )

    fake_oqs = types.ModuleType("oqs")
    fake_oqs.__version__ = "0.0-fake"
    fake_oqs.KeyEncapsulation = FakeKEM
    fake_oqs.Signature = FakeSignature
    monkeypatch.setitem(sys.modules, "oqs", fake_oqs)

    probe = pqc_backend._probe_backend("oqs")
    assert probe["available"] is True
    assert probe["kind"] == "liboqs-native"
    real_probe = pqc_backend._probe_backend

    def probe_without_pqcrypto(name):
        if name == "pqcrypto":
            return {
                "name": "pqcrypto",
                "available": False,
                "kind": "pqclean-native",
                "version": None,
                "schemes": [],
                "standards": [],
                "notes": "simulated unavailable for oqs auto-selection test",
            }
        return real_probe(name)

    monkeypatch.setattr(pqc_backend, "_probe_backend", probe_without_pqcrypto)
    assert pqc_backend.resolve_backend("auto", scheme="ml-dsa-44") == "oqs"
    monkeypatch.setattr(pqc_backend, "_probe_backend", real_probe)

    public_key, secret_key = pqc_backend.generate_keypair("ml-dsa-44", backend="oqs")
    message = b"fake liboqs message"
    signature = pqc_backend.sign(
        "ml-dsa-44", secret_key, message, ctx=b"wallet", backend="oqs"
    )
    assert pqc_backend.verify(
        "ml-dsa-44", public_key, message, signature, ctx=b"wallet", backend="oqs"
    )
    assert not pqc_backend.verify(
        "ml-dsa-44", public_key, message, signature, ctx=b"other", backend="oqs"
    )

    kem_public, kem_secret = pqc_backend.generate_keypair("ml-kem-768", backend="oqs")
    shared, ciphertext = pqc_backend.encapsulate("ml-kem-768", kem_public, backend="oqs")
    assert pqc_backend.decapsulate("ml-kem-768", kem_secret, ciphertext, backend="oqs") == shared
    hybrid_public, hybrid_secret = pqc_backend.generate_keypair("hybrid-kem", backend="oqs")
    hybrid_shared, hybrid_ciphertext = pqc_backend.encapsulate(
        "hybrid-kem", hybrid_public, backend="oqs"
    )
    assert pqc_backend.decapsulate(
        "hybrid-kem", hybrid_secret, hybrid_ciphertext, backend="oqs"
    ) == hybrid_shared

    envelope = pqc_backend.encrypt(
        b"fake oqs envelope", hybrid_public, scheme="hybrid-kem", aad=b"a", backend="oqs"
    )
    assert envelope["backend"] == "oqs"
    assert pqc_backend.decrypt(envelope, hybrid_secret, aad=b"a", backend="oqs") == b"fake oqs envelope"


def test_key_files_address_signatures_and_envelopes(tmp_path):
    key_report = pqc_ops.write_keypair(
        tmp_path / "keys",
        "ml-dsa-44",
        backend="reference",
        seed=bytes(range(32)),
        name="alice",
    )
    public_path = tmp_path / "keys" / "alice.public.json"
    secret_path = tmp_path / "keys" / "alice.secret.json"
    assert public_path.exists() and secret_path.exists()
    assert key_report["public_key_path"] == str(public_path)
    assert key_report["secret_key_path"] == str(secret_path)
    assert key_report["backend"] == "reference"
    assert key_report["address"].startswith("pqc1")
    assert key_report["public_key_size"] == 1312
    assert key_report["secret_key_size"] == 2560

    public_doc = json.loads(public_path.read_text(encoding="utf-8"))
    secret_doc = json.loads(secret_path.read_text(encoding="utf-8"))
    assert public_doc["format"] == pqc_ops.KEY_FORMAT
    assert public_doc["kind"] == "public"
    assert secret_doc["kind"] == "secret"
    assert "secret_key" not in public_doc
    assert "secret_key" in secret_doc

    loaded_public = pqc_ops.load_key(public_path, expect="public")
    loaded_secret = pqc_ops.load_key(secret_path, expect="secret")
    assert loaded_public["scheme"] == "ml-dsa-44"
    assert loaded_public["fingerprint"] == key_report["fingerprint"]
    assert loaded_secret["secret_key"]
    with pytest.raises(PQCryptoError, match="already exists"):
        pqc_ops.write_keypair(
            tmp_path / "keys", "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="alice"
        )
    with pytest.raises(PQCryptoError, match="expected a public key"):
        pqc_ops.load_key(secret_path, expect="public")
    with pytest.raises(PQCryptoError, match="does not match requested scheme"):
        pqc_ops.load_key(public_path, expect="public", scheme="ml-dsa-65")

    bom_public = tmp_path / "keys" / "alice.bom.public.json"
    bom_public.write_bytes(b"\xef\xbb\xbf" + public_path.read_bytes())
    assert pqc_ops.load_key(bom_public, expect="public")["fingerprint"] == key_report["fingerprint"]

    raw_public_path = tmp_path / "alice.pub.raw"
    raw_public_path.write_bytes(loaded_public["public_key"])
    raw_loaded = pqc_ops.load_key(raw_public_path, expect="public", scheme="ml-dsa-44")
    assert raw_loaded["public_key"] == loaded_public["public_key"]
    with pytest.raises(PQCryptoError, match="requires --scheme"):
        pqc_ops.load_key(raw_public_path, expect="public")

    address_info = pqc_ops.address_for_key(public_path)
    assert address_info["address"] == key_report["address"]
    assert address_info["decoded"]["scheme"] == "ml-dsa-44"
    decoded = pqc_ops.decode_address_info(key_report["address"])
    assert decoded["scheme"] == "ml-dsa-44"
    custom_address = pqc_ops.address_for_key(public_path, hrp="tpx")
    assert custom_address["address"].startswith("tpx1")

    message_path = tmp_path / "message.bin"
    message_path.write_bytes(b"sign this message")
    signature_path = tmp_path / "message.sig"
    signed = pqc_ops.sign_file(
        message_path,
        signature_path,
        secret_path,
        context="wallet",
        backend="reference",
    )
    assert signed["status"] == "ok"
    assert signed["signature_size"] == 2420
    assert signature_path.stat().st_size == 2420
    verified = pqc_ops.verify_file(
        message_path,
        signature_path,
        public_path,
        context="wallet",
        backend="reference",
    )
    assert verified["valid"] is True
    assert verified["status"] == "ok"
    wrong_context = pqc_ops.verify_file(
        message_path, signature_path, public_path, context="other", backend="reference"
    )
    assert wrong_context["valid"] is False
    assert wrong_context["status"] == "invalid"
    tampered_message = tmp_path / "tampered.bin"
    tampered_message.write_bytes(b"sign this messagE")
    tampered = pqc_ops.verify_file(
        tampered_message, signature_path, public_path, context="wallet", backend="reference"
    )
    assert tampered["valid"] is False

    kem_report = pqc_ops.write_keypair(
        tmp_path / "keys",
        "hybrid-kem",
        backend="reference",
        seed=bytes(range(96)),
        name="vault",
    )
    envelope_path = tmp_path / "envelope.json"
    encrypted = pqc_ops.encrypt_file(
        message_path,
        envelope_path,
        kem_report["public_key_path"],
        aad="custodial-vault",
        backend="reference",
    )
    assert encrypted["status"] == "ok"
    assert encrypted["scheme"] == "hybrid-kem"
    assert envelope_path.exists()
    envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
    assert envelope["version"] == 1
    assert envelope["scheme"] == "hybrid-kem"
    assert envelope["backend"] == "reference"
    plaintext_path = tmp_path / "plaintext.bin"
    decrypted = pqc_ops.decrypt_file(
        envelope_path,
        plaintext_path,
        kem_report["secret_key_path"],
        aad="custodial-vault",
        backend="reference",
    )
    assert decrypted["status"] == "ok"
    assert plaintext_path.read_bytes() == b"sign this message"
    with pytest.raises(PQCryptoError):
        pqc_ops.decrypt_file(
            envelope_path,
            tmp_path / "wrong.bin",
            kem_report["secret_key_path"],
            aad="wrong",
            backend="reference",
        )
    with pytest.raises(PQCryptoError, match="not a KEM"):
        pqc_ops.encrypt_file(
            message_path, tmp_path / "bad.json", public_path, backend="reference"
        )


def test_cli_pqc_key_operations(tmp_path, capsys):
    keys_dir = tmp_path / "cli-keys"
    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "ml-dsa-44",
            "--out",
            str(keys_dir),
            "--name",
            "bob",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["scheme"] == "ml-dsa-44"
    assert payload["backend"] == "reference"
    public_path = payload["public_key_path"]
    secret_path = payload["secret_key_path"]
    address = payload["address"]

    code = cli.main(["pqc", "keygen", "--scheme", "ml-dsa-44", "--out", str(keys_dir), "--name", "bob", "--json"])
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"
    assert "already exists" in error["error"]

    code = cli.main(["pqc", "address", "--key", public_path, "--json"])
    assert code == 0
    address_payload = json.loads(capsys.readouterr().out)
    assert address_payload["address"] == address
    assert address_payload["decoded"]["scheme"] == "ml-dsa-44"

    code = cli.main(["pqc", "address", "--decode", address, "--json"])
    assert code == 0
    decoded_payload = json.loads(capsys.readouterr().out)
    assert decoded_payload["scheme"] == "ml-dsa-44"
    assert decoded_payload["decoded"]["version"] == 1

    message = tmp_path / "msg.txt"
    message.write_text("cli message", encoding="utf-8")
    signature = tmp_path / "msg.sig"
    code = cli.main(
        [
            "pqc",
            "sign",
            "--key",
            secret_path,
            "--input",
            str(message),
            "--output",
            str(signature),
            "--context",
            "wallet",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["status"] == "ok"
    assert signed["scheme"] == "ml-dsa-44"

    code = cli.main(
        [
            "pqc",
            "verify",
            "--key",
            public_path,
            "--input",
            str(message),
            "--signature",
            str(signature),
            "--context",
            "wallet",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["valid"] is True

    code = cli.main(
        [
            "pqc",
            "verify",
            "--key",
            public_path,
            "--input",
            str(message),
            "--signature",
            str(signature),
            "--context",
            "other",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    invalid = json.loads(capsys.readouterr().out)
    assert invalid["valid"] is False
    assert invalid["status"] == "invalid"

    code = cli.main(["pqc", "backend", "--json"])
    assert code == 0
    backend_payload = json.loads(capsys.readouterr().out)
    assert backend_payload["status"] == "ok"
    assert "reference" in backend_payload["available_backends"]
    assert {item["name"] for item in backend_payload["backends"]} == {"reference", "pqcrypto", "oqs"}

    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "hybrid-kem",
            "--out",
            str(keys_dir),
            "--name",
            "vault",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    vault = json.loads(capsys.readouterr().out)
    envelope_path = tmp_path / "cli-envelope.json"
    code = cli.main(
        [
            "pqc",
            "encrypt",
            "--key",
            vault["public_key_path"],
            "--input",
            str(message),
            "--output",
            str(envelope_path),
            "--aad",
            "vault",
            "--aead",
            "reference-dem",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    encrypted = json.loads(capsys.readouterr().out)
    assert encrypted["scheme"] == "hybrid-kem"
    assert encrypted["aead"] == "reference-dem"
    assert envelope_path.exists()

    plaintext_path = tmp_path / "cli-plaintext.txt"
    code = cli.main(
        [
            "pqc",
            "decrypt",
            "--key",
            vault["secret_key_path"],
            "--input",
            str(envelope_path),
            "--output",
            str(plaintext_path),
            "--aad",
            "vault",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    decrypted = json.loads(capsys.readouterr().out)
    assert decrypted["status"] == "ok"
    assert plaintext_path.read_text(encoding="utf-8") == "cli message"

    code = cli.main(
        [
            "pqc",
            "decrypt",
            "--key",
            vault["secret_key_path"],
            "--input",
            str(envelope_path),
            "--output",
            str(tmp_path / "wrong.txt"),
            "--aad",
            "wrong",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    error_payload = json.loads(capsys.readouterr().out)
    assert error_payload["status"] == "error"

    code = cli.main(["pqc", "selftest", "--quick", "--backend", "reference", "--json"])
    assert code == 0
    selftest_payload = json.loads(capsys.readouterr().out)
    assert selftest_payload["status"] == "ok"
    assert selftest_payload["backend"] == "reference"


def make_signed_target(workspace, make_repo, name="signed-target"):
    repo = make_repo(name="tmp-signed", files={"wallet.py": 'CURVE = "secp256k1"\n'})
    target = workspace / name
    repo.rename(target)
    return target


def test_workorder_sign_verify_and_builder_trust_gate(tmp_path, workspace, make_repo, monkeypatch):
    target = make_signed_target(workspace, make_repo)
    key_report = pqc_ops.write_keypair(
        tmp_path / "keys", "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="signer"
    )
    draft_dir = tmp_path / "draft"
    result = pqc.draft_work_order(
        target,
        output=draft_dir / "workorder.json",
        workspace=workspace,
        logger=quiet_logger("PQC"),
        sign_key=key_report["secret_key_path"],
        sign_backend="reference",
    )
    assert result["signed"] is True
    assert result["signature"]["scheme"] == "ml-dsa-44"
    workorder_path = draft_dir / "workorder.json"
    order = load_work_order(workorder_path)
    assert order["signature"]["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    assert order["signature"]["scheme"] == "ml-dsa-44"

    verified = pqc_ops.verify_workorder_file(
        workorder_path, key_report["public_key_path"], backend="reference"
    )
    assert verified["status"] == "verified"
    assert verified["public_key_fingerprint"] == key_report["fingerprint"]

    code, plan = builder.build(
        workorder_path,
        workspace=workspace,
        dry_run=True,
        logger=quiet_logger("BUILDER"),
        workorder_pubkey=key_report["public_key_path"],
    )
    assert code == 0
    assert plan["status"] == "dry_run"
    assert plan["workorder_signature"]["status"] == "verified"
    assert plan["workorder_signature"]["scheme"] == "ml-dsa-44"

    # Trusted key from the environment is honored too.
    monkeypatch.setenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, key_report["public_key_path"])
    code, plan = builder.build(
        workorder_path, workspace=workspace, dry_run=True, logger=quiet_logger("BUILDER")
    )
    assert code == 0
    assert plan["workorder_signature"]["status"] == "verified"
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV)

    # Tampering with a referenced template invalidates the signature.
    bridge_path = draft_dir / "pqc_bridge.py"
    original_bridge = bridge_path.read_text(encoding="utf-8")
    bridge_path.write_text("tampered template\n", encoding="utf-8")
    with pytest.raises(PQCryptoError, match="invalid"):
        pqc_ops.verify_workorder_file(
            workorder_path, key_report["public_key_path"], backend="reference"
        )
    with pytest.raises(CivilizationError, match="signature verification failed"):
        builder.build(
            workorder_path,
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
            workorder_pubkey=key_report["public_key_path"],
        )
    bridge_path.write_text(original_bridge, encoding="utf-8")

    # Tampering with the Work Order itself invalidates the signature.
    tampered_order = load_work_order(workorder_path)
    tampered_order["commit_message"] = "tampered commit message"
    write_json(workorder_path, tampered_order)
    with pytest.raises(PQCryptoError, match="invalid"):
        pqc_ops.verify_workorder_file(
            workorder_path, key_report["public_key_path"], backend="reference"
        )

    # An unsigned Work Order fails closed when a trusted key is configured.
    unsigned_dir = tmp_path / "unsigned"
    unsigned_result = pqc.draft_work_order(
        target, output=unsigned_dir / "workorder.json", workspace=workspace, logger=quiet_logger()
    )
    assert unsigned_result["signed"] is False
    assert unsigned_result["signature"] is None
    with pytest.raises(CivilizationError, match="not signed"):
        builder.build(
            unsigned_dir / "workorder.json",
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
            workorder_pubkey=key_report["public_key_path"],
        )

    # A different trusted key is rejected by fingerprint/signature verification.
    other_key = pqc_ops.write_keypair(
        tmp_path / "other-keys",
        "ml-dsa-44",
        backend="reference",
        seed=bytes(range(1, 33)),
        name="other",
    )
    signed_path = tmp_path / "draft2" / "workorder.json"
    pqc.draft_work_order(
        target,
        output=signed_path,
        workspace=workspace,
        logger=quiet_logger(),
        sign_key=key_report["secret_key_path"],
        sign_backend="reference",
    )
    with pytest.raises(PQCryptoError, match="different key"):
        pqc_ops.verify_workorder_file(
            signed_path, other_key["public_key_path"], backend="reference"
        )


def test_workorder_cli_sign_and_verify(tmp_path, workspace, make_repo, capsys):
    make_signed_target(workspace, make_repo, name="cli-target")
    key_report = pqc_ops.write_keypair(
        tmp_path / "keys", "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="cli"
    )
    workorder = {
        "repo_name": "cli-target",
        "branch": "civilization/cli-signed",
        "commit_message": "test signed workorder",
        "files": [{"path": "hello.txt", "content": "hello\n"}],
        "commands": [],
    }
    workorder_path = tmp_path / "workorder.json"
    write_json(workorder_path, workorder)

    ots_key = pqc_ops.write_keypair(
        tmp_path / "keys",
        "pq-ots",
        backend="reference",
        seed=bytes(range(32)),
        name="ots",
    )
    code = cli.main(
        [
            "pqc",
            "sign-workorder",
            str(workorder_path),
            "--key",
            ots_key["secret_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    ots_error = json.loads(capsys.readouterr().out)
    assert ots_error["status"] == "error"
    assert "Work Orders must be signed" in ots_error["error"]
    assert "signature" not in load_work_order(workorder_path)

    code = cli.main(
        [
            "pqc",
            "sign-workorder",
            str(workorder_path),
            "--key",
            key_report["secret_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["status"] == "ok"
    assert signed["scheme"] == "ml-dsa-44"
    assert signed["backend"] == "reference"
    signed_order = load_work_order(workorder_path)
    assert signed_order["signature"]["scheme"] == "ml-dsa-44"

    code = cli.main(
        [
            "pqc",
            "verify-workorder",
            str(workorder_path),
            "--key",
            key_report["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["status"] == "verified"
    assert verified["valid"] is True

    code = cli.main(
        [
            "build",
            str(workorder_path),
            "--dry-run",
            "--workspace",
            str(workspace),
            "--workorder-pubkey",
            key_report["public_key_path"],
            "--json",
        ]
    )
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "dry_run"
    assert plan["workorder_signature"]["status"] == "verified"

    signed_order["commit_message"] = "tampered"
    write_json(workorder_path, signed_order)
    code = cli.main(
        [
            "pqc",
            "verify-workorder",
            str(workorder_path),
            "--key",
            key_report["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    invalid = json.loads(capsys.readouterr().out)
    assert invalid["status"] == "invalid"
    assert invalid["valid"] is False
    assert "invalid" in invalid["error"]


def test_publisher_fails_closed_on_invalid_workorder_signature(tmp_path, workspace, monkeypatch):
    repo_dir = workspace / "pub-target"
    (repo_dir / ".git").mkdir(parents=True)
    write_json(
        workspace / "pub-target-pipeline.json",
        {"status": "awaiting_human_approval", "repo_url": "https://github.com/owner/pub-target"},
    )
    write_json(
        workspace / "pub-target-review-report.json",
        {"verdict": "APPROVE", "blocking_count": 0},
    )
    workorders = tmp_path / "workorders"
    workorder_path = workorders / "pub-target" / "workorder.json"
    write_json(
        workorder_path,
        {
            "repo_name": "pub-target",
            "target_repo": "https://github.com/owner/pub-target",
            "branch": "civilization/pub",
            "commit_message": "test",
            "files": [{"path": "a.txt", "content": "a\n"}],
            "commands": [],
        },
    )
    key_report = pqc_ops.write_keypair(
        tmp_path / "keys", "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="pub"
    )
    monkeypatch.setattr(publisher, "WORKORDERS", workorders)

    with pytest.raises(publisher.PublisherError, match="signature verification failed"):
        publisher.publish(
            "pub-target",
            approved=True,
            workspace=workspace,
            logger=quiet_logger("PUBLISHER"),
            workorder_pubkey=key_report["public_key_path"],
        )

    pqc_ops.sign_workorder_file(
        workorder_path, key_report["secret_key_path"], backend="reference"
    )
    signed = load_work_order(workorder_path)
    assert signed["signature"]["scheme"] == "ml-dsa-44"
    # With a valid signature, publication proceeds past the signature gate and
    # stops at repository-state validation (no git remote / branch in this fixture).
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish(
            "pub-target",
            approved=True,
            workspace=workspace,
            logger=quiet_logger("PUBLISHER"),
            workorder_pubkey=key_report["public_key_path"],
        )
    assert "signature verification failed" not in str(excinfo.value)

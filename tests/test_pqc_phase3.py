"""Phase 3 tests: hybrid-kem-v2, envelope v2, hybrid Work Orders, hedged signing."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from civilization import (
    builder,
    cli,
    pqc,
    pqc_backend,
    pqc_ops,
    pqc_policy,
    pqcrypto,
    publisher,
)
from civilization.common import CivilizationError, Logger, write_json
from civilization.pqcrypto import PQCryptoError
from civilization.workorder import load_work_order

ED25519_AVAILABLE = pqc_backend.ed25519_available()
PQRYPTO_AVAILABLE = any(
    item["name"] == "pqcrypto" and item["available"] for item in pqc_backend.list_backends()
)


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def make_ml_dsa_key(tmp_path: Path, name: str, seed_byte: int = 0, scheme: str = "ml-dsa-44"):
    seed = bytes((seed_byte + i) % 256 for i in range(32))
    return pqc_ops.write_keypair(
        tmp_path / "ml-keys", scheme, backend="reference", seed=seed, name=name
    )


def make_ed25519_key(tmp_path: Path, name: str = "ed", seed_byte: int = 10, **kwargs):
    seed = bytes((seed_byte + i) % 256 for i in range(32))
    return pqc_ops.write_ed25519_keypair(
        tmp_path / "ed-keys", name=name, seed=seed, **kwargs
    )


def make_order(tmp_path: Path, name: str = "workorder.json") -> tuple[Path, dict]:
    order = {
        "repo_name": "hybrid-target",
        "target_repo": "https://github.com/owner/hybrid-target",
        "branch": "civilization/hybrid",
        "commit_message": "test hybrid signed workorder",
        "files": [{"path": "a.txt", "content": "a\n"}],
        "commands": [],
    }
    path = tmp_path / name
    write_json(path, order)
    return path, order


def _length_prefixed(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def test_hybrid_kem_v2_reference_combiner_and_address():
    seed = bytes(range(96))
    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem-v2", seed=seed, backend="reference"
    )
    assert len(public_key) == pqcrypto.HYBRID_KEM_PUBLIC_KEY_SIZE == 1216
    assert len(secret_key) == pqcrypto.HYBRID_KEM_SECRET_KEY_SIZE == 2432
    assert pqcrypto.SCHEME_INFO["hybrid-kem-v2"]["ciphertext_size"] == 1120

    address = pqcrypto.derive_address(public_key, "hybrid-kem-v2")
    decoded = pqcrypto.decode_address(address)
    assert decoded["scheme"] == "hybrid-kem-v2"
    assert decoded["version"] == 7
    assert pqcrypto.verify_address(public_key, address, "hybrid-kem-v2")

    shared, ciphertext = pqc_backend.encapsulate(
        "hybrid-kem-v2", public_key, backend="reference"
    )
    assert len(shared) == 32
    assert len(ciphertext) == 1120
    assert (
        pqc_backend.decapsulate(
            "hybrid-kem-v2", secret_key, ciphertext, backend="reference"
        )
        == shared
    )
    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01
    assert (
        pqc_backend.decapsulate(
            "hybrid-kem-v2", secret_key, bytes(tampered), backend="reference"
        )
        != shared
    )

    # Deterministic encapsulation follows the documented X-Wing-style combiner.
    det_shared, det_ciphertext = pqcrypto.hybrid_kem_v2_encaps(
        public_key, seed=bytes(range(64))
    )
    x_shared = pqcrypto.x25519(secret_key[:32], det_ciphertext[:32])
    kem_shared = pqcrypto.ml_kem_decaps(secret_key[32:], det_ciphertext[32:])
    expected = hashlib.sha3_256(
        pqcrypto.HYBRID_KEM_V2_LABEL
        + x_shared
        + kem_shared
        + det_ciphertext[:32]
        + det_ciphertext[32:]
        + public_key[:32]
        + public_key[32:]
    ).digest()
    assert det_shared == expected
    assert (
        pqc_backend._hybrid_v2_combine(
            x_shared,
            kem_shared,
            det_ciphertext[:32],
            det_ciphertext[32:],
            public_key[:32],
            public_key[32:],
        )
        == expected
    )
    # Changing any bound transcript input changes the shared secret.
    assert (
        pqc_backend._hybrid_v2_combine(
            x_shared,
            kem_shared,
            det_ciphertext[:32],
            det_ciphertext[32:],
            bytes([public_key[0] ^ 1]) + public_key[1:32],
            public_key[32:],
        )
        != expected
    )
    v1_shared, _ = pqcrypto.hybrid_kem_encaps(public_key, seed=bytes(range(64)))
    assert v1_shared != det_shared

    # All-zero X25519 shared secrets are rejected on both encapsulation and decapsulation.
    bad_public = bytes(32) + public_key[32:]
    with pytest.raises(PQCryptoError, match="all zero"):
        pqc_backend.encapsulate("hybrid-kem-v2", bad_public, backend="reference")
    bad_ciphertext = bytes(32) + ciphertext[32:]
    with pytest.raises(PQCryptoError, match="all zero"):
        pqc_backend.decapsulate(
            "hybrid-kem-v2", secret_key, bad_ciphertext, backend="reference"
        )


@pytest.mark.skipif(not PQRYPTO_AVAILABLE, reason="optional pqcrypto native backend is not installed")
def test_hybrid_kem_v2_native_reference_interop():
    native_public, native_secret = pqc_backend.generate_keypair(
        "hybrid-kem-v2", backend="pqcrypto"
    )
    shared, ciphertext = pqc_backend.encapsulate(
        "hybrid-kem-v2", native_public, backend="reference"
    )
    assert (
        pqc_backend.decapsulate(
            "hybrid-kem-v2", native_secret, ciphertext, backend="pqcrypto"
        )
        == shared
    )
    shared2, ciphertext2 = pqc_backend.encapsulate(
        "hybrid-kem-v2", native_public, backend="pqcrypto"
    )
    assert (
        pqc_backend.decapsulate(
            "hybrid-kem-v2", native_secret, ciphertext2, backend="reference"
        )
        == shared2
    )

    reference_public, reference_secret = pqc_backend.generate_keypair(
        "hybrid-kem-v2", seed=bytes(range(96)), backend="reference"
    )
    shared3, ciphertext3 = pqc_backend.encapsulate(
        "hybrid-kem-v2", reference_public, backend="pqcrypto"
    )
    assert (
        pqc_backend.decapsulate(
            "hybrid-kem-v2", reference_secret, ciphertext3, backend="reference"
        )
        == shared3
    )


def test_envelope_v2_roundtrip_metadata_transcript_and_versions():
    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem-v2", seed=bytes(range(96)), backend="reference"
    )
    plaintext = b"phase 3 envelope v2 payload"
    envelope = pqc_backend.encrypt(
        plaintext,
        public_key,
        scheme="hybrid-kem-v2",
        aad=b"meta",
        backend="reference",
        aead="reference-dem",
    )
    assert envelope["version"] == 2
    assert envelope["scheme"] == "hybrid-kem-v2"
    assert envelope["backend"] == "reference"
    assert envelope["aead"] == "reference-dem"
    assert envelope["kdf"] == "reference-dem"
    assert envelope["recipient_key_fingerprint"] == (
        "sha3-256:" + hashlib.sha3_256(public_key).hexdigest()
    )
    kem_ciphertext = base64.b64decode(envelope["kem_ciphertext"])
    ephemeral_public = base64.b64decode(envelope["ephemeral_public_key"])
    assert ephemeral_public == kem_ciphertext[:32]
    fields = (
        b"2",
        b"hybrid-kem-v2",
        b"reference",
        b"reference-dem",
        b"reference-dem",
        envelope["recipient_key_fingerprint"].encode("utf-8"),
        ephemeral_public,
        kem_ciphertext,
    )
    expected_transcript = hashlib.sha3_256(
        b"cloud-civilization/pqc-envelope-v2/transcript"
        + b"".join(_length_prefixed(field) for field in fields)
    ).digest()
    assert base64.b64decode(envelope["transcript_hash"]) == expected_transcript
    assert (
        pqc_backend.decrypt(envelope, secret_key, aad=b"meta", backend="reference")
        == plaintext
    )

    # Auto versioning preserves v1 for legacy schemes; explicit versions are honored.
    legacy_public, legacy_secret = pqc_backend.generate_keypair(
        "hybrid-kem", seed=bytes(range(96)), backend="reference"
    )
    v1_auto = pqc_backend.encrypt(
        plaintext, legacy_public, scheme="hybrid-kem", backend="reference", aead="reference-dem"
    )
    assert v1_auto["version"] == 1
    assert "transcript_hash" not in v1_auto
    assert pqc_backend.decrypt(v1_auto, legacy_secret, backend="reference") == plaintext

    v2_explicit = pqc_backend.encrypt(
        plaintext,
        legacy_public,
        scheme="hybrid-kem",
        backend="reference",
        aead="reference-dem",
        envelope_version="2",
    )
    assert v2_explicit["version"] == 2
    assert base64.b64decode(v2_explicit["ephemeral_public_key"]) == base64.b64decode(
        v2_explicit["kem_ciphertext"]
    )[:32]
    assert pqc_backend.decrypt(v2_explicit, legacy_secret, backend="reference") == plaintext

    v1_forced = pqc_backend.encrypt(
        plaintext,
        public_key,
        scheme="hybrid-kem-v2",
        backend="reference",
        aead="reference-dem",
        envelope_version=1,
    )
    assert v1_forced["version"] == 1
    assert pqc_backend.decrypt(v1_forced, secret_key, backend="reference") == plaintext

    mlkem_public, mlkem_secret = pqc_backend.generate_keypair(
        "ml-kem-768", seed=bytes(range(64)), backend="reference"
    )
    mlkem_v2 = pqc_backend.encrypt(
        plaintext,
        mlkem_public,
        scheme="ml-kem-768",
        backend="reference",
        aead="reference-dem",
        envelope_version=2,
    )
    assert mlkem_v2["version"] == 2
    assert "ephemeral_public_key" not in mlkem_v2
    assert pqc_backend.decrypt(mlkem_v2, mlkem_secret, backend="reference") == plaintext
    mlkem_auto = pqc_backend.encrypt(
        plaintext,
        mlkem_public,
        scheme="ml-kem-768",
        backend="reference",
        aead="reference-dem",
    )
    assert mlkem_auto["version"] == 1

    for bad_version in (3, "3", "bogus", True):
        with pytest.raises(PQCryptoError, match="unsupported envelope version"):
            pqc_backend.encrypt(
                plaintext,
                public_key,
                scheme="hybrid-kem-v2",
                backend="reference",
                aead="reference-dem",
                envelope_version=bad_version,
            )

    if pqc_backend.capabilities()["aead"]:
        aes_envelope = pqc_backend.encrypt(
            plaintext,
            public_key,
            scheme="hybrid-kem-v2",
            aad=b"aes",
            backend="reference",
            aead="aes-256-gcm",
        )
        assert aes_envelope["version"] == 2
        assert aes_envelope["kdf"] == "hkdf-sha256"
        assert (
            pqc_backend.decrypt(
                aes_envelope, secret_key, aad=b"aes", backend="reference"
            )
            == plaintext
        )
        tampered = dict(aes_envelope)
        raw = bytearray(base64.b64decode(tampered["ciphertext"]))
        raw[0] ^= 1
        tampered["ciphertext"] = base64.b64encode(bytes(raw)).decode("ascii")
        with pytest.raises(PQCryptoError, match="authentication failed"):
            pqc_backend.decrypt(tampered, secret_key, aad=b"aes", backend="reference")


def test_envelope_v2_tampering_fingerprint_and_policy():
    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem-v2", seed=bytes(range(96)), backend="reference"
    )
    other_public, other_secret = pqc_backend.generate_keypair(
        "hybrid-kem-v2", seed=bytes(range(1, 97)), backend="reference"
    )
    assert other_public != public_key
    envelope = pqc_backend.encrypt(
        b"tamper me",
        public_key,
        scheme="hybrid-kem-v2",
        aad=b"ctx",
        backend="reference",
        aead="reference-dem",
    )
    with pytest.raises(PQCryptoError, match="fingerprint mismatch"):
        pqc_backend.decrypt(envelope, other_secret, aad=b"ctx", backend="reference")
    with pytest.raises(PQCryptoError):
        pqc_backend.decrypt(envelope, secret_key, aad=b"other", backend="reference")

    def mutate(**changes):
        copy = dict(envelope)
        copy.update(changes)
        return copy

    with pytest.raises(PQCryptoError, match="transcript hash mismatch"):
        pqc_backend.decrypt(mutate(backend="pqcrypto"), secret_key, aad=b"ctx", backend="reference")
    with pytest.raises(PQCryptoError, match="transcript hash mismatch"):
        pqc_backend.decrypt(mutate(scheme="hybrid-kem"), secret_key, aad=b"ctx", backend="reference")
    with pytest.raises(PQCryptoError, match="transcript hash mismatch"):
        pqc_backend.decrypt(
            mutate(recipient_key_fingerprint="sha3-256:" + "0" * 64),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )
    with pytest.raises(PQCryptoError, match="transcript hash mismatch"):
        pqc_backend.decrypt(
            mutate(transcript_hash=base64.b64encode(b"\0" * 32).decode("ascii")),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )
    ephemeral = bytearray(base64.b64decode(envelope["ephemeral_public_key"]))
    ephemeral[0] ^= 1
    with pytest.raises(PQCryptoError, match="ephemeral_public_key does not match"):
        pqc_backend.decrypt(
            mutate(ephemeral_public_key=base64.b64encode(bytes(ephemeral)).decode("ascii")),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )
    with pytest.raises(PQCryptoError, match="ephemeral_public_key"):
        pqc_backend.decrypt(mutate(ephemeral_public_key=None), secret_key, aad=b"ctx", backend="reference")
    with pytest.raises(PQCryptoError, match="ephemeral_public_key"):
        pqc_backend.decrypt(
            mutate(
                scheme="ml-kem-768",
                kem_ciphertext=base64.b64encode(b"\0" * 1088).decode("ascii"),
            ),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )
    sealed = bytearray(base64.b64decode(envelope["sealed"]))
    sealed[-1] ^= 1
    with pytest.raises(PQCryptoError, match="authentication failed"):
        pqc_backend.decrypt(
            mutate(sealed=base64.b64encode(bytes(sealed)).decode("ascii")),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )
    with pytest.raises(PQCryptoError, match="unsupported envelope version"):
        pqc_backend.decrypt(mutate(version=True), secret_key, backend="reference")

    # Even if an attacker rewrites the transcript for a substituted fingerprint,
    # decryption rejects because the recipient key does not match the fingerprint.
    kem_ciphertext = base64.b64decode(envelope["kem_ciphertext"])
    tampered_fp = "sha3-256:" + hashlib.sha3_256(other_public).hexdigest()
    fields = (
        b"2",
        b"hybrid-kem-v2",
        b"reference",
        b"reference-dem",
        b"reference-dem",
        tampered_fp.encode("utf-8"),
        base64.b64decode(envelope["ephemeral_public_key"]),
        kem_ciphertext,
    )
    rewritten_transcript = hashlib.sha3_256(
        b"cloud-civilization/pqc-envelope-v2/transcript"
        + b"".join(_length_prefixed(field) for field in fields)
    ).digest()
    with pytest.raises(PQCryptoError, match="recipient key fingerprint mismatch"):
        pqc_backend.decrypt(
            mutate(
                recipient_key_fingerprint=tampered_fp,
                transcript_hash=base64.b64encode(rewritten_transcript).decode("ascii"),
            ),
            secret_key,
            aad=b"ctx",
            backend="reference",
        )

    with pqc_policy.policy_scope({"allow_reference_dem": False}):
        with pytest.raises(PQCryptoError, match="reference-dem"):
            pqc_backend.encrypt(
                b"x",
                public_key,
                scheme="hybrid-kem-v2",
                backend="reference",
                aead="reference-dem",
            )
        with pytest.raises(PQCryptoError, match="reference-dem"):
            pqc_backend.decrypt(envelope, secret_key, aad=b"ctx", backend="reference")
    with pqc_policy.policy_scope({"require_native_backend": True}):
        with pytest.raises(PQCryptoError, match="not allowed by policy|disabled"):
            pqc_backend.encrypt(
                b"x",
                public_key,
                scheme="hybrid-kem-v2",
                backend="reference",
                aead="reference-dem",
            )


def test_envelope_v2_cli_keygen_encrypt_decrypt(tmp_path, capsys):
    keys_dir = tmp_path / "v2-keys"
    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "hybrid-kem-v2",
            "--out",
            str(keys_dir),
            "--name",
            "envelope",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    key_report = json.loads(capsys.readouterr().out)
    assert key_report["scheme"] == "hybrid-kem-v2"
    message = tmp_path / "message.txt"
    message.write_text("cli envelope v2 plaintext", encoding="utf-8")
    envelope_path = tmp_path / "envelope.json"
    code = cli.main(
        [
            "pqc",
            "encrypt",
            "--key",
            key_report["public_key_path"],
            "--input",
            str(message),
            "--output",
            str(envelope_path),
            "--aad",
            "cli-v2",
            "--aead",
            "reference-dem",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    encrypted = json.loads(capsys.readouterr().out)
    assert encrypted["envelope_version"] == 2
    assert encrypted["recipient_key_fingerprint"].startswith("sha3-256:")
    assert encrypted["transcript_hash"]
    assert json.loads(envelope_path.read_text(encoding="utf-8"))["version"] == 2

    plaintext_path = tmp_path / "plaintext.txt"
    code = cli.main(
        [
            "pqc",
            "decrypt",
            "--key",
            key_report["secret_key_path"],
            "--input",
            str(envelope_path),
            "--output",
            str(plaintext_path),
            "--aad",
            "cli-v2",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    decrypted = json.loads(capsys.readouterr().out)
    assert decrypted["envelope_version"] == 2
    assert plaintext_path.read_text(encoding="utf-8") == "cli envelope v2 plaintext"

    code = cli.main(
        [
            "pqc",
            "decrypt",
            "--key",
            key_report["secret_key_path"],
            "--input",
            str(envelope_path),
            "--output",
            str(tmp_path / "bad.txt"),
            "--aad",
            "wrong",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    error = json.loads(capsys.readouterr().out)
    assert error["status"] == "error"

    # Explicit version override is reported and still decryptable.
    legacy_envelope = tmp_path / "legacy-envelope.json"
    code = cli.main(
        [
            "pqc",
            "encrypt",
            "--key",
            key_report["public_key_path"],
            "--input",
            str(message),
            "--output",
            str(legacy_envelope),
            "--aead",
            "reference-dem",
            "--backend",
            "reference",
            "--envelope-version",
            "1",
            "--json",
        ]
    )
    assert code == 0
    legacy = json.loads(capsys.readouterr().out)
    assert legacy["envelope_version"] == 1
    code = cli.main(
        [
            "pqc",
            "decrypt",
            "--key",
            key_report["secret_key_path"],
            "--input",
            str(legacy_envelope),
            "--output",
            str(tmp_path / "legacy.txt"),
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    assert (tmp_path / "legacy.txt").read_text(encoding="utf-8") == "cli envelope v2 plaintext"


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_workorder_hybrid_v2_sign_verify_and_multi_key_rotation(tmp_path, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    order_path, order = make_order(tmp_path)
    ml1 = make_ml_dsa_key(tmp_path, "ml1", seed_byte=0)
    ml2 = make_ml_dsa_key(tmp_path, "ml2", seed_byte=64)
    ed1 = make_ed25519_key(tmp_path, "ed1", seed_byte=10)
    ed2 = make_ed25519_key(tmp_path, "ed2", seed_byte=80)
    assert ed1["key_format"] == pqc_ops.ED25519_KEY_FORMAT
    assert ed1["public_key_size"] == 32
    assert ed1["secret_key_size"] == 32

    signed = pqc_ops.sign_workorder_file(
        order_path,
        ml1["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed1["secret_key_path"],
    )
    assert signed["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert signed["hybrid"] is True
    assert signed["hedged"] is False
    assert signed["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert signed["ed25519_signature_size"] == 64
    stored = load_work_order(order_path)["signature"]
    assert stored["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert stored["ed25519"]["algorithm"] == "ed25519"
    assert stored["ed25519"]["public_key_fingerprint"] == ed1["fingerprint"]
    assert stored["ed25519"]["context"] == pqc_ops.WORKORDER_ED25519_CONTEXT.decode("ascii")

    verified = pqc_ops.verify_workorder_file(
        order_path,
        ml1["public_key_path"],
        backend="reference",
        ed25519_key_path=ed1["public_key_path"],
    )
    assert verified["status"] == "verified"
    assert verified["hybrid"] is True
    assert verified["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert verified["public_key_fingerprint"] == ml1["fingerprint"]
    assert verified["ed25519_public_key_fingerprint"] == ed1["fingerprint"]

    # Rotation: multiple trusted ML-DSA and Ed25519 keys, either list order.
    rotated = pqc_ops.verify_workorder_file(
        order_path,
        [ml2["public_key_path"], ml1["public_key_path"]],
        backend="reference",
        ed25519_key_path=[ed2["public_key_path"], ed1["public_key_path"]],
    )
    assert rotated["status"] == "verified"
    assert rotated["public_key_fingerprint"] == ml1["fingerprint"]
    assert rotated["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    # Ed25519 public key files passed among --workorder-pubkey paths are auto-detected.
    mixed = pqc_ops.verify_workorder_file(
        order_path,
        [ml2["public_key_path"], ml1["public_key_path"], ed1["public_key_path"]],
        backend="reference",
    )
    assert mixed["status"] == "verified"
    assert mixed["ed25519_public_key_fingerprint"] == ed1["fingerprint"]

    with pytest.raises(PQCryptoError, match="requires a trusted Ed25519"):
        pqc_ops.verify_workorder_file(order_path, ml1["public_key_path"], backend="reference")
    with pytest.raises(PQCryptoError, match="requires a trusted ML-DSA"):
        pqc_ops.verify_workorder_file(
            order_path, ed1["public_key_path"], backend="reference"
        )
    with pytest.raises(PQCryptoError, match="different key"):
        pqc_ops.verify_workorder_file(
            order_path,
            ml2["public_key_path"],
            ed25519_key_path=ed1["public_key_path"],
            backend="reference",
        )
    with pytest.raises(PQCryptoError, match="Ed25519 signature was created by a different key"):
        pqc_ops.verify_workorder_file(
            order_path,
            ml1["public_key_path"],
            ed25519_key_path=ed2["public_key_path"],
            backend="reference",
        )

    # Single-key API supports both components.
    loaded_order = load_work_order(order_path)
    single = pqc_ops.verify_workorder_order(
        loaded_order,
        pqc_ops.load_key(ml1["public_key_path"], expect="public")["public_key"],
        key_scheme="ml-dsa-44",
        backend="reference",
        ed25519_public_key=pqc_ops.load_ed25519_key(
            ed1["public_key_path"], expect="public"
        )["public_key"],
    )
    assert single["hybrid"] is True
    with pytest.raises(PQCryptoError, match="requires a trusted Ed25519"):
        pqc_ops.verify_workorder_order(
            loaded_order,
            pqc_ops.load_key(ml1["public_key_path"], expect="public")["public_key"],
            key_scheme="ml-dsa-44",
            backend="reference",
        )

    # Multi-key API accepts loaded key dictionaries.
    ml_keys = [
        pqc_ops.load_key(ml2["public_key_path"], expect="public"),
        pqc_ops.load_key(ml1["public_key_path"], expect="public"),
    ]
    multi = pqc_ops.verify_workorder_order_multi(
        loaded_order,
        ml_keys,
        ed25519_keys=[
            pqc_ops.load_ed25519_key(ed2["public_key_path"], expect="public"),
            pqc_ops.load_ed25519_key(ed1["public_key_path"], expect="public"),
        ],
        backend="reference",
    )
    assert multi["status"] == "verified"
    assert multi["hybrid"] is True

    # Tampering either component fails closed.
    ml_sig_size = pqcrypto.SCHEME_INFO["ml-dsa-44"]["signature_size"]
    tampered_ml = json.loads(order_path.read_text(encoding="utf-8"))
    tampered_ml["signature"]["value"] = base64.b64encode(b"\0" * ml_sig_size).decode("ascii")
    tampered_ml_path = tmp_path / "tampered-ml.json"
    write_json(tampered_ml_path, tampered_ml)
    with pytest.raises(PQCryptoError, match="Work Order signature is invalid"):
        pqc_ops.verify_workorder_file(
            tampered_ml_path,
            ml1["public_key_path"],
            ed25519_key_path=ed1["public_key_path"],
            backend="reference",
        )
    tampered_ed = json.loads(order_path.read_text(encoding="utf-8"))
    tampered_ed["signature"]["ed25519"]["value"] = base64.b64encode(b"\0" * 64).decode("ascii")
    tampered_ed_path = tmp_path / "tampered-ed.json"
    write_json(tampered_ed_path, tampered_ed)
    with pytest.raises(PQCryptoError, match="Ed25519 signature is invalid"):
        pqc_ops.verify_workorder_file(
            tampered_ed_path,
            ml1["public_key_path"],
            ed25519_key_path=ed1["public_key_path"],
            backend="reference",
        )
    tampered_body = json.loads(order_path.read_text(encoding="utf-8"))
    tampered_body["commit_message"] = "tampered"
    tampered_body_path = tmp_path / "tampered-body.json"
    write_json(tampered_body_path, tampered_body)
    with pytest.raises(PQCryptoError, match="invalid"):
        pqc_ops.verify_workorder_file(
            tampered_body_path,
            ml1["public_key_path"],
            ed25519_key_path=ed1["public_key_path"],
            backend="reference",
        )
    # Original order is unchanged by tampered copies.
    assert load_work_order(order_path)["commit_message"] == order["commit_message"]

    # require_hybrid fails closed when the Ed25519 secret key is missing.
    fresh_path, _ = make_order(tmp_path, "fresh.json")
    with pytest.raises(PQCryptoError, match="requires an Ed25519 secret key"):
        pqc_ops.sign_workorder_file(
            fresh_path, ml1["secret_key_path"], backend="reference", require_hybrid=True
        )

    # Legacy v1 signatures remain valid unless hybrid is required.
    v1_path, _ = make_order(tmp_path, "v1.json")
    v1_report = pqc_ops.sign_workorder_file(
        v1_path, ml1["secret_key_path"], backend="reference"
    )
    assert v1_report["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT
    assert v1_report["hybrid"] is False
    assert (
        pqc_ops.verify_workorder_file(
            v1_path, ml1["public_key_path"], backend="reference"
        )["hybrid"]
        is False
    )
    with pytest.raises(PQCryptoError, match="hybrid Work Order signature .* required"):
        pqc_ops.verify_workorder_file(
            v1_path,
            ml1["public_key_path"],
            ed25519_key_path=ed1["public_key_path"],
            backend="reference",
        )


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_workorder_hybrid_encrypted_ed25519_key(tmp_path, monkeypatch):
    monkeypatch.setenv(pqc_ops.KEY_PASSPHRASE_ENV, "ed-key-passphrase")
    order_path, _ = make_order(tmp_path)
    ml = make_ml_dsa_key(tmp_path, "enc-ml", seed_byte=0)
    ed = make_ed25519_key(tmp_path, "enc-ed", seed_byte=20, encrypt=True)
    assert ed["encrypted"] is True
    assert ed["key_format"] == pqc_ops.ED25519_KEY_FORMAT_V2
    assert ed["kdf"] == "scrypt"
    secret_doc = json.loads(Path(ed["secret_key_path"]).read_text(encoding="utf-8"))
    assert secret_doc["format"] == pqc_ops.ED25519_KEY_FORMAT_V2
    assert "secret_key" not in secret_doc

    monkeypatch.delenv(pqc_ops.KEY_PASSPHRASE_ENV, raising=False)
    with pytest.raises(PQCryptoError, match="passphrase"):
        pqc_ops.load_ed25519_key(ed["secret_key_path"], expect="secret")
    with pytest.raises(PQCryptoError, match="wrong passphrase|tampered"):
        pqc_ops.load_ed25519_key(
            ed["secret_key_path"], expect="secret", passphrase="wrong-passphrase"
        )
    monkeypatch.setenv(pqc_ops.KEY_PASSPHRASE_ENV, "ed-key-passphrase")
    loaded = pqc_ops.load_ed25519_key(ed["secret_key_path"], expect="secret")
    assert loaded["encrypted"] is True
    assert loaded["fingerprint"] == ed["fingerprint"]
    signed = pqc_ops.sign_workorder_file(
        order_path,
        ml["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed["secret_key_path"],
    )
    assert signed["hybrid"] is True
    verified = pqc_ops.verify_workorder_file(
        order_path,
        ml["public_key_path"],
        ed25519_key_path=ed["public_key_path"],
        backend="reference",
    )
    assert verified["ed25519_public_key_fingerprint"] == ed["fingerprint"]


def test_hedged_signing_reference_native_and_draft(tmp_path, monkeypatch):
    key = make_ml_dsa_key(tmp_path, "hedged", seed_byte=5)
    message = tmp_path / "msg.txt"
    message.write_text("hedged signing message", encoding="utf-8")
    sig_a = tmp_path / "sig-a.bin"
    sig_b = tmp_path / "sig-b.bin"
    report_a = pqc_ops.sign_file(
        message,
        sig_a,
        key["secret_key_path"],
        backend="reference",
        hedged=False,
    )
    report_b = pqc_ops.sign_file(
        message,
        sig_b,
        key["secret_key_path"],
        backend="reference",
        hedged=False,
    )
    assert report_a["hedged"] is False
    assert report_a["deterministic"] is True
    assert report_b["deterministic"] is True
    assert sig_a.read_bytes() == sig_b.read_bytes()

    sig_c = tmp_path / "sig-c.bin"
    sig_d = tmp_path / "sig-d.bin"
    hedged_a = pqc_ops.sign_file(
        message, sig_c, key["secret_key_path"], backend="reference", hedged=True
    )
    hedged_b = pqc_ops.sign_file(
        message, sig_d, key["secret_key_path"], backend="reference", hedged=True
    )
    assert hedged_a["hedged"] is True
    assert hedged_a["deterministic"] is False
    assert "hedged" in hedged_a["hedging_note"]
    assert hedged_b["hedged"] is True
    assert hedged_b["deterministic"] is False
    assert sig_c.read_bytes() != sig_d.read_bytes()
    assert pqc_ops.verify_file(
        message,
        sig_c,
        key["public_key_path"],
        backend="reference",
    )["valid"]

    # Hedged Work Order signing is recorded and still verifies.
    order_path, _ = make_order(tmp_path)
    signed = pqc_ops.sign_workorder_file(
        order_path, key["secret_key_path"], backend="reference", hedged=True
    )
    assert signed["hedged"] is True
    assert signed["deterministic"] is False
    verified = pqc_ops.verify_workorder_file(
        order_path, key["public_key_path"], backend="reference"
    )
    assert verified["status"] == "verified"

    # pqc draft accepts hedged signing.
    target = tmp_path / "draft-target"
    target.mkdir()
    (target / "app.py").write_text('CURVE = "secp256k1"\n', encoding="utf-8")
    draft_output = tmp_path / "draft" / "workorder.json"
    draft = pqc.draft_work_order(
        target,
        output=draft_output,
        logger=quiet_logger("PQC"),
        sign_key=key["secret_key_path"],
        sign_backend="reference",
        hedged=True,
    )
    assert draft["signed"] is True
    assert draft["signature"]["hedged"] is True
    assert (
        pqc_ops.verify_workorder_file(
            draft_output, key["public_key_path"], backend="reference"
        )["status"]
        == "verified"
    )

    if PQRYPTO_AVAILABLE:
        native_key = pqc_ops.write_keypair(
            tmp_path / "native-keys", "ml-dsa-65", backend="pqcrypto", name="native"
        )
        native_a = tmp_path / "native-a.bin"
        native_b = tmp_path / "native-b.bin"
        first = pqc_ops.sign_file(
            message, native_a, native_key["secret_key_path"], backend="pqcrypto"
        )
        second = pqc_ops.sign_file(
            message, native_b, native_key["secret_key_path"], backend="pqcrypto"
        )
        assert first["backend"] == "pqcrypto"
        assert first["hedged"] is True
        assert first["deterministic"] is False
        assert "native" in first["hedging_note"]
        assert second["hedged"] is True
        assert second["deterministic"] is False
        assert native_a.read_bytes() != native_b.read_bytes()
        assert pqc_ops.verify_file(
            message,
            native_a,
            native_key["public_key_path"],
            backend="pqcrypto",
        )["valid"]


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_cli_ed25519_keygen_hybrid_workorder_and_rotation(tmp_path, capsys):
    code = cli.main(
        [
            "pqc",
            "keygen-ed25519",
            "--out",
            str(tmp_path / "cli-ed"),
            "--name",
            "ed",
            "--json",
        ]
    )
    assert code == 0
    ed1 = json.loads(capsys.readouterr().out)
    assert ed1["status"] == "ok"
    assert ed1["scheme"] == "ed25519"
    assert ed1["key_format"] == pqc_ops.ED25519_KEY_FORMAT
    assert Path(ed1["public_key_path"]).is_file()
    assert Path(ed1["secret_key_path"]).is_file()
    code = cli.main(
        [
            "pqc",
            "keygen-ed25519",
            "--out",
            str(tmp_path / "cli-ed"),
            "--name",
            "ed",
            "--json",
        ]
    )
    assert code == 1
    assert "already exists" in json.loads(capsys.readouterr().out)["error"]
    code = cli.main(
        [
            "pqc",
            "keygen-ed25519",
            "--out",
            str(tmp_path / "cli-ed2"),
            "--name",
            "ed2",
            "--json",
        ]
    )
    assert code == 0
    ed2 = json.loads(capsys.readouterr().out)

    ml1 = make_ml_dsa_key(tmp_path, "cli-ml1", seed_byte=0)
    ml2 = make_ml_dsa_key(tmp_path, "cli-ml2", seed_byte=100)
    order_path, _ = make_order(tmp_path)
    code = cli.main(
        [
            "pqc",
            "sign-workorder",
            str(order_path),
            "--key",
            ml1["secret_key_path"],
            "--ed25519-key",
            ed1["secret_key_path"],
            "--hedged",
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2
    assert signed["hybrid"] is True
    assert signed["hedged"] is True
    assert signed["ed25519_public_key_fingerprint"] == ed1["fingerprint"]
    assert load_work_order(order_path)["signature"]["format"] == pqc_ops.WORKORDER_SIGNATURE_FORMAT_V2

    code = cli.main(
        [
            "pqc",
            "verify-workorder",
            str(order_path),
            "--key",
            ml1["public_key_path"],
            "--ed25519-key",
            ed1["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["status"] == "verified"
    assert verified["valid"] is True
    assert verified["hybrid"] is True
    assert verified["ed25519_public_key_fingerprint"] == ed1["fingerprint"]

    code = cli.main(
        [
            "pqc",
            "verify-workorder",
            str(order_path),
            "--key",
            ml1["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    invalid = json.loads(capsys.readouterr().out)
    assert invalid["status"] == "invalid"
    assert "Ed25519" in invalid["error"]

    code = cli.main(
        [
            "pqc",
            "verify-workorder",
            str(order_path),
            "--key",
            ml2["public_key_path"],
            "--key",
            ml1["public_key_path"],
            "--ed25519-key",
            ed2["public_key_path"],
            "--ed25519-key",
            ed1["public_key_path"],
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    rotated = json.loads(capsys.readouterr().out)
    assert rotated["status"] == "verified"
    assert rotated["ed25519_public_key_fingerprint"] == ed1["fingerprint"]


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_builder_publisher_and_orchestrator_hybrid_trust_gates(
    tmp_path, workspace, monkeypatch
):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ml = make_ml_dsa_key(tmp_path, "gate-ml", seed_byte=0)
    ed = make_ed25519_key(tmp_path, "gate-ed", seed_byte=30)
    repo_dir = workspace / "hybrid-target"
    (repo_dir / ".git").mkdir(parents=True)
    order_path, order = make_order(tmp_path)
    write_json(
        workspace / "hybrid-target-pipeline.json",
        {
            "status": "awaiting_human_approval",
            "repo_url": "https://github.com/owner/hybrid-target",
        },
    )
    write_json(
        workspace / "hybrid-target-review-report.json",
        {"verdict": "APPROVE", "blocking_count": 0},
    )

    pqc_ops.sign_workorder_file(
        order_path,
        ml["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed["secret_key_path"],
    )
    code, plan = builder.build(
        order_path,
        workspace=workspace,
        dry_run=True,
        logger=quiet_logger("BUILDER"),
        workorder_pubkey=ml["public_key_path"],
        workorder_ed25519_pubkey=ed["public_key_path"],
    )
    assert code == 0
    assert plan["workorder_signature"]["status"] == "verified"
    assert plan["workorder_signature"]["hybrid"] is True

    # Without the Ed25519 trust key, hybrid verification fails closed.
    with pytest.raises(CivilizationError, match="signature verification failed"):
        builder.build(
            order_path,
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
            workorder_pubkey=ml["public_key_path"],
        )

    # Environment variables support multiple trust keys separated by os.pathsep.
    monkeypatch.setenv(
        pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV,
        os.pathsep.join([str(tmp_path / "missing.json"), ml["public_key_path"]]),
    )
    monkeypatch.setenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, ed["public_key_path"])
    with pytest.raises(CivilizationError, match="cannot read|not found|missing"):
        builder.build(
            order_path,
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
        )
    monkeypatch.setenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, ml["public_key_path"])
    code, env_plan = builder.build(
        order_path,
        workspace=workspace,
        dry_run=True,
        logger=quiet_logger("BUILDER"),
    )
    assert code == 0
    assert env_plan["workorder_signature"]["hybrid"] is True

    # Policy requires signed Work Orders; Ed25519 trust alone is insufficient.
    with pqc_policy.policy_scope({"require_signed_workorders": True}):
        monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, raising=False)
        monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
        with pytest.raises(CivilizationError, match="requires signed Work Orders"):
            builder.build(
                order_path,
                workspace=workspace,
                dry_run=True,
                logger=quiet_logger("BUILDER"),
            )
        with pytest.raises(CivilizationError, match="signature verification failed"):
            builder.build(
                order_path,
                workspace=workspace,
                dry_run=True,
                logger=quiet_logger("BUILDER"),
                workorder_ed25519_pubkey=ed["public_key_path"],
            )

    # Publisher enforces the same hybrid trust gate.
    workorders = tmp_path / "workorders"
    pub_order_path = workorders / "hybrid-target" / "workorder.json"
    write_json(pub_order_path, order)
    pqc_ops.sign_workorder_file(
        pub_order_path,
        ml["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed["secret_key_path"],
    )
    monkeypatch.setattr(publisher, "WORKORDERS", workorders)
    with pytest.raises(publisher.PublisherError, match="signature verification failed"):
        publisher.publish(
            "hybrid-target",
            approved=True,
            workspace=workspace,
            logger=quiet_logger("PUBLISHER"),
            workorder_pubkey=ml["public_key_path"],
        )
    with pytest.raises(publisher.PublisherError) as excinfo:
        publisher.publish(
            "hybrid-target",
            approved=True,
            workspace=workspace,
            logger=quiet_logger("PUBLISHER"),
            workorder_pubkey=ml["public_key_path"],
            workorder_ed25519_pubkey=ed["public_key_path"],
        )
    assert "signature verification failed" not in str(excinfo.value)


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_ed25519_fails_closed_when_cryptography_missing(tmp_path, monkeypatch):
    monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, raising=False)
    ed = make_ed25519_key(tmp_path, "pre-ed", seed_byte=40)
    ml = make_ml_dsa_key(tmp_path, "pre-ml", seed_byte=0)
    order_path, _ = make_order(tmp_path)
    pqc_ops.sign_workorder_file(
        order_path,
        ml["secret_key_path"],
        backend="reference",
        ed25519_key_path=ed["secret_key_path"],
    )

    def unavailable():
        raise PQCryptoError(
            "Ed25519 hybrid signatures require the optional 'cryptography' package"
        )

    monkeypatch.setattr(pqc_backend, "_require_cryptography_ed25519", unavailable)
    assert pqc_backend.ed25519_available() is False
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_backend.ed25519_generate_keypair()
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_backend.ed25519_public_from_secret(b"\0" * 32)
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_backend.ed25519_sign(b"\0" * 32, b"message")
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_backend.ed25519_verify(b"\0" * 32, b"message", b"\0" * 64)
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_ops.write_ed25519_keypair(tmp_path / "no-crypto")
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_ops.sign_workorder_file(
            order_path,
            ml["secret_key_path"],
            backend="reference",
            ed25519_key_path=ed["secret_key_path"],
        )
    with pytest.raises(PQCryptoError, match="cryptography"):
        pqc_ops.verify_workorder_file(
            order_path,
            ml["public_key_path"],
            ed25519_key_path=ed["public_key_path"],
            backend="reference",
        )

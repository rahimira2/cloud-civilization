from __future__ import annotations

import hashlib

import pytest

from civilization import pqcrypto
from civilization.pqcrypto import PQCryptoError


def test_keccak256_known_vectors():
    assert (
        pqcrypto.keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        pqcrypto.keccak256(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    assert len(pqcrypto.keccak256(b"cloud-civilization")) == 32


def test_x25519_rfc7748_and_keygen():
    scalar = bytes.fromhex(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
    )
    u_coordinate = bytes.fromhex(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
    )
    assert (
        pqcrypto.x25519(scalar, u_coordinate).hex()
        == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    )

    alice_public, alice_secret = pqcrypto.x25519_keygen(bytes(range(32)))
    bob_public, bob_secret = pqcrypto.x25519_keygen(bytes(range(32, 64)))
    assert len(alice_public) == 32 and len(alice_secret) == 32
    assert pqcrypto.x25519(alice_secret, bob_public) == pqcrypto.x25519(
        bob_secret, alice_public
    )
    assert pqcrypto.x25519(alice_secret, pqcrypto.x25519_keygen(b"\x01" * 32)[0]) != b""

    with pytest.raises(PQCryptoError):
        pqcrypto.x25519(b"short", u_coordinate)
    with pytest.raises(PQCryptoError):
        pqcrypto.x25519_keygen(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.x25519(scalar, b"short")


def test_ml_kem_768_roundtrip_determinism_and_tamper():
    seed = bytes(range(64))
    ek, dk = pqcrypto.ml_kem_keygen(seed)
    assert len(ek) == pqcrypto.ML_KEM_768_PUBLIC_KEY_SIZE
    assert len(dk) == pqcrypto.ML_KEM_768_SECRET_KEY_SIZE

    ek_again, dk_again = pqcrypto.ml_kem_keygen(seed)
    assert (ek, dk) == (ek_again, dk_again)

    shared, ciphertext = pqcrypto.ml_kem_encaps(ek, bytes(range(32)))
    assert len(shared) == pqcrypto.ML_KEM_768_SHARED_SECRET_SIZE
    assert len(ciphertext) == pqcrypto.ML_KEM_768_CIPHERTEXT_SIZE
    assert pqcrypto.ml_kem_encaps(ek, bytes(range(32))) == (shared, ciphertext)
    assert pqcrypto.ml_kem_decaps(dk, ciphertext) == shared

    other_shared, other_ciphertext = pqcrypto.ml_kem_encaps(ek, bytes(range(1, 33)))
    assert other_shared != shared
    assert other_ciphertext != ciphertext

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    rejected = pqcrypto.ml_kem_decaps(dk, bytes(tampered))
    assert rejected != shared
    assert pqcrypto.ml_kem_decaps(dk, bytes(tampered)) == rejected

    corrupted_dk = bytearray(dk)
    corrupted_dk[len(dk) - 64] ^= 0x01
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_decaps(bytes(corrupted_dk), ciphertext)

    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_keygen(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_encaps(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_encaps(ek, b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_decaps(dk, b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_decaps(b"short", ciphertext)


def test_hybrid_kem_roundtrip_and_tamper():
    public_key, secret_key = pqcrypto.hybrid_kem_keygen(bytes(range(96)))
    assert len(public_key) == pqcrypto.HYBRID_KEM_PUBLIC_KEY_SIZE
    assert len(secret_key) == pqcrypto.HYBRID_KEM_SECRET_KEY_SIZE

    shared, ciphertext = pqcrypto.hybrid_kem_encaps(public_key, bytes(range(64)))
    assert len(shared) == 32
    assert len(ciphertext) == pqcrypto.HYBRID_KEM_CIPHERTEXT_SIZE
    assert pqcrypto.hybrid_kem_decaps(secret_key, ciphertext) == shared
    assert pqcrypto.hybrid_kem_encaps(public_key, bytes(range(64))) == (shared, ciphertext)

    tampered_x = bytearray(ciphertext)
    tampered_x[0] ^= 0x01
    assert pqcrypto.hybrid_kem_decaps(secret_key, bytes(tampered_x)) != shared

    tampered_kem = bytearray(ciphertext)
    tampered_kem[-1] ^= 0x01
    assert pqcrypto.hybrid_kem_decaps(secret_key, bytes(tampered_kem)) != shared

    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_keygen(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_encaps(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_encaps(public_key, b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_decaps(b"short", ciphertext)
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_decaps(secret_key, b"short")


def test_pq_ots_sign_verify_and_rejects():
    public_key, secret_key = pqcrypto.pq_ots_keygen(bytes(range(32)))
    assert len(public_key) == pqcrypto.PQ_OTS_PUBLIC_KEY_SIZE
    assert len(secret_key) == pqcrypto.PQ_OTS_SECRET_KEY_SIZE

    message = b"post-quantum migration test"
    signature = pqcrypto.pq_ots_sign(secret_key, message)
    assert len(signature) == pqcrypto.PQ_OTS_SIGNATURE_SIZE
    assert signature == pqcrypto.pq_ots_sign(secret_key, message)
    assert pqcrypto.pq_ots_verify(public_key, message, signature)
    assert not pqcrypto.pq_ots_verify(public_key, message + b"!", signature)
    assert not pqcrypto.pq_ots_verify(public_key, message, signature[:-1])
    assert not pqcrypto.pq_ots_verify(public_key, message, b"\x00" * len(signature))

    tampered = bytearray(signature)
    tampered[10] ^= 0x01
    assert not pqcrypto.pq_ots_verify(public_key, message, bytes(tampered))

    other_public, _ = pqcrypto.pq_ots_keygen(bytes(range(1, 33)))
    assert not pqcrypto.pq_ots_verify(other_public, message, signature)

    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_keygen(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_sign(b"short", message)
    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_verify(b"short", message, signature)


def test_address_roundtrip_for_every_scheme_and_custom_hrp():
    for scheme, info in pqcrypto.SCHEME_INFO.items():
        public_key = b"\x11" * info["public_key_size"]
        address = pqcrypto.derive_address(public_key, scheme)
        assert address.startswith("pqc1")
        assert address == pqcrypto.derive_address(public_key, scheme)
        decoded = pqcrypto.decode_address(address)
        assert decoded["scheme"] == scheme
        assert decoded["hrp"] == "pqc"
        assert decoded["version"] >= 1
        assert len(decoded["hash"]) == 40
        assert pqcrypto.verify_address(public_key, address, scheme)

        other_key = b"\x22" * info["public_key_size"]
        assert not pqcrypto.verify_address(other_key, address, scheme)
        assert not pqcrypto.verify_address(public_key, address, scheme, hrp="tpx")

    public_key = b"\x33" * pqcrypto.SCHEME_INFO["ml-dsa-65"]["public_key_size"]
    custom = pqcrypto.derive_address(public_key, "ml-dsa-65", hrp="tpx")
    assert custom.startswith("tpx1")
    assert pqcrypto.decode_address(custom, hrp="tpx")["scheme"] == "ml-dsa-65"
    assert pqcrypto.verify_address(public_key, custom, "ml-dsa-65", hrp="tpx")
    assert not pqcrypto.verify_address(public_key, custom, "ml-dsa-44", hrp="tpx")

    with pytest.raises(PQCryptoError):
        pqcrypto.derive_address(public_key, "unknown-scheme")
    with pytest.raises(PQCryptoError):
        pqcrypto.derive_address(b"short", "ml-dsa-65")
    with pytest.raises(PQCryptoError):
        pqcrypto.derive_address("not-bytes", "ml-dsa-65")


def test_address_decode_rejects_malformed_values():
    public_key = b"\x44" * pqcrypto.SCHEME_INFO["ml-dsa-65"]["public_key_size"]
    address = pqcrypto.derive_address(public_key, "ml-dsa-65")

    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address("pqc1" + "zz" * 25)
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address("pqc1" + "00" * 10)
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address("other1" + address[5:])
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(address[:-1] + ("0" if address[-1] != "0" else "1"))

    payload = bytes([99]) + b"\x01" * 20
    checksum = hashlib.sha3_256(b"pqc1" + payload).digest()[:4]
    unknown_version = "pqc1" + (payload + checksum).hex()
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(unknown_version)

    assert not pqcrypto.verify_address(b"short", address, "ml-dsa-65")


def test_seal_open_sealed_roundtrip_and_tamper():
    shared_secret = bytes(range(32))
    envelope = pqcrypto.seal(
        shared_secret, b"custodial key backup", aad=b"vault-1", nonce=bytes(16)
    )
    assert len(envelope) == 16 + len(b"custodial key backup") + 32
    assert envelope == pqcrypto.seal(
        shared_secret, b"custodial key backup", aad=b"vault-1", nonce=bytes(16)
    )
    assert (
        pqcrypto.open_sealed(shared_secret, envelope, aad=b"vault-1")
        == b"custodial key backup"
    )

    other_nonce = pqcrypto.seal(
        shared_secret, b"custodial key backup", aad=b"vault-1", nonce=b"\x01" * 16
    )
    assert other_nonce != envelope
    assert (
        pqcrypto.open_sealed(shared_secret, other_nonce, aad=b"vault-1")
        == b"custodial key backup"
    )

    empty = pqcrypto.seal(shared_secret, b"", nonce=bytes(16))
    assert len(empty) == 48
    assert pqcrypto.open_sealed(shared_secret, empty) == b""

    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(shared_secret, envelope, aad=b"vault-2")
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(bytes(range(1, 33)), envelope, aad=b"vault-1")

    tampered_ciphertext = bytearray(envelope)
    tampered_ciphertext[16] ^= 0x01
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(shared_secret, bytes(tampered_ciphertext), aad=b"vault-1")

    tampered_tag = bytearray(envelope)
    tampered_tag[-1] ^= 0x01
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(shared_secret, bytes(tampered_tag), aad=b"vault-1")

    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(shared_secret, b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.seal(shared_secret, b"data", nonce=b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.seal(b"short", b"data")
    with pytest.raises(PQCryptoError):
        pqcrypto.seal(shared_secret, "not-bytes")
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(shared_secret, envelope, aad="not-bytes")


def test_ml_dsa_all_parameter_sets_roundtrip_and_tamper():
    message = b"post-quantum wallet transaction"
    for parameter_set in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        info = pqcrypto.SCHEME_INFO[parameter_set]
        public_key, secret_key = pqcrypto.ml_dsa_keygen(bytes(range(32)), parameter_set)
        assert len(public_key) == info["public_key_size"]
        assert len(secret_key) == info["secret_key_size"]

        signature = pqcrypto.ml_dsa_sign(
            secret_key, message, ctx=b"wallet", parameter_set=parameter_set
        )
        assert len(signature) == info["signature_size"]
        assert signature == pqcrypto.ml_dsa_sign(
            secret_key, message, ctx=b"wallet", parameter_set=parameter_set
        )
        assert pqcrypto.ml_dsa_verify(
            public_key, message, signature, ctx=b"wallet", parameter_set=parameter_set
        )
        assert not pqcrypto.ml_dsa_verify(
            public_key, message, signature, ctx=b"other", parameter_set=parameter_set
        )
        assert not pqcrypto.ml_dsa_verify(
            public_key, message + b"!", signature, ctx=b"wallet", parameter_set=parameter_set
        )

        tampered = bytearray(signature)
        tampered[100] ^= 0x01
        assert not pqcrypto.ml_dsa_verify(
            public_key, message, bytes(tampered), ctx=b"wallet", parameter_set=parameter_set
        )
        assert not pqcrypto.ml_dsa_verify(
            public_key, message, signature[:-1], ctx=b"wallet", parameter_set=parameter_set
        )
        bad_public = bytearray(public_key)
        bad_public[0] ^= 0x01
        assert not pqcrypto.ml_dsa_verify(
            bytes(bad_public), message, signature, ctx=b"wallet", parameter_set=parameter_set
        )

    public_key, secret_key = pqcrypto.ml_dsa_keygen(bytes(range(32)))
    hedged = pqcrypto.ml_dsa_sign(
        secret_key, message, deterministic=False, rnd=b"\x01" * 32
    )
    deterministic = pqcrypto.ml_dsa_sign(secret_key, message, deterministic=True)
    assert hedged != deterministic
    assert pqcrypto.ml_dsa_verify(public_key, message, hedged)
    assert pqcrypto.ml_dsa_verify(public_key, message, deterministic)
    assert not pqcrypto.ml_dsa_verify(b"short", message, deterministic)
    assert not pqcrypto.ml_dsa_verify(public_key, message, "not-bytes")

    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_keygen(b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_keygen(bytes(range(32)), "ml-dsa-999")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_sign(secret_key, message, rnd=b"short")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_verify("not-bytes", message, deterministic)


def test_generic_dispatch_helpers():
    kem_public, kem_secret = pqcrypto.generate_keypair("ml-kem-768", bytes(range(64)))
    shared, ciphertext = pqcrypto.encapsulate("ml-kem-768", kem_public, bytes(range(32)))
    assert pqcrypto.decapsulate("ml-kem-768", kem_secret, ciphertext) == shared

    hybrid_public, hybrid_secret = pqcrypto.generate_keypair("hybrid-kem", bytes(range(96)))
    hybrid_shared, hybrid_ciphertext = pqcrypto.encapsulate(
        "hybrid-kem", hybrid_public, bytes(range(64))
    )
    assert (
        pqcrypto.decapsulate("hybrid-kem", hybrid_secret, hybrid_ciphertext)
        == hybrid_shared
    )

    dsa_public, dsa_secret = pqcrypto.generate_keypair("ml-dsa-65", bytes(range(32)))
    signature = pqcrypto.sign("ml-dsa-65", dsa_secret, b"msg", ctx=b"ctx")
    assert pqcrypto.verify("ml-dsa-65", dsa_public, b"msg", signature, ctx=b"ctx")
    assert not pqcrypto.verify("ml-dsa-65", dsa_public, b"msg", signature, ctx=b"other")

    ots_public, ots_secret = pqcrypto.generate_keypair("pq-ots", bytes(range(32)))
    ots_signature = pqcrypto.sign("pq-ots", ots_secret, b"msg")
    assert pqcrypto.verify("pq-ots", ots_public, b"msg", ots_signature)
    assert not pqcrypto.verify("pq-ots", ots_public, b"other", ots_signature)

    with pytest.raises(PQCryptoError):
        pqcrypto.generate_keypair("unknown-scheme")
    with pytest.raises(PQCryptoError):
        pqcrypto.encapsulate("ml-dsa-65", dsa_public)
    with pytest.raises(PQCryptoError):
        pqcrypto.decapsulate("unknown-scheme", b"", b"")
    with pytest.raises(PQCryptoError):
        pqcrypto.sign("ml-kem-768", b"", b"msg")
    with pytest.raises(PQCryptoError):
        pqcrypto.verify("ml-kem-768", b"", b"msg", b"sig")


def test_self_test_quick_and_full():
    quick = pqcrypto.self_test(quick=True)
    assert quick["status"] == "ok"
    assert quick["quick"] is True
    assert quick["failed"] == []
    quick_names = {check["name"] for check in quick["checks"]}
    assert {
        "keccak256-known-vector",
        "x25519-rfc7748-vector",
        "address-roundtrip",
        "dem-roundtrip",
        "scheme-info",
    } <= quick_names
    assert all(check["ok"] for check in quick["checks"])

    full = pqcrypto.self_test()
    assert full["status"] == "ok"
    assert full["quick"] is False
    assert full["failed"] == []
    full_names = {check["name"] for check in full["checks"]}
    assert len(full["checks"]) >= 17
    assert {
        "ml-kem-768-roundtrip",
        "ml-kem-768-tamper-rejects",
        "hybrid-kem-roundtrip",
        "pq-ots-roundtrip",
        "ml-dsa-65-roundtrip",
        "ml-dsa-65-context-separation",
        "ml-dsa-65-tamper-rejects",
    } <= full_names
    assert all(check["ok"] for check in full["checks"])
    assert "not constant-time" in full["note"]
    assert "not audited" in full["note"]
    assert "ml-dsa-65" in full["schemes"]

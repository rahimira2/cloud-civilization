"""Wycheproof-style boundary and negative tests for the PQC reference primitives.

The vectors here are generated locally rather than copied from Wycheproof. They
follow the Wycheproof style: malformed/truncated/extended encodings, boundary
seeds, context-length limits, bit flips across every signature/ciphertext
component, wrong-key/wrong-message/wrong-context rejection, and low-order
X25519 inputs. Together with the official NIST ACVP KAT subset in
``test_pqc_acvp.py`` they are regression tests only, not a security audit or a
claim of full Wycheproof/ACVP coverage.
"""

from __future__ import annotations

import pytest

from civilization import pqc_backend, pqcrypto
from civilization.pqcrypto import PQCryptoError

ED25519_AVAILABLE = pqc_backend.ed25519_available()


@pytest.fixture(scope="module")
def ml_kem_pair():
    return pqcrypto.ml_kem_keygen(seed=bytes(range(64)))


@pytest.fixture(scope="module")
def ml_dsa44():
    pk, sk = pqcrypto.ml_dsa_keygen(seed=bytes(range(32)), parameter_set="ml-dsa-44")
    message = b"wycheproof-style message"
    ctx = b"wallet"
    sig = pqcrypto.ml_dsa_sign(sk, message, ctx=ctx, parameter_set="ml-dsa-44")
    return pk, sk, message, ctx, sig


@pytest.fixture(scope="module")
def hybrid_v1_pair():
    return pqcrypto.hybrid_kem_keygen(seed=bytes(range(96)))


@pytest.fixture(scope="module")
def hybrid_v2_pair():
    return pqcrypto.hybrid_kem_v2_keygen(seed=bytes(range(96)))


@pytest.mark.parametrize("seed", [bytes(64), b"\xff" * 64, bytes(range(64))])
def test_ml_kem_keygen_boundary_seeds(seed):
    ek, dk = pqcrypto.ml_kem_keygen(seed=seed)
    assert len(ek) == pqcrypto.SCHEME_INFO["ml-kem-768"]["public_key_size"] == 1184
    assert len(dk) == pqcrypto.SCHEME_INFO["ml-kem-768"]["secret_key_size"] == 2400
    assert pqcrypto.ml_kem_keygen(seed=seed) == (ek, dk)


@pytest.mark.parametrize(
    "seed", [b"", bytes(1), bytes(32), bytes(63), bytes(65), bytes(128)]
)
def test_ml_kem_keygen_rejects_bad_seed_lengths(seed):
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_kem_keygen(seed=seed)


def test_ml_kem_malformed_lengths_and_corrupted_secret_key(ml_kem_pair):
    ek, dk = ml_kem_pair
    shared, ct = pqcrypto.ml_kem_encaps(ek, seed=bytes(range(32)))
    assert len(shared) == 32
    assert len(ct) == 1088
    assert pqcrypto.ml_kem_decaps(dk, ct) == shared

    for bad in (b"", ek[:-1], ek + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.ml_kem_encaps(bad, seed=bytes(32))
    for bad_seed in (b"", bytes(31), bytes(33), bytes(64)):
        with pytest.raises(PQCryptoError):
            pqcrypto.ml_kem_encaps(ek, seed=bad_seed)
    for bad in (b"", ct[:-1], ct + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.ml_kem_decaps(dk, bad)
    for bad in (b"", dk[:-1], dk + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.ml_kem_decaps(bad, ct)

    # Corrupting the embedded H(ek) hash fails closed instead of implicitly rejecting.
    corrupt_hash = bytearray(dk)
    corrupt_hash[768 * 3 + 32] ^= 0x01
    with pytest.raises(PQCryptoError, match="hash check"):
        pqcrypto.ml_kem_decaps(bytes(corrupt_hash), ct)
    # Corrupting the z rejection seed is only visible on rejected ciphertexts.
    corrupt_z = bytearray(dk)
    corrupt_z[-1] ^= 0x01
    assert pqcrypto.ml_kem_decaps(bytes(corrupt_z), ct) == shared
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    assert pqcrypto.ml_kem_decaps(bytes(corrupt_z), bytes(tampered)) != pqcrypto.ml_kem_decaps(
        dk, bytes(tampered)
    )


def test_ml_kem_tampered_ciphertext_implicit_rejection(ml_kem_pair):
    ek, dk = ml_kem_pair
    shared, ct = pqcrypto.ml_kem_encaps(ek, seed=bytes(range(32)))
    assert (shared, ct) == pqcrypto.ml_kem_encaps(ek, seed=bytes(range(32)))

    for pos in (0, 1, len(ct) // 2, len(ct) - 2, len(ct) - 1):
        mutated = bytearray(ct)
        mutated[pos] ^= 0x80
        rejected = pqcrypto.ml_kem_decaps(dk, bytes(mutated))
        assert len(rejected) == 32
        assert rejected != shared
        assert pqcrypto.ml_kem_decaps(dk, bytes(mutated)) == rejected

    for raw in (bytes(len(ct)), b"\xff" * len(ct)):
        rejected = pqcrypto.ml_kem_decaps(dk, raw)
        assert len(rejected) == 32
        assert rejected != shared

    other_shared, other_ct = pqcrypto.ml_kem_encaps(ek, seed=bytes(range(1, 33)))
    assert other_ct != ct
    assert other_shared != shared
    assert pqcrypto.ml_kem_decaps(dk, other_ct) == other_shared


def test_ml_dsa_signature_mutations_and_wrong_contexts(ml_dsa44):
    pk, _, message, ctx, sig = ml_dsa44
    assert len(sig) == pqcrypto.SCHEME_INFO["ml-dsa-44"]["signature_size"] == 2420
    assert pqcrypto.ml_dsa_verify(pk, message, sig, ctx=ctx, parameter_set="ml-dsa-44")

    assert not pqcrypto.ml_dsa_verify(
        pk, message + b"!", sig, ctx=ctx, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, sig, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, sig, ctx=b"wallet2", parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, b"", ctx=ctx, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, sig[:-1], ctx=ctx, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, sig + b"\x00", ctx=ctx, parameter_set="ml-dsa-44"
    )
    for degenerate in (bytes(len(sig)), b"\xff" * len(sig)):
        assert not pqcrypto.ml_dsa_verify(
            pk, message, degenerate, ctx=ctx, parameter_set="ml-dsa-44"
        )

    for pos in (0, 31, 32, 100, 1000, len(sig) - 2, len(sig) - 1):
        mutated = bytearray(sig)
        mutated[pos] ^= 0x01
        assert not pqcrypto.ml_dsa_verify(
            pk, message, bytes(mutated), ctx=ctx, parameter_set="ml-dsa-44"
        ), pos

    assert not pqcrypto.ml_dsa_verify(
        pk[:-1], message, sig, ctx=ctx, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk + b"\x00", message, sig, ctx=ctx, parameter_set="ml-dsa-44"
    )
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_verify("not-bytes", message, sig)
    assert not pqcrypto.ml_dsa_verify(pk, message, "not-bytes")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_verify(
            pk, "not-bytes", sig, ctx=ctx, parameter_set="ml-dsa-44"
        )


def test_ml_dsa_context_seed_and_length_boundaries(ml_dsa44):
    pk, sk, message, _, _ = ml_dsa44
    max_ctx = b"c" * 255
    sig_max = pqcrypto.ml_dsa_sign(
        sk, message, ctx=max_ctx, parameter_set="ml-dsa-44"
    )
    assert pqcrypto.ml_dsa_verify(
        pk, message, sig_max, ctx=max_ctx, parameter_set="ml-dsa-44"
    )
    assert not pqcrypto.ml_dsa_verify(
        pk, message, sig_max, ctx=b"c" * 254 + b"d", parameter_set="ml-dsa-44"
    )
    for bad_ctx in (b"c" * 256, b"c" * 1000):
        with pytest.raises(PQCryptoError, match="context"):
            pqcrypto.ml_dsa_sign(sk, message, ctx=bad_ctx, parameter_set="ml-dsa-44")
        with pytest.raises(PQCryptoError, match="context"):
            pqcrypto.ml_dsa_verify(
                pk, message, sig_max, ctx=bad_ctx, parameter_set="ml-dsa-44"
            )

    sig_empty = pqcrypto.ml_dsa_sign(sk, b"", parameter_set="ml-dsa-44")
    assert pqcrypto.ml_dsa_verify(pk, b"", sig_empty, parameter_set="ml-dsa-44")
    assert pqcrypto.ml_dsa_verify(
        pk,
        bytearray(message),
        bytearray(sig_max),
        ctx=bytearray(max_ctx),
        parameter_set="ml-dsa-44",
    )

    for seed in (bytes(32), b"\xff" * 32):
        pk2, sk2 = pqcrypto.ml_dsa_keygen(seed=seed, parameter_set="ml-dsa-44")
        assert len(pk2) == 1312
        assert len(sk2) == 2560
        assert pk2 != pk
    for bad_seed in (b"", bytes(31), bytes(33)):
        with pytest.raises(PQCryptoError):
            pqcrypto.ml_dsa_keygen(seed=bad_seed, parameter_set="ml-dsa-44")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_keygen(seed=bytes(32), parameter_set="dilithium2")

    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_sign(sk[:-1], message, parameter_set="ml-dsa-44")
    with pytest.raises(PQCryptoError):
        pqcrypto.ml_dsa_sign(
            sk, message, rnd=bytes(31), parameter_set="ml-dsa-44"
        )


def test_ml_dsa_deterministic_and_hedged_equivalence(ml_dsa44):
    pk, sk, message, ctx, sig = ml_dsa44
    again = pqcrypto.ml_dsa_sign(
        sk, message, ctx=ctx, deterministic=True, parameter_set="ml-dsa-44"
    )
    explicit_zero = pqcrypto.ml_dsa_sign(
        sk, message, ctx=ctx, rnd=bytes(32), parameter_set="ml-dsa-44"
    )
    assert again == sig
    assert explicit_zero == sig

    hedged = pqcrypto.ml_dsa_sign(
        sk, message, ctx=ctx, rnd=bytes(range(32)), parameter_set="ml-dsa-44"
    )
    assert hedged != sig
    assert pqcrypto.ml_dsa_verify(
        pk, message, hedged, ctx=ctx, parameter_set="ml-dsa-44"
    )
    other = pqcrypto.ml_dsa_sign(
        sk, message, ctx=ctx, rnd=bytes(range(1, 33)), parameter_set="ml-dsa-44"
    )
    assert other != hedged
    assert pqcrypto.ml_dsa_verify(
        pk, message, other, ctx=ctx, parameter_set="ml-dsa-44"
    )


def test_x25519_low_order_and_length_edges():
    for seed in (bytes(32), b"\xff" * 32, bytes(range(32))):
        pk, sk = pqcrypto.x25519_keygen(seed=seed)
        assert len(pk) == 32
        assert sk == seed
        assert len(pqcrypto.x25519(sk, pk)) == 32

    with pytest.raises(PQCryptoError):
        pqcrypto.x25519_keygen(seed=bytes(31))
    with pytest.raises(PQCryptoError):
        pqcrypto.x25519(bytes(31), bytes(32))
    with pytest.raises(PQCryptoError):
        pqcrypto.x25519(bytes(32), bytes(31))

    scalar = bytes.fromhex("a" * 64)
    for low_order in (bytes(32), b"\x01" + bytes(31)):
        assert pqcrypto.x25519(scalar, low_order) == bytes(32)


def test_hybrid_kem_v1_and_v2_edge_cases(hybrid_v1_pair, hybrid_v2_pair):
    pk, sk = hybrid_v1_pair
    shared, ct = pqcrypto.hybrid_kem_encaps(pk, seed=bytes(range(64)))
    assert len(ct) == pqcrypto.SCHEME_INFO["hybrid-kem"]["ciphertext_size"] == 1120
    assert pqcrypto.hybrid_kem_decaps(sk, ct) == shared
    for pos in (0, 31, 32, 64, len(ct) - 1):
        mutated = bytearray(ct)
        mutated[pos] ^= 0x01
        rejected = pqcrypto.hybrid_kem_decaps(sk, bytes(mutated))
        assert len(rejected) == 32
        assert rejected != shared

    with pytest.raises(PQCryptoError, match="all zero"):
        pqcrypto.hybrid_kem_decaps(sk, bytes(32) + ct[32:])
    with pytest.raises(PQCryptoError, match="all zero"):
        pqcrypto.hybrid_kem_encaps(bytes(32) + pk[32:], seed=bytes(64))
    for bad in (b"", pk[:-1], pk + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.hybrid_kem_encaps(bad)
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_encaps(pk, seed=bytes(63))
    for bad in (b"", sk[:-1], sk + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.hybrid_kem_decaps(bad, ct)
    for bad in (b"", ct[:-1], ct + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.hybrid_kem_decaps(sk, bad)

    pk2, sk2 = hybrid_v2_pair
    shared2, ct2 = pqcrypto.hybrid_kem_v2_encaps(pk2, seed=bytes(range(64)))
    assert len(ct2) == pqcrypto.SCHEME_INFO["hybrid-kem-v2"]["ciphertext_size"] == 1120
    assert pqcrypto.hybrid_kem_v2_decaps(sk2, ct2) == shared2
    for pos in (0, 31, 32, len(ct2) - 1):
        mutated = bytearray(ct2)
        mutated[pos] ^= 0x01
        assert pqcrypto.hybrid_kem_v2_decaps(sk2, bytes(mutated)) != shared2
    with pytest.raises(PQCryptoError, match="all zero"):
        pqcrypto.hybrid_kem_v2_decaps(sk2, bytes(32) + ct2[32:])
    with pytest.raises(PQCryptoError, match="all zero"):
        pqcrypto.hybrid_kem_v2_encaps(bytes(32) + pk2[32:], seed=bytes(64))
    for bad in (b"", pk2[:-1], pk2 + b"\x00"):
        with pytest.raises(PQCryptoError):
            pqcrypto.hybrid_kem_v2_encaps(bad)
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_v2_encaps(pk2, seed=bytes(65))
    with pytest.raises(PQCryptoError):
        pqcrypto.hybrid_kem_v2_decaps(sk2, ct2[:-1])


@pytest.mark.parametrize("scheme", sorted(pqcrypto.SCHEME_INFO))
def test_address_roundtrip_and_tamper_rejection(scheme):
    size = pqcrypto.SCHEME_INFO[scheme]["public_key_size"]
    public_key = bytes((i * 7) % 256 for i in range(size))
    address = pqcrypto.derive_address(public_key, scheme)
    decoded = pqcrypto.decode_address(address)
    assert decoded == {
        "hrp": "pqc",
        "version": pqcrypto._ADDRESS_VERSIONS[scheme],
        "scheme": scheme,
        "hash": address[len("pqc1") + 2 : len("pqc1") + 2 + 40],
    }
    assert pqcrypto.verify_address(public_key, address, scheme)
    assert not pqcrypto.verify_address(bytes(size), address, scheme)
    assert not pqcrypto.verify_address(public_key[:-1], address, scheme)

    last = "0" if address[-1] != "0" else "1"
    tampered_checksum = address[:-1] + last
    assert not pqcrypto.verify_address(public_key, tampered_checksum, scheme)
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(tampered_checksum)

    version_pos = len("pqc1")
    replacement = "0" if address[version_pos] != "0" else "1"
    tampered_version = (
        address[:version_pos] + replacement + address[version_pos + 1 :]
    )
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(tampered_version)

    custom = pqcrypto.derive_address(public_key, scheme, hrp="tq")
    assert pqcrypto.decode_address(custom, hrp="tq")["hrp"] == "tq"
    with pytest.raises(PQCryptoError):
        pqcrypto.decode_address(custom, hrp="pqc")
    for bad in ("", "pqc1", address[:-2], address + "00", address[:-2] + "zz"):
        with pytest.raises(PQCryptoError):
            pqcrypto.decode_address(bad)
    with pytest.raises(PQCryptoError):
        pqcrypto.derive_address(public_key[:-1], scheme)
    with pytest.raises(PQCryptoError):
        pqcrypto.derive_address(public_key, "unknown-scheme")


def test_pq_ots_and_seal_edge_cases():
    pk, sk = pqcrypto.pq_ots_keygen(seed=bytes(32))
    message = b"one-time message"
    sig = pqcrypto.pq_ots_sign(sk, message)
    assert len(sig) == pqcrypto.SCHEME_INFO["pq-ots"]["signature_size"] == 2144
    assert pqcrypto.pq_ots_verify(pk, message, sig)
    assert not pqcrypto.pq_ots_verify(pk, message + b"!", sig)
    for bad in (
        b"",
        sig[:-1],
        sig + b"\x00",
        bytes(len(sig)),
        b"\xff" * len(sig),
    ):
        assert not pqcrypto.pq_ots_verify(pk, message, bad)
    for pos in (0, 31, len(sig) // 2, len(sig) - 1):
        mutated = bytearray(sig)
        mutated[pos] ^= 0x01
        assert not pqcrypto.pq_ots_verify(pk, message, bytes(mutated)), pos
    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_keygen(seed=bytes(31))
    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_sign(sk[:-1], message)
    with pytest.raises(PQCryptoError):
        pqcrypto.pq_ots_verify(pk[:-1], message, sig)

    secret = bytes(range(32))
    for plaintext, aad in ((b"", b""), (b"x", b"aad"), (bytes(1024), b"aad")):
        sealed = pqcrypto.seal(secret, plaintext, aad=aad, nonce=bytes(16))
        assert pqcrypto.open_sealed(secret, sealed, aad=aad) == plaintext
        assert (
            pqcrypto.seal(secret, plaintext, aad=aad, nonce=bytes(16)) == sealed
        )
    sealed = pqcrypto.seal(secret, b"secret payload", aad=b"aad", nonce=bytes(16))
    for pos in (0, 15, 16, len(sealed) - 32, len(sealed) - 1):
        mutated = bytearray(sealed)
        mutated[pos] ^= 0x01
        with pytest.raises(PQCryptoError):
            pqcrypto.open_sealed(secret, bytes(mutated), aad=b"aad")
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(secret, sealed, aad=b"other")
    with pytest.raises(PQCryptoError):
        pqcrypto.open_sealed(bytes(32), sealed, aad=b"aad")
    for bad in (b"", b"short", sealed[:-1]):
        with pytest.raises(PQCryptoError):
            pqcrypto.open_sealed(secret, bad, aad=b"aad")
    with pytest.raises(PQCryptoError):
        pqcrypto.seal(b"short", b"x")


@pytest.mark.skipif(not ED25519_AVAILABLE, reason="optional cryptography Ed25519 is not installed")
def test_ed25519_wycheproof_style_negative_cases():
    pk, sk = pqc_backend.ed25519_generate_keypair(seed=bytes(range(32)))
    assert pqc_backend.ed25519_public_from_secret(sk) == pk
    message = b"ed25519 edge message"
    sig = pqc_backend.ed25519_sign(sk, message)
    assert len(sig) == 64
    assert pqc_backend.ed25519_verify(pk, message, sig)
    assert not pqc_backend.ed25519_verify(pk, message + b"\x00", sig)

    for bad in (b"", sig[:-1], sig + b"\x00", bytes(64), b"\xff" * 64):
        assert not pqc_backend.ed25519_verify(pk, message, bad)
    for pos in (0, 31, 32, 63):
        mutated = bytearray(sig)
        mutated[pos] ^= 0x01
        assert not pqc_backend.ed25519_verify(pk, message, bytes(mutated)), pos
    for bad_pk in (b"", pk[:-1], pk + b"\x00"):
        assert not pqc_backend.ed25519_verify(bad_pk, message, sig)
    # All-zero / low-order public keys and signatures fail closed.
    assert not pqc_backend.ed25519_verify(bytes(32), message, sig)
    assert not pqc_backend.ed25519_verify(bytes(32), message, bytes(64))

    other_pk, _ = pqc_backend.ed25519_generate_keypair(seed=bytes(reversed(range(32))))
    assert other_pk != pk
    assert not pqc_backend.ed25519_verify(other_pk, message, sig)
    with pytest.raises(PQCryptoError):
        pqc_backend.ed25519_sign(sk[:-1], message)
    with pytest.raises(PQCryptoError):
        pqc_backend.ed25519_generate_keypair(seed=bytes(31))
    with pytest.raises(PQCryptoError):
        pqc_backend.ed25519_public_from_secret(sk[:-1])

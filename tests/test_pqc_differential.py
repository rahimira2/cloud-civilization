"""Differential tests against optional native implementations.

Default CI installs no optional dependencies, so every native/differential test
is skipped there. The dedicated ``native-pqc`` CI job installs ``pqc`` and
``crypto`` extras and runs these tests against the reference implementation.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from civilization import pqc_backend, pqcrypto

VECTORS_PATH = Path(__file__).parent / "vectors" / "acvp_kat.json"


@pytest.fixture(params=("pqcrypto", "oqs"))
def native_backend(request):
    available = {item["name"]: item["available"] for item in pqc_backend.list_backends()}
    if not available.get(request.param):
        pytest.skip(f"optional native backend '{request.param}' is not installed")
    return request.param


def test_ml_kem_768_cross_backend_roundtrips(native_backend):
    reference_public, reference_secret = pqc_backend.generate_keypair(
        "ml-kem-768", seed=bytes(range(64)), backend="reference"
    )
    reference_shared, reference_ciphertext = pqc_backend.encapsulate(
        "ml-kem-768", reference_public, seed=bytes(range(32)), backend="reference"
    )
    assert (
        pqc_backend.decapsulate(
            "ml-kem-768", reference_secret, reference_ciphertext, backend=native_backend
        )
        == reference_shared
    )

    native_shared, native_ciphertext = pqc_backend.encapsulate(
        "ml-kem-768", reference_public, backend=native_backend
    )
    assert (
        pqc_backend.decapsulate(
            "ml-kem-768", reference_secret, native_ciphertext, backend="reference"
        )
        == native_shared
    )

    native_public, native_secret = pqc_backend.generate_keypair(
        "ml-kem-768", backend=native_backend
    )
    reference_shared_2, reference_ciphertext_2 = pqc_backend.encapsulate(
        "ml-kem-768", native_public, seed=bytes(32), backend="reference"
    )
    assert (
        pqc_backend.decapsulate(
            "ml-kem-768", native_secret, reference_ciphertext_2, backend=native_backend
        )
        == reference_shared_2
    )
    assert (
        pqc_backend.decapsulate(
            "ml-kem-768", native_secret, reference_ciphertext_2, backend="reference"
        )
        == reference_shared_2
    )

    # Implicit rejection (invalid ciphertext) must agree across backends.
    tampered = bytes([reference_ciphertext[0] ^ 0x01]) + reference_ciphertext[1:]
    reference_rejected = pqc_backend.decapsulate(
        "ml-kem-768", reference_secret, tampered, backend="reference"
    )
    native_rejected = pqc_backend.decapsulate(
        "ml-kem-768", reference_secret, tampered, backend=native_backend
    )
    assert reference_rejected == native_rejected
    assert reference_rejected != reference_shared


@pytest.mark.parametrize("scheme", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_ml_dsa_cross_backend_signatures(native_backend, scheme):
    message = b"cross-backend post-quantum message"
    context = b"wallet"

    reference_public, reference_secret = pqc_backend.generate_keypair(
        scheme, seed=bytes(range(32)), backend="reference"
    )
    reference_signature = pqc_backend.sign(
        scheme, reference_secret, message, ctx=context, backend="reference"
    )
    assert pqc_backend.verify(
        scheme, reference_public, message, reference_signature, ctx=context, backend=native_backend
    )

    native_signature = pqc_backend.sign(
        scheme, reference_secret, message, ctx=context, backend=native_backend
    )
    assert pqc_backend.verify(
        scheme, reference_public, message, native_signature, ctx=context, backend="reference"
    )
    assert pqc_backend.verify(
        scheme, reference_public, message, native_signature, ctx=context, backend=native_backend
    )
    assert not pqc_backend.verify(
        scheme, reference_public, message, native_signature, ctx=b"other", backend="reference"
    )

    native_public, native_secret = pqc_backend.generate_keypair(
        scheme, backend=native_backend
    )
    reference_signature_2 = pqc_backend.sign(
        scheme, native_secret, message, ctx=context, backend="reference"
    )
    assert pqc_backend.verify(
        scheme, native_public, message, reference_signature_2, ctx=context, backend=native_backend
    )
    native_signature_2 = pqc_backend.sign(
        scheme, native_secret, message, ctx=context, backend=native_backend
    )
    assert pqc_backend.verify(
        scheme, native_public, message, native_signature_2, ctx=context, backend="reference"
    )


def test_native_ml_kem_decaps_accepts_acvp_kat(native_backend):
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    for case in vectors["ml-kem-768"]["decaps"]:
        shared = pqc_backend.decapsulate(
            "ml-kem-768",
            bytes.fromhex(case["dk"]),
            bytes.fromhex(case["c"]),
            backend=native_backend,
        )
        assert shared.hex().upper() == case["k"]


@pytest.mark.parametrize("scheme", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_native_ml_dsa_verify_accepts_acvp_kat(native_backend, scheme):
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    for case in vectors[scheme]["sigver_pure"]:
        context = bytes.fromhex(case["context"])
        if native_backend == "pqcrypto" and case["valid"] and len(context) > 253:
            # The optional pqcrypto 1.0.0 binding rejects ML-DSA contexts longer
            # than 253 bytes; the reference implementation still verifies the
            # full FIPS 204 range (including this 255-byte vector).
            continue
        valid = pqc_backend.verify(
            scheme,
            bytes.fromhex(case["pk"]),
            bytes.fromhex(case["message"]),
            bytes.fromhex(case["signature"]),
            ctx=context,
            backend=native_backend,
        )
        assert valid is case["valid"]


def test_x25519_matches_cryptography():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    base = b"\x09" + b"\x00" * 31
    scalars = [
        bytes(range(1, 33)),
        bytes(range(32, 0, -1)),
        bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
        ),
    ]
    for scalar in scalars:
        private = X25519PrivateKey.from_private_bytes(scalar)
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert pqcrypto.x25519(scalar, base) == public
        generated_public, generated_secret = pqcrypto.x25519_keygen(seed=scalar)
        assert generated_secret == scalar
        assert generated_public == public

    alice_scalar = bytes(range(1, 33))
    bob_scalar = bytes(range(65, 97))
    alice_private = X25519PrivateKey.from_private_bytes(alice_scalar)
    bob_private = X25519PrivateKey.from_private_bytes(bob_scalar)
    alice_public = alice_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    bob_public = bob_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    expected = alice_private.exchange(X25519PublicKey.from_public_bytes(bob_public))
    assert pqcrypto.x25519(alice_scalar, bob_public) == expected
    assert pqcrypto.x25519(bob_scalar, alice_public) == expected


def test_aes_gcm_envelope_matches_cryptography():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    aad_context = b"envelope context"
    aad_prefix = b"cloud-civilization/pqc-envelope-v1"

    def envelope_aad(backend, aead_mode, kem_ciphertext, extra_aad):
        return (
            aad_prefix
            + b"\x00" + b"1"
            + b"\x00" + b"hybrid-kem"
            + b"\x00" + backend.encode("ascii")
            + b"\x00" + aead_mode.encode("ascii")
            + b"\x00" + kem_ciphertext
            + b"\x00" + extra_aad
        )

    def derive_key(shared):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"cloud-civilization/pqc-envelope-v1",
        ).derive(shared)

    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem", seed=bytes(range(96)), backend="reference"
    )
    plaintext = b"envelope interoperability payload"

    # Library encrypts with AES-256-GCM; cryptography decrypts independently.
    envelope = pqc_backend.encrypt(
        plaintext,
        public_key,
        scheme="hybrid-kem",
        aad=aad_context,
        backend="reference",
        aead="aes-256-gcm",
    )
    assert envelope["aead"] == "aes-256-gcm"
    assert envelope["kdf"] == "hkdf-sha256"
    kem_ciphertext = base64.b64decode(envelope["kem_ciphertext"], validate=True)
    shared = pqc_backend.decapsulate(
        "hybrid-kem", secret_key, kem_ciphertext, backend="reference"
    )
    decrypted = AESGCM(derive_key(shared)).decrypt(
        base64.b64decode(envelope["nonce"], validate=True),
        base64.b64decode(envelope["ciphertext"], validate=True),
        envelope_aad(envelope["backend"], envelope["aead"], kem_ciphertext, aad_context),
    )
    assert decrypted == plaintext

    # Cryptography encrypts; the library decrypts independently.
    shared_2, kem_ciphertext_2 = pqc_backend.encapsulate(
        "hybrid-kem", public_key, seed=bytes(range(64)), backend="reference"
    )
    nonce = bytes(range(12))
    ciphertext = AESGCM(derive_key(shared_2)).encrypt(
        nonce,
        plaintext,
        envelope_aad("reference", "aes-256-gcm", kem_ciphertext_2, aad_context),
    )
    external_envelope = {
        "version": 1,
        "scheme": "hybrid-kem",
        "backend": "reference",
        "aead": "aes-256-gcm",
        "kdf": "hkdf-sha256",
        "kem_ciphertext": base64.b64encode(kem_ciphertext_2).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    assert (
        pqc_backend.decrypt(
            external_envelope, secret_key, aad=aad_context, backend="reference"
        )
        == plaintext
    )

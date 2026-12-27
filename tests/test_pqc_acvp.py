"""Known-answer tests from the official NIST ACVP FIPS 203/204 vectors.

The vector subset in ``tests/vectors/acvp_kat.json`` was extracted from
``usnistgov/ACVP-Server`` (``gen-val/json-files``): ML-KEM-768 key generation,
encapsulation/decapsulation and key-check cases plus ML-DSA-44/65/87 key
generation, deterministic pure signing and pure verification cases (valid and
malformed). These tests check the pure-Python reference implementation against
official known-answer values; they are not a claim of full ACVP/CAVP validation
or side-channel resistance.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from civilization import pqcrypto
from civilization.pqcrypto import PQCryptoError

VECTORS_PATH = Path(__file__).parent / "vectors" / "acvp_kat.json"


@pytest.fixture(scope="module")
def vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_vector_file_provenance_and_coverage(vectors):
    source = vectors["source"]
    assert source["name"].startswith("NIST ACVP-Server")
    assert source["repository"] == "https://github.com/usnistgov/ACVP-Server"
    assert source["vsId"] == 42
    for key, minimum in (
        ("keygen", 5),
        ("encaps", 6),
        ("decaps", 5),
        ("decaps_key_check", 10),
        ("encaps_key_check", 10),
    ):
        assert len(vectors["ml-kem-768"][key]) >= minimum, f"missing ml-kem-768 {key} vectors"
        assert len({case["tcId"] for case in vectors["ml-kem-768"][key]}) == len(
            vectors["ml-kem-768"][key]
        )
    for key in ("decaps_key_check", "encaps_key_check"):
        assert {item["valid"] for item in vectors["ml-kem-768"][key]} == {True, False}
    for scheme in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        assert len(vectors[scheme]["keygen"]) >= 5
        assert len(vectors[scheme]["siggen_deterministic_pure"]) >= 5
        assert len(vectors[scheme]["sigver_pure"]) >= 15
        assert {item["valid"] for item in vectors[scheme]["sigver_pure"]} == {True, False}
        assert any(item["context"] for item in vectors[scheme]["sigver_pure"])
        assert any(item["context"] == "" for item in vectors[scheme]["sigver_pure"])
        assert all(
            len(bytes.fromhex(item["context"])) <= 255
            for item in vectors[scheme]["sigver_pure"]
        )


def test_ml_kem_768_keygen_acvp_kat(vectors):
    for case in vectors["ml-kem-768"]["keygen"]:
        seed = bytes.fromhex(case["d"] + case["z"])
        public_key, secret_key = pqcrypto.ml_kem_keygen(seed=seed)
        assert public_key.hex().upper() == case["ek"]
        assert secret_key.hex().upper() == case["dk"]
        # The explicit d || z concatenation is the FIPS 203 seed order.
        assert len(public_key) == 1184
        assert len(secret_key) == 2400


def test_ml_kem_768_encaps_acvp_kat(vectors):
    for case in vectors["ml-kem-768"]["encaps"]:
        shared, ciphertext = pqcrypto.ml_kem_encaps(
            bytes.fromhex(case["ek"]), seed=bytes.fromhex(case["m"])
        )
        assert ciphertext.hex().upper() == case["c"]
        assert shared.hex().upper() == case["k"]
        assert len(shared) == 32
        assert len(ciphertext) == 1088


def test_ml_kem_768_decaps_acvp_kat(vectors):
    for case in vectors["ml-kem-768"]["decaps"]:
        shared = pqcrypto.ml_kem_decaps(
            bytes.fromhex(case["dk"]), bytes.fromhex(case["c"])
        )
        assert shared.hex().upper() == case["k"]


def test_ml_kem_768_key_validation_acvp_kat(vectors):
    for case in vectors["ml-kem-768"]["encaps_key_check"]:
        raw = bytes.fromhex(case["ek"])
        if case["valid"]:
            pqcrypto.ml_kem_encaps(raw, seed=bytes(32))
        else:
            with pytest.raises(PQCryptoError):
                pqcrypto.ml_kem_encaps(raw, seed=bytes(32))
    for case in vectors["ml-kem-768"]["decaps_key_check"]:
        raw = bytes.fromhex(case["dk"])
        if case["valid"]:
            pqcrypto.ml_kem_decaps(raw, bytes(1088))
        else:
            with pytest.raises(PQCryptoError):
                pqcrypto.ml_kem_decaps(raw, bytes(1088))


@pytest.mark.parametrize("scheme", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_ml_dsa_keygen_acvp_kat(vectors, scheme):
    for case in vectors[scheme]["keygen"]:
        public_key, secret_key = pqcrypto.ml_dsa_keygen(
            seed=bytes.fromhex(case["seed"]), parameter_set=scheme
        )
        assert public_key.hex().upper() == case["pk"]
        assert secret_key.hex().upper() == case["sk"]
        assert len(public_key) == pqcrypto.SCHEME_INFO[scheme]["public_key_size"]
        assert len(secret_key) == pqcrypto.SCHEME_INFO[scheme]["secret_key_size"]


@pytest.mark.parametrize("scheme", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_ml_dsa_deterministic_siggen_acvp_kat(vectors, scheme):
    for case in vectors[scheme]["siggen_deterministic_pure"]:
        signature = pqcrypto.ml_dsa_sign(
            bytes.fromhex(case["sk"]),
            bytes.fromhex(case["message"]),
            ctx=bytes.fromhex(case["context"]),
            deterministic=True,
            parameter_set=scheme,
        )
        assert signature.hex().upper() == case["signature"]
        assert len(signature) == pqcrypto.SCHEME_INFO[scheme]["signature_size"]


@pytest.mark.parametrize("scheme", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_ml_dsa_sigver_acvp_kat(vectors, scheme):
    for case in vectors[scheme]["sigver_pure"]:
        public_key = bytes.fromhex(case["pk"])
        message = bytes.fromhex(case["message"])
        context = bytes.fromhex(case["context"])
        signature = bytes.fromhex(case["signature"])
        assert (
            pqcrypto.ml_dsa_verify(
                public_key,
                message,
                signature,
                ctx=context,
                parameter_set=scheme,
            )
            is case["valid"]
        )
        # Positive vectors must become invalid under any transcript change.
        if case["valid"]:
            assert not pqcrypto.ml_dsa_verify(
                public_key,
                message + b"\x00",
                signature,
                ctx=context,
                parameter_set=scheme,
            )
            if len(context) < 255:
                assert not pqcrypto.ml_dsa_verify(
                    public_key,
                    message,
                    signature,
                    ctx=context + b"\x00",
                    parameter_set=scheme,
                )
            else:
                with pytest.raises(PQCryptoError):
                    pqcrypto.ml_dsa_verify(
                        public_key,
                        message,
                        signature,
                        ctx=context + b"\x00",
                        parameter_set=scheme,
                    )
            tampered = bytearray(signature)
            tampered[-1] ^= 0x01
            assert not pqcrypto.ml_dsa_verify(
                public_key,
                message,
                bytes(tampered),
                ctx=context,
                parameter_set=scheme,
            )

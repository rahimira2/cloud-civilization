"""Dependency-free post-quantum cryptography reference toolkit.

This module provides pure-Python reference implementations of the two main
NIST post-quantum standards used by blockchain and wallet migrations:

* ML-KEM-768 (FIPS 203) key encapsulation
* ML-DSA-44/65/87 (FIPS 204) digital signatures
* X25519 + ML-KEM-768 hybrid KEM (RFC 7748 + FIPS 203)
* A hash-based one-time signature ("pq-ots", WOTS+ style with Keccak-256)
  suitable for cheap on-chain verification experiments
* Versioned post-quantum address derivation and a reference KEM-DEM envelope
* Keccak-256 and SHA3/SHAKE helpers from the Python standard library

Security notice
---------------
These implementations are written for auditability, tests, and migration
scaffolding. They are NOT constant-time, have NOT been independently audited,
and have NOT been validated or certified as a FIPS 203/204 module. They match
the official NIST ACVP vector subset in ``tests/vectors/acvp_kat.json`` (KAT
regression tests, not ACVP/CAVP certification). Do not use them to protect real
funds. Production wallets should use a reviewed library
(such as liboqs, OpenSSL 3.5+, BoringSSL, or a vendor HSM/KMS) and should follow
the hybrid migration guidance produced by ``civilization pqc plan``.
"""

from __future__ import annotations

import hashlib
import hmac
import os

__all__ = [
    "PQCryptoError",
    "SCHEME_INFO",
    "ML_KEM_768_PUBLIC_KEY_SIZE",
    "ML_KEM_768_SECRET_KEY_SIZE",
    "ML_KEM_768_CIPHERTEXT_SIZE",
    "ML_KEM_768_SHARED_SECRET_SIZE",
    "ML_DSA_65_PUBLIC_KEY_SIZE",
    "ML_DSA_65_SECRET_KEY_SIZE",
    "ML_DSA_65_SIGNATURE_SIZE",
    "HYBRID_KEM_PUBLIC_KEY_SIZE",
    "HYBRID_KEM_SECRET_KEY_SIZE",
    "HYBRID_KEM_CIPHERTEXT_SIZE",
    "HYBRID_KEM_V2_LABEL",
    "PQ_OTS_PUBLIC_KEY_SIZE",
    "PQ_OTS_SECRET_KEY_SIZE",
    "PQ_OTS_SIGNATURE_SIZE",
    "keccak256",
    "ml_kem_keygen",
    "ml_kem_encaps",
    "ml_kem_decaps",
    "ml_kem_public_from_secret",
    "ml_dsa_keygen",
    "ml_dsa_sign",
    "ml_dsa_verify",
    "x25519",
    "x25519_keygen",
    "hybrid_kem_keygen",
    "hybrid_kem_encaps",
    "hybrid_kem_decaps",
    "hybrid_kem_v2_keygen",
    "hybrid_kem_v2_encaps",
    "hybrid_kem_v2_decaps",
    "pq_ots_keygen",
    "pq_ots_sign",
    "pq_ots_verify",
    "derive_address",
    "decode_address",
    "verify_address",
    "seal",
    "open_sealed",
    "generate_keypair",
    "encapsulate",
    "decapsulate",
    "sign",
    "verify",
    "self_test",
]

ML_KEM_768_PUBLIC_KEY_SIZE = 1184
ML_KEM_768_SECRET_KEY_SIZE = 2400
ML_KEM_768_CIPHERTEXT_SIZE = 1088
ML_KEM_768_SHARED_SECRET_SIZE = 32

ML_DSA_65_PUBLIC_KEY_SIZE = 1952
ML_DSA_65_SECRET_KEY_SIZE = 4032
ML_DSA_65_SIGNATURE_SIZE = 3309

HYBRID_KEM_PUBLIC_KEY_SIZE = 32 + ML_KEM_768_PUBLIC_KEY_SIZE
HYBRID_KEM_SECRET_KEY_SIZE = 32 + ML_KEM_768_SECRET_KEY_SIZE
HYBRID_KEM_CIPHERTEXT_SIZE = 32 + ML_KEM_768_CIPHERTEXT_SIZE
HYBRID_KEM_V2_LABEL = b"cloud-civilization/hybrid-kem-v2"
HYBRID_KEM_V2_COMBINER_BITS = 256

# FIPS 203 ML-KEM-768 decapsulation key layout:
#   dk_PKE (1152) || ek (1184) || H(ek) (32) || z (32) = 2400 bytes
REQUIRED_ML_KEM_768_SECRET_KEY_SIZE = ML_KEM_768_SECRET_KEY_SIZE
ML_KEM_768_EK_OFFSET = (
    ML_KEM_768_SECRET_KEY_SIZE - ML_KEM_768_PUBLIC_KEY_SIZE - 64
)

PQ_OTS_PUBLIC_KEY_SIZE = 32
PQ_OTS_SECRET_KEY_SIZE = 32
PQ_OTS_SIGNATURE_SIZE = 2144

SCHEME_INFO = {
    "ml-kem-768": {
        "kind": "kem",
        "standard": "FIPS 203",
        "public_key_size": ML_KEM_768_PUBLIC_KEY_SIZE,
        "secret_key_size": ML_KEM_768_SECRET_KEY_SIZE,
        "ciphertext_size": ML_KEM_768_CIPHERTEXT_SIZE,
        "shared_secret_size": ML_KEM_768_SHARED_SECRET_SIZE,
    },
    "ml-dsa-44": {
        "kind": "signature",
        "standard": "FIPS 204",
        "public_key_size": 1312,
        "secret_key_size": 2560,
        "signature_size": 2420,
    },
    "ml-dsa-65": {
        "kind": "signature",
        "standard": "FIPS 204",
        "public_key_size": ML_DSA_65_PUBLIC_KEY_SIZE,
        "secret_key_size": ML_DSA_65_SECRET_KEY_SIZE,
        "signature_size": ML_DSA_65_SIGNATURE_SIZE,
    },
    "ml-dsa-87": {
        "kind": "signature",
        "standard": "FIPS 204",
        "public_key_size": 2592,
        "secret_key_size": 4896,
        "signature_size": 4627,
    },
    "hybrid-kem": {
        "kind": "kem",
        "standard": "X25519 + ML-KEM-768 (v1 combiner)",
        "public_key_size": HYBRID_KEM_PUBLIC_KEY_SIZE,
        "secret_key_size": HYBRID_KEM_SECRET_KEY_SIZE,
        "ciphertext_size": HYBRID_KEM_CIPHERTEXT_SIZE,
        "shared_secret_size": 32,
    },
    "hybrid-kem-v2": {
        "kind": "kem",
        "standard": "X25519 + ML-KEM-768 (v2 transcript combiner)",
        "public_key_size": HYBRID_KEM_PUBLIC_KEY_SIZE,
        "secret_key_size": HYBRID_KEM_SECRET_KEY_SIZE,
        "ciphertext_size": HYBRID_KEM_CIPHERTEXT_SIZE,
        "shared_secret_size": 32,
    },
    "pq-ots": {
        "kind": "signature",
        "standard": "Hash-based one-time signature (reference)",
        "public_key_size": PQ_OTS_PUBLIC_KEY_SIZE,
        "secret_key_size": PQ_OTS_SECRET_KEY_SIZE,
        "signature_size": PQ_OTS_SIGNATURE_SIZE,
    },
}

_ADDRESS_SCHEMES = {
    1: "ml-dsa-44",
    2: "ml-dsa-65",
    3: "ml-dsa-87",
    4: "ml-kem-768",
    5: "hybrid-kem",
    6: "pq-ots",
    7: "hybrid-kem-v2",
}
_ADDRESS_VERSIONS = {name: version for version, name in _ADDRESS_SCHEMES.items()}


class PQCryptoError(ValueError):
    """Raised for invalid keys, ciphertexts, signatures, or parameters."""


def _bitrev(value: int, bits: int) -> int:
    result = 0
    for _ in range(bits):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


# ---------------------------------------------------------------------------
# Keccak-256 (used by the on-chain one-time signature and address helpers)
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for round_constant in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROT[x][y]
                )
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                ) & _MASK64
        state[0] ^= round_constant


def keccak256(data: bytes) -> bytes:
    """Return the legacy Keccak-256 digest used by Ethereum (not NIST SHA3-256)."""
    if not isinstance(data, (bytes, bytearray)):
        raise PQCryptoError("keccak256 expects bytes")
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
        _keccak_f1600(state)
    output = bytearray()
    for lane in range(4):
        output.extend(state[lane].to_bytes(8, "little"))
    return bytes(output)


# ---------------------------------------------------------------------------
# ML-KEM-768 (FIPS 203)
# ---------------------------------------------------------------------------

_KEM_Q = 3329
_KEM_N = 256
_KEM_K = 3
_KEM_ETA1 = 2
_KEM_ETA2 = 2
_KEM_DU = 10
_KEM_DV = 4
_KEM_EK_SIZE = 384 * _KEM_K + 32
_KEM_DK_SIZE = 768 * _KEM_K + 96
_KEM_CT_SIZE = 32 * (_KEM_DU * _KEM_K + _KEM_DV)

_KEM_ZETAS = tuple(pow(17, _bitrev(i, 7), _KEM_Q) for i in range(128))
_KEM_INV_N = pow(128, -1, _KEM_Q)


def _pack_ints(values, bits: int) -> bytes:
    mask = (1 << bits) - 1
    accumulator = 0
    for index, value in enumerate(values):
        accumulator |= (int(value) & mask) << (index * bits)
    return accumulator.to_bytes((len(values) * bits + 7) // 8, "little")


def _unpack_ints(data: bytes, bits: int, count: int) -> list[int]:
    value = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(value >> (bits * index)) & mask for index in range(count)]


def _kem_ntt(poly: list[int]) -> list[int]:
    a = list(poly)
    k = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _KEM_ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * a[j + length] % _KEM_Q
                a[j + length] = (a[j] - t) % _KEM_Q
                a[j] = (a[j] + t) % _KEM_Q
        length //= 2
    return a


def _kem_intt(poly: list[int]) -> list[int]:
    a = list(poly)
    k = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _KEM_ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % _KEM_Q
                a[j + length] = (a[j + length] - t) * zeta % _KEM_Q
        length *= 2
    return [(value * _KEM_INV_N) % _KEM_Q for value in a]


def _kem_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    out = [0] * 256
    for i in range(64):
        zeta = _KEM_ZETAS[64 + i]
        for offset, sign in ((4 * i, zeta), (4 * i + 2, -zeta)):
            a0, a1 = a[offset], a[offset + 1]
            b0, b1 = b[offset], b[offset + 1]
            out[offset] = (a0 * b0 + sign * a1 * b1) % _KEM_Q
            out[offset + 1] = (a1 * b0 + a0 * b1) % _KEM_Q
    return out


def _kem_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % _KEM_Q for x, y in zip(a, b, strict=False)]


def _kem_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % _KEM_Q for x, y in zip(a, b, strict=False)]


def _kem_sample_ntt(rho: bytes, i: int, j: int) -> list[int]:
    seed = rho + bytes((j, i))
    length = 3 * 512
    while True:
        buf = hashlib.shake_128(seed).digest(length)
        coeffs: list[int] = []
        for offset in range(0, len(buf) - 2, 3):
            d1 = buf[offset] | ((buf[offset + 1] & 0x0F) << 8)
            d2 = (buf[offset + 1] >> 4) | (buf[offset + 2] << 4)
            if d1 < _KEM_Q:
                coeffs.append(d1)
            if d2 < _KEM_Q and len(coeffs) < 256:
                coeffs.append(d2)
            if len(coeffs) == 256:
                return coeffs
        length *= 2


def _kem_cbd(data: bytes, eta: int) -> list[int]:
    value = int.from_bytes(data, "little")
    mask = (1 << eta) - 1
    window = (1 << (2 * eta)) - 1
    coeffs = []
    for _ in range(256):
        bits = value & window
        a = (bits & mask).bit_count()
        b = ((bits >> eta) & mask).bit_count()
        coeffs.append((a - b) % _KEM_Q)
        value >>= 2 * eta
    return coeffs


def _kem_prf(eta: int, seed: bytes, counter: int) -> bytes:
    return hashlib.shake_256(seed + bytes((counter,))).digest(64 * eta)


def _kem_encode(poly: list[int], bits: int) -> bytes:
    if bits == 12:
        values = [value % _KEM_Q for value in poly]
    else:
        values = [value % (1 << bits) for value in poly]
    return _pack_ints(values, bits)


def _kem_decode(data: bytes, bits: int) -> list[int]:
    values = _unpack_ints(data, bits, 256)
    if bits == 12:
        return [value % _KEM_Q for value in values]
    return values


def _kem_compress(value: int, bits: int) -> int:
    return (((value << bits) + 1664) // _KEM_Q) & ((1 << bits) - 1)


def _kem_decompress(value: int, bits: int) -> int:
    return (_KEM_Q * value + (1 << (bits - 1))) >> bits


def _kem_decompress_poly(poly: list[int], bits: int) -> list[int]:
    return [_kem_decompress(value, bits) for value in poly]


def _kem_g(seed: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(seed).digest()
    return digest[:32], digest[32:]


def _kem_matrix(rho: bytes, transpose: bool = False) -> list[list[list[int]]]:
    matrix = []
    for i in range(_KEM_K):
        row = []
        for j in range(_KEM_K):
            if transpose:
                row.append(_kem_sample_ntt(rho, j, i))
            else:
                row.append(_kem_sample_ntt(rho, i, j))
        matrix.append(row)
    return matrix


def _kpke_keygen(seed_d: bytes) -> tuple[bytes, bytes]:
    rho, sigma = _kem_g(seed_d + bytes((_KEM_K,)))
    matrix = _kem_matrix(rho)
    counter = 0
    s = []
    for _ in range(_KEM_K):
        s.append(_kem_cbd(_kem_prf(_KEM_ETA1, sigma, counter), _KEM_ETA1))
        counter += 1
    e = []
    for _ in range(_KEM_K):
        e.append(_kem_cbd(_kem_prf(_KEM_ETA1, sigma, counter), _KEM_ETA1))
        counter += 1
    s_hat = [_kem_ntt(poly) for poly in s]
    e_hat = [_kem_ntt(poly) for poly in e]
    t_hat = []
    for i in range(_KEM_K):
        acc = [0] * 256
        for j in range(_KEM_K):
            acc = _kem_add(acc, _kem_mul_ntt(matrix[i][j], s_hat[j]))
        t_hat.append(_kem_add(acc, e_hat[i]))
    ek = b"".join(_kem_encode(poly, 12) for poly in t_hat) + rho
    dk = b"".join(_kem_encode(poly, 12) for poly in s_hat)
    return ek, dk


def _kpke_encrypt(ek: bytes, message: bytes, coins: bytes) -> bytes:
    if len(ek) != _KEM_EK_SIZE:
        raise PQCryptoError(
            f"ML-KEM-768 encapsulation key must be {_KEM_EK_SIZE} bytes"
        )
    t_bytes = ek[: 384 * _KEM_K]
    rho = ek[384 * _KEM_K :]
    t_hat = [
        _kem_decode(t_bytes[i * 384 : (i + 1) * 384], 12)
        for i in range(_KEM_K)
    ]
    if b"".join(_kem_encode(poly, 12) for poly in t_hat) != t_bytes:
        raise PQCryptoError("ML-KEM encapsulation key failed the modulus check")
    matrix_t = _kem_matrix(rho, transpose=True)
    counter = 0
    y = []
    for _ in range(_KEM_K):
        y.append(_kem_cbd(_kem_prf(_KEM_ETA1, coins, counter), _KEM_ETA1))
        counter += 1
    e1 = []
    for _ in range(_KEM_K):
        e1.append(_kem_cbd(_kem_prf(_KEM_ETA2, coins, counter), _KEM_ETA2))
        counter += 1
    e2 = _kem_cbd(_kem_prf(_KEM_ETA2, coins, counter), _KEM_ETA2)
    y_hat = [_kem_ntt(poly) for poly in y]
    u = []
    for i in range(_KEM_K):
        acc = [0] * 256
        for j in range(_KEM_K):
            acc = _kem_add(acc, _kem_mul_ntt(matrix_t[i][j], y_hat[j]))
        u.append(_kem_add(_kem_intt(acc), e1[i]))
    v_acc = [0] * 256
    for j in range(_KEM_K):
        v_acc = _kem_add(v_acc, _kem_mul_ntt(t_hat[j], y_hat[j]))
    message_bits = _unpack_ints(message, 1, 256)
    message_poly = _kem_decompress_poly(message_bits, 1)
    v = _kem_add(_kem_add(_kem_intt(v_acc), e2), message_poly)
    c1 = b"".join(
        _kem_encode([_kem_compress(value, _KEM_DU) for value in poly], _KEM_DU)
        for poly in u
    )
    c2 = _kem_encode([_kem_compress(value, _KEM_DV) for value in v], _KEM_DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ciphertext: bytes) -> bytes:
    c1 = ciphertext[: 32 * _KEM_DU * _KEM_K]
    c2 = ciphertext[32 * _KEM_DU * _KEM_K :]
    u = []
    for i in range(_KEM_K):
        chunk = c1[i * 32 * _KEM_DU : (i + 1) * 32 * _KEM_DU]
        u.append(_kem_decompress_poly(_kem_decode(chunk, _KEM_DU), _KEM_DU))
    v = _kem_decompress_poly(_kem_decode(c2, _KEM_DV), _KEM_DV)
    s_hat = [
        _kem_decode(dk_pke[i * 384 : (i + 1) * 384], 12) for i in range(_KEM_K)
    ]
    u_hat = [_kem_ntt(poly) for poly in u]
    acc = [0] * 256
    for i in range(_KEM_K):
        acc = _kem_add(acc, _kem_mul_ntt(s_hat[i], u_hat[i]))
    w = _kem_sub(v, _kem_intt(acc))
    bits = [_kem_compress(value, 1) for value in w]
    return _pack_ints(bits, 1)


def ml_kem_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an ML-KEM-768 keypair; *seed* is 64 bytes (d || z) for tests."""
    if seed is None:
        seed = os.urandom(64)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 64:
        raise PQCryptoError("ML-KEM-768 seed must be exactly 64 bytes")
    seed = bytes(seed)
    ek_pke, dk_pke = _kpke_keygen(seed[:32])
    ek = ek_pke
    dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + seed[32:]
    return ek, dk


def ml_kem_encaps(ek: bytes, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Encapsulate to *ek*; returns (shared_secret, ciphertext)."""
    if not isinstance(ek, (bytes, bytearray)):
        raise PQCryptoError("ML-KEM-768 encapsulation key must be bytes")
    ek = bytes(ek)
    if len(ek) != _KEM_EK_SIZE:
        raise PQCryptoError(
            f"ML-KEM-768 encapsulation key must be {_KEM_EK_SIZE} bytes"
        )
    if seed is None:
        seed = os.urandom(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise PQCryptoError("ML-KEM-768 encapsulation randomness must be 32 bytes")
    message = bytes(seed)
    shared, coins = _kem_g(message + hashlib.sha3_256(ek).digest())
    ciphertext = _kpke_encrypt(ek, message, coins)
    return shared, ciphertext


def ml_kem_decaps(dk: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate *ciphertext* with ML-KEM-768 secret key *dk*."""
    if not isinstance(dk, (bytes, bytearray)) or len(dk) != _KEM_DK_SIZE:
        raise PQCryptoError(
            f"ML-KEM-768 decapsulation key must be {_KEM_DK_SIZE} bytes"
        )
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != _KEM_CT_SIZE:
        raise PQCryptoError(
            f"ML-KEM-768 ciphertext must be {_KEM_CT_SIZE} bytes"
        )
    dk = bytes(dk)
    ciphertext = bytes(ciphertext)
    dk_pke = dk[: 384 * _KEM_K]
    ek_pke = dk[384 * _KEM_K : 768 * _KEM_K + 32]
    h = dk[768 * _KEM_K + 32 : 768 * _KEM_K + 64]
    z = dk[768 * _KEM_K + 64 :]
    if not hmac.compare_digest(hashlib.sha3_256(ek_pke).digest(), h):
        raise PQCryptoError("ML-KEM decapsulation key failed the hash check")
    message = _kpke_decrypt(dk_pke, ciphertext)
    shared_prime, coins_prime = _kem_g(message + h)
    rejected = hashlib.shake_256(z + ciphertext).digest(32)
    reencrypted = _kpke_encrypt(ek_pke, message, coins_prime)
    if hmac.compare_digest(ciphertext, reencrypted):
        return shared_prime
    return rejected


def ml_kem_public_from_secret(secret_key: bytes) -> bytes:
    """Extract the ML-KEM-768 encapsulation key embedded in a FIPS 203 decapsulation key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != ML_KEM_768_SECRET_KEY_SIZE:
        raise PQCryptoError(
            f"ML-KEM-768 decapsulation key must be {ML_KEM_768_SECRET_KEY_SIZE} bytes"
        )
    secret = bytes(secret_key)
    return secret[
        ML_KEM_768_EK_OFFSET : ML_KEM_768_EK_OFFSET + ML_KEM_768_PUBLIC_KEY_SIZE
    ]


# ---------------------------------------------------------------------------
# ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204)
# ---------------------------------------------------------------------------

_DSA_Q = 8380417
_DSA_N = 256
_DSA_D = 13
_DSA_ZETAS = tuple(pow(1753, _bitrev(i, 8), _DSA_Q) for i in range(256))
_DSA_INV_N = pow(256, -1, _DSA_Q)

_DSA_PARAMS = {
    "ml-dsa-44": {
        "k": 4,
        "l": 4,
        "eta": 2,
        "tau": 39,
        "beta": 78,
        "gamma1": 1 << 17,
        "gamma2": (_DSA_Q - 1) // 88,
        "omega": 80,
        "c_tilde": 32,
        "pk": 1312,
        "sk": 2560,
        "sig": 2420,
    },
    "ml-dsa-65": {
        "k": 6,
        "l": 5,
        "eta": 4,
        "tau": 49,
        "beta": 196,
        "gamma1": 1 << 19,
        "gamma2": (_DSA_Q - 1) // 32,
        "omega": 55,
        "c_tilde": 48,
        "pk": 1952,
        "sk": 4032,
        "sig": 3309,
    },
    "ml-dsa-87": {
        "k": 8,
        "l": 7,
        "eta": 2,
        "tau": 60,
        "beta": 120,
        "gamma1": 1 << 19,
        "gamma2": (_DSA_Q - 1) // 32,
        "omega": 75,
        "c_tilde": 64,
        "pk": 2592,
        "sk": 4896,
        "sig": 4627,
    },
}


def _dsa_params(parameter_set: str) -> dict:
    try:
        return _DSA_PARAMS[parameter_set]
    except KeyError as exc:
        raise PQCryptoError(f"Unknown ML-DSA parameter set: {parameter_set}") from exc


def _dsa_ntt(poly: list[int]) -> list[int]:
    a = list(poly)
    k = 0
    length = 128
    while length > 0:
        for start in range(0, 256, 2 * length):
            k += 1
            zeta = _DSA_ZETAS[k]
            for j in range(start, start + length):
                t = zeta * a[j + length] % _DSA_Q
                a[j + length] = (a[j] - t) % _DSA_Q
                a[j] = (a[j] + t) % _DSA_Q
        length >>= 1
    return a


def _dsa_intt(poly: list[int]) -> list[int]:
    a = list(poly)
    k = 256
    length = 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            k -= 1
            zeta = -_DSA_ZETAS[k]
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % _DSA_Q
                a[j + length] = zeta * (t - a[j + length]) % _DSA_Q
        length <<= 1
    return [(value * _DSA_INV_N) % _DSA_Q for value in a]


def _dsa_mul_ntt(a: list[int], b: list[int]) -> list[int]:
    return [(x * y) % _DSA_Q for x, y in zip(a, b, strict=False)]


def _dsa_mat_vec(
    matrix: list[list[list[int]]], vector: list[list[int]], k: int, ell: int
) -> list[list[int]]:
    result = []
    for i in range(k):
        acc = [0] * 256
        for j in range(ell):
            acc = [
                (x + y) % _DSA_Q
                for x, y in zip(acc, _dsa_mul_ntt(matrix[i][j], vector[j]), strict=False)
            ]
        result.append(acc)
    return result


def _dsa_centered(value: int) -> int:
    value %= _DSA_Q
    if value > (_DSA_Q - 1) // 2:
        value -= _DSA_Q
    return value


def _dsa_norm_exceeds(poly: list[int], bound: int) -> bool:
    for value in poly:
        if abs(_dsa_centered(value)) >= bound:
            return True
    return False


def _dsa_expand_a(rho: bytes, k: int, ell: int) -> list[list[list[int]]]:
    matrix = []
    for i in range(k):
        row = []
        for j in range(ell):
            seed = rho + bytes((j, i))
            length = 3 * 512
            while True:
                buf = hashlib.shake_128(seed).digest(length)
                coeffs = []
                for offset in range(0, len(buf) - 2, 3):
                    value = (
                        buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16)
                    ) & 0x7FFFFF
                    if value < _DSA_Q:
                        coeffs.append(value)
                        if len(coeffs) == 256:
                            break
                if len(coeffs) == 256:
                    row.append(coeffs)
                    break
                length *= 2
        matrix.append(row)
    return matrix


def _dsa_expand_bounded(rho_prime: bytes, index: int, eta: int) -> list[int]:
    seed = rho_prime + index.to_bytes(2, "little")
    length = 256
    while True:
        buf = hashlib.shake_256(seed).digest(length)
        coeffs = []
        for byte in buf:
            for half in (byte & 0x0F, byte >> 4):
                if eta == 2:
                    if half < 15:
                        coeffs.append((2 - (half % 5)) % _DSA_Q)
                elif half < 9:
                    coeffs.append((4 - half) % _DSA_Q)
                if len(coeffs) == 256:
                    return coeffs
        length *= 2


def _dsa_expand_mask(rho_pp: bytes, index: int, kappa: int, gamma1: int) -> list[int]:
    bits = 18 if gamma1 == (1 << 17) else 20
    seed = rho_pp + (kappa + index).to_bytes(2, "little")
    buf = hashlib.shake_256(seed).digest(32 * bits)
    value = int.from_bytes(buf, "little")
    mask = (1 << bits) - 1
    return [
        (gamma1 - ((value >> (bits * i)) & mask)) % _DSA_Q for i in range(256)
    ]


def _dsa_sample_in_ball(seed: bytes, tau: int) -> list[int]:
    buf = hashlib.shake_256(seed).digest(8 + 1024)
    sign_int = int.from_bytes(buf[:8], "little")
    position = 8
    coeffs = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            if position >= len(buf):
                raise PQCryptoError("ML-DSA sample_in_ball exhausted its buffer")
            j = buf[position]
            position += 1
            if j <= i:
                break
        coeffs[i] = coeffs[j]
        coeffs[j] = 1 - 2 * (sign_int & 1)
        sign_int >>= 1
    return [value % _DSA_Q for value in coeffs]


def _dsa_mod_pm(value: int, modulus: int) -> int:
    value %= modulus
    if value > (modulus >> 1):
        value -= modulus
    return value


def _dsa_power2round(value: int, d: int = _DSA_D) -> tuple[int, int]:
    value %= _DSA_Q
    low = _dsa_mod_pm(value, 1 << d)
    high = (value - low) >> d
    return high, low


def _dsa_decompose(value: int, alpha: int) -> tuple[int, int]:
    rp = value % _DSA_Q
    low = _dsa_mod_pm(rp, alpha)
    if rp - low == _DSA_Q - 1:
        return 0, low - 1
    return (rp - low) // alpha, low


def _dsa_high_bits(value: int, alpha: int) -> int:
    return _dsa_decompose(value, alpha)[0]


def _dsa_low_bits(value: int, alpha: int) -> int:
    return _dsa_decompose(value, alpha)[1]


def _dsa_make_hint(z: int, r: int, alpha: int) -> int:
    return 1 if _dsa_high_bits(r, alpha) != _dsa_high_bits(r + z, alpha) else 0


def _dsa_use_hint(hint: int, r: int, alpha: int) -> int:
    m = (_DSA_Q - 1) // alpha
    r1, r0 = _dsa_decompose(r, alpha)
    if hint == 0:
        return r1
    if r0 > 0:
        return (r1 + 1) % m
    return (r1 - 1) % m


def _dsa_pack_t1(vector: list[list[int]]) -> bytes:
    return b"".join(_pack_ints(poly, 10) for poly in vector)


def _dsa_unpack_t1(data: bytes, k: int) -> list[list[int]]:
    return [
        _unpack_ints(data[i * 320 : (i + 1) * 320], 10, 256) for i in range(k)
    ]


def _dsa_pack_t0(vector: list[list[int]]) -> bytes:
    chunks = []
    for poly in vector:
        encoded = [(4096 - _dsa_centered(value)) % _DSA_Q for value in poly]
        chunks.append(_pack_ints(encoded, 13))
    return b"".join(chunks)


def _dsa_unpack_t0(data: bytes, k: int) -> list[list[int]]:
    result = []
    for i in range(k):
        values = _unpack_ints(data[i * 416 : (i + 1) * 416], 13, 256)
        result.append([(4096 - value) % _DSA_Q for value in values])
    return result


def _dsa_s_poly_bytes(eta: int) -> int:
    return 128 if eta == 4 else 96


def _dsa_pack_s(vector: list[list[int]], eta: int) -> bytes:
    bits = 4 if eta == 4 else 3
    chunks = []
    for poly in vector:
        encoded = [(eta - _dsa_centered(value)) % _DSA_Q for value in poly]
        chunks.append(_pack_ints(encoded, bits))
    return b"".join(chunks)


def _dsa_unpack_s(data: bytes, count: int, eta: int) -> list[list[int]]:
    bits = 4 if eta == 4 else 3
    chunk_size = _dsa_s_poly_bytes(eta)
    result = []
    for i in range(count):
        values = _unpack_ints(data[i * chunk_size : (i + 1) * chunk_size], bits, 256)
        result.append([(eta - value) % _DSA_Q for value in values])
    return result


def _dsa_pack_w1(vector: list[list[int]], gamma2: int) -> bytes:
    bits = 4 if gamma2 == (_DSA_Q - 1) // 32 else 6
    return b"".join(_pack_ints(poly, bits) for poly in vector)


def _dsa_pack_z(vector: list[list[int]], gamma1: int) -> bytes:
    bits = 20 if gamma1 == (1 << 19) else 18
    chunks = []
    for poly in vector:
        encoded = [(gamma1 - _dsa_centered(value)) % _DSA_Q for value in poly]
        chunks.append(_pack_ints(encoded, bits))
    return b"".join(chunks)


def _dsa_unpack_z(data: bytes, ell: int, gamma1: int) -> list[list[int]]:
    bits = 20 if gamma1 == (1 << 19) else 18
    chunk_size = 32 * bits
    result = []
    for i in range(ell):
        values = _unpack_ints(data[i * chunk_size : (i + 1) * chunk_size], bits, 256)
        result.append([(gamma1 - value) % _DSA_Q for value in values])
    return result


def _dsa_pack_h(hint: list[list[int]], k: int, omega: int) -> bytes:
    positions: list[int] = []
    offsets: list[int] = []
    for poly in hint:
        for index, value in enumerate(poly):
            if value == 1:
                positions.append(index)
        offsets.append(len(positions))
    if len(positions) > omega:
        raise PQCryptoError("ML-DSA hint vector exceeds omega")
    data = (
        bytes(positions)
        + bytes(omega - len(positions))
        + bytes(offsets)
    )
    return data


def _dsa_unpack_h(data: bytes, k: int, omega: int) -> list[list[int]]:
    if len(data) != omega + k:
        raise PQCryptoError("ML-DSA hint encoding has the wrong length")
    offsets = [0] + list(data[omega:])
    for index in range(k):
        if offsets[index] > offsets[index + 1]:
            raise PQCryptoError("ML-DSA hint offsets are not monotonic")
    if offsets[-1] > omega:
        raise PQCryptoError("ML-DSA hint offsets exceed omega")
    if any(byte != 0 for byte in data[offsets[-1] : omega]):
        raise PQCryptoError("ML-DSA hint padding is not zero")
    hint = []
    for i in range(k):
        poly = [0] * 256
        previous = -1
        for position in data[offsets[i] : offsets[i + 1]]:
            if position <= previous:
                raise PQCryptoError("ML-DSA hint positions are not monotonic")
            poly[position] = 1
            previous = position
        hint.append(poly)
    return hint


def _dsa_pack_pk(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + _dsa_pack_t1(t1)


def _dsa_unpack_pk(pk: bytes, params: dict) -> tuple[bytes, list[list[int]]]:
    if len(pk) != params["pk"]:
        raise PQCryptoError(
            f"ML-DSA public key must be {params['pk']} bytes (got {len(pk)})"
        )
    return pk[:32], _dsa_unpack_t1(pk[32:], params["k"])


def _dsa_pack_sk(
    rho: bytes,
    key_seed: bytes,
    tr: bytes,
    s1: list[list[int]],
    s2: list[list[int]],
    t0: list[list[int]],
    eta: int,
) -> bytes:
    return (
        rho
        + key_seed
        + tr
        + _dsa_pack_s(s1, eta)
        + _dsa_pack_s(s2, eta)
        + _dsa_pack_t0(t0)
    )


def _dsa_unpack_sk(sk: bytes, params: dict):
    if len(sk) != params["sk"]:
        raise PQCryptoError(
            f"ML-DSA secret key must be {params['sk']} bytes (got {len(sk)})"
        )
    rho = sk[:32]
    key_seed = sk[32:64]
    tr = sk[64:128]
    offset = 128
    eta = params["eta"]
    chunk = _dsa_s_poly_bytes(eta)
    s1_len = params["l"] * chunk
    s2_len = params["k"] * chunk
    t0_len = params["k"] * 416
    s1 = _dsa_unpack_s(sk[offset : offset + s1_len], params["l"], eta)
    offset += s1_len
    s2 = _dsa_unpack_s(sk[offset : offset + s2_len], params["k"], eta)
    offset += s2_len
    t0 = _dsa_unpack_t0(sk[offset : offset + t0_len], params["k"])
    return rho, key_seed, tr, s1, s2, t0


def _dsa_pack_sig(
    c_tilde: bytes,
    z: list[list[int]],
    hint: list[list[int]],
    params: dict,
) -> bytes:
    return (
        c_tilde
        + _dsa_pack_z(z, params["gamma1"])
        + _dsa_pack_h(hint, params["k"], params["omega"])
    )


def _dsa_unpack_sig(sig: bytes, params: dict):
    if len(sig) != params["sig"]:
        raise PQCryptoError(
            f"ML-DSA signature must be {params['sig']} bytes (got {len(sig)})"
        )
    c_tilde_bytes = params["c_tilde"]
    z_bytes = params["l"] * (640 if params["gamma1"] == (1 << 19) else 576)
    c_tilde = sig[:c_tilde_bytes]
    z = _dsa_unpack_z(
        sig[c_tilde_bytes : c_tilde_bytes + z_bytes], params["l"], params["gamma1"]
    )
    hint = _dsa_unpack_h(sig[c_tilde_bytes + z_bytes :], params["k"], params["omega"])
    return c_tilde, z, hint


def _dsa_keygen_internal(
    xi: bytes, params: dict
) -> tuple[bytes, bytes]:
    k, ell = params["k"], params["l"]
    seed_bytes = hashlib.shake_256(
        xi + bytes((k, ell))
    ).digest(128)
    rho = seed_bytes[:32]
    rho_prime = seed_bytes[32:96]
    key_seed = seed_bytes[96:128]
    matrix = _dsa_expand_a(rho, k, ell)
    s1 = [
        _dsa_expand_bounded(rho_prime, index, params["eta"]) for index in range(ell)
    ]
    s2 = [
        _dsa_expand_bounded(rho_prime, ell + index, params["eta"]) for index in range(k)
    ]
    s1_hat = [_dsa_ntt(poly) for poly in s1]
    t_hat = _dsa_mat_vec(matrix, s1_hat, k, ell)
    t = [
        [
            (_dsa_intt(t_hat[i])[j] + s2[i][j]) % _DSA_Q
            for j in range(256)
        ]
        for i in range(k)
    ]
    t1 = []
    t0 = []
    for poly in t:
        high_poly = []
        low_poly = []
        for value in poly:
            high, low = _dsa_power2round(value)
            high_poly.append(high)
            low_poly.append(low % _DSA_Q)
        t1.append(high_poly)
        t0.append(low_poly)
    pk = _dsa_pack_pk(rho, t1)
    tr = hashlib.shake_256(pk).digest(64)
    sk = _dsa_pack_sk(rho, key_seed, tr, s1, s2, t0, params["eta"])
    return pk, sk


def _dsa_sign_internal(
    sk: bytes,
    message_formatted: bytes,
    rnd: bytes,
    params: dict,
) -> bytes:
    rho, key_seed, tr, s1, s2, t0 = _dsa_unpack_sk(sk, params)
    k, ell = params["k"], params["l"]
    alpha = params["gamma2"] << 1
    gamma1 = params["gamma1"]
    beta = params["beta"]
    omega = params["omega"]
    s1_hat = [_dsa_ntt(poly) for poly in s1]
    s2_hat = [_dsa_ntt(poly) for poly in s2]
    t0_hat = [_dsa_ntt(poly) for poly in t0]
    matrix = _dsa_expand_a(rho, k, ell)
    mu = hashlib.shake_256(tr + message_formatted).digest(64)
    rho_pp = hashlib.shake_256(key_seed + rnd + mu).digest(64)
    kappa = 0
    for _attempt in range(1024):
        y = [
            _dsa_expand_mask(rho_pp, index, kappa, gamma1) for index in range(ell)
        ]
        kappa += ell
        y_hat = [_dsa_ntt(poly) for poly in y]
        w = [_dsa_intt(poly) for poly in _dsa_mat_vec(matrix, y_hat, k, ell)]
        w1 = [
            [_dsa_high_bits(value, alpha) for value in poly] for poly in w
        ]
        c_tilde = hashlib.shake_256(
            mu + _dsa_pack_w1(w1, params["gamma2"])
        ).digest(params["c_tilde"])
        c = _dsa_sample_in_ball(c_tilde, params["tau"])
        c_hat = _dsa_ntt(c)
        z = []
        rejected = False
        for i in range(ell):
            c_s1 = _dsa_intt(_dsa_mul_ntt(c_hat, s1_hat[i]))
            z_poly = [
                (y[i][j] + c_s1[j]) % _DSA_Q for j in range(256)
            ]
            if _dsa_norm_exceeds(z_poly, gamma1 - beta):
                rejected = True
                break
            z.append(z_poly)
        if rejected:
            continue
        c_s2 = []
        for i in range(k):
            cs2 = _dsa_intt(_dsa_mul_ntt(c_hat, s2_hat[i]))
            c_s2.append(cs2)
            # FIPS 204: r0 = low_bits(w - c*s2, alpha), then check norm bound.
            r0 = [
                _dsa_low_bits((w[i][j] - cs2[j]) % _DSA_Q, alpha)
                for j in range(256)
            ]
            if any(abs(_dsa_centered(value)) >= params["gamma2"] - beta for value in r0):
                rejected = True
                break
        if rejected:
            continue
        c_t0 = [
            _dsa_intt(_dsa_mul_ntt(c_hat, t0_hat[i])) for i in range(k)
        ]
        if any(_dsa_norm_exceeds(poly, params["gamma2"]) for poly in c_t0):
            continue
        hint = []
        hint_count = 0
        for i in range(k):
            neg_ct0 = [(-value) % _DSA_Q for value in c_t0[i]]
            shifted = [
                (w[i][j] - c_s2[i][j] + c_t0[i][j]) % _DSA_Q
                for j in range(256)
            ]
            row = [
                _dsa_make_hint(neg_ct0[j], shifted[j], alpha) for j in range(256)
            ]
            hint_count += sum(row)
            hint.append(row)
        if hint_count > omega:
            continue
        return _dsa_pack_sig(c_tilde, z, hint, params)
    raise PQCryptoError("ML-DSA signing failed to find an acceptable nonce")


def _dsa_verify_internal(
    pk: bytes,
    message_formatted: bytes,
    signature: bytes,
    params: dict,
) -> bool:
    rho, t1 = _dsa_unpack_pk(pk, params)
    try:
        c_tilde, z, hint = _dsa_unpack_sig(signature, params)
    except PQCryptoError:
        return False
    if sum(sum(poly) for poly in hint) > params["omega"]:
        return False
    if any(
        _dsa_norm_exceeds(poly, params["gamma1"] - params["beta"]) for poly in z
    ):
        return False
    k, ell = params["k"], params["l"]
    matrix = _dsa_expand_a(rho, k, ell)
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + message_formatted).digest(64)
    c = _dsa_sample_in_ball(c_tilde, params["tau"])
    c_hat = _dsa_ntt(c)
    z_hat = [_dsa_ntt(poly) for poly in z]
    az_hat = _dsa_mat_vec(matrix, z_hat, k, ell)
    t1_scaled = [
        [(_dsa_centered(value) << _DSA_D) % _DSA_Q for value in poly]
        for poly in t1
    ]
    t1_hat = [_dsa_ntt(poly) for poly in t1_scaled]
    alpha = params["gamma2"] << 1
    w1 = []
    for i in range(k):
        az = _dsa_intt(az_hat[i])
        ct1 = _dsa_intt(_dsa_mul_ntt(c_hat, t1_hat[i]))
        poly = [
            _dsa_use_hint(hint[i][j], (az[j] - ct1[j]) % _DSA_Q, alpha)
            for j in range(256)
        ]
        w1.append(poly)
    expected = hashlib.shake_256(
        mu + _dsa_pack_w1(w1, params["gamma2"])
    ).digest(params["c_tilde"])
    return hmac.compare_digest(expected, c_tilde)


def _dsa_format_message(message: bytes, ctx: bytes) -> bytes:
    if not isinstance(message, (bytes, bytearray)):
        raise PQCryptoError("message must be bytes")
    if not isinstance(ctx, (bytes, bytearray)):
        raise PQCryptoError("ctx must be bytes")
    if len(ctx) > 255:
        raise PQCryptoError("ML-DSA context must be at most 255 bytes")
    return bytes((0, len(ctx))) + bytes(ctx) + bytes(message)


def ml_dsa_keygen(
    seed: bytes | None = None, parameter_set: str = "ml-dsa-65"
) -> tuple[bytes, bytes]:
    """Generate an ML-DSA keypair from a 32-byte seed (or fresh randomness)."""
    params = _dsa_params(parameter_set)
    if seed is None:
        seed = os.urandom(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise PQCryptoError("ML-DSA seed must be exactly 32 bytes")
    return _dsa_keygen_internal(bytes(seed), params)


def ml_dsa_sign(
    sk: bytes,
    message: bytes,
    ctx: bytes = b"",
    deterministic: bool = True,
    rnd: bytes | None = None,
    parameter_set: str = "ml-dsa-65",
) -> bytes:
    """Sign *message* with ML-DSA (pure mode, optional context string)."""
    params = _dsa_params(parameter_set)
    if not isinstance(sk, (bytes, bytearray)):
        raise PQCryptoError("ML-DSA secret key must be bytes")
    if rnd is not None:
        if len(rnd) != 32:
            raise PQCryptoError("ML-DSA rnd must be 32 bytes")
        randomness = bytes(rnd)
    elif deterministic:
        randomness = bytes(32)
    else:
        randomness = os.urandom(32)
    formatted = _dsa_format_message(message, ctx)
    return _dsa_sign_internal(bytes(sk), formatted, randomness, params)


def ml_dsa_verify(
    pk: bytes,
    message: bytes,
    signature: bytes,
    ctx: bytes = b"",
    parameter_set: str = "ml-dsa-65",
) -> bool:
    """Verify an ML-DSA signature; returns False on malformed signatures."""
    params = _dsa_params(parameter_set)
    if not isinstance(pk, (bytes, bytearray)):
        raise PQCryptoError("ML-DSA public key must be bytes")
    if not isinstance(signature, (bytes, bytearray)):
        return False
    if len(signature) != params["sig"]:
        return False
    formatted = _dsa_format_message(message, ctx)
    try:
        return _dsa_verify_internal(bytes(pk), formatted, bytes(signature), params)
    except PQCryptoError:
        return False


# ---------------------------------------------------------------------------
# X25519 (RFC 7748) and hybrid X25519 + ML-KEM-768 KEM
# ---------------------------------------------------------------------------

_P25519 = (1 << 255) - 19
_X25519_BASE = b"\x09" + b"\x00" * 31


def _x25519_clamp(scalar: bytes) -> int:
    if not isinstance(scalar, (bytes, bytearray)) or len(scalar) != 32:
        raise PQCryptoError("X25519 scalar must be 32 bytes")
    value = bytearray(scalar)
    value[0] &= 248
    value[31] &= 127
    value[31] |= 64
    return int.from_bytes(value, "little")


def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    """Scalar multiplication on Curve25519 (RFC 7748)."""
    if not isinstance(u_bytes, (bytes, bytearray)) or len(u_bytes) != 32:
        raise PQCryptoError("X25519 u-coordinate must be 32 bytes")
    k = _x25519_clamp(scalar)
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    p = _P25519
    for bit in range(254, -1, -1):
        kt = (k >> bit) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = pow(da + cb, 2, p)
        z3 = x1 * pow(da - cb, 2, p) % p
        x2 = aa * bb % p
        z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, p - 2, p) % p
    return result.to_bytes(32, "little")


def x25519_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (public_key, secret_key) for X25519."""
    if seed is None:
        seed = os.urandom(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise PQCryptoError("X25519 seed must be 32 bytes")
    secret = bytes(seed)
    return x25519(secret, _X25519_BASE), secret


def _hybrid_combine(x_shared: bytes, kem_shared: bytes) -> bytes:
    return hashlib.sha3_256(
        b"cloud-civilization/hybrid-kem-v1" + x_shared + kem_shared
    ).digest()


def hybrid_kem_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate a hybrid X25519 + ML-KEM-768 keypair (96-byte seed for tests)."""
    if seed is None:
        seed = os.urandom(96)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 96:
        raise PQCryptoError("hybrid KEM seed must be exactly 96 bytes")
    seed = bytes(seed)
    x_public, x_secret = x25519_keygen(seed[:32])
    kem_public, kem_secret = ml_kem_keygen(seed[32:])
    return x_public + kem_public, x_secret + kem_secret


def hybrid_kem_encaps(
    public_key: bytes, seed: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encapsulate to a hybrid public key; returns (shared_secret, ciphertext)."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != HYBRID_KEM_PUBLIC_KEY_SIZE:
        raise PQCryptoError(
            f"hybrid KEM public key must be {HYBRID_KEM_PUBLIC_KEY_SIZE} bytes"
        )
    public_key = bytes(public_key)
    if seed is None:
        seed = os.urandom(64)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 64:
        raise PQCryptoError("hybrid KEM encapsulation randomness must be 64 bytes")
    seed = bytes(seed)
    ephemeral_public = x25519(seed[:32], _X25519_BASE)
    x_shared = x25519(seed[:32], public_key[:32])
    if x_shared == bytes(32):
        raise PQCryptoError("X25519 shared secret is all zero (invalid public key)")
    kem_shared, kem_ciphertext = ml_kem_encaps(public_key[32:], seed=seed[32:])
    ciphertext = ephemeral_public + kem_ciphertext
    return _hybrid_combine(x_shared, kem_shared), ciphertext


def hybrid_kem_decaps(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate a hybrid ciphertext with a hybrid secret key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != HYBRID_KEM_SECRET_KEY_SIZE:
        raise PQCryptoError(
            f"hybrid KEM secret key must be {HYBRID_KEM_SECRET_KEY_SIZE} bytes"
        )
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != HYBRID_KEM_CIPHERTEXT_SIZE:
        raise PQCryptoError(
            f"hybrid KEM ciphertext must be {HYBRID_KEM_CIPHERTEXT_SIZE} bytes"
        )
    secret_key = bytes(secret_key)
    ciphertext = bytes(ciphertext)
    ephemeral_public = ciphertext[:32]
    kem_ciphertext = ciphertext[32:]
    x_shared = x25519(secret_key[:32], ephemeral_public)
    if x_shared == bytes(32):
        raise PQCryptoError("X25519 shared secret is all zero (invalid ciphertext)")
    kem_shared = ml_kem_decaps(secret_key[32:], kem_ciphertext)
    return _hybrid_combine(x_shared, kem_shared)


def _hybrid_v2_combine(
    x_shared: bytes,
    kem_shared: bytes,
    ephemeral_public: bytes,
    kem_ciphertext: bytes,
    recipient_x_public: bytes,
    recipient_kem_public: bytes,
) -> bytes:
    """X-Wing-style combiner that binds both shared secrets, ciphertexts and keys.

    All inputs have fixed sizes, so concatenation is unambiguous.  Binding the
    ciphertexts and both recipient public keys prevents re-encapsulation and
    key-substitution attacks that the v1 combiner did not cover.
    """
    return hashlib.sha3_256(
        HYBRID_KEM_V2_LABEL
        + x_shared
        + kem_shared
        + ephemeral_public
        + kem_ciphertext
        + recipient_x_public
        + recipient_kem_public
    ).digest()


def hybrid_kem_v2_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate a hybrid X25519 + ML-KEM-768 v2 keypair (96-byte seed for tests)."""
    if seed is None:
        seed = os.urandom(96)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 96:
        raise PQCryptoError("hybrid KEM v2 seed must be exactly 96 bytes")
    seed = bytes(seed)
    x_public, x_secret = x25519_keygen(seed[:32])
    kem_public, kem_secret = ml_kem_keygen(seed[32:])
    return x_public + kem_public, x_secret + kem_secret


def hybrid_kem_v2_encaps(
    public_key: bytes, seed: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encapsulate to a hybrid v2 public key; returns (shared_secret, ciphertext)."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != HYBRID_KEM_PUBLIC_KEY_SIZE:
        raise PQCryptoError(
            f"hybrid KEM public key must be {HYBRID_KEM_PUBLIC_KEY_SIZE} bytes"
        )
    public_key = bytes(public_key)
    if seed is None:
        seed = os.urandom(64)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 64:
        raise PQCryptoError("hybrid KEM v2 encapsulation randomness must be 64 bytes")
    seed = bytes(seed)
    recipient_x_public = public_key[:32]
    recipient_kem_public = public_key[32:]
    ephemeral_seed, kem_seed = seed[:32], seed[32:]
    ephemeral_public = x25519(ephemeral_seed, _X25519_BASE)
    x_shared = x25519(ephemeral_seed, recipient_x_public)
    if x_shared == bytes(32):
        raise PQCryptoError("X25519 shared secret is all zero (invalid public key)")
    kem_shared, kem_ciphertext = ml_kem_encaps(recipient_kem_public, seed=kem_seed)
    shared = _hybrid_v2_combine(
        x_shared,
        kem_shared,
        ephemeral_public,
        kem_ciphertext,
        recipient_x_public,
        recipient_kem_public,
    )
    return shared, ephemeral_public + kem_ciphertext


def hybrid_kem_v2_decaps(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate a hybrid v2 ciphertext with a hybrid v2 secret key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != HYBRID_KEM_SECRET_KEY_SIZE:
        raise PQCryptoError(
            f"hybrid KEM secret key must be {HYBRID_KEM_SECRET_KEY_SIZE} bytes"
        )
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) != HYBRID_KEM_CIPHERTEXT_SIZE:
        raise PQCryptoError(
            f"hybrid KEM ciphertext must be {HYBRID_KEM_CIPHERTEXT_SIZE} bytes"
        )
    secret_key = bytes(secret_key)
    ciphertext = bytes(ciphertext)
    x_secret = secret_key[:32]
    kem_secret = secret_key[32:]
    recipient_x_public = x25519(x_secret, _X25519_BASE)
    recipient_kem_public = ml_kem_public_from_secret(kem_secret)
    ephemeral_public = ciphertext[:32]
    kem_ciphertext = ciphertext[32:]
    x_shared = x25519(x_secret, ephemeral_public)
    if x_shared == bytes(32):
        raise PQCryptoError("X25519 shared secret is all zero (invalid ciphertext)")
    kem_shared = ml_kem_decaps(kem_secret, kem_ciphertext)
    return _hybrid_v2_combine(
        x_shared,
        kem_shared,
        ephemeral_public,
        kem_ciphertext,
        recipient_x_public,
        recipient_kem_public,
    )


# ---------------------------------------------------------------------------
# Hash-based one-time signature (WOTS+ style, Keccak-256, on-chain friendly)
# ---------------------------------------------------------------------------

_OTS_W = 16
_OTS_N = 32
_OTS_LEN1 = 64
_OTS_LEN2 = 3
_OTS_LEN = _OTS_LEN1 + _OTS_LEN2
_OTS_MSG_PREFIX = b"cloud-civilization/pq-ots-v1/msg"


def _ots_chain(value: bytes, steps: int) -> bytes:
    for _ in range(steps):
        value = keccak256(value)
    return value


def _ots_secret_elements(seed: bytes) -> list[bytes]:
    return [
        keccak256(seed + index.to_bytes(2, "little")) for index in range(_OTS_LEN)
    ]


def _ots_digits(digest: bytes) -> list[int]:
    digits = []
    for byte in digest:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = sum(15 - digit for digit in digits)
    digits.extend(
        ((checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F)
    )
    return digits


def _ots_digest(message: bytes) -> bytes:
    if not isinstance(message, (bytes, bytearray)):
        raise PQCryptoError("message must be bytes")
    return keccak256(_OTS_MSG_PREFIX + bytes(message))


def pq_ots_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate a one-time hash-based keypair (32-byte public and secret key)."""
    if seed is None:
        seed = os.urandom(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise PQCryptoError("pq-ots seed must be exactly 32 bytes")
    seed = bytes(seed)
    elements = _ots_secret_elements(seed)
    ends = b"".join(_ots_chain(element, _OTS_W - 1) for element in elements)
    return keccak256(ends), seed


def pq_ots_sign(secret_key: bytes, message: bytes) -> bytes:
    """Create a one-time signature. Never sign two messages with the same key."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != 32:
        raise PQCryptoError("pq-ots secret key must be 32 bytes")
    digits = _ots_digits(_ots_digest(message))
    elements = _ots_secret_elements(bytes(secret_key))
    return b"".join(
        _ots_chain(element, digit) for element, digit in zip(elements, digits, strict=False)
    )


def pq_ots_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a pq-ots signature."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        raise PQCryptoError("pq-ots public key must be 32 bytes")
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != PQ_OTS_SIGNATURE_SIZE:
        return False
    signature = bytes(signature)
    digits = _ots_digits(_ots_digest(message))
    ends = []
    for index, digit in enumerate(digits):
        part = signature[index * _OTS_N : (index + 1) * _OTS_N]
        ends.append(_ots_chain(part, _OTS_W - 1 - digit))
    return hmac.compare_digest(keccak256(b"".join(ends)), bytes(public_key))


# ---------------------------------------------------------------------------
# Addresses and a reference KEM-DEM envelope
# ---------------------------------------------------------------------------

_ADDRESS_HASH_BYTES = 20
_ADDRESS_CHECKSUM_BYTES = 4


def derive_address(public_key: bytes, scheme: str, hrp: str = "pqc") -> str:
    """Derive a checksummed post-quantum address from a public key."""
    if scheme not in _ADDRESS_VERSIONS:
        raise PQCryptoError(f"Unknown address scheme: {scheme}")
    if not isinstance(public_key, (bytes, bytearray)):
        raise PQCryptoError("public_key must be bytes")
    info = SCHEME_INFO[scheme]
    if len(public_key) != info["public_key_size"]:
        raise PQCryptoError(
            f"{scheme} public key must be {info['public_key_size']} bytes"
        )
    version = _ADDRESS_VERSIONS[scheme]
    digest = hashlib.sha3_256(
        b"cloud-civilization/address/v1" + bytes(public_key)
    ).digest()
    payload = bytes((version,)) + digest[:_ADDRESS_HASH_BYTES]
    checksum = hashlib.sha3_256(
        hrp.encode("ascii") + b"1" + payload
    ).digest()[:_ADDRESS_CHECKSUM_BYTES]
    return hrp + "1" + (payload + checksum).hex()


def decode_address(address: str, hrp: str = "pqc") -> dict:
    """Validate and decode an address created by :func:`derive_address`."""
    if not isinstance(address, str) or not address.startswith(hrp + "1"):
        raise PQCryptoError("address has an unexpected prefix")
    body = address[len(hrp) + 1 :]
    try:
        raw = bytes.fromhex(body)
    except ValueError as exc:
        raise PQCryptoError("address is not valid hex") from exc
    expected_len = 1 + _ADDRESS_HASH_BYTES + _ADDRESS_CHECKSUM_BYTES
    if len(raw) != expected_len:
        raise PQCryptoError("address has the wrong length")
    payload, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha3_256(
        hrp.encode("ascii") + b"1" + payload
    ).digest()[:_ADDRESS_CHECKSUM_BYTES]
    if not hmac.compare_digest(checksum, expected):
        raise PQCryptoError("address checksum mismatch")
    version = payload[0]
    scheme = _ADDRESS_SCHEMES.get(version)
    if scheme is None:
        raise PQCryptoError("address uses an unknown scheme version")
    return {
        "hrp": hrp,
        "version": version,
        "scheme": scheme,
        "hash": payload[1:].hex(),
    }


def verify_address(public_key: bytes, address: str, scheme: str, hrp: str = "pqc") -> bool:
    """Return True when *address* belongs to *public_key* and *scheme*."""
    try:
        return hmac.compare_digest(derive_address(public_key, scheme, hrp), address)
    except PQCryptoError:
        return False


def _dem_keys(shared_secret: bytes) -> tuple[bytes, bytes]:
    if not isinstance(shared_secret, (bytes, bytearray)) or len(shared_secret) < 16:
        raise PQCryptoError("shared secret must be at least 16 bytes")
    secret = bytes(shared_secret)
    enc_key = hashlib.sha3_256(
        b"cloud-civilization/dem/v1/enc" + secret
    ).digest()
    mac_key = hashlib.sha3_256(
        b"cloud-civilization/dem/v1/mac" + secret
    ).digest()
    return enc_key, mac_key


def _dem_tag(mac_key: bytes, aad: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    message = (
        b"cloud-civilization/dem/v1"
        + len(aad).to_bytes(4, "big")
        + aad
        + nonce
        + ciphertext
    )
    return hmac.new(mac_key, message, hashlib.sha3_256).digest()


def seal(
    shared_secret: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    nonce: bytes | None = None,
) -> bytes:
    """Encrypt-then-MAC using a KEM shared secret (reference construction).

    The confidentiality keystream is SHAKE256(enc_key || nonce) and the tag is
    HMAC-SHA3-256(mac_key, ...). This is a simple reference KEM-DEM envelope,
    not a standardized AEAD, and should be replaced by AES-256-GCM or
    ChaCha20-Poly1305 in production deployments.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise PQCryptoError("plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise PQCryptoError("aad must be bytes")
    plaintext = bytes(plaintext)
    aad = bytes(aad)
    if nonce is None:
        nonce = os.urandom(16)
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 16:
        raise PQCryptoError("nonce must be 16 bytes")
    nonce = bytes(nonce)
    enc_key, mac_key = _dem_keys(shared_secret)
    keystream = hashlib.shake_256(enc_key + nonce).digest(len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream, strict=False))
    tag = _dem_tag(mac_key, aad, nonce, ciphertext)
    return nonce + ciphertext + tag


def open_sealed(
    shared_secret: bytes, envelope: bytes, aad: bytes = b""
) -> bytes:
    """Authenticate and decrypt an envelope produced by :func:`seal`."""
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) < 32:
        raise PQCryptoError("sealed envelope is too short")
    if not isinstance(aad, (bytes, bytearray)):
        raise PQCryptoError("aad must be bytes")
    envelope = bytes(envelope)
    aad = bytes(aad)
    nonce = envelope[:16]
    ciphertext = envelope[16:-32]
    tag = envelope[-32:]
    enc_key, mac_key = _dem_keys(shared_secret)
    expected = _dem_tag(mac_key, aad, nonce, ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise PQCryptoError("sealed envelope authentication failed")
    keystream = hashlib.shake_256(enc_key + nonce).digest(len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, keystream, strict=False))


# ---------------------------------------------------------------------------
# Generic scheme dispatch used by the CLI
# ---------------------------------------------------------------------------


def generate_keypair(scheme: str, seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate a keypair for any supported scheme."""
    if scheme == "ml-kem-768":
        return ml_kem_keygen(seed)
    if scheme == "hybrid-kem":
        return hybrid_kem_keygen(seed)
    if scheme == "hybrid-kem-v2":
        return hybrid_kem_v2_keygen(seed)
    if scheme in _DSA_PARAMS:
        return ml_dsa_keygen(seed, scheme)
    if scheme == "pq-ots":
        return pq_ots_keygen(seed)
    raise PQCryptoError(f"Unknown scheme: {scheme}")


def encapsulate(
    scheme: str, public_key: bytes, seed: bytes | None = None
) -> tuple[bytes, bytes]:
    if scheme == "ml-kem-768":
        return ml_kem_encaps(public_key, seed)
    if scheme == "hybrid-kem":
        return hybrid_kem_encaps(public_key, seed)
    if scheme == "hybrid-kem-v2":
        return hybrid_kem_v2_encaps(public_key, seed)
    raise PQCryptoError(f"Scheme does not support encapsulation: {scheme}")


def decapsulate(scheme: str, secret_key: bytes, ciphertext: bytes) -> bytes:
    if scheme == "ml-kem-768":
        return ml_kem_decaps(secret_key, ciphertext)
    if scheme == "hybrid-kem":
        return hybrid_kem_decaps(secret_key, ciphertext)
    if scheme == "hybrid-kem-v2":
        return hybrid_kem_v2_decaps(secret_key, ciphertext)
    raise PQCryptoError(f"Scheme does not support decapsulation: {scheme}")


def sign(
    scheme: str,
    secret_key: bytes,
    message: bytes,
    ctx: bytes = b"",
    deterministic: bool = True,
) -> bytes:
    if scheme in _DSA_PARAMS:
        return ml_dsa_sign(
            secret_key, message, ctx=ctx, deterministic=deterministic, parameter_set=scheme
        )
    if scheme == "pq-ots":
        return pq_ots_sign(secret_key, message)
    raise PQCryptoError(f"Scheme does not support signing: {scheme}")


def verify(
    scheme: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    ctx: bytes = b"",
) -> bool:
    if scheme in _DSA_PARAMS:
        return ml_dsa_verify(public_key, message, signature, ctx=ctx, parameter_set=scheme)
    if scheme == "pq-ots":
        return pq_ots_verify(public_key, message, signature)
    raise PQCryptoError(f"Scheme does not support verification: {scheme}")


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------


def self_test(include_large: bool = True, quick: bool = False) -> dict:
    """Run deterministic round-trip and tamper checks for the toolkit.

    With ``quick=True`` only the fast hash/X25519/address/DEM checks run; this is
    used by ``doctor`` so diagnostics stay fast.
    """
    checks: list[dict] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(condition), "detail": detail})

    check(
        "keccak256-known-vector",
        keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        "keccak256('') matches the Ethereum test vector",
    )
    check(
        "x25519-rfc7748-vector",
        x25519(
            bytes.fromhex(
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
            ),
            bytes.fromhex(
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
            ),
        ).hex()
        == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        "RFC 7748 section 5.2 test vector",
    )

    if quick:
        quick_key = bytes(range(32))
        address = derive_address(quick_key, "pq-ots")
        decoded = decode_address(address)
        check(
            "address-roundtrip",
            decoded["scheme"] == "pq-ots" and verify_address(quick_key, address, "pq-ots"),
        )
        envelope = seal(quick_key, b"quick check", aad=b"quick", nonce=bytes(16))
        check(
            "dem-roundtrip",
            open_sealed(quick_key, envelope, aad=b"quick") == b"quick check",
        )
        check(
            "scheme-info",
            "ml-dsa-65" in SCHEME_INFO and "ml-kem-768" in SCHEME_INFO,
        )
    else:
        kem_ek, kem_dk = ml_kem_keygen(bytes(range(64)))
        check(
            "ml-kem-768-sizes",
            len(kem_ek) == ML_KEM_768_PUBLIC_KEY_SIZE
            and len(kem_dk) == ML_KEM_768_SECRET_KEY_SIZE,
        )
        shared, ciphertext = ml_kem_encaps(kem_ek, bytes(range(32)))
        check("ml-kem-768-roundtrip", ml_kem_decaps(kem_dk, ciphertext) == shared)
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0x01
        check(
            "ml-kem-768-tamper-rejects",
            ml_kem_decaps(kem_dk, bytes(tampered)) != shared,
            "implicit rejection returns a different shared secret",
        )

        x_public, x_secret = x25519_keygen(bytes(range(32)))
        check("x25519-keygen", x25519(x_secret, _X25519_BASE) == x_public)
        h_public, h_secret = hybrid_kem_keygen(bytes(range(96)))
        h_shared, h_ciphertext = hybrid_kem_encaps(h_public, bytes(range(64)))
        check("hybrid-kem-roundtrip", hybrid_kem_decaps(h_secret, h_ciphertext) == h_shared)
        h_tampered = bytearray(h_ciphertext)
        h_tampered[-1] ^= 0x01
        check(
            "hybrid-kem-tamper-rejects",
            hybrid_kem_decaps(h_secret, bytes(h_tampered)) != h_shared,
        )

        v2_public, v2_secret = hybrid_kem_v2_keygen(bytes(range(96)))
        v2_shared, v2_ciphertext = hybrid_kem_v2_encaps(v2_public, bytes(range(64)))
        check(
            "hybrid-kem-v2-roundtrip",
            hybrid_kem_v2_decaps(v2_secret, v2_ciphertext) == v2_shared,
        )
        v2_tampered = bytearray(v2_ciphertext)
        v2_tampered[-1] ^= 0x01
        check(
            "hybrid-kem-v2-tamper-rejects",
            hybrid_kem_v2_decaps(v2_secret, bytes(v2_tampered)) != v2_shared,
        )

        ots_public, ots_secret = pq_ots_keygen(bytes(range(32)))
        ots_message = b"post-quantum migration test"
        ots_signature = pq_ots_sign(ots_secret, ots_message)
        check("pq-ots-roundtrip", pq_ots_verify(ots_public, ots_message, ots_signature))
        check(
            "pq-ots-tamper-rejects",
            not pq_ots_verify(ots_public, ots_message + b"!", ots_signature),
        )

        address = derive_address(kem_ek, "ml-kem-768")
        decoded = decode_address(address)
        check(
            "address-roundtrip",
            decoded["scheme"] == "ml-kem-768" and verify_address(kem_ek, address, "ml-kem-768"),
        )

        envelope = seal(h_shared, b"custodial key backup", aad=b"vault-1", nonce=bytes(16))
        check(
            "dem-roundtrip",
            open_sealed(h_shared, envelope, aad=b"vault-1") == b"custodial key backup",
        )
        dem_tampered = bytearray(envelope)
        dem_tampered[20] ^= 0x01
        try:
            open_sealed(h_shared, bytes(dem_tampered), aad=b"vault-1")
            dem_ok = False
        except PQCryptoError:
            dem_ok = True
        check("dem-tamper-rejects", dem_ok)

        if include_large:
            pk, sk = ml_dsa_keygen(bytes(range(32)))
            message = b"post-quantum wallet transaction"
            signature = ml_dsa_sign(sk, message, ctx=b"wallet")
            check(
                "ml-dsa-65-sizes",
                len(pk) == ML_DSA_65_PUBLIC_KEY_SIZE
                and len(sk) == ML_DSA_65_SECRET_KEY_SIZE
                and len(signature) == ML_DSA_65_SIGNATURE_SIZE,
            )
            check("ml-dsa-65-roundtrip", ml_dsa_verify(pk, message, signature, ctx=b"wallet"))
            check(
                "ml-dsa-65-context-separation",
                not ml_dsa_verify(pk, message, signature, ctx=b"other"),
            )
            sig_tampered = bytearray(signature)
            sig_tampered[100] ^= 0x01
            check(
                "ml-dsa-65-tamper-rejects",
                not ml_dsa_verify(pk, message, bytes(sig_tampered), ctx=b"wallet"),
            )

    failed = [item["name"] for item in checks if not item["ok"]]
    return {
        "status": "ok" if not failed else "failed",
        "checks": checks,
        "failed": failed,
        "schemes": SCHEME_INFO,
        "quick": quick,
        "note": "Reference implementation only; not constant-time and not audited.",
    }

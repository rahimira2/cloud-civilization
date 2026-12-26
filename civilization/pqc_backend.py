"""Post-quantum cryptography backends and high-level operations.

The dependency-free pure-Python implementations in :mod:`civilization.pqcrypto`
remain the default fallback so the package works everywhere. When a native
backend is installed, ``backend="auto"`` prefers it for real cryptographic
operations:

* ``pqcrypto`` -- PQClean C implementations via the optional ``pqcrypto``
  package (ML-KEM-768 and ML-DSA-44/65/87).
* ``oqs`` -- liboqs via the optional ``oqs`` Python package (ML-KEM-768 and
  ML-DSA-44/65/87).
* ``reference`` -- the pure-Python implementations in ``civilization.pqcrypto``
  (not constant-time, not audited, not FIPS-validated).

``backend="auto"`` prefers ``pqcrypto`` (verified with ML-DSA context strings),
then ``oqs``, then the reference backend.

ML-KEM and ML-DSA keys, ciphertexts, and signatures are byte-compatible across
backends because all of them implement FIPS 203/204. Native backends generate
fresh randomness from the OS; deterministic test seeds and hedged signing
randomness are only supported by the reference backend.

The hybrid KEM layout is X25519 public key (32 bytes) + ML-KEM-768 public key
(1184 bytes) and X25519 ciphertext (32 bytes) + ML-KEM-768 ciphertext (1088
bytes).  ``hybrid-kem`` (v1) combines the shared secrets with
``SHA3-256("cloud-civilization/hybrid-kem-v1" || x25519_ss || ml_kem_ss)``;
``hybrid-kem-v2`` uses an X-Wing-style combiner that additionally binds both
ciphertexts and both recipient public keys.  X25519 uses ``cryptography`` when
installed and falls back to the reference implementation otherwise.

Envelope version 2 binds a transcript hash (version, scheme, backend, AEAD, KDF,
recipient key fingerprint, ephemeral key and KEM ciphertext) into the HKDF
salt, the derived envelope key and the AEAD associated data.  Version 1
envelopes remain decryptable for backward compatibility.

Optional Ed25519 helpers (used by hybrid Work Order signatures) require the
optional ``cryptography`` package and fail closed when it is unavailable.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import importlib
import inspect
import os
import re
import time
from typing import Any

from . import pqc_policy, pqcrypto
from .pqcrypto import SCHEME_INFO, PQCryptoError

KEM_SCHEMES = ("ml-kem-768", "hybrid-kem", "hybrid-kem-v2")
HYBRID_SCHEMES = ("hybrid-kem", "hybrid-kem-v2")
SIGNATURE_SCHEMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "pq-ots")
HYBRID_PREFIX = b"cloud-civilization/hybrid-kem-v1"
HYBRID_V2_LABEL = pqcrypto.HYBRID_KEM_V2_LABEL
_X25519_BASE = b"\x09" + b"\x00" * 31
_ML_KEM_EK_OFFSET = pqcrypto.ML_KEM_768_EK_OFFSET
_ML_KEM_EK_SIZE = pqcrypto.ML_KEM_768_PUBLIC_KEY_SIZE
ED25519_PUBLIC_KEY_SIZE = 32
ED25519_SECRET_KEY_SIZE = 32
ED25519_SIGNATURE_SIZE = 64
ENVELOPE_VERSION = 1
ENVELOPE_VERSION_V2 = 2
ENVELOPE_SUPPORTED_VERSIONS = (ENVELOPE_VERSION, ENVELOPE_VERSION_V2)
ENVELOPE_AAD_PREFIX = b"cloud-civilization/pqc-envelope-v1"
ENVELOPE_KDF_INFO = b"cloud-civilization/pqc-envelope-v1"
ENVELOPE_V2_AAD_PREFIX = b"cloud-civilization/pqc-envelope-v2/aad"
ENVELOPE_V2_KDF_INFO = b"cloud-civilization/pqc-envelope-v2/kdf"
ENVELOPE_V2_KEY_PREFIX = b"cloud-civilization/pqc-envelope-v2/key"
ENVELOPE_V2_TRANSCRIPT_PREFIX = b"cloud-civilization/pqc-envelope-v2/transcript"
ENVELOPE_V2_KDF_HKDF = "hkdf-sha256"
ENVELOPE_V2_KDF_REFERENCE = "reference-dem"
ENVELOPE_V2_FINGERPRINT_RE = re.compile(r"^sha3-256:[0-9a-f]{64}$")
NATIVE_BACKEND_ORDER = ("pqcrypto", "oqs")

_OQS_KEM_NAMES = {"ml-kem-768": "ML-KEM-768"}
_OQS_SIG_NAMES = {
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
}


# ---------------------------------------------------------------------------
# Backend discovery
# ---------------------------------------------------------------------------


def _probe_backend(name: str) -> dict[str, Any]:
    if name == "reference":
        return {
            "name": "reference",
            "available": True,
            "kind": "pure-python-reference",
            "version": "builtin",
            "schemes": list(SCHEME_INFO),
            "standards": [
                "FIPS 203 (ML-KEM-768)",
                "FIPS 204 (ML-DSA-44/65/87)",
                "RFC 7748 (X25519)",
                "Keccak-256",
                "pq-ots (reference)",
            ],
            "notes": "Not constant-time, not audited, not FIPS-validated; for tests, fallback and scaffolding.",
        }
    if name == "pqcrypto":
        try:
            package = importlib.import_module("pqcrypto")
            importlib.import_module("pqcrypto.kem.ml_kem_768")
            importlib.import_module("pqcrypto.sign.ml_dsa_44")
            importlib.import_module("pqcrypto.sign.ml_dsa_65")
            importlib.import_module("pqcrypto.sign.ml_dsa_87")
        except Exception as exc:  # noqa: BLE001 - optional dependency probe
            return {
                "name": "pqcrypto",
                "available": False,
                "kind": "pqclean-native",
                "version": None,
                "schemes": [
                    "ml-kem-768",
                    "ml-dsa-44",
                    "ml-dsa-65",
                    "ml-dsa-87",
                    "hybrid-kem",
                    "hybrid-kem-v2",
                ],
                "standards": ["FIPS 203", "FIPS 204"],
                "notes": f"optional package not available: {exc}",
            }
        return {
            "name": "pqcrypto",
            "available": True,
            "kind": "pqclean-native",
            "version": getattr(package, "__version__", "unknown"),
            "schemes": [
                "ml-kem-768",
                "ml-dsa-44",
                "ml-dsa-65",
                "ml-dsa-87",
                "hybrid-kem",
                "hybrid-kem-v2",
            ],
            "standards": ["FIPS 203", "FIPS 204"],
            "notes": "Native C implementations from PQClean via the optional pqcrypto package.",
        }
    if name == "oqs":
        try:
            package = importlib.import_module("oqs")
            if not hasattr(package, "KeyEncapsulation") or not hasattr(package, "Signature"):
                raise RuntimeError("oqs module lacks KeyEncapsulation/Signature")
        except Exception as exc:  # noqa: BLE001 - optional dependency probe
            return {
                "name": "oqs",
                "available": False,
                "kind": "liboqs-native",
                "version": None,
                "schemes": [
                    "ml-kem-768",
                    "ml-dsa-44",
                    "ml-dsa-65",
                    "ml-dsa-87",
                    "hybrid-kem",
                    "hybrid-kem-v2",
                ],
                "standards": ["FIPS 203", "FIPS 204"],
                "notes": f"optional package not available: {exc}",
            }
        return {
            "name": "oqs",
            "available": True,
            "kind": "liboqs-native",
            "version": getattr(package, "__version__", "unknown"),
            "schemes": [
                "ml-kem-768",
                "ml-dsa-44",
                "ml-dsa-65",
                "ml-dsa-87",
                "hybrid-kem",
                "hybrid-kem-v2",
            ],
            "standards": ["FIPS 203", "FIPS 204"],
            "notes": "liboqs via the optional oqs-python package.",
        }
    return {
        "name": name,
        "available": False,
        "kind": "unknown",
        "version": None,
        "schemes": [],
        "standards": [],
        "notes": "unknown backend",
    }


def list_backends() -> list[dict[str, Any]]:
    """Return metadata and availability for every known PQC backend."""
    return [_probe_backend(name) for name in ("reference", "pqcrypto", "oqs")]


def _cryptography_available() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: F401
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: F401
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    except Exception:  # noqa: BLE001 - optional dependency probe
        return False
    return True


def capabilities() -> dict[str, Any]:
    """Report optional native helpers (X25519, Ed25519 and AEAD) available locally."""
    result: dict[str, Any] = {
        "cryptography": False,
        "aead": False,
        "aead_backend": "reference-dem",
        "x25519_native": False,
        "ed25519": False,
        "ed25519_backend": None,
        "openssl": None,
    }
    try:
        import cryptography  # noqa: F401
    except Exception:  # noqa: BLE001 - optional dependency probe
        return result
    result["cryptography"] = True
    try:
        from cryptography.hazmat.backends.openssl import backend as openssl_backend

        result["openssl"] = openssl_backend.openssl_version_text()
    except Exception:  # noqa: BLE001
        pass
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401

        result["aead"] = True
        result["aead_backend"] = "aes-256-gcm"
    except Exception:  # noqa: BLE001
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: F401

        result["x25519_native"] = True
    except Exception:  # noqa: BLE001
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: F401
            Ed25519PrivateKey,
        )

        result["ed25519"] = True
        result["ed25519_backend"] = "cryptography"
    except Exception:  # noqa: BLE001
        pass
    return result


def resolve_backend(
    requested: str = "auto",
    *,
    scheme: str | None = None,
    seed: bytes | None = None,
    deterministic: bool = True,
    rnd: bytes | None = None,
) -> str:
    """Resolve ``auto``/``native`` or validate an explicit backend name.

    The active :mod:`civilization.pqc_policy` is enforced fail-closed: when the
    reference backend is disabled (``require_native_backend`` or an
    ``allowed_backends`` list without ``reference``), ``auto`` never falls back
    to pure Python.  Explicitly disallowed backends are rejected.
    """
    policy = pqc_policy.current_policy()
    name = (requested or "auto").strip().lower()
    if scheme is not None and scheme not in SCHEME_INFO:
        raise PQCryptoError(f"Unknown scheme: {scheme}")
    if name not in ("auto", "native", "reference", "pqcrypto", "oqs"):
        raise PQCryptoError(f"Unknown PQC backend: {requested}")

    if scheme == "pq-ots" and not policy["allow_pq_ots"]:
        raise PQCryptoError("scheme 'pq-ots' is disabled by PQC policy (allow_pq_ots=false)")
    if name not in ("auto", "native") and not pqc_policy.backend_allowed(name, policy):
        allowed_text = ", ".join(policy["allowed_backends"]) or "none"
        raise PQCryptoError(
            f"PQC backend '{name}' is not allowed by policy (allowed: {allowed_text})"
        )
    if name == "reference" and not pqc_policy.reference_allowed(policy):
        raise PQCryptoError(
            "the reference PQC backend is disabled by PQC policy "
            "(require_native_backend=true or allowed_backends excludes 'reference')"
        )

    if scheme == "pq-ots":
        if name == "native":
            raise PQCryptoError("pq-ots is a reference-only scheme; use backend='reference'")
        if name == "auto":
            if not pqc_policy.reference_allowed(policy):
                raise PQCryptoError(
                    "scheme 'pq-ots' is reference-only, but the reference backend is disabled by PQC policy"
                )
            return "reference"
        if name != "reference":
            raise PQCryptoError("pq-ots is a reference-only scheme; use backend='reference'")

    if seed is not None or rnd is not None:
        if name in ("auto", "native"):
            if not pqc_policy.reference_allowed(policy):
                raise PQCryptoError(
                    "deterministic seeds and explicit hedged randomness require the reference "
                    "backend, which is disabled by PQC policy"
                )
            return "reference"
        if name != "reference":
            raise PQCryptoError(
                "deterministic seeds and explicit hedged randomness require the reference backend"
            )

    if name == "reference":
        if not pqc_policy.reference_allowed(policy):
            raise PQCryptoError(
                "the reference PQC backend is disabled by PQC policy "
                "(require_native_backend=true or allowed_backends excludes 'reference')"
            )
        return "reference"

    if name in ("auto", "native"):
        candidates = pqc_policy.allowed_native_backends(policy)
        for candidate in candidates:
            if _probe_backend(candidate)["available"]:
                return candidate
        if name == "native":
            if not candidates:
                raise PQCryptoError(
                    "no native PQC backend is allowed by PQC policy "
                    f"(allowed_backends={policy['allowed_backends']!r})"
                )
            raise PQCryptoError(
                "no native PQC backend is available; install the optional 'pqcrypto' "
                "(pip install -e '.[pqc]') or 'oqs' package"
            )
        if pqc_policy.reference_allowed(policy):
            return "reference"
        if policy["require_native_backend"]:
            raise PQCryptoError(
                "require_native_backend is enabled but no allowed native PQC backend is "
                "available; install the optional 'pqcrypto' (pip install -e '.[pqc]') or 'oqs' "
                "package (or pass --allow-reference to override)"
            )
        raise PQCryptoError(
            "no allowed native PQC backend is available and the reference backend is "
            "excluded by the PQC allowed_backends policy"
        )

    probe = _probe_backend(name)
    if not probe["available"]:
        raise PQCryptoError(
            f"PQC backend '{name}' is not available ({probe['notes']}); "
            "install the optional 'pqc' extras or use backend='reference'"
        )
    return name


# ---------------------------------------------------------------------------
# X25519 helper (native when cryptography is available, reference otherwise)
# ---------------------------------------------------------------------------


def _x25519_keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    if seed is None:
        seed = os.urandom(32)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise PQCryptoError("X25519 seed must be 32 bytes")
    seed = bytes(seed)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    except Exception:  # noqa: BLE001 - optional dependency
        return pqcrypto.x25519_keygen(seed)
    private_key = X25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return bytes(public_key), seed


def _x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    if not isinstance(scalar, (bytes, bytearray)) or len(scalar) != 32:
        raise PQCryptoError("X25519 scalar must be 32 bytes")
    if not isinstance(u_bytes, (bytes, bytearray)) or len(u_bytes) != 32:
        raise PQCryptoError("X25519 u-coordinate must be 32 bytes")
    scalar = bytes(scalar)
    u_bytes = bytes(u_bytes)
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
    except Exception:  # noqa: BLE001 - optional dependency
        return pqcrypto.x25519(scalar, u_bytes)
    try:
        private_key = X25519PrivateKey.from_private_bytes(scalar)
        public_key = X25519PublicKey.from_public_bytes(u_bytes)
        return private_key.exchange(public_key)
    except Exception as exc:  # noqa: BLE001
        raise PQCryptoError(f"X25519 key agreement failed: {exc}") from exc


def _hybrid_combine(x_shared: bytes, kem_shared: bytes) -> bytes:
    return hashlib.sha3_256(HYBRID_PREFIX + x_shared + kem_shared).digest()


def _hybrid_v2_combine(
    x_shared: bytes,
    kem_shared: bytes,
    ephemeral_public: bytes,
    kem_ciphertext: bytes,
    recipient_x_public: bytes,
    recipient_kem_public: bytes,
) -> bytes:
    return hashlib.sha3_256(
        HYBRID_V2_LABEL
        + x_shared
        + kem_shared
        + ephemeral_public
        + kem_ciphertext
        + recipient_x_public
        + recipient_kem_public
    ).digest()


def _recipient_public_from_secret(scheme: str, secret_key: bytes) -> bytes:
    """Derive the recipient public key bytes from a KEM secret key."""
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"Scheme does not support encapsulation: {scheme}")
    info = SCHEME_INFO[scheme]
    if not isinstance(secret_key, (bytes, bytearray)):
        raise PQCryptoError("secret key must be bytes")
    secret_key = bytes(secret_key)
    if len(secret_key) != info["secret_key_size"]:
        raise PQCryptoError(
            f"{scheme} secret key must be {info['secret_key_size']} bytes"
        )
    if scheme == "ml-kem-768":
        return pqcrypto.ml_kem_public_from_secret(secret_key)
    x_secret = secret_key[:32]
    kem_secret = secret_key[32:]
    recipient_x_public = _x25519(x_secret, _X25519_BASE)
    recipient_kem_public = pqcrypto.ml_kem_public_from_secret(kem_secret)
    return recipient_x_public + recipient_kem_public


def _public_key_fingerprint(public_key: bytes) -> str:
    return "sha3-256:" + hashlib.sha3_256(bytes(public_key)).hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 helper (optional cryptography package; hybrid Work Order signatures)
# ---------------------------------------------------------------------------


def _require_cryptography_ed25519():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except Exception as exc:  # noqa: BLE001 - optional dependency
        raise PQCryptoError(
            "Ed25519 hybrid signatures require the optional 'cryptography' package "
            "(pip install -e '.[crypto]')"
        ) from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def ed25519_available() -> bool:
    try:
        _require_cryptography_ed25519()
    except PQCryptoError:
        return False
    return True


def ed25519_generate_keypair(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Generate an Ed25519 keypair (32-byte public, 32-byte private seed)."""
    _, serialization, Ed25519PrivateKey, _ = _require_cryptography_ed25519()
    if seed is not None:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise PQCryptoError("Ed25519 seed must be 32 bytes")
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(seed))
    else:
        private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    secret_key = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return bytes(public_key), bytes(secret_key)


def ed25519_public_from_secret(secret_key: bytes) -> bytes:
    """Derive the Ed25519 public key from a 32-byte private seed."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != ED25519_SECRET_KEY_SIZE:
        raise PQCryptoError(
            f"Ed25519 secret key must be {ED25519_SECRET_KEY_SIZE} bytes"
        )
    _, serialization, Ed25519PrivateKey, _ = _require_cryptography_ed25519()
    try:
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(secret_key))
        return bytes(
            private_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        )
    except Exception as exc:  # noqa: BLE001
        raise PQCryptoError(f"invalid Ed25519 secret key: {exc}") from exc


def ed25519_sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign *message* with an Ed25519 private key; returns a 64-byte signature."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) != ED25519_SECRET_KEY_SIZE:
        raise PQCryptoError(
            f"Ed25519 secret key must be {ED25519_SECRET_KEY_SIZE} bytes"
        )
    if not isinstance(message, (bytes, bytearray)):
        raise PQCryptoError("message must be bytes")
    _, _, Ed25519PrivateKey, _ = _require_cryptography_ed25519()
    try:
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(secret_key))
        return bytes(private_key.sign(bytes(message)))
    except Exception as exc:  # noqa: BLE001
        raise PQCryptoError(f"Ed25519 signing failed: {exc}") from exc


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature; returns False for malformed/invalid inputs."""
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != ED25519_PUBLIC_KEY_SIZE:
        return False
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != ED25519_SIGNATURE_SIZE:
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    try:
        InvalidSignature, _, _, Ed25519PublicKey = _require_cryptography_ed25519()
    except PQCryptoError:
        raise
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(
            bytes(signature), bytes(message)
        )
        return True
    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001 - malformed key/signature
        return False


# ---------------------------------------------------------------------------
# Native adapters (pqcrypto / oqs)
# ---------------------------------------------------------------------------


def _pqcrypto_module(scheme: str):
    if scheme == "ml-kem-768":
        from pqcrypto.kem import ml_kem_768

        return ml_kem_768
    if scheme in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        from pqcrypto.sign import ml_dsa_44, ml_dsa_65, ml_dsa_87

        return {"ml-dsa-44": ml_dsa_44, "ml-dsa-65": ml_dsa_65, "ml-dsa-87": ml_dsa_87}[scheme]
    raise PQCryptoError(f"Scheme '{scheme}' is not supported by the pqcrypto backend")


def _oqs_export_secret_key(handle: Any) -> bytes:
    export = getattr(handle, "export_secret_key", None)
    if callable(export):
        return bytes(export())
    secret = getattr(handle, "secret_key", None)
    if secret is not None:
        return bytes(secret)
    raise PQCryptoError("oqs object does not expose a secret key export")


def _oqs_accepts_context(handle: Any, method: str) -> bool:
    try:
        return "context" in inspect.signature(getattr(handle, method)).parameters
    except (TypeError, ValueError):
        return False


def _oqs_kem_keygen() -> tuple[bytes, bytes]:
    import oqs

    with oqs.KeyEncapsulation(_OQS_KEM_NAMES["ml-kem-768"]) as kem:
        public_key = bytes(kem.generate_keypair())
        secret_key = _oqs_export_secret_key(kem)
    return public_key, secret_key


def _oqs_kem_encaps(public_key: bytes) -> tuple[bytes, bytes]:
    import oqs

    with oqs.KeyEncapsulation(_OQS_KEM_NAMES["ml-kem-768"]) as kem:
        ciphertext, shared = kem.encap_secret(bytes(public_key))
    return bytes(shared), bytes(ciphertext)


def _oqs_kem_decaps(secret_key: bytes, ciphertext: bytes) -> bytes:
    import oqs

    with oqs.KeyEncapsulation(_OQS_KEM_NAMES["ml-kem-768"], secret_key=bytes(secret_key)) as kem:
        shared = kem.decap_secret(bytes(ciphertext))
    return bytes(shared)


def _oqs_sig_keygen(scheme: str) -> tuple[bytes, bytes]:
    import oqs

    with oqs.Signature(_OQS_SIG_NAMES[scheme]) as signer:
        public_key = bytes(signer.generate_keypair())
        secret_key = _oqs_export_secret_key(signer)
    return public_key, secret_key


def _oqs_sign(scheme: str, secret_key: bytes, message: bytes, ctx: bytes) -> bytes:
    import oqs

    with oqs.Signature(_OQS_SIG_NAMES[scheme], secret_key=bytes(secret_key)) as signer:
        if ctx:
            if not _oqs_accepts_context(signer, "sign"):
                raise PQCryptoError(
                    "the installed oqs-python adapter does not support ML-DSA context; use ctx=b''"
                )
            signature = signer.sign(bytes(message), context=bytes(ctx))
        else:
            signature = signer.sign(bytes(message))
    return bytes(signature)


def _oqs_verify(scheme: str, public_key: bytes, message: bytes, signature: bytes, ctx: bytes) -> bool:
    import oqs

    with oqs.Signature(_OQS_SIG_NAMES[scheme]) as verifier:
        if ctx:
            if not _oqs_accepts_context(verifier, "verify"):
                raise PQCryptoError(
                    "the installed oqs-python adapter does not support ML-DSA context; use ctx=b''"
                )
            return bool(verifier.verify(bytes(message), bytes(signature), bytes(public_key), context=bytes(ctx)))
        return bool(verifier.verify(bytes(message), bytes(signature), bytes(public_key)))


def _native_kem_encaps(backend: str, public_key: bytes) -> tuple[bytes, bytes]:
    if backend == "pqcrypto":
        module = _pqcrypto_module("ml-kem-768")
        try:
            ciphertext, shared = module.encaps(bytes(public_key))
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"ML-KEM-768 encapsulation failed: {exc}") from exc
        return bytes(shared), bytes(ciphertext)
    if backend == "oqs":
        try:
            return _oqs_kem_encaps(public_key)
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"liboqs ML-KEM-768 encapsulation failed: {exc}") from exc
    raise PQCryptoError(f"Unsupported native KEM backend: {backend}")


def _native_kem_decaps(backend: str, secret_key: bytes, ciphertext: bytes) -> bytes:
    if backend == "pqcrypto":
        module = _pqcrypto_module("ml-kem-768")
        try:
            return bytes(module.decaps(bytes(secret_key), bytes(ciphertext)))
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"ML-KEM-768 decapsulation failed: {exc}") from exc
    if backend == "oqs":
        try:
            return _oqs_kem_decaps(secret_key, ciphertext)
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"liboqs ML-KEM-768 decapsulation failed: {exc}") from exc
    raise PQCryptoError(f"Unsupported native KEM backend: {backend}")


def _native_keygen(backend: str, scheme: str) -> tuple[bytes, bytes]:
    if scheme in HYBRID_SCHEMES:
        kem_public, kem_secret = _native_keygen(backend, "ml-kem-768")
        x_public, x_secret = _x25519_keygen()
        return x_public + kem_public, x_secret + kem_secret
    if scheme == "ml-kem-768":
        if backend == "pqcrypto":
            module = _pqcrypto_module(scheme)
            try:
                public_key, secret_key = module.keygen()
            except Exception as exc:  # noqa: BLE001
                raise PQCryptoError(f"ML-KEM-768 keygen failed: {exc}") from exc
            return bytes(public_key), bytes(secret_key)
        if backend == "oqs":
            try:
                return _oqs_kem_keygen()
            except Exception as exc:  # noqa: BLE001
                raise PQCryptoError(f"liboqs ML-KEM-768 keygen failed: {exc}") from exc
    if scheme in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        if backend == "pqcrypto":
            module = _pqcrypto_module(scheme)
            try:
                public_key, secret_key = module.keygen()
            except Exception as exc:  # noqa: BLE001
                raise PQCryptoError(f"{scheme} keygen failed: {exc}") from exc
            return bytes(public_key), bytes(secret_key)
        if backend == "oqs":
            try:
                return _oqs_sig_keygen(scheme)
            except Exception as exc:  # noqa: BLE001
                raise PQCryptoError(f"liboqs {scheme} keygen failed: {exc}") from exc
    raise PQCryptoError(f"Scheme '{scheme}' is not supported by the '{backend}' backend")


def _native_sign(backend: str, scheme: str, secret_key: bytes, message: bytes, ctx: bytes) -> bytes:
    if scheme not in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        raise PQCryptoError(f"Scheme '{scheme}' is not a native signature scheme")
    if len(ctx) > 255:
        raise PQCryptoError("ML-DSA context must be at most 255 bytes")
    if backend == "pqcrypto":
        module = _pqcrypto_module(scheme)
        try:
            return bytes(module.sign(bytes(secret_key), bytes(message), context=bytes(ctx)))
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"{scheme} signing failed: {exc}") from exc
    if backend == "oqs":
        try:
            return _oqs_sign(scheme, secret_key, message, ctx)
        except PQCryptoError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"liboqs {scheme} signing failed: {exc}") from exc
    raise PQCryptoError(f"Unsupported native signature backend: {backend}")


def _native_verify(
    backend: str, scheme: str, public_key: bytes, message: bytes, signature: bytes, ctx: bytes
) -> bool:
    info = SCHEME_INFO.get(scheme)
    if info is None or info["kind"] != "signature":
        return False
    if len(public_key) != info["public_key_size"] or len(signature) != info["signature_size"]:
        return False
    if len(ctx) > 255:
        return False
    if backend == "pqcrypto":
        module = _pqcrypto_module(scheme)
        try:
            module.verify(bytes(public_key), bytes(message), bytes(signature), context=bytes(ctx))
            return True
        except Exception:  # noqa: BLE001 - invalid signatures raise
            return False
    if backend == "oqs":
        try:
            return _oqs_verify(scheme, public_key, message, signature, ctx)
        except Exception:  # noqa: BLE001 - invalid signatures raise/return false
            return False
    return False


# ---------------------------------------------------------------------------
# Unified primitive API
# ---------------------------------------------------------------------------


def generate_keypair(
    scheme: str, seed: bytes | None = None, backend: str = "auto"
) -> tuple[bytes, bytes]:
    """Generate a keypair using the selected backend."""
    if scheme not in SCHEME_INFO:
        raise PQCryptoError(f"Unknown scheme: {scheme}")
    resolved = resolve_backend(backend, scheme=scheme, seed=seed)
    if resolved == "reference":
        return pqcrypto.generate_keypair(scheme, seed)
    if seed is not None:
        raise PQCryptoError("deterministic seed is only supported by the reference backend")
    public_key, secret_key = _native_keygen(resolved, scheme)
    info = SCHEME_INFO[scheme]
    if len(public_key) != info["public_key_size"] or len(secret_key) != info["secret_key_size"]:
        raise PQCryptoError(
            f"backend '{resolved}' returned unexpected {scheme} key sizes "
            f"({len(public_key)}/{len(secret_key)})"
        )
    return public_key, secret_key


def encapsulate(
    scheme: str,
    public_key: bytes,
    seed: bytes | None = None,
    backend: str = "auto",
) -> tuple[bytes, bytes]:
    """Encapsulate to *public_key*; returns ``(shared_secret, ciphertext)``."""
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"Scheme does not support encapsulation: {scheme}")
    resolved = resolve_backend(backend, scheme=scheme, seed=seed)
    if resolved == "reference":
        if scheme == "ml-kem-768":
            return pqcrypto.ml_kem_encaps(public_key, seed=seed)
        if scheme == "hybrid-kem":
            return pqcrypto.hybrid_kem_encaps(public_key, seed=seed)
        return pqcrypto.hybrid_kem_v2_encaps(public_key, seed=seed)
    if seed is not None:
        raise PQCryptoError("deterministic seed is only supported by the reference backend")
    if not isinstance(public_key, (bytes, bytearray)):
        raise PQCryptoError("public key must be bytes")
    public_key = bytes(public_key)
    info = SCHEME_INFO[scheme]
    if len(public_key) != info["public_key_size"]:
        raise PQCryptoError(
            f"{scheme} public key must be {info['public_key_size']} bytes"
        )
    if scheme == "ml-kem-768":
        shared, ciphertext = _native_kem_encaps(resolved, public_key)
    else:
        x_public = public_key[:32]
        kem_public = public_key[32:]
        ephemeral_public, ephemeral_secret = _x25519_keygen()
        x_shared = _x25519(ephemeral_secret, x_public)
        if x_shared == bytes(32):
            raise PQCryptoError("X25519 shared secret is all zero (invalid public key)")
        kem_shared, kem_ciphertext = _native_kem_encaps(resolved, kem_public)
        if scheme == "hybrid-kem-v2":
            shared = _hybrid_v2_combine(
                x_shared,
                kem_shared,
                ephemeral_public,
                kem_ciphertext,
                x_public,
                kem_public,
            )
        else:
            shared = _hybrid_combine(x_shared, kem_shared)
        ciphertext = ephemeral_public + kem_ciphertext
    if len(shared) != info["shared_secret_size"] or len(ciphertext) != info["ciphertext_size"]:
        raise PQCryptoError(f"backend '{resolved}' returned unexpected {scheme} encapsulation sizes")
    return shared, ciphertext


def decapsulate(
    scheme: str,
    secret_key: bytes,
    ciphertext: bytes,
    backend: str = "auto",
) -> bytes:
    """Decapsulate *ciphertext* with *secret_key*."""
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"Scheme does not support decapsulation: {scheme}")
    resolved = resolve_backend(backend, scheme=scheme)
    if resolved == "reference":
        if scheme == "ml-kem-768":
            return pqcrypto.ml_kem_decaps(secret_key, ciphertext)
        if scheme == "hybrid-kem":
            return pqcrypto.hybrid_kem_decaps(secret_key, ciphertext)
        return pqcrypto.hybrid_kem_v2_decaps(secret_key, ciphertext)
    if not isinstance(secret_key, (bytes, bytearray)) or not isinstance(ciphertext, (bytes, bytearray)):
        raise PQCryptoError("secret key and ciphertext must be bytes")
    secret_key = bytes(secret_key)
    ciphertext = bytes(ciphertext)
    info = SCHEME_INFO[scheme]
    if len(secret_key) != info["secret_key_size"]:
        raise PQCryptoError(f"{scheme} secret key must be {info['secret_key_size']} bytes")
    if len(ciphertext) != info["ciphertext_size"]:
        raise PQCryptoError(f"{scheme} ciphertext must be {info['ciphertext_size']} bytes")
    if scheme == "ml-kem-768":
        shared = _native_kem_decaps(resolved, secret_key, ciphertext)
    else:
        x_secret = secret_key[:32]
        kem_secret = secret_key[32:]
        ephemeral_public = ciphertext[:32]
        kem_ciphertext = ciphertext[32:]
        x_shared = _x25519(x_secret, ephemeral_public)
        if x_shared == bytes(32):
            raise PQCryptoError("X25519 shared secret is all zero (invalid ciphertext)")
        kem_shared = _native_kem_decaps(resolved, kem_secret, kem_ciphertext)
        if scheme == "hybrid-kem-v2":
            recipient_x_public = _x25519(x_secret, _X25519_BASE)
            recipient_kem_public = pqcrypto.ml_kem_public_from_secret(kem_secret)
            shared = _hybrid_v2_combine(
                x_shared,
                kem_shared,
                ephemeral_public,
                kem_ciphertext,
                recipient_x_public,
                recipient_kem_public,
            )
        else:
            shared = _hybrid_combine(x_shared, kem_shared)
    if len(shared) != info["shared_secret_size"]:
        raise PQCryptoError(f"backend '{resolved}' returned an unexpected {scheme} shared secret size")
    return shared


def sign(
    scheme: str,
    secret_key: bytes,
    message: bytes,
    ctx: bytes = b"",
    deterministic: bool = True,
    rnd: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """Sign *message* with *secret_key*."""
    if scheme not in SCHEME_INFO:
        raise PQCryptoError(f"Unknown scheme: {scheme}")
    if SCHEME_INFO[scheme]["kind"] != "signature":
        raise PQCryptoError(f"Scheme does not support signing: {scheme}")
    if not isinstance(ctx, (bytes, bytearray)):
        raise PQCryptoError("ctx must be bytes")
    ctx = bytes(ctx)
    if scheme == "pq-ots" and ctx:
        raise PQCryptoError("pq-ots does not support a signature context")
    resolved = resolve_backend(
        backend, scheme=scheme, deterministic=deterministic, rnd=rnd
    )
    if resolved == "reference":
        if scheme == "pq-ots":
            return pqcrypto.pq_ots_sign(secret_key, message)
        return pqcrypto.ml_dsa_sign(
            secret_key,
            message,
            ctx=ctx,
            deterministic=deterministic,
            rnd=rnd,
            parameter_set=scheme,
        )
    if rnd is not None:
        raise PQCryptoError("explicit hedged randomness requires the reference backend")
    # Native ML-DSA implementations sign with fresh hedged randomness; the
    # deterministic flag is only meaningful for the reference implementation.
    return _native_sign(resolved, scheme, secret_key, message, ctx)


def verify(
    scheme: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    ctx: bytes = b"",
    backend: str = "auto",
) -> bool:
    """Verify *signature*; returns False for malformed or invalid signatures."""
    if scheme not in SCHEME_INFO:
        return False
    if SCHEME_INFO[scheme]["kind"] != "signature":
        return False
    if not isinstance(ctx, (bytes, bytearray)):
        return False
    ctx = bytes(ctx)
    if scheme == "pq-ots" and ctx:
        return False
    resolved = resolve_backend(backend, scheme=scheme)
    if resolved == "reference":
        try:
            if scheme == "pq-ots":
                return pqcrypto.pq_ots_verify(public_key, message, signature)
            return pqcrypto.ml_dsa_verify(
                public_key, message, signature, ctx=ctx, parameter_set=scheme
            )
        except Exception:  # noqa: BLE001 - malformed keys/signatures
            return False
    if not isinstance(public_key, (bytes, bytearray)):
        return False
    if not isinstance(signature, (bytes, bytearray)):
        return False
    return _native_verify(resolved, scheme, bytes(public_key), bytes(message), bytes(signature), ctx)


# ---------------------------------------------------------------------------
# Envelope encryption (KEM + AEAD/reference DEM)
# ---------------------------------------------------------------------------


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: Any, field: str, *, max_bytes: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise PQCryptoError(f"envelope field '{field}' must be base64 text")
    if max_bytes is not None and len(value) > ((max_bytes + 2) // 3) * 4 + 4:
        raise PQCryptoError(f"envelope field '{field}' is too large")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise PQCryptoError(f"envelope field '{field}' is not valid base64") from exc
    if max_bytes is not None and len(raw) > max_bytes:
        raise PQCryptoError(f"envelope field '{field}' is too large")
    return raw


def _envelope_aad(
    version: int,
    scheme: str,
    backend: str,
    aead: str,
    kem_ciphertext: bytes,
    aad: bytes,
) -> bytes:
    return (
        ENVELOPE_AAD_PREFIX
        + b"\0"
        + str(version).encode("ascii")
        + b"\0"
        + scheme.encode("ascii")
        + b"\0"
        + backend.encode("ascii")
        + b"\0"
        + aead.encode("ascii")
        + b"\0"
        + kem_ciphertext
        + b"\0"
        + aad
    )


def _derive_aead_key(shared_secret: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=ENVELOPE_KDF_INFO,
    ).derive(shared_secret)


def _length_prefixed(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _resolve_envelope_version(envelope_version: int | str | None, scheme: str) -> int:
    if envelope_version is None or envelope_version == "auto":
        return ENVELOPE_VERSION_V2 if scheme == "hybrid-kem-v2" else ENVELOPE_VERSION
    if isinstance(envelope_version, bool):
        raise PQCryptoError(f"unsupported envelope version: {envelope_version!r}")
    if isinstance(envelope_version, int):
        version = envelope_version
    elif isinstance(envelope_version, str) and envelope_version.strip() in ("1", "2"):
        version = int(envelope_version.strip())
    else:
        raise PQCryptoError(f"unsupported envelope version: {envelope_version!r}")
    if version not in ENVELOPE_SUPPORTED_VERSIONS:
        raise PQCryptoError(f"unsupported envelope version: {version!r}")
    return version


def _envelope_v2_transcript(
    *,
    version: int,
    scheme: str,
    backend: str,
    aead: str,
    kdf: str,
    recipient_key_fingerprint: str,
    ephemeral_public_key: bytes,
    kem_ciphertext: bytes,
) -> bytes:
    fields = (
        str(version).encode("ascii"),
        scheme.encode("ascii"),
        backend.encode("ascii"),
        aead.encode("ascii"),
        kdf.encode("ascii"),
        recipient_key_fingerprint.encode("utf-8"),
        ephemeral_public_key,
        kem_ciphertext,
    )
    return hashlib.sha3_256(
        ENVELOPE_V2_TRANSCRIPT_PREFIX
        + b"".join(_length_prefixed(field) for field in fields)
    ).digest()


def _envelope_v2_aad(transcript_hash: bytes, aad: bytes) -> bytes:
    return (
        ENVELOPE_V2_AAD_PREFIX
        + b"\0"
        + transcript_hash
        + b"\0"
        + aad
    )


def _derive_envelope_v2_secret(shared_secret: bytes, transcript_hash: bytes) -> bytes:
    return hashlib.sha3_256(
        ENVELOPE_V2_KEY_PREFIX + bytes(shared_secret) + transcript_hash
    ).digest()


def _derive_v2_aead_key(envelope_secret: bytes, transcript_hash: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=ENVELOPE_V2_KDF_INFO,
    ).derive(envelope_secret)


def encrypt(
    plaintext: bytes,
    public_key: bytes,
    *,
    scheme: str = "hybrid-kem",
    aad: bytes = b"",
    backend: str = "auto",
    aead: str = "auto",
    envelope_version: int | str = "auto",
) -> dict[str, Any]:
    """Encrypt *plaintext* to a KEM public key and return a JSON-ready envelope.

    ``envelope_version="auto"`` selects version 2 for ``hybrid-kem-v2`` and
    version 1 for all other KEM schemes (preserving backward compatibility).
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise PQCryptoError("plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise PQCryptoError("aad must be bytes")
    plaintext = bytes(plaintext)
    aad = bytes(aad)
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"Scheme does not support encryption: {scheme}")
    version = _resolve_envelope_version(envelope_version, scheme)
    policy = pqc_policy.current_policy()
    resolved = resolve_backend(backend, scheme=scheme)
    shared, kem_ciphertext = encapsulate(scheme, public_key, backend=resolved)
    aead_mode = (aead or "auto").lower()
    if aead_mode == "auto":
        if capabilities()["aead"]:
            aead_mode = "aes-256-gcm"
        elif policy["allow_reference_dem"]:
            aead_mode = "reference-dem"
        else:
            raise PQCryptoError(
                "PQC policy disables reference-dem (allow_reference_dem=false) and the "
                "optional 'cryptography' package for AES-256-GCM is not installed"
            )
    if aead_mode not in ("aes-256-gcm", "reference-dem"):
        raise PQCryptoError(f"Unknown AEAD mode: {aead}")
    if aead_mode == "reference-dem" and not policy["allow_reference_dem"]:
        raise PQCryptoError(
            "reference-dem envelopes are disabled by PQC policy (allow_reference_dem=false); "
            "use --aead aes-256-gcm with the optional 'cryptography' package"
        )

    if version == ENVELOPE_VERSION:
        envelope_aad = _envelope_aad(
            ENVELOPE_VERSION, scheme, resolved, aead_mode, kem_ciphertext, aad
        )
        envelope: dict[str, Any] = {
            "version": ENVELOPE_VERSION,
            "scheme": scheme,
            "backend": resolved,
            "aead": aead_mode,
            "kem_ciphertext": _b64encode(kem_ciphertext),
        }
        if aead_mode == "aes-256-gcm":
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            except Exception as exc:  # noqa: BLE001
                raise PQCryptoError(
                    "AES-256-GCM envelopes require the optional 'cryptography' package"
                ) from exc
            key = _derive_aead_key(shared)
            nonce = os.urandom(12)
            ciphertext = AESGCM(key).encrypt(nonce, plaintext, envelope_aad)
            envelope["kdf"] = "hkdf-sha256"
            envelope["nonce"] = _b64encode(nonce)
            envelope["ciphertext"] = _b64encode(ciphertext)
        else:
            envelope["sealed"] = _b64encode(pqcrypto.seal(shared, plaintext, aad=envelope_aad))
        return envelope

    # Envelope version 2: bind the full negotiation transcript into the AEAD key
    # and associated data, and authenticate the recipient key fingerprint.
    ephemeral_public_key = kem_ciphertext[:32] if scheme in HYBRID_SCHEMES else b""
    recipient_key_fingerprint = _public_key_fingerprint(bytes(public_key))
    kdf_field = (
        ENVELOPE_V2_KDF_HKDF if aead_mode == "aes-256-gcm" else ENVELOPE_V2_KDF_REFERENCE
    )
    transcript_hash = _envelope_v2_transcript(
        version=ENVELOPE_VERSION_V2,
        scheme=scheme,
        backend=resolved,
        aead=aead_mode,
        kdf=kdf_field,
        recipient_key_fingerprint=recipient_key_fingerprint,
        ephemeral_public_key=ephemeral_public_key,
        kem_ciphertext=kem_ciphertext,
    )
    envelope = {
        "version": ENVELOPE_VERSION_V2,
        "scheme": scheme,
        "backend": resolved,
        "aead": aead_mode,
        "kdf": kdf_field,
        "recipient_key_fingerprint": recipient_key_fingerprint,
        "transcript_hash": _b64encode(transcript_hash),
        "kem_ciphertext": _b64encode(kem_ciphertext),
    }
    if scheme in HYBRID_SCHEMES:
        envelope["ephemeral_public_key"] = _b64encode(ephemeral_public_key)
    envelope_secret = _derive_envelope_v2_secret(shared, transcript_hash)
    envelope_aad = _envelope_v2_aad(transcript_hash, aad)
    if aead_mode == "aes-256-gcm":
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(
                "AES-256-GCM envelopes require the optional 'cryptography' package"
            ) from exc
        key = _derive_v2_aead_key(envelope_secret, transcript_hash)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, envelope_aad)
        envelope["nonce"] = _b64encode(nonce)
        envelope["ciphertext"] = _b64encode(ciphertext)
    else:
        envelope["sealed"] = _b64encode(
            pqcrypto.seal(envelope_secret, plaintext, aad=envelope_aad)
        )
    return envelope


def _decrypt_envelope_v1(
    envelope: dict[str, Any],
    secret_key: bytes,
    *,
    aad: bytes,
    backend: str,
    policy: dict[str, Any],
) -> bytes:
    scheme = envelope.get("scheme")
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"envelope scheme is not a KEM: {scheme!r}")
    aead_mode = envelope.get("aead")
    if aead_mode not in ("aes-256-gcm", "reference-dem"):
        raise PQCryptoError(f"unknown envelope AEAD: {aead_mode!r}")
    if aead_mode == "reference-dem" and not policy["allow_reference_dem"]:
        raise PQCryptoError(
            "reference-dem envelopes are disabled by PQC policy (allow_reference_dem=false)"
        )
    backend_field = envelope.get("backend")
    if not isinstance(backend_field, str) or backend_field not in ("reference", "pqcrypto", "oqs"):
        raise PQCryptoError(f"unknown envelope backend label: {backend_field!r}")
    info = SCHEME_INFO[scheme]
    kem_ciphertext = _b64decode(
        envelope.get("kem_ciphertext"), "kem_ciphertext", max_bytes=info["ciphertext_size"]
    )
    if len(kem_ciphertext) != info["ciphertext_size"]:
        raise PQCryptoError(
            f"{scheme} envelope kem_ciphertext must be {info['ciphertext_size']} bytes"
        )
    if aead_mode == "aes-256-gcm":
        if envelope.get("kdf") != "hkdf-sha256":
            raise PQCryptoError(f"unsupported envelope KDF: {envelope.get('kdf')!r}")
        nonce = _b64decode(envelope.get("nonce"), "nonce", max_bytes=12)
        if len(nonce) != 12:
            raise PQCryptoError("envelope nonce must be 12 bytes")
        ciphertext = _b64decode(envelope.get("ciphertext"), "ciphertext")
        if not ciphertext:
            raise PQCryptoError("envelope ciphertext must not be empty")
    else:
        sealed = _b64decode(envelope.get("sealed"), "sealed")
        if len(sealed) < 32:
            raise PQCryptoError("envelope sealed payload is too short")
    resolved = resolve_backend(backend, scheme=scheme)
    shared = decapsulate(scheme, secret_key, kem_ciphertext, backend=resolved)
    envelope_aad = _envelope_aad(
        ENVELOPE_VERSION, scheme, backend_field, aead_mode, kem_ciphertext, aad
    )
    if aead_mode == "aes-256-gcm":
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(
                "AES-256-GCM envelopes require the optional 'cryptography' package"
            ) from exc
        key = _derive_aead_key(shared)
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, envelope_aad)
        except InvalidTag as exc:
            raise PQCryptoError("envelope authentication failed") from exc
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"envelope decryption failed: {exc}") from exc
    return pqcrypto.open_sealed(shared, sealed, aad=envelope_aad)


def _decrypt_envelope_v2(
    envelope: dict[str, Any],
    secret_key: bytes,
    *,
    aad: bytes,
    backend: str,
    policy: dict[str, Any],
) -> bytes:
    scheme = envelope.get("scheme")
    if scheme not in KEM_SCHEMES:
        raise PQCryptoError(f"envelope scheme is not a KEM: {scheme!r}")
    aead_mode = envelope.get("aead")
    if aead_mode not in ("aes-256-gcm", "reference-dem"):
        raise PQCryptoError(f"unknown envelope AEAD: {aead_mode!r}")
    if aead_mode == "reference-dem" and not policy["allow_reference_dem"]:
        raise PQCryptoError(
            "reference-dem envelopes are disabled by PQC policy (allow_reference_dem=false)"
        )
    backend_field = envelope.get("backend")
    if not isinstance(backend_field, str) or backend_field not in ("reference", "pqcrypto", "oqs"):
        raise PQCryptoError(f"unknown envelope backend label: {backend_field!r}")
    info = SCHEME_INFO[scheme]
    kem_ciphertext = _b64decode(
        envelope.get("kem_ciphertext"), "kem_ciphertext", max_bytes=info["ciphertext_size"]
    )
    if len(kem_ciphertext) != info["ciphertext_size"]:
        raise PQCryptoError(
            f"{scheme} envelope kem_ciphertext must be {info['ciphertext_size']} bytes"
        )

    kdf_field = envelope.get("kdf")
    if aead_mode == "aes-256-gcm":
        if kdf_field != ENVELOPE_V2_KDF_HKDF:
            raise PQCryptoError(f"unsupported envelope KDF: {kdf_field!r}")
        nonce = _b64decode(envelope.get("nonce"), "nonce", max_bytes=12)
        if len(nonce) != 12:
            raise PQCryptoError("envelope nonce must be 12 bytes")
        ciphertext = _b64decode(envelope.get("ciphertext"), "ciphertext")
        if not ciphertext:
            raise PQCryptoError("envelope ciphertext must not be empty")
    else:
        if kdf_field != ENVELOPE_V2_KDF_REFERENCE:
            raise PQCryptoError(f"unsupported envelope KDF: {kdf_field!r}")
        sealed = _b64decode(envelope.get("sealed"), "sealed")
        if len(sealed) < 32:
            raise PQCryptoError("envelope sealed payload is too short")

    recipient_fingerprint = envelope.get("recipient_key_fingerprint")
    if not isinstance(recipient_fingerprint, str) or not ENVELOPE_V2_FINGERPRINT_RE.match(
        recipient_fingerprint
    ):
        raise PQCryptoError("envelope recipient_key_fingerprint is missing or malformed")

    if scheme in HYBRID_SCHEMES:
        ephemeral_public_key = _b64decode(
            envelope.get("ephemeral_public_key"), "ephemeral_public_key", max_bytes=32
        )
        if len(ephemeral_public_key) != 32:
            raise PQCryptoError("envelope ephemeral_public_key must be 32 bytes")
        if not hmac.compare_digest(ephemeral_public_key, kem_ciphertext[:32]):
            raise PQCryptoError(
                "envelope ephemeral_public_key does not match kem_ciphertext"
            )
    else:
        if "ephemeral_public_key" in envelope:
            raise PQCryptoError(
                f"envelope field 'ephemeral_public_key' is not valid for scheme '{scheme}'"
            )
        ephemeral_public_key = b""

    stored_transcript = _b64decode(
        envelope.get("transcript_hash"), "transcript_hash", max_bytes=32
    )
    if len(stored_transcript) != 32:
        raise PQCryptoError("envelope transcript_hash must be 32 bytes")
    expected_transcript = _envelope_v2_transcript(
        version=ENVELOPE_VERSION_V2,
        scheme=scheme,
        backend=backend_field,
        aead=aead_mode,
        kdf=kdf_field,
        recipient_key_fingerprint=recipient_fingerprint,
        ephemeral_public_key=ephemeral_public_key,
        kem_ciphertext=kem_ciphertext,
    )
    if not hmac.compare_digest(stored_transcript, expected_transcript):
        raise PQCryptoError("envelope transcript hash mismatch (tampered metadata)")

    recipient_public = _recipient_public_from_secret(scheme, secret_key)
    actual_fingerprint = _public_key_fingerprint(recipient_public)
    if not hmac.compare_digest(actual_fingerprint, recipient_fingerprint):
        raise PQCryptoError(
            "envelope recipient key fingerprint mismatch (wrong key or tampered envelope)"
        )

    resolved = resolve_backend(backend, scheme=scheme)
    shared = decapsulate(scheme, secret_key, kem_ciphertext, backend=resolved)
    envelope_secret = _derive_envelope_v2_secret(shared, stored_transcript)
    envelope_aad = _envelope_v2_aad(stored_transcript, aad)
    if aead_mode == "aes-256-gcm":
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(
                "AES-256-GCM envelopes require the optional 'cryptography' package"
            ) from exc
        key = _derive_v2_aead_key(envelope_secret, stored_transcript)
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, envelope_aad)
        except InvalidTag as exc:
            raise PQCryptoError("envelope authentication failed") from exc
        except Exception as exc:  # noqa: BLE001
            raise PQCryptoError(f"envelope decryption failed: {exc}") from exc
    return pqcrypto.open_sealed(envelope_secret, sealed, aad=envelope_aad)


def decrypt(
    envelope: dict[str, Any],
    secret_key: bytes,
    *,
    aad: bytes = b"",
    backend: str = "auto",
) -> bytes:
    """Authenticate and decrypt an envelope produced by :func:`encrypt`."""
    if not isinstance(envelope, dict):
        raise PQCryptoError("envelope must be a JSON object")
    if not isinstance(aad, (bytes, bytearray)):
        raise PQCryptoError("aad must be bytes")
    aad = bytes(aad)
    policy = pqc_policy.current_policy()
    version = envelope.get("version")
    if type(version) is not int or version not in ENVELOPE_SUPPORTED_VERSIONS:
        raise PQCryptoError(f"unsupported envelope version: {version!r}")
    if version == ENVELOPE_VERSION:
        return _decrypt_envelope_v1(
            envelope, secret_key, aad=aad, backend=backend, policy=policy
        )
    return _decrypt_envelope_v2(
        envelope, secret_key, aad=aad, backend=backend, policy=policy
    )


# ---------------------------------------------------------------------------
# Backend self-test
# ---------------------------------------------------------------------------


def _native_self_test(backend: str, quick: bool) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(condition), "detail": detail})

    try:
        public_key, secret_key = generate_keypair("ml-kem-768", backend=backend)
        check(
            "ml-kem-768-sizes",
            len(public_key) == 1184 and len(secret_key) == 2400,
            f"pk={len(public_key)}, sk={len(secret_key)}",
        )
        shared, ciphertext = encapsulate("ml-kem-768", public_key, backend=backend)
        check(
            "ml-kem-768-roundtrip",
            decapsulate("ml-kem-768", secret_key, ciphertext, backend=backend) == shared,
        )
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0x01
        try:
            rejected = decapsulate("ml-kem-768", secret_key, bytes(tampered), backend=backend) != shared
        except PQCryptoError:
            rejected = True
        check("ml-kem-768-tamper-rejects", rejected)
        check(
            "ml-kem-768-reference-interop",
            pqcrypto.ml_kem_decaps(secret_key, ciphertext) == shared,
            "reference implementation decapsulates native ciphertext",
        )

        hybrid_public, hybrid_secret = generate_keypair("hybrid-kem", backend=backend)
        check(
            "hybrid-kem-sizes",
            len(hybrid_public) == 1216 and len(hybrid_secret) == 2432,
        )
        hybrid_shared, hybrid_ciphertext = encapsulate("hybrid-kem", hybrid_public, backend=backend)
        check(
            "hybrid-kem-roundtrip",
            decapsulate("hybrid-kem", hybrid_secret, hybrid_ciphertext, backend=backend)
            == hybrid_shared,
        )
        hybrid_tampered = bytearray(hybrid_ciphertext)
        hybrid_tampered[-1] ^= 0x01
        try:
            hybrid_rejected = (
                decapsulate("hybrid-kem", hybrid_secret, bytes(hybrid_tampered), backend=backend)
                != hybrid_shared
            )
        except PQCryptoError:
            hybrid_rejected = True
        check(
            "hybrid-kem-tamper-rejects",
            hybrid_rejected,
        )

        v2_public, v2_secret = generate_keypair("hybrid-kem-v2", backend=backend)
        v2_shared, v2_ciphertext = encapsulate("hybrid-kem-v2", v2_public, backend=backend)
        check(
            "hybrid-kem-v2-roundtrip",
            decapsulate("hybrid-kem-v2", v2_secret, v2_ciphertext, backend=backend)
            == v2_shared,
        )
        v2_tampered = bytearray(v2_ciphertext)
        v2_tampered[-1] ^= 0x01
        try:
            v2_rejected = (
                decapsulate(
                    "hybrid-kem-v2", v2_secret, bytes(v2_tampered), backend=backend
                )
                != v2_shared
            )
        except PQCryptoError:
            v2_rejected = True
        check("hybrid-kem-v2-tamper-rejects", v2_rejected)

        envelope_v2 = encrypt(
            b"native envelope v2 check",
            v2_public,
            scheme="hybrid-kem-v2",
            aad=b"native-test-v2",
            backend=backend,
        )
        check(
            "envelope-v2-roundtrip",
            envelope_v2.get("version") == 2
            and decrypt(
                envelope_v2, v2_secret, aad=b"native-test-v2", backend=backend
            )
            == b"native envelope v2 check",
        )

        dsa_public, dsa_secret = generate_keypair("ml-dsa-65", backend=backend)
        message = b"post-quantum wallet transaction"
        signature = sign("ml-dsa-65", dsa_secret, message, ctx=b"wallet", backend=backend)
        check(
            "ml-dsa-65-sizes",
            len(dsa_public) == 1952 and len(dsa_secret) == 4032 and len(signature) == 3309,
            f"pk={len(dsa_public)}, sk={len(dsa_secret)}, sig={len(signature)}",
        )
        check(
            "ml-dsa-65-roundtrip",
            verify("ml-dsa-65", dsa_public, message, signature, ctx=b"wallet", backend=backend),
        )
        check(
            "ml-dsa-65-context-separation",
            not verify("ml-dsa-65", dsa_public, message, signature, ctx=b"other", backend=backend),
        )
        tampered_signature = bytearray(signature)
        tampered_signature[100] ^= 0x01
        check(
            "ml-dsa-65-tamper-rejects",
            not verify(
                "ml-dsa-65",
                dsa_public,
                message,
                bytes(tampered_signature),
                ctx=b"wallet",
                backend=backend,
            ),
        )
        check(
            "ml-dsa-65-reference-interop",
            pqcrypto.ml_dsa_verify(dsa_public, message, signature, ctx=b"wallet"),
            "reference implementation verifies native signature",
        )

        envelope = encrypt(
            b"native envelope check",
            hybrid_public,
            scheme="hybrid-kem",
            aad=b"native-test",
            backend=backend,
        )
        check(
            "envelope-roundtrip",
            envelope.get("version") == 1
            and decrypt(envelope, hybrid_secret, aad=b"native-test", backend=backend)
            == b"native envelope check",
        )
        bad_envelope = dict(envelope)
        if "ciphertext" in bad_envelope:
            raw = bytearray(_b64decode(bad_envelope["ciphertext"], "ciphertext"))
            raw[0] ^= 0x01
            bad_envelope["ciphertext"] = _b64encode(bytes(raw))
        else:
            raw = bytearray(_b64decode(bad_envelope["sealed"], "sealed"))
            raw[20] ^= 0x01
            bad_envelope["sealed"] = _b64encode(bytes(raw))
        try:
            decrypt(bad_envelope, hybrid_secret, aad=b"native-test", backend=backend)
            tamper_rejected = False
        except PQCryptoError:
            tamper_rejected = True
        check("envelope-tamper-rejects", tamper_rejected)
    except Exception as exc:  # noqa: BLE001 - report backend failure as a failed check
        check("backend-exception", False, str(exc))

    failed = [item["name"] for item in checks if not item["ok"]]
    available = [item["name"] for item in list_backends() if item["available"]]
    return {
        "status": "ok" if not failed else "failed",
        "backend": backend,
        "quick": bool(quick),
        "checks": checks,
        "failed": failed,
        "schemes": SCHEME_INFO,
        "available_backends": available,
        "capabilities": capabilities(),
        "note": (
            f"Native backend '{backend}' checks; reference implementation remains the "
            "dependency-free fallback. Not all native libraries are FIPS-validated by default."
        ),
    }


def self_test(backend: str = "auto", quick: bool = False) -> dict[str, Any]:
    """Run self-checks for the selected backend."""
    resolved = resolve_backend(backend)
    if resolved == "reference":
        report = pqcrypto.self_test(quick=quick)
        report["backend"] = "reference"
        report["available_backends"] = [item["name"] for item in list_backends() if item["available"]]
        report["capabilities"] = capabilities()
        if ed25519_available():
            ed_public, ed_secret = ed25519_generate_keypair()
            ed_message = b"workorder-hybrid-self-test"
            ed_signature = ed25519_sign(ed_secret, ed_message)
            report["checks"].append(
                {
                    "name": "ed25519-roundtrip",
                    "ok": ed25519_verify(ed_public, ed_message, ed_signature),
                    "detail": "",
                }
            )
            if not report["checks"][-1]["ok"]:
                report["failed"].append("ed25519-roundtrip")
                report["status"] = "failed"
        return report
    report = _native_self_test(resolved, quick)
    if ed25519_available():
        ed_public, ed_secret = ed25519_generate_keypair()
        ed_message = b"workorder-hybrid-self-test"
        ed_signature = ed25519_sign(ed_secret, ed_message)
        ok = ed25519_verify(ed_public, ed_message, ed_signature)
        report["checks"].append(
            {"name": "ed25519-roundtrip", "ok": ok, "detail": ""}
        )
        if not ok:
            report["failed"].append("ed25519-roundtrip")
            report["status"] = "failed"
    return report


# ---------------------------------------------------------------------------
# Benchmarks (microbenchmark only; not a side-channel evaluation)
# ---------------------------------------------------------------------------

BENCH_DEFAULT_SCHEMES = ("ml-dsa-65", "ml-kem-768", "hybrid-kem-v2")
BENCH_MESSAGE = b"cloud-civilization pqc bench"
BENCH_CONTEXT = b"bench"


def _benchmark_op(func, iterations: int) -> tuple[dict[str, Any], Any]:
    started = time.perf_counter()
    value: Any = None
    for _ in range(iterations):
        value = func()
    elapsed = time.perf_counter() - started
    total_ms = elapsed * 1000.0
    return (
        {
            "iterations": iterations,
            "total_ms": round(total_ms, 4),
            "mean_ms": round(total_ms / iterations, 4),
            "ops_per_second": round(iterations / elapsed, 2) if elapsed > 0 else 0.0,
        },
        value,
    )


def benchmark(
    backend: str = "auto",
    *,
    schemes: list[str] | tuple[str, ...] | None = None,
    iterations: int = 3,
    quick: bool = False,
) -> dict[str, Any]:
    """Run a small wall-clock microbenchmark of PQC operations.

    The report is for rough local comparisons only. It is not a side-channel
    or constant-time evaluation, and the pure-Python reference backend is not
    constant-time or audited.
    """
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise PQCryptoError("iterations must be an integer")
    if iterations < 1 or iterations > 100:
        raise PQCryptoError("iterations must be between 1 and 100")
    if quick:
        iterations = 1
    selected = list(schemes) if schemes else list(BENCH_DEFAULT_SCHEMES)
    cleaned: list[str] = []
    for scheme in selected:
        if scheme not in SCHEME_INFO:
            raise PQCryptoError(f"Unknown scheme: {scheme}")
        if scheme == "pq-ots":
            raise PQCryptoError(
                "pq-ots is a one-time signature scheme and is not benchmarked"
            )
        if scheme not in cleaned:
            cleaned.append(scheme)
    if not cleaned:
        raise PQCryptoError("no schemes selected for benchmarking")

    results: list[dict[str, Any]] = []
    for scheme in cleaned:
        resolved = resolve_backend(backend, scheme=scheme)
        info = SCHEME_INFO[scheme]
        entry: dict[str, Any] = {
            "scheme": scheme,
            "kind": info["kind"],
            "backend": resolved,
            "iterations": iterations,
            "operations": [],
        }
        keygen_timing, pair = _benchmark_op(
            lambda scheme=scheme, resolved=resolved: generate_keypair(
                scheme, backend=resolved
            ),
            iterations,
        )
        public_key, secret_key = pair
        if info["kind"] == "signature":
            sign_timing, signature = _benchmark_op(
                lambda scheme=scheme, resolved=resolved, sk=secret_key: sign(
                    scheme,
                    sk,
                    BENCH_MESSAGE,
                    ctx=BENCH_CONTEXT,
                    backend=resolved,
                ),
                iterations,
            )
            verify_timing, ok = _benchmark_op(
                lambda scheme=scheme, resolved=resolved, pk=public_key, sig=signature: verify(
                    scheme,
                    pk,
                    BENCH_MESSAGE,
                    sig,
                    ctx=BENCH_CONTEXT,
                    backend=resolved,
                ),
                iterations,
            )
            if not ok:
                raise PQCryptoError(
                    f"benchmark signature verification failed for {scheme}"
                )
            entry["hedged"] = resolved != "reference"
            entry["operations"] = [
                {"operation": "keygen", **keygen_timing},
                {"operation": "sign", **sign_timing},
                {"operation": "verify", **verify_timing},
            ]
        else:
            encaps_timing, encap = _benchmark_op(
                lambda scheme=scheme, resolved=resolved, pk=public_key: encapsulate(
                    scheme, pk, backend=resolved
                ),
                iterations,
            )
            shared, ciphertext = encap
            decaps_timing, shared2 = _benchmark_op(
                lambda scheme=scheme, resolved=resolved, sk=secret_key, ct=ciphertext: decapsulate(
                    scheme, sk, ct, backend=resolved
                ),
                iterations,
            )
            if shared2 != shared:
                raise PQCryptoError(
                    f"benchmark decapsulation mismatch for {scheme}"
                )
            entry["operations"] = [
                {"operation": "keygen", **keygen_timing},
                {"operation": "encapsulate", **encaps_timing},
                {"operation": "decapsulate", **decaps_timing},
            ]
        results.append(entry)

    return {
        "status": "ok",
        "action": "bench",
        "benchmarked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "requested_backend": backend,
        "iterations": iterations,
        "quick": bool(quick),
        "results": results,
        "note": (
            "Wall-clock Python microbenchmark only; results are noisy and do not "
            "measure side-channel resistance or constant-time behavior. The "
            "reference backend is pure Python and not constant-time or audited."
        ),
    }

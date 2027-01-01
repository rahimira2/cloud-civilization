"""Canonical byte signing/verification for ledger entries and attestations.

Ed25519 signatures use the optional ``cryptography`` package and are preferred
for governance records.  ML-DSA signatures use the existing optional backend
selection in :mod:`civilization.pqc_backend`; the pure-Python reference backend
is explicitly marked ``non_production`` and is only accepted when the caller
allows reference cryptography (``governance.allow_reference_signatures`` or an
explicit argument).  Strict modes fail closed instead of silently falling back.

Private key files are handled through the hardened loaders in
:mod:`civilization.pqc_ops` (bounded reads, symlink rejection, JSON-key format
validation, encrypted v2 key support).  Signature records never embed private
key material, and verification only trusts caller-provided public keys/anchors —
never a key supplied inside the signature itself.
"""

from __future__ import annotations

import base64
import binascii
from pathlib import Path
from typing import Any

from . import pqc_backend, pqc_ops
from .common import CivilizationError, now
from .pqcrypto import PQCryptoError

ED25519_SCHEME = "ed25519"
ED25519_SIGNING_PACKAGE_HINT = (
    "Ed25519 signing requires the optional 'cryptography' package "
    "(pip install -e '.[crypto]'); for a dependency-free non-production fallback, "
    "use an ML-DSA key with governance.allow_reference_signatures=true"
)
MAX_SIGNATURE_BYTES = 1024 * 1024
SIGNATURE_RECORD_KEYS = ("scheme", "key_fingerprint", "signature_b64")


class SignatureError(CivilizationError):
    """Raised when signing or verification cannot proceed safely."""

    def __init__(self, message: str, *, code: str = "signature_error", hint: str | None = None):
        super().__init__(message, hint=hint, code=code)


def _as_message(message: bytes | bytearray) -> bytes:
    if not isinstance(message, (bytes, bytearray)):
        raise SignatureError("message to sign/verify must be bytes")
    return bytes(message)


def _context_bytes(context: str | bytes | None) -> bytes:
    if context is None:
        return b""
    if isinstance(context, str):
        raw = context.encode("utf-8")
    elif isinstance(context, (bytes, bytearray)):
        raw = bytes(context)
    else:
        raise SignatureError("signature context must be text or bytes")
    if len(raw) > 255:
        raise SignatureError("ML-DSA signature context must be at most 255 bytes")
    return raw


def fingerprint_public(public_key: bytes) -> str:
    if not isinstance(public_key, (bytes, bytearray)) or not public_key:
        raise SignatureError("public key must be non-empty bytes")
    return pqc_ops.fingerprint(bytes(public_key))


def decode_signature_b64(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise SignatureError("signature_b64 must be a non-empty string")
    if len(value) > MAX_SIGNATURE_BYTES * 2:
        raise SignatureError("signature encoding exceeds size limit")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise SignatureError(f"signature_b64 is not valid base64: {exc}") from exc
    if not decoded or len(decoded) > MAX_SIGNATURE_BYTES:
        raise SignatureError("decoded signature is empty or exceeds size limit")
    return decoded


def _load_key(
    path: str | Path,
    *,
    expect: str,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    if expect not in ("public", "secret"):
        raise SignatureError(f"invalid key expectation: {expect}")
    explicit = scheme if scheme and scheme != "auto" else None
    errors: list[str] = []
    if explicit in (None, ED25519_SCHEME):
        try:
            info = pqc_ops.load_ed25519_key(path, expect=expect, passphrase=passphrase)
            info["key_kind"] = ED25519_SCHEME
            return info
        except PQCryptoError as exc:
            errors.append(str(exc))
            if explicit == ED25519_SCHEME:
                raise SignatureError(f"cannot load Ed25519 {expect} key: {exc}") from exc
    try:
        info = pqc_ops.load_key(
            path,
            expect=expect,
            scheme=explicit,
            passphrase=passphrase,
        )
        info["key_kind"] = "ml-dsa"
        return info
    except PQCryptoError as exc:
        errors.append(str(exc))
    raise SignatureError(
        f"cannot load {expect} key {path}: " + "; ".join(errors[-2:]),
        code="key_invalid",
    )


def load_public_key(path: str | Path, *, scheme: str | None = None) -> dict[str, Any]:
    """Load a hardened public key file and return scheme/fingerprint/raw bytes."""
    info = _load_key(path, expect="public", scheme=scheme)
    if info.get("public_key") is None:
        raise SignatureError(f"key file does not contain a public key: {path}", code="key_invalid")
    if not isinstance(info.get("fingerprint"), str):
        info["fingerprint"] = fingerprint_public(info["public_key"])
    info["path"] = str(Path(path).expanduser().resolve())
    return info


def load_secret_key(
    path: str | Path,
    *,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Load a hardened secret key file (never log or persist the returned secret)."""
    info = _load_key(path, expect="secret", scheme=scheme, passphrase=passphrase)
    if info.get("secret_key") is None or info.get("public_key") is None:
        raise SignatureError(f"key file does not contain a usable secret key: {path}", code="key_invalid")
    info["path"] = str(Path(path).expanduser().resolve())
    return info


def _ml_dsa_backend(scheme: str) -> str:
    try:
        return pqc_backend.resolve_backend("auto", scheme=scheme, deterministic=True)
    except PQCryptoError as exc:
        raise SignatureError(str(exc), code="backend_unavailable") from exc


def sign_bytes(
    message: bytes,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
    allow_reference: bool = False,
    context: str | bytes | None = None,
) -> dict[str, Any]:
    """Sign *message* with the secret key at *key_path*; return a signature record."""
    raw = _as_message(message)
    info = load_secret_key(key_path, scheme=scheme, passphrase=passphrase)
    key_scheme = str(info["scheme"])
    fingerprint = str(info["fingerprint"])
    if key_scheme == ED25519_SCHEME:
        if not pqc_backend.ed25519_available():
            raise SignatureError(ED25519_SIGNING_PACKAGE_HINT, code="ed25519_unavailable")
        try:
            signature = pqc_backend.ed25519_sign(info["secret_key"], raw)
        except PQCryptoError as exc:
            raise SignatureError(f"Ed25519 signing failed: {exc}") from exc
        return {
            "scheme": ED25519_SCHEME,
            "backend": "cryptography",
            "key_fingerprint": fingerprint,
            "signature_b64": base64.b64encode(signature).decode("ascii"),
            "signed_at": now(),
            "non_production": False,
        }
    if not key_scheme.startswith("ml-dsa-"):
        raise SignatureError(
            f"scheme {key_scheme!r} is not supported for governance signatures; use Ed25519 or ML-DSA"
        )
    resolved = _ml_dsa_backend(key_scheme)
    if resolved == "reference" and not allow_reference:
        raise SignatureError(
            f"ML-DSA signing for {key_scheme} would use the pure-Python reference backend, "
            "which is disabled for governance signatures (enable "
            "governance.allow_reference_signatures explicitly, or use an Ed25519 key "
            "with the optional 'cryptography' package)",
            code="reference_crypto_disallowed",
        )
    ctx = _context_bytes(context)
    try:
        signature = pqc_backend.sign(
            key_scheme,
            info["secret_key"],
            raw,
            ctx=ctx,
            deterministic=True,
            backend=resolved,
        )
    except PQCryptoError as exc:
        raise SignatureError(f"ML-DSA signing failed: {exc}") from exc
    return {
        "scheme": key_scheme,
        "backend": resolved,
        "key_fingerprint": fingerprint,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "signed_at": now(),
        "non_production": resolved == "reference",
    }


def _normalize_trusted_keys(trusted_keys: Any) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    if trusted_keys is None:
        return keys
    if isinstance(trusted_keys, (list, tuple, set)):
        items = list(trusted_keys)
    else:
        items = [trusted_keys]
    for item in items:
        if isinstance(item, dict):
            public_key = item.get("public_key")
            if isinstance(public_key, str):
                try:
                    public_key = base64.b64decode(public_key.encode("ascii"), validate=True)
                except Exception:  # noqa: BLE001
                    public_key = None
            if not isinstance(public_key, (bytes, bytearray)) or not public_key:
                continue
            scheme = item.get("scheme")
            if not isinstance(scheme, str) or not scheme:
                continue
            backend = item.get("backend")
            keys.append(
                {
                    "public_key": bytes(public_key),
                    "scheme": scheme,
                    "fingerprint": item.get("fingerprint") or fingerprint_public(bytes(public_key)),
                    "actor_id": item.get("actor_id"),
                    "backend": backend if isinstance(backend, str) else None,
                    "non_production": bool(item.get("non_production"))
                    or backend == "reference"
                    or item.get("backend") == "reference",
                }
            )
        elif isinstance(item, (str, Path)):
            info = load_public_key(item)
            backend = info.get("backend")
            keys.append(
                {
                    "public_key": bytes(info["public_key"]),
                    "scheme": info["scheme"],
                    "fingerprint": info["fingerprint"],
                    "actor_id": info.get("actor_id"),
                    "backend": backend if isinstance(backend, str) else None,
                    "non_production": bool(info.get("non_production"))
                    or backend == "reference",
                }
            )
    return keys


def verify_bytes(
    message: bytes,
    signature: Any,
    trusted_keys: Any,
    *,
    allow_reference: bool = True,
    context: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify a signature record against trusted public keys, fail-closed.

    Returns a detail dict with ``valid`` plus a ``reason``.  Unknown keys,
    malformed signatures, disallowed reference cryptography, and unavailable
    optional backends all produce ``valid: False`` instead of raising.
    """
    raw = _as_message(message)
    result: dict[str, Any] = {
        "valid": False,
        "reason": "unsupported",
        "scheme": None,
        "backend": None,
        "key_fingerprint": None,
        "actor_id": None,
        "non_production": False,
    }
    if not isinstance(signature, dict):
        result["reason"] = "malformed_signature"
        return result
    for key in SIGNATURE_RECORD_KEYS:
        if not isinstance(signature.get(key), str) or not signature.get(key):
            result["reason"] = "malformed_signature"
            return result
    scheme = str(signature["scheme"])
    fingerprint = str(signature["key_fingerprint"])
    result["scheme"] = scheme
    result["backend"] = signature.get("backend")
    result["key_fingerprint"] = fingerprint
    result["non_production"] = bool(signature.get("non_production")) or signature.get("backend") == "reference"
    try:
        trusted = _normalize_trusted_keys(trusted_keys)
    except SignatureError as exc:
        result["reason"] = f"trusted_key_invalid: {exc}"
        return result
    candidates = [
        key
        for key in trusted
        if key["fingerprint"] == fingerprint and key["scheme"] == scheme
    ]
    if not candidates:
        result["reason"] = "unknown_key"
        return result
    candidate = candidates[0]
    result["actor_id"] = candidate.get("actor_id")
    # A trusted key can be known to come from the reference backend even when a
    # caller lies about the signature metadata; either source marks the signature
    # non-production.
    if candidate.get("non_production"):
        result["non_production"] = True
    try:
        signature_bytes = decode_signature_b64(signature.get("signature_b64"))
    except SignatureError as exc:
        result["reason"] = f"malformed_signature: {exc}"
        return result
    if result["non_production"] and not allow_reference:
        result["reason"] = "reference_crypto_disallowed"
        return result
    if scheme == ED25519_SCHEME:
        if not pqc_backend.ed25519_available():
            result["reason"] = "ed25519_unavailable"
            return result
        try:
            valid = bool(pqc_backend.ed25519_verify(candidate["public_key"], raw, signature_bytes))
        except PQCryptoError as exc:
            result["reason"] = f"verification_error: {exc}"
            return result
        result["reason"] = "ok" if valid else "invalid_signature"
        result["valid"] = valid
        return result
    if not scheme.startswith("ml-dsa-"):
        result["reason"] = "unsupported_scheme"
        return result
    # Reference-signed records never get verified with a hidden reference fallback in strict mode.
    if signature.get("backend") == "reference" and not allow_reference:
        result["reason"] = "reference_crypto_disallowed"
        return result
    ctx = _context_bytes(context)
    try:
        valid = bool(
            pqc_backend.verify(
                scheme,
                candidate["public_key"],
                raw,
                signature_bytes,
                ctx=ctx,
                backend="auto",
            )
        )
    except PQCryptoError as exc:
        result["reason"] = f"verification_error: {exc}"
        return result
    except Exception as exc:  # noqa: BLE001 - malformed key/signature data
        result["reason"] = f"verification_error: {exc}"
        return result
    result["reason"] = "ok" if valid else "invalid_signature"
    result["valid"] = valid
    return result


def require_verified(
    message: bytes,
    signature: Any,
    trusted_keys: Any,
    *,
    allow_reference: bool = True,
    context: str | bytes | None = None,
    label: str = "signature",
) -> dict[str, Any]:
    result = verify_bytes(
        message,
        signature,
        trusted_keys,
        allow_reference=allow_reference,
        context=context,
    )
    if not result["valid"]:
        raise SignatureError(
            f"{label} verification failed: {result['reason']}",
            code=f"signature_{result['reason']}" if result["reason"] in ("unknown_key",) else "signature_invalid",
        )
    return result


def keygen(
    out_dir: str | Path,
    *,
    scheme: str = "auto",
    name: str = "identity",
    overwrite: bool = False,
    encrypt: bool = False,
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Generate an identity keypair via the hardened key writers in ``pqc_ops``.

    ``scheme='auto'`` prefers Ed25519 when the optional ``cryptography`` package
    is available and otherwise selects reference ``ml-dsa-44`` (explicitly
    marked non-production in the returned report).
    """
    selected = (scheme or "auto").strip().lower()
    if selected == "auto":
        selected = ED25519_SCHEME if pqc_backend.ed25519_available() else "ml-dsa-44"
    try:
        if selected == ED25519_SCHEME:
            result = pqc_ops.write_ed25519_keypair(
                out_dir,
                name=name,
                overwrite=overwrite,
                encrypt=encrypt,
                passphrase=passphrase,
            )
            result["key_kind"] = ED25519_SCHEME
            result["non_production"] = False
            return result
        if not selected.startswith("ml-dsa-"):
            raise SignatureError(
                "identity key scheme must be 'auto', 'ed25519', or an ML-DSA scheme "
                "(ml-dsa-44, ml-dsa-65, ml-dsa-87)"
            )
        result = pqc_ops.write_keypair(
            out_dir,
            selected,
            name=name,
            overwrite=overwrite,
            encrypt=encrypt,
            passphrase=passphrase,
        )
        result["key_kind"] = "ml-dsa"
        result["non_production"] = result.get("backend") == "reference"
        if result["non_production"]:
            result["warning"] = (
                "reference ML-DSA is non-production; governed publication rejects it unless "
                "governance.allow_reference_signatures=true"
            )
        return result
    except PQCryptoError as exc:
        raise SignatureError(str(exc), code="keygen_failed") from exc


__all__ = [
    "ED25519_SCHEME",
    "SignatureError",
    "decode_signature_b64",
    "fingerprint_public",
    "keygen",
    "load_public_key",
    "load_secret_key",
    "require_verified",
    "sign_bytes",
    "verify_bytes",
]

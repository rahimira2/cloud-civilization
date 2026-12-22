"""High-level post-quantum operations: keys, addresses, signatures, envelopes, and signed Work Orders.

The low-level primitives and backend selection live in :mod:`civilization.pqc_backend`;
this module adds file formats and canonical payloads so the CLI, Builder, and Publisher
can use post-quantum keys and signatures with real files instead of only in-memory bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import pqc_backend, pqcrypto
from .common import now, write_json
from .pqcrypto import SCHEME_INFO, PQCryptoError

KEY_FORMAT = "cloud-civilization/pqc-key/v1"
WORKORDER_SIGNATURE_FORMAT = "cloud-civilization/workorder-signature/v1"
WORKORDER_SIGNING_FORMAT = "cloud-civilization/workorder-signing/v1"
WORKORDER_CONTEXT = b"cloud-civilization/workorder/v1"
TRUSTED_WORKORDER_PUBKEY_ENV = "CLOUD_CIVILIZATION_WORKORDER_PUBKEY"
SIGNATURE_SCHEMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "pq-ots")
WORKORDER_SIGNATURE_SCHEMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

__all__ = [
    "KEY_FORMAT",
    "SIGNATURE_SCHEMES",
    "TRUSTED_WORKORDER_PUBKEY_ENV",
    "WORKORDER_CONTEXT",
    "WORKORDER_SIGNATURE_FORMAT",
    "WORKORDER_SIGNATURE_SCHEMES",
    "WORKORDER_SIGNING_FORMAT",
    "address_for_key",
    "decode_address_info",
    "decrypt_file",
    "encrypt_file",
    "fingerprint",
    "load_key",
    "read_input_bytes",
    "resolve_trusted_pubkey",
    "sign_file",
    "sign_workorder_file",
    "verify_file",
    "verify_workorder_file",
    "verify_workorder_order",
    "workorder_signing_digest",
    "write_keypair",
]


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise PQCryptoError(f"key field '{field}' must be base64 text")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise PQCryptoError(f"key field '{field}' is not valid base64") from exc


def fingerprint(public_key: bytes) -> str:
    """Return a stable SHA3-256 fingerprint for a public key."""
    return "sha3-256:" + hashlib.sha3_256(bytes(public_key)).hexdigest()


def _read_json_file(path: str | Path, label: str = "JSON file") -> Any:
    file_path = Path(path).expanduser().resolve()
    try:
        raw = file_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PQCryptoError(f"cannot read {label} {file_path}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PQCryptoError(f"{label} is not valid JSON ({file_path}): {exc}") from exc


def _key_paths(out_dir: str | Path, name: str) -> tuple[Path, Path]:
    if not isinstance(name, str) or not _NAME_RE.match(name) or name in (".", ".."):
        raise PQCryptoError("key name must contain only letters, digits, '.', '_', or '-'")
    directory = Path(out_dir).expanduser().resolve()
    return directory / f"{name}.public.json", directory / f"{name}.secret.json"


def write_keypair(
    out_dir: str | Path,
    scheme: str,
    *,
    backend: str = "auto",
    name: str | None = None,
    seed: bytes | None = None,
    hrp: str = "pqc",
    overwrite: bool = False,
) -> dict[str, Any]:
    """Generate a PQC keypair and write public/secret JSON key files."""
    if scheme not in SCHEME_INFO:
        raise PQCryptoError(f"Unknown scheme: {scheme}")
    name = name or scheme
    public_path, secret_path = _key_paths(out_dir, name)
    if not overwrite and (public_path.exists() or secret_path.exists()):
        raise PQCryptoError(
            f"key file already exists under {public_path.parent} for '{name}' (pass --force to overwrite)"
        )
    resolved = pqc_backend.resolve_backend(backend, scheme=scheme, seed=seed)
    public_key, secret_key = pqc_backend.generate_keypair(scheme, seed=seed, backend=resolved)
    info = SCHEME_INFO[scheme]
    if len(public_key) != info["public_key_size"] or len(secret_key) != info["secret_key_size"]:
        raise PQCryptoError(f"backend '{resolved}' returned unexpected {scheme} key sizes")
    address = pqcrypto.derive_address(public_key, scheme, hrp=hrp)
    public_doc = {
        "format": KEY_FORMAT,
        "kind": "public",
        "scheme": scheme,
        "backend": resolved,
        "public_key": _b64encode(public_key),
        "address": address,
        "address_hrp": hrp,
        "fingerprint": fingerprint(public_key),
        "created_at": now(),
    }
    secret_doc = {
        "format": KEY_FORMAT,
        "kind": "secret",
        "scheme": scheme,
        "backend": resolved,
        "public_key": _b64encode(public_key),
        "secret_key": _b64encode(secret_key),
        "address": address,
        "address_hrp": hrp,
        "fingerprint": fingerprint(public_key),
        "created_at": now(),
    }
    public_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(public_path, public_doc)
    write_json(secret_path, secret_doc)
    try:
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return {
        "status": "ok",
        "action": "keygen",
        "scheme": scheme,
        "backend": resolved,
        "name": name,
        "public_key_path": str(public_path),
        "secret_key_path": str(secret_path),
        "address": address,
        "fingerprint": fingerprint(public_key),
        "public_key_size": len(public_key),
        "secret_key_size": len(secret_key),
    }


def load_key(
    path: str | Path,
    expect: str = "public",
    *,
    scheme: str | None = None,
) -> dict[str, Any]:
    """Load a JSON key file written by ``write_keypair`` or a raw key file.

    Raw binary keys require *scheme* so the expected size is known.
    """
    if expect not in ("public", "secret"):
        raise PQCryptoError(f"invalid key expectation: {expect}")
    key_path = Path(path).expanduser().resolve()
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        raise PQCryptoError(f"cannot read key file {key_path}: {exc}") from exc
    if not raw.strip():
        raise PQCryptoError(f"key file is empty: {key_path}")

    head = raw.lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:].lstrip()
    if head[:1] == b"{":
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PQCryptoError(f"key file is not valid JSON ({key_path}): {exc}") from exc
        if not isinstance(doc, dict):
            raise PQCryptoError(f"key file must contain a JSON object: {key_path}")
        if "format" in doc and doc["format"] != KEY_FORMAT:
            raise PQCryptoError(f"unsupported key format: {doc['format']!r}")
        doc_kind = doc.get("kind")
        if doc_kind is not None and doc_kind != expect:
            raise PQCryptoError(
                f"expected a {expect} key but {key_path} contains a {doc_kind} key"
            )
        doc_scheme = doc.get("scheme")
        if not isinstance(doc_scheme, str) or doc_scheme not in SCHEME_INFO:
            raise PQCryptoError(f"key file has an unknown scheme: {doc_scheme!r}")
        if scheme is not None and scheme != doc_scheme:
            raise PQCryptoError(
                f"key scheme '{doc_scheme}' does not match requested scheme '{scheme}'"
            )
        info = SCHEME_INFO[doc_scheme]
        public_key = _b64decode(doc.get("public_key"), "public_key") if "public_key" in doc else None
        secret_key = _b64decode(doc.get("secret_key"), "secret_key") if "secret_key" in doc else None
        if expect == "public":
            if public_key is None:
                raise PQCryptoError(f"public key file is missing 'public_key': {key_path}")
        else:
            if secret_key is None:
                raise PQCryptoError(f"secret key file is missing 'secret_key': {key_path}")
            if len(secret_key) != info["secret_key_size"]:
                raise PQCryptoError(
                    f"{doc_scheme} secret key must be {info['secret_key_size']} bytes "
                    f"(got {len(secret_key)})"
                )
        if public_key is not None and len(public_key) != info["public_key_size"]:
            raise PQCryptoError(
                f"{doc_scheme} public key must be {info['public_key_size']} bytes "
                f"(got {len(public_key)})"
            )
        stored_fingerprint = doc.get("fingerprint")
        if public_key is not None and stored_fingerprint is not None:
            actual = fingerprint(public_key)
            if stored_fingerprint != actual:
                raise PQCryptoError(f"public key fingerprint mismatch in {key_path}")
        stored_address = doc.get("address")
        if public_key is not None and isinstance(stored_address, str) and stored_address:
            address_hrp = doc.get("address_hrp") or "pqc"
            try:
                matches = pqcrypto.verify_address(public_key, stored_address, doc_scheme, hrp=address_hrp)
            except PQCryptoError:
                matches = False
            if not matches:
                raise PQCryptoError(f"public key address mismatch in {key_path}")
        return {
            "path": str(key_path),
            "scheme": doc_scheme,
            "kind": expect,
            "public_key": public_key,
            "secret_key": secret_key,
            "address": stored_address,
            "address_hrp": doc.get("address_hrp") or "pqc",
            "fingerprint": fingerprint(public_key) if public_key is not None else None,
            "backend": doc.get("backend"),
        }

    if scheme is None or scheme not in SCHEME_INFO:
        raise PQCryptoError(
            f"raw key file {key_path} requires --scheme with one of: {', '.join(sorted(SCHEME_INFO))}"
        )
    info = SCHEME_INFO[scheme]
    field = "public_key" if expect == "public" else "secret_key"
    expected_size = info["public_key_size"] if expect == "public" else info["secret_key_size"]
    if len(raw) != expected_size:
        raise PQCryptoError(
            f"raw {scheme} {field.replace('_', ' ')} must be {expected_size} bytes (got {len(raw)})"
        )
    public_key = raw if expect == "public" else None
    secret_key = raw if expect == "secret" else None
    return {
        "path": str(key_path),
        "scheme": scheme,
        "kind": expect,
        "public_key": public_key,
        "secret_key": secret_key,
        "address": None,
        "address_hrp": "pqc",
        "fingerprint": fingerprint(public_key) if public_key is not None else None,
        "backend": None,
    }


def read_input_bytes(path: str | Path) -> bytes:
    """Read bytes from a file, or from stdin when *path* is ``-``."""
    if str(path) == "-":
        return sys.stdin.buffer.read()
    file_path = Path(path).expanduser().resolve()
    try:
        return file_path.read_bytes()
    except OSError as exc:
        raise PQCryptoError(f"cannot read input file {file_path}: {exc}") from exc


def _write_output_bytes(path: str | Path, data: bytes, *, private: bool = False) -> Path:
    out_path = Path(path).expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    if private:
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
    return out_path


def _context_bytes(context: str | bytes | None, scheme: str) -> bytes:
    if context is None:
        ctx = b""
    elif isinstance(context, str):
        ctx = context.encode("utf-8")
    elif isinstance(context, (bytes, bytearray)):
        ctx = bytes(context)
    else:
        raise PQCryptoError("context must be text or bytes")
    if scheme == "pq-ots" and ctx:
        raise PQCryptoError("pq-ots does not support a signature context")
    if scheme in WORKORDER_SIGNATURE_SCHEMES and len(ctx) > 255:
        raise PQCryptoError("ML-DSA context must be at most 255 bytes")
    return ctx


def sign_file(
    input_path: str | Path,
    output_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    context: str | bytes = "",
    backend: str = "auto",
) -> dict[str, Any]:
    """Sign a file with an ML-DSA or pq-ots secret key and write raw signature bytes."""
    key = load_key(key_path, expect="secret", scheme=scheme)
    key_scheme = key["scheme"]
    if key_scheme not in SIGNATURE_SCHEMES:
        raise PQCryptoError(f"scheme '{key_scheme}' does not support signing")
    ctx = _context_bytes(context, key_scheme)
    message = read_input_bytes(input_path)
    resolved = pqc_backend.resolve_backend(backend, scheme=key_scheme, deterministic=True)
    signature = pqc_backend.sign(
        key_scheme, key["secret_key"], message, ctx=ctx, deterministic=True, backend=resolved
    )
    out_path = _write_output_bytes(output_path, signature)
    return {
        "status": "ok",
        "action": "sign",
        "scheme": key_scheme,
        "backend": resolved,
        "signature_path": str(out_path),
        "signature_size": len(signature),
        "message_size": len(message),
        "context": ctx.decode("utf-8", errors="replace"),
        "public_key_fingerprint": key["fingerprint"],
    }


def verify_file(
    input_path: str | Path,
    signature_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    context: str | bytes = "",
    backend: str = "auto",
) -> dict[str, Any]:
    """Verify a raw signature file over an input file using a public key."""
    key = load_key(key_path, expect="public", scheme=scheme)
    key_scheme = key["scheme"]
    if key_scheme not in SIGNATURE_SCHEMES:
        raise PQCryptoError(f"scheme '{key_scheme}' does not support signature verification")
    ctx = _context_bytes(context, key_scheme)
    message = read_input_bytes(input_path)
    sig_path = Path(signature_path).expanduser().resolve()
    try:
        signature = sig_path.read_bytes()
    except OSError as exc:
        raise PQCryptoError(f"cannot read signature file {sig_path}: {exc}") from exc
    resolved = pqc_backend.resolve_backend(backend, scheme=key_scheme)
    valid = pqc_backend.verify(
        key_scheme, key["public_key"], message, signature, ctx=ctx, backend=resolved
    )
    return {
        "status": "ok" if valid else "invalid",
        "action": "verify",
        "valid": bool(valid),
        "scheme": key_scheme,
        "backend": resolved,
        "signature_path": str(sig_path),
        "signature_size": len(signature),
        "message_size": len(message),
        "context": ctx.decode("utf-8", errors="replace"),
        "public_key_fingerprint": key["fingerprint"],
    }


def address_for_key(
    key_path: str | Path,
    *,
    scheme: str | None = None,
    hrp: str = "pqc",
) -> dict[str, Any]:
    """Derive a versioned post-quantum address from a public key file."""
    key = load_key(key_path, expect="public", scheme=scheme)
    address = pqcrypto.derive_address(key["public_key"], key["scheme"], hrp=hrp)
    decoded = pqcrypto.decode_address(address, hrp=hrp)
    return {
        "status": "ok",
        "action": "address",
        "scheme": key["scheme"],
        "address": address,
        "hrp": hrp,
        "public_key_fingerprint": key["fingerprint"],
        "decoded": decoded,
    }


def decode_address_info(address: str, hrp: str = "pqc") -> dict[str, Any]:
    """Validate and decode an address string."""
    decoded = pqcrypto.decode_address(address, hrp=hrp)
    return {
        "status": "ok",
        "action": "address-decode",
        "address": address,
        "hrp": hrp,
        "scheme": decoded["scheme"],
        "decoded": decoded,
    }


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    aad: str | bytes = "",
    backend: str = "auto",
    aead: str = "auto",
) -> dict[str, Any]:
    """Encrypt a file to a KEM public key and write a JSON envelope."""
    key = load_key(key_path, expect="public", scheme=scheme)
    key_scheme = key["scheme"]
    if key_scheme not in pqc_backend.KEM_SCHEMES:
        raise PQCryptoError(f"scheme '{key_scheme}' is not a KEM; use hybrid-kem or ml-kem-768")
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else bytes(aad)
    plaintext = read_input_bytes(input_path)
    envelope = pqc_backend.encrypt(
        plaintext,
        key["public_key"],
        scheme=key_scheme,
        aad=aad_bytes,
        backend=backend,
        aead=aead,
    )
    out_path = Path(output_path).expanduser().resolve()
    write_json(out_path, envelope)
    ciphertext_size = len(
        _b64decode(envelope.get("ciphertext") or envelope.get("sealed"), "ciphertext")
    )
    return {
        "status": "ok",
        "action": "encrypt",
        "output": str(out_path),
        "scheme": key_scheme,
        "backend": envelope["backend"],
        "aead": envelope["aead"],
        "plaintext_size": len(plaintext),
        "ciphertext_size": ciphertext_size,
        "public_key_fingerprint": key["fingerprint"],
    }


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key_path: str | Path,
    *,
    aad: str | bytes = "",
    backend: str = "auto",
) -> dict[str, Any]:
    """Decrypt a JSON envelope with a KEM secret key and write the plaintext file."""
    envelope = _read_json_file(input_path, "envelope")
    if not isinstance(envelope, dict):
        raise PQCryptoError("envelope must be a JSON object")
    scheme = envelope.get("scheme")
    if scheme not in pqc_backend.KEM_SCHEMES:
        raise PQCryptoError(f"envelope scheme is not a KEM: {scheme!r}")
    key = load_key(key_path, expect="secret", scheme=scheme)
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else bytes(aad)
    plaintext = pqc_backend.decrypt(envelope, key["secret_key"], aad=aad_bytes, backend=backend)
    out_path = _write_output_bytes(output_path, plaintext)
    return {
        "status": "ok",
        "action": "decrypt",
        "output": str(out_path),
        "scheme": scheme,
        "backend": envelope.get("backend"),
        "aead": envelope.get("aead"),
        "plaintext_size": len(plaintext),
        "public_key_fingerprint": key["fingerprint"],
    }


def _canonical_json_bytes(value: Any) -> bytes:
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise PQCryptoError(f"cannot canonicalize Work Order JSON: {exc}") from exc
    return text.encode("utf-8")


def workorder_signing_digest(order: dict[str, Any], base_dir: str | Path | None = None) -> bytes:
    """Return the SHA-256 digest that binds a Work Order and its ``from`` templates."""
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    payload = {key: value for key, value in order.items() if key != "signature"}
    files = payload.get("files", [])
    from_digests: dict[str, str] = {}
    if isinstance(files, list):
        for entry in files:
            if not isinstance(entry, dict):
                continue
            source_ref = entry.get("from")
            if not isinstance(source_ref, str):
                continue
            source = Path(source_ref)
            if not source.is_absolute():
                if base_dir is None:
                    raise PQCryptoError(
                        "base_dir is required to sign or verify a Work Order with 'from' templates"
                    )
                source = Path(base_dir) / source
            try:
                data = source.read_bytes()
            except OSError as exc:
                raise PQCryptoError(
                    f"Work Order template not found or unreadable: {source_ref} ({exc})"
                ) from exc
            from_digests[source_ref] = hashlib.sha256(data).hexdigest()
    wrapper = {
        "format": WORKORDER_SIGNING_FORMAT,
        "workorder": payload,
        "from_digests": dict(sorted(from_digests.items())),
    }
    return hashlib.sha256(_canonical_json_bytes(wrapper)).digest()


def sign_workorder_file(
    workorder_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    backend: str = "auto",
) -> dict[str, Any]:
    """Sign a Work Order file in place with an ML-DSA secret key."""
    order_path = Path(workorder_path).expanduser().resolve()
    order = _read_json_file(order_path, "Work Order")
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    key = load_key(key_path, expect="secret", scheme=scheme)
    key_scheme = key["scheme"]
    if key_scheme not in WORKORDER_SIGNATURE_SCHEMES:
        raise PQCryptoError(
            f"Work Orders must be signed with one of: {', '.join(WORKORDER_SIGNATURE_SCHEMES)}"
        )
    digest = workorder_signing_digest(order, base_dir=order_path.parent)
    resolved = pqc_backend.resolve_backend(backend, scheme=key_scheme, deterministic=True)
    signature = pqc_backend.sign(
        key_scheme,
        key["secret_key"],
        digest,
        ctx=WORKORDER_CONTEXT,
        deterministic=True,
        backend=resolved,
    )
    signed_at = now()
    order["signature"] = {
        "format": WORKORDER_SIGNATURE_FORMAT,
        "scheme": key_scheme,
        "backend": resolved,
        "context": WORKORDER_CONTEXT.decode("ascii"),
        "public_key_fingerprint": key["fingerprint"],
        "value": _b64encode(signature),
        "signed_at": signed_at,
    }
    write_json(order_path, order)
    return {
        "status": "ok",
        "action": "sign-workorder",
        "workorder": str(order_path),
        "scheme": key_scheme,
        "backend": resolved,
        "public_key_fingerprint": key["fingerprint"],
        "signature_size": len(signature),
        "signed_at": signed_at,
    }


def verify_workorder_order(
    order: dict[str, Any],
    public_key: bytes,
    *,
    key_scheme: str,
    base_dir: str | Path | None = None,
    backend: str = "auto",
) -> dict[str, Any]:
    """Verify a signed Work Order dict against a trusted ML-DSA public key."""
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    signature = order.get("signature")
    if not isinstance(signature, dict):
        raise PQCryptoError("Work Order is not signed (missing 'signature' object)")
    if signature.get("format") != WORKORDER_SIGNATURE_FORMAT:
        raise PQCryptoError(f"unsupported Work Order signature format: {signature.get('format')!r}")
    if signature.get("context") not in (None, WORKORDER_CONTEXT.decode("ascii")):
        raise PQCryptoError(f"unsupported Work Order signature context: {signature.get('context')!r}")
    sig_scheme = signature.get("scheme")
    if sig_scheme not in WORKORDER_SIGNATURE_SCHEMES:
        raise PQCryptoError(f"Work Order signature scheme is not allowed: {sig_scheme!r}")
    if sig_scheme != key_scheme:
        raise PQCryptoError(
            f"Work Order signature scheme '{sig_scheme}' does not match trusted key scheme '{key_scheme}'"
        )
    info = SCHEME_INFO[key_scheme]
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != info["public_key_size"]:
        raise PQCryptoError(
            f"trusted {key_scheme} public key must be {info['public_key_size']} bytes"
        )
    actual_fingerprint = fingerprint(public_key)
    stored_fingerprint = signature.get("public_key_fingerprint")
    if stored_fingerprint is not None and stored_fingerprint != actual_fingerprint:
        raise PQCryptoError(
            "Work Order was signed by a different key (public key fingerprint mismatch)"
        )
    sig_bytes = _b64decode(signature.get("value"), "signature.value")
    if len(sig_bytes) != info["signature_size"]:
        raise PQCryptoError(
            f"Work Order signature must be {info['signature_size']} bytes (got {len(sig_bytes)})"
        )
    digest = workorder_signing_digest(order, base_dir=base_dir)
    resolved = pqc_backend.resolve_backend(backend, scheme=sig_scheme)
    valid = pqc_backend.verify(
        sig_scheme,
        bytes(public_key),
        digest,
        sig_bytes,
        ctx=WORKORDER_CONTEXT,
        backend=resolved,
    )
    if not valid:
        raise PQCryptoError(
            "Work Order signature is invalid (tampered Work Order/templates or wrong key)"
        )
    return {
        "status": "verified",
        "action": "verify-workorder",
        "scheme": sig_scheme,
        "backend": resolved,
        "public_key_fingerprint": actual_fingerprint,
        "signed_at": signature.get("signed_at"),
    }


def verify_workorder_file(
    workorder_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    backend: str = "auto",
) -> dict[str, Any]:
    """Verify a signed Work Order file against a trusted public key file."""
    order_path = Path(workorder_path).expanduser().resolve()
    order = _read_json_file(order_path, "Work Order")
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    key = load_key(key_path, expect="public", scheme=scheme)
    result = verify_workorder_order(
        order,
        key["public_key"],
        key_scheme=key["scheme"],
        base_dir=order_path.parent,
        backend=backend,
    )
    result["workorder"] = str(order_path)
    result["trusted_key"] = str(Path(key_path).expanduser().resolve())
    return result


def resolve_trusted_pubkey(explicit: str | os.PathLike[str] | None = None) -> str | None:
    """Resolve an explicit trusted Work Order public key or the environment variable."""
    if explicit:
        return str(explicit)
    value = os.environ.get(TRUSTED_WORKORDER_PUBKEY_ENV, "").strip()
    return value or None

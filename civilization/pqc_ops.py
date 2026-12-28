"""High-level post-quantum operations: keys, addresses, signatures, envelopes, and signed Work Orders.

The low-level primitives and backend selection live in :mod:`civilization.pqc_backend`;
this module adds file formats and canonical payloads so the CLI, Builder, and Publisher
can use post-quantum keys and signatures with real files instead of only in-memory bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import pqc_backend, pqcrypto
from .common import MAX_JSON_NESTING_DEPTH, check_json_nesting_depth, now
from .pqcrypto import SCHEME_INFO, PQCryptoError

KEY_FORMAT = "cloud-civilization/pqc-key/v1"
KEY_FORMAT_V2 = "cloud-civilization/pqc-key/v2"
ED25519_KEY_FORMAT = "cloud-civilization/ed25519-key/v1"
ED25519_KEY_FORMAT_V2 = "cloud-civilization/ed25519-key/v2"
ED25519_SCHEME = "ed25519"
ED25519_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64
KEY_PASSPHRASE_ENV = "CLOUD_CIVILIZATION_KEY_PASSPHRASE"
KEY_KDF_MODES = ("scrypt", "argon2id")
KEY_ENCRYPTION_ALGORITHM = "aes-256-gcm"
MAX_KEY_FILE_BYTES = 64 * 1024
MAX_SIGNATURE_FILE_BYTES = 16 * 1024
MAX_ENVELOPE_FILE_BYTES = 64 * 1024 * 1024
MAX_WORKORDER_FILE_BYTES = 16 * 1024 * 1024
SCRYPT_DEFAULT_PARAMS = {"n": 2 ** 15, "r": 8, "p": 1}
ARGON2_DEFAULT_PARAMS = {"memory_cost": 65536, "time_cost": 3, "parallelism": 1}
KEY_SALT_BYTES = 16
KEY_NONCE_BYTES = 12
WORKORDER_SIGNATURE_FORMAT = "cloud-civilization/workorder-signature/v1"
WORKORDER_SIGNATURE_FORMAT_V2 = "cloud-civilization/workorder-signature/v2"
WORKORDER_SIGNATURE_FORMATS = (WORKORDER_SIGNATURE_FORMAT, WORKORDER_SIGNATURE_FORMAT_V2)
WORKORDER_SIGNING_FORMAT = "cloud-civilization/workorder-signing/v1"
WORKORDER_CONTEXT = b"cloud-civilization/workorder/v1"
WORKORDER_ED25519_CONTEXT = b"cloud-civilization/workorder/ed25519/v1"
TRUSTED_WORKORDER_PUBKEY_ENV = "CLOUD_CIVILIZATION_WORKORDER_PUBKEY"
TRUSTED_WORKORDER_ED25519_PUBKEY_ENV = "CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY"
SIGNATURE_SCHEMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "pq-ots")
WORKORDER_SIGNATURE_SCHEMES = ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

__all__ = [
    "ED25519_KEY_FORMAT",
    "ED25519_KEY_FORMAT_V2",
    "ED25519_SCHEME",
    "KEY_FORMAT",
    "KEY_FORMAT_V2",
    "KEY_KDF_MODES",
    "KEY_PASSPHRASE_ENV",
    "SIGNATURE_SCHEMES",
    "TRUSTED_WORKORDER_ED25519_PUBKEY_ENV",
    "TRUSTED_WORKORDER_PUBKEY_ENV",
    "WORKORDER_CONTEXT",
    "WORKORDER_ED25519_CONTEXT",
    "WORKORDER_SIGNATURE_FORMAT",
    "WORKORDER_SIGNATURE_FORMAT_V2",
    "WORKORDER_SIGNATURE_FORMATS",
    "WORKORDER_SIGNATURE_SCHEMES",
    "WORKORDER_SIGNING_FORMAT",
    "address_for_key",
    "decode_address_info",
    "decrypt_file",
    "dpapi_protect",
    "dpapi_unprotect",
    "encrypt_file",
    "fingerprint",
    "load_ed25519_key",
    "load_key",
    "read_input_bytes",
    "resolve_trusted_ed25519_pubkeys",
    "resolve_trusted_pubkey",
    "resolve_trusted_pubkeys",
    "sign_file",
    "sign_workorder_file",
    "verify_file",
    "verify_workorder_file",
    "verify_workorder_order",
    "verify_workorder_order_multi",
    "workorder_signing_digest",
    "write_ed25519_keypair",
    "write_keypair",
]


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(
    value: Any,
    field: str,
    *,
    max_bytes: int | None = None,
    label: str = "key field",
) -> bytes:
    if not isinstance(value, str):
        raise PQCryptoError(f"{label} '{field}' must be base64 text")
    if max_bytes is not None and len(value) > ((max_bytes + 2) // 3) * 4 + 4:
        raise PQCryptoError(f"{label} '{field}' is too large")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise PQCryptoError(f"{label} '{field}' is not valid base64") from exc
    if max_bytes is not None and len(raw) > max_bytes:
        raise PQCryptoError(f"{label} '{field}' is too large")
    return raw


def _is_symlink(path: Path) -> bool:
    try:
        return path.is_symlink() or os.path.islink(str(path))
    except OSError:
        return False


def _reject_symlink(path: Path, action: str) -> None:
    if _is_symlink(path):
        raise PQCryptoError(f"refusing to {action} symlink: {path}")


def _best_effort_zero(buffer: bytearray | None) -> None:
    """Overwrite a mutable buffer (best effort; Python cannot pin memory)."""
    if isinstance(buffer, bytearray):
        for index in range(len(buffer)):
            buffer[index] = 0


def _read_limited_bytes(
    path: str | Path,
    *,
    max_bytes: int,
    label: str,
) -> tuple[Path, bytes]:
    """Read a regular, non-symlink file with a strict upper size bound."""
    raw_path = Path(path).expanduser()
    _reject_symlink(raw_path, f"read {label}")
    resolved = raw_path.resolve()
    _reject_symlink(resolved, f"read {label}")
    try:
        with open(resolved, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise PQCryptoError(f"{label} is not a regular file: {resolved}")
            if info.st_size > max_bytes:
                raise PQCryptoError(
                    f"{label} is too large ({info.st_size} bytes > limit {max_bytes}): {resolved}"
                )
            data = handle.read(max_bytes + 1)
    except PQCryptoError:
        raise
    except OSError as exc:
        raise PQCryptoError(f"cannot read {label} {resolved}: {exc}") from exc
    if len(data) > max_bytes:
        raise PQCryptoError(f"{label} is too large (limit {max_bytes} bytes): {resolved}")
    return resolved, data


_MAX_JSON_DEPTH = MAX_JSON_NESTING_DEPTH


def _reject_excessive_json_nesting(text: str, label: str) -> None:
    try:
        check_json_nesting_depth(text)
    except ValueError as exc:
        raise PQCryptoError(f"{label}: {exc}") from exc


def _strict_json_loads(text: str, label: str) -> Any:
    def reject_constant(token: str) -> Any:
        raise PQCryptoError(f"{label} contains non-standard JSON constant '{token}'")

    def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise PQCryptoError(f"{label} contains duplicate JSON key {key!r}")
            result[key] = value
        return result

    if isinstance(text, str):
        _reject_excessive_json_nesting(text, label)
    try:
        return json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_constant=reject_constant,
        )
    except PQCryptoError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise PQCryptoError(f"{label} is not valid JSON: {exc}") from exc


def _restrict_file_permissions(path: Path) -> None:
    """Best-effort 0600 permissions (POSIX) or restrictive ACL (Windows)."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        if not user:
            return
        try:
            subprocess.run(
                [
                    "icacls",
                    str(path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{user}:F",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        except Exception:  # noqa: BLE001 - best-effort ACL hardening
            pass


def _prepare_output_path(path: str | Path, action: str = "write") -> Path:
    raw_path = Path(path).expanduser()
    _reject_symlink(raw_path, action)
    resolved = raw_path.resolve()
    _reject_symlink(resolved, action)
    return resolved


def _atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    private: bool = False,
    overwrite: bool = True,
) -> Path:
    """Atomically write *data* via a same-directory temp file, rejecting symlinks."""
    out_path = _prepare_output_path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = 0o600 if private else 0o644
    fd, tmp_name = tempfile.mkstemp(
        dir=str(out_path.parent), prefix=out_path.name + ".", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        if not overwrite:
            if os.path.lexists(out_path):
                raise PQCryptoError(f"output file already exists: {out_path}")
            try:
                os.link(tmp_path, out_path)
            except FileExistsError as exc:
                raise PQCryptoError(f"output file already exists: {out_path}") from exc
            except OSError:
                # Hard links may be unavailable; fall back to exclusive create.
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    exclusive_fd = os.open(out_path, flags, mode)
                except FileExistsError as exc:
                    raise PQCryptoError(f"output file already exists: {out_path}") from exc
                except OSError as exc:
                    raise PQCryptoError(f"cannot create {out_path}: {exc}") from exc
                try:
                    with os.fdopen(exclusive_fd, "wb") as handle:
                        handle.write(data)
                        handle.flush()
                        try:
                            os.fsync(handle.fileno())
                        except OSError:
                            pass
                except Exception:
                    try:
                        os.unlink(out_path)
                    except OSError:
                        pass
                    raise
            else:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        else:
            os.replace(tmp_path, out_path)
        if private:
            _restrict_file_permissions(out_path)
        return out_path
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path.exists():
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def fingerprint(public_key: bytes) -> str:
    """Return a stable SHA3-256 fingerprint for a public key."""
    return "sha3-256:" + hashlib.sha3_256(bytes(public_key)).hexdigest()


def _read_json_file(
    path: str | Path,
    label: str = "JSON file",
    *,
    max_bytes: int = MAX_WORKORDER_FILE_BYTES,
) -> tuple[Path, Any]:
    file_path, raw = _read_limited_bytes(path, max_bytes=max_bytes, label=label)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PQCryptoError(f"{label} is not valid UTF-8 ({file_path}): {exc}") from exc
    return file_path, _strict_json_loads(text, f"{label} ({file_path})")


def _key_paths(out_dir: str | Path, name: str) -> tuple[Path, Path]:
    if not isinstance(name, str) or not _NAME_RE.match(name) or name in (".", ".."):
        raise PQCryptoError("key name must contain only letters, digits, '.', '_', or '-'")
    raw_dir = Path(out_dir).expanduser()
    _reject_symlink(raw_dir, "write keys under")
    directory = raw_dir.resolve()
    return directory / f"{name}.public.json", directory / f"{name}.secret.json"


def _key_doc_metadata(
    *,
    format_name: str,
    kind: str,
    scheme: str,
    backend: str,
    public_key_b64: str,
    address: str,
    address_hrp: str,
    key_fingerprint: str,
    created_at: str,
) -> dict[str, Any]:
    return {
        "format": format_name,
        "kind": kind,
        "scheme": scheme,
        "backend": backend,
        "public_key": public_key_b64,
        "address": address,
        "address_hrp": address_hrp,
        "fingerprint": key_fingerprint,
        "created_at": created_at,
    }


def _key_doc_aad(doc: dict[str, Any]) -> bytes:
    fields = (
        "format",
        "kind",
        "scheme",
        "backend",
        "public_key",
        "address",
        "address_hrp",
        "fingerprint",
        "created_at",
    )
    metadata = {field: doc.get(field) for field in fields}
    encryption = doc.get("encryption")
    if isinstance(encryption, dict):
        metadata["encryption"] = {
            key: value for key, value in encryption.items() if key != "ciphertext"
        }
    return json.dumps(
        metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _normalize_kdf_params(kdf: str, params: dict[str, Any] | None) -> dict[str, int]:
    if kdf == "scrypt":
        defaults = SCRYPT_DEFAULT_PARAMS
        allowed = set(defaults)
        source = defaults if params is None else params
        if not isinstance(source, dict):
            raise PQCryptoError("scrypt key file params must be a JSON object")
        extra = set(source) - allowed
        if extra:
            raise PQCryptoError(f"unknown scrypt parameter(s): {', '.join(sorted(extra))}")
        normalized: dict[str, int] = {}
        for key, default in defaults.items():
            value = source.get(key, default)
            if type(value) is not int:
                raise PQCryptoError(f"scrypt parameter '{key}' must be an integer")
            normalized[key] = value
        n, r, p = normalized["n"], normalized["r"], normalized["p"]
        if n < 2 ** 12 or n > 2 ** 20 or n & (n - 1):
            raise PQCryptoError("scrypt parameter 'n' must be a power of two between 4096 and 1048576")
        if not 1 <= r <= 32:
            raise PQCryptoError("scrypt parameter 'r' must be between 1 and 32")
        if not 1 <= p <= 16:
            raise PQCryptoError("scrypt parameter 'p' must be between 1 and 16")
        if 128 * n * r > 512 * 1024 * 1024:
            raise PQCryptoError("scrypt parameters exceed the 512 MiB memory policy limit")
        return normalized
    if kdf == "argon2id":
        defaults = ARGON2_DEFAULT_PARAMS
        allowed = set(defaults)
        source = defaults if params is None else params
        if not isinstance(source, dict):
            raise PQCryptoError("argon2id key file params must be a JSON object")
        extra = set(source) - allowed
        if extra:
            raise PQCryptoError(f"unknown argon2id parameter(s): {', '.join(sorted(extra))}")
        normalized = {}
        for key, default in defaults.items():
            value = source.get(key, default)
            if type(value) is not int:
                raise PQCryptoError(f"argon2id parameter '{key}' must be an integer")
            normalized[key] = value
        memory, time_cost, parallelism = (
            normalized["memory_cost"],
            normalized["time_cost"],
            normalized["parallelism"],
        )
        if not 8 * 1024 <= memory <= 1024 * 1024:
            raise PQCryptoError("argon2id 'memory_cost' must be between 8192 and 1048576 KiB")
        if not 1 <= time_cost <= 20:
            raise PQCryptoError("argon2id 'time_cost' must be between 1 and 20")
        if not 1 <= parallelism <= 16:
            raise PQCryptoError("argon2id 'parallelism' must be between 1 and 16")
        return normalized
    raise PQCryptoError(
        f"unsupported key file KDF: {kdf!r}; supported: {', '.join(KEY_KDF_MODES)}"
    )


def _resolve_passphrase(passphrase: str | bytes | None) -> bytes:
    value: Any = passphrase
    if value is None:
        value = os.environ.get(KEY_PASSPHRASE_ENV)
        if not value:
            raise PQCryptoError(
                "key file is encrypted; provide a passphrase or set "
                f"{KEY_PASSPHRASE_ENV}"
            )
    if isinstance(value, str):
        raw = value.encode("utf-8")
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise PQCryptoError("key passphrase must be text or bytes")
    if not raw:
        raise PQCryptoError("key passphrase must not be empty")
    if len(raw) > 1024:
        raise PQCryptoError("key passphrase is too long (maximum 1024 bytes)")
    return raw


def _derive_key_material(
    kdf: str, password: bytes, salt: bytes, params: dict[str, int]
) -> bytearray:
    try:
        if kdf == "scrypt":
            n, r, p = params["n"], params["r"], params["p"]
            maxmem = max(128 * n * r * 2, 64 * 1024 * 1024)
            derived = hashlib.scrypt(
                password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32
            )
            return bytearray(derived)
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        except Exception:  # noqa: BLE001 - optional newer cryptography API
            try:
                from argon2.low_level import Type, hash_secret_raw
            except Exception as exc:  # noqa: BLE001 - optional argon2 backend
                raise PQCryptoError(
                    "argon2id key files require cryptography>=44 or the optional "
                    "'argon2-cffi' package; use kdf='scrypt' otherwise"
                ) from exc
            derived = hash_secret_raw(
                secret=password,
                salt=salt,
                time_cost=params["time_cost"],
                memory_cost=params["memory_cost"],
                parallelism=params["parallelism"],
                hash_len=32,
                type=Type.ID,
            )
            return bytearray(derived)
        derived = Argon2id(
            salt=salt,
            length=32,
            iterations=params["time_cost"],
            lanes=params["parallelism"],
            memory_cost=params["memory_cost"],
        ).derive(password)
        return bytearray(derived)
    except PQCryptoError:
        raise
    except Exception as exc:  # noqa: BLE001 - KDF/crypto errors
        raise PQCryptoError(f"key derivation failed ({kdf}): {exc}") from exc


def _encrypt_secret_key(
    base_doc: dict[str, Any],
    secret_key: bytes,
    passphrase: str | bytes | None,
    kdf: str,
    *,
    format_name: str = KEY_FORMAT_V2,
) -> dict[str, Any]:
    try:
        from cryptography.exceptions import InvalidTag  # noqa: F401
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:  # noqa: BLE001 - optional dependency
        raise PQCryptoError(
            "encrypted key files require the optional 'cryptography' package "
            "(pip install -e '.[crypto]')"
        ) from exc
    if kdf not in KEY_KDF_MODES:
        raise PQCryptoError(
            f"unsupported KDF {kdf!r}; supported: {', '.join(KEY_KDF_MODES)}"
        )
    password = _resolve_passphrase(passphrase)
    params = _normalize_kdf_params(kdf, None)
    salt = os.urandom(KEY_SALT_BYTES)
    nonce = os.urandom(KEY_NONCE_BYTES)
    doc = dict(base_doc)
    doc["format"] = format_name
    doc["encryption"] = {
        "algorithm": KEY_ENCRYPTION_ALGORITHM,
        "kdf": kdf,
        "salt": _b64encode(salt),
        "nonce": _b64encode(nonce),
        "params": params,
    }
    aad = _key_doc_aad(doc)
    derived = bytearray()
    try:
        derived = _derive_key_material(kdf, password, salt, params)
        try:
            ciphertext = AESGCM(bytes(derived)).encrypt(nonce, bytes(secret_key), aad)
        except Exception as exc:  # noqa: BLE001 - AES-GCM failure
            raise PQCryptoError(f"failed to encrypt secret key: {exc}") from exc
    finally:
        _best_effort_zero(derived)
    doc["encryption"]["ciphertext"] = _b64encode(ciphertext)
    return doc


def _decrypt_key_doc(
    doc: dict[str, Any],
    *,
    key_path: Path,
    info: dict[str, Any],
    passphrase: str | bytes | None,
) -> bytes:
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:  # noqa: BLE001 - optional dependency
        raise PQCryptoError(
            "encrypted key files require the optional 'cryptography' package "
            "(pip install -e '.[crypto]')"
        ) from exc
    encryption = doc.get("encryption")
    if not isinstance(encryption, dict):
        raise PQCryptoError(f"encrypted key file is missing 'encryption' metadata: {key_path}")
    allowed_fields = {"algorithm", "kdf", "salt", "nonce", "params", "ciphertext"}
    unknown = set(encryption) - allowed_fields
    if unknown:
        raise PQCryptoError(
            f"unknown encrypted key field(s) in {key_path}: {', '.join(sorted(unknown))}"
        )
    if encryption.get("algorithm") != KEY_ENCRYPTION_ALGORITHM:
        raise PQCryptoError(
            f"unsupported key encryption algorithm: {encryption.get('algorithm')!r}"
        )
    kdf = encryption.get("kdf")
    if kdf not in KEY_KDF_MODES:
        raise PQCryptoError(f"unsupported key file KDF: {kdf!r}")
    params = _normalize_kdf_params(kdf, encryption.get("params"))
    salt = _b64decode(
        encryption.get("salt"), "encryption.salt",
        max_bytes=KEY_SALT_BYTES, label="encrypted key field",
    )
    if len(salt) != KEY_SALT_BYTES:
        raise PQCryptoError(f"key file salt must be {KEY_SALT_BYTES} bytes: {key_path}")
    nonce = _b64decode(
        encryption.get("nonce"), "encryption.nonce",
        max_bytes=KEY_NONCE_BYTES, label="encrypted key field",
    )
    if len(nonce) != KEY_NONCE_BYTES:
        raise PQCryptoError(f"key file nonce must be {KEY_NONCE_BYTES} bytes: {key_path}")
    ciphertext = _b64decode(
        encryption.get("ciphertext"), "encryption.ciphertext",
        max_bytes=info["secret_key_size"] + 16, label="encrypted key field",
    )
    if len(ciphertext) != info["secret_key_size"] + 16:
        raise PQCryptoError(
            f"encrypted key ciphertext must be {info['secret_key_size'] + 16} bytes "
            f"(got {len(ciphertext)}): {key_path}"
        )
    password = _resolve_passphrase(passphrase)
    aad = _key_doc_aad(doc)
    derived = bytearray()
    try:
        derived = _derive_key_material(kdf, password, salt, params)
        try:
            plaintext = AESGCM(bytes(derived)).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise PQCryptoError(
                f"failed to decrypt key file {key_path}: wrong passphrase or tampered file"
            ) from exc
        except Exception as exc:  # noqa: BLE001 - AES-GCM failure
            raise PQCryptoError(f"failed to decrypt key file {key_path}: {exc}") from exc
    finally:
        _best_effort_zero(derived)
    return plaintext


def dpapi_protect(
    data: bytes, *, entropy: bytes = b"", description: str = "cloud-civilization"
) -> bytes:
    """Best-effort Windows DPAPI encryption for local secret material."""
    if sys.platform != "win32":
        raise PQCryptoError("Windows DPAPI is only available on Windows")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise PQCryptoError("DPAPI data must be non-empty bytes")
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    def _blob(payload: bytes):
        buffer = ctypes.create_string_buffer(payload, len(payload))
        blob = _DataBlob(
            len(payload), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
        )
        return blob, buffer

    data_blob, keep_data = _blob(bytes(data))
    entropy_blob = None
    keep_entropy = None
    entropy_arg = None
    if entropy:
        entropy_blob, keep_entropy = _blob(bytes(entropy))
        entropy_arg = ctypes.byref(entropy_blob)
    out_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(data_blob),
        description,
        entropy_arg,
        None,
        None,
        0x1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(out_blob),
    )
    if not ok:
        raise PQCryptoError(
            f"Windows DPAPI protect failed (error {ctypes.get_last_error()})"
        )
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
        ctypes.memset(keep_data, 0, len(keep_data))
        if keep_entropy is not None:
            ctypes.memset(keep_entropy, 0, len(keep_entropy))


def dpapi_unprotect(data: bytes, *, entropy: bytes = b"") -> bytes:
    """Best-effort Windows DPAPI decryption for :func:`dpapi_protect` blobs."""
    if sys.platform != "win32":
        raise PQCryptoError("Windows DPAPI is only available on Windows")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise PQCryptoError("DPAPI data must be non-empty bytes")
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    def _blob(payload: bytes):
        buffer = ctypes.create_string_buffer(payload, len(payload))
        blob = _DataBlob(
            len(payload), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
        )
        return blob, buffer

    data_blob, keep_data = _blob(bytes(data))
    entropy_blob = None
    keep_entropy = None
    entropy_arg = None
    if entropy:
        entropy_blob, keep_entropy = _blob(bytes(entropy))
        entropy_arg = ctypes.byref(entropy_blob)
    out_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(data_blob),
        None,
        entropy_arg,
        None,
        None,
        0x1,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise PQCryptoError(
            f"Windows DPAPI unprotect failed (error {ctypes.get_last_error()})"
        )
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))
        ctypes.memset(keep_data, 0, len(keep_data))
        if keep_entropy is not None:
            ctypes.memset(keep_entropy, 0, len(keep_entropy))


def write_keypair(
    out_dir: str | Path,
    scheme: str,
    *,
    backend: str = "auto",
    name: str | None = None,
    seed: bytes | None = None,
    hrp: str = "pqc",
    overwrite: bool = False,
    encrypt: bool = False,
    passphrase: str | bytes | None = None,
    kdf: str = "scrypt",
) -> dict[str, Any]:
    """Generate a PQC keypair and write public/secret key files.

    Secret key files are plain v1 JSON by default for backward compatibility.
    Pass ``encrypt=True`` (and a passphrase or ``CLOUD_CIVILIZATION_KEY_PASSPHRASE``)
    to write an authenticated encrypted v2 key file (scrypt or Argon2id +
    AES-256-GCM).
    """
    if scheme not in SCHEME_INFO:
        raise PQCryptoError(f"Unknown scheme: {scheme}")
    name = name or scheme
    public_path, secret_path = _key_paths(out_dir, name)
    _reject_symlink(public_path, "write key file")
    _reject_symlink(secret_path, "write key file")
    if not overwrite and (os.path.lexists(public_path) or os.path.lexists(secret_path)):
        raise PQCryptoError(
            f"key file already exists under {public_path.parent} for '{name}' (pass --force to overwrite)"
        )
    resolved = pqc_backend.resolve_backend(backend, scheme=scheme, seed=seed)
    public_key, secret_key = pqc_backend.generate_keypair(scheme, seed=seed, backend=resolved)
    info = SCHEME_INFO[scheme]
    if len(public_key) != info["public_key_size"] or len(secret_key) != info["secret_key_size"]:
        raise PQCryptoError(f"backend '{resolved}' returned unexpected {scheme} key sizes")
    address = pqcrypto.derive_address(public_key, scheme, hrp=hrp)
    public_b64 = _b64encode(public_key)
    key_fingerprint = fingerprint(public_key)
    created_at = now()
    public_doc = _key_doc_metadata(
        format_name=KEY_FORMAT,
        kind="public",
        scheme=scheme,
        backend=resolved,
        public_key_b64=public_b64,
        address=address,
        address_hrp=hrp,
        key_fingerprint=key_fingerprint,
        created_at=created_at,
    )
    secret_base = _key_doc_metadata(
        format_name=KEY_FORMAT,
        kind="secret",
        scheme=scheme,
        backend=resolved,
        public_key_b64=public_b64,
        address=address,
        address_hrp=hrp,
        key_fingerprint=key_fingerprint,
        created_at=created_at,
    )
    should_encrypt = bool(encrypt or passphrase is not None)
    if should_encrypt:
        secret_doc = _encrypt_secret_key(secret_base, secret_key, passphrase, kdf)
    else:
        secret_doc = dict(secret_base)
        secret_doc["secret_key"] = _b64encode(secret_key)
    public_payload = (
        json.dumps(public_doc, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    secret_payload = (
        json.dumps(secret_doc, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_created = False
    try:
        _atomic_write_bytes(
            public_path, public_payload, private=False, overwrite=overwrite
        )
        public_created = not overwrite
        _atomic_write_bytes(
            secret_path, secret_payload, private=True, overwrite=overwrite
        )
    except Exception:
        if public_created:
            try:
                os.unlink(public_path)
            except OSError:
                pass
        raise
    return {
        "status": "ok",
        "action": "keygen",
        "scheme": scheme,
        "backend": resolved,
        "name": name,
        "public_key_path": str(public_path),
        "secret_key_path": str(secret_path),
        "address": address,
        "fingerprint": key_fingerprint,
        "public_key_size": len(public_key),
        "secret_key_size": len(secret_key),
        "key_format": KEY_FORMAT_V2 if should_encrypt else KEY_FORMAT,
        "encrypted": should_encrypt,
        "kdf": kdf if should_encrypt else None,
    }


def _validate_key_doc(
    doc: dict[str, Any], key_path: Path, expect: str, scheme: str | None
) -> tuple[str, str]:
    if not isinstance(doc, dict):
        raise PQCryptoError(f"key file must contain a JSON object: {key_path}")
    format_name = doc.get("format")
    if format_name not in (KEY_FORMAT, KEY_FORMAT_V2):
        raise PQCryptoError(f"unsupported key format: {format_name!r}")
    if format_name == KEY_FORMAT_V2 and expect != "secret":
        raise PQCryptoError(
            f"v2 key files are encrypted secret keys; cannot load as {expect}: {key_path}"
        )
    doc_kind = doc.get("kind")
    if doc_kind is not None and doc_kind != expect:
        raise PQCryptoError(
            f"expected a {expect} key but {key_path} contains a {doc_kind} key"
        )
    if expect == "secret" and doc_kind != "secret":
        raise PQCryptoError(f"secret key file must set kind='secret': {key_path}")
    doc_scheme = doc.get("scheme")
    if not isinstance(doc_scheme, str) or doc_scheme not in SCHEME_INFO:
        raise PQCryptoError(f"key file has an unknown scheme: {doc_scheme!r}")
    if scheme is not None and scheme != doc_scheme:
        raise PQCryptoError(
            f"key scheme '{doc_scheme}' does not match requested scheme '{scheme}'"
        )
    backend_value = doc.get("backend")
    if backend_value is not None and (
        not isinstance(backend_value, str)
        or backend_value not in ("reference", "pqcrypto", "oqs")
    ):
        raise PQCryptoError(f"key file has an unknown backend: {backend_value!r}")
    return format_name, doc_scheme


def load_key(
    path: str | Path,
    expect: str = "public",
    *,
    scheme: str | None = None,
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Load a JSON key file written by ``write_keypair`` or a raw key file.

    Raw binary keys require *scheme* so the expected size is known.  Encrypted
    v2 secret key files require *passphrase* or ``CLOUD_CIVILIZATION_KEY_PASSPHRASE``.
    """
    if expect not in ("public", "secret"):
        raise PQCryptoError(f"invalid key expectation: {expect}")
    key_path, raw = _read_limited_bytes(
        path, max_bytes=MAX_KEY_FILE_BYTES, label="key file"
    )
    if not raw.strip():
        raise PQCryptoError(f"key file is empty: {key_path}")

    head = raw
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    head = head.lstrip()
    if head[:1] == b"{" or head[:1] == b"[":
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise PQCryptoError(f"key file is not valid UTF-8 ({key_path}): {exc}") from exc
        doc = _strict_json_loads(text, f"key file ({key_path})")
        if not isinstance(doc, dict):
            raise PQCryptoError(f"key file must contain a JSON object: {key_path}")
        format_name, doc_scheme = _validate_key_doc(doc, key_path, expect, scheme)
        info = SCHEME_INFO[doc_scheme]
        public_key = (
            _b64decode(
                doc.get("public_key"),
                "public_key",
                max_bytes=info["public_key_size"],
            )
            if "public_key" in doc
            else None
        )
        if format_name == KEY_FORMAT_V2:
            if public_key is None:
                raise PQCryptoError(
                    f"encrypted key file is missing 'public_key': {key_path}"
                )
            secret_key = _decrypt_key_doc(
                doc, key_path=key_path, info=info, passphrase=passphrase
            )
            if len(secret_key) != info["secret_key_size"]:
                raise PQCryptoError(
                    f"{doc_scheme} secret key must be {info['secret_key_size']} bytes "
                    f"(got {len(secret_key)})"
                )
        else:
            secret_key = (
                _b64decode(
                    doc.get("secret_key"),
                    "secret_key",
                    max_bytes=info["secret_key_size"],
                )
                if "secret_key" in doc
                else None
            )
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
        if stored_fingerprint is not None and not isinstance(stored_fingerprint, str):
            raise PQCryptoError(f"key file fingerprint must be text: {key_path}")
        if public_key is not None and stored_fingerprint is not None:
            actual = fingerprint(public_key)
            if stored_fingerprint != actual:
                raise PQCryptoError(f"public key fingerprint mismatch in {key_path}")
        stored_address = doc.get("address")
        if stored_address is not None and not isinstance(stored_address, str):
            raise PQCryptoError(f"key file address must be text: {key_path}")
        if public_key is not None and isinstance(stored_address, str) and stored_address:
            address_hrp = doc.get("address_hrp") or "pqc"
            if not isinstance(address_hrp, str):
                raise PQCryptoError(f"key file address_hrp must be text: {key_path}")
            try:
                matches = pqcrypto.verify_address(public_key, stored_address, doc_scheme, hrp=address_hrp)
            except PQCryptoError:
                matches = False
            if not matches:
                raise PQCryptoError(f"public key address mismatch in {key_path}")
        encryption = doc.get("encryption")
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
            "encrypted": format_name == KEY_FORMAT_V2,
            "key_format": format_name,
            "kdf": (
                encryption.get("kdf") if isinstance(encryption, dict) else None
            ),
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
        "encrypted": False,
        "key_format": "raw",
        "kdf": None,
    }


def write_ed25519_keypair(
    out_dir: str | Path,
    *,
    name: str = ED25519_SCHEME,
    seed: bytes | None = None,
    overwrite: bool = False,
    encrypt: bool = False,
    passphrase: str | bytes | None = None,
    kdf: str = "scrypt",
) -> dict[str, Any]:
    """Generate an Ed25519 keypair for hybrid Work Order signatures.

    Requires the optional ``cryptography`` package and fails closed otherwise.
    Secret key files support the same v2 encrypted format as PQC keys.
    """
    public_path, secret_path = _key_paths(out_dir, name)
    _reject_symlink(public_path, "write key file")
    _reject_symlink(secret_path, "write key file")
    if not overwrite and (os.path.lexists(public_path) or os.path.lexists(secret_path)):
        raise PQCryptoError(
            f"key file already exists under {public_path.parent} for '{name}' (pass --force to overwrite)"
        )
    public_key, secret_key = pqc_backend.ed25519_generate_keypair(seed)
    key_fingerprint = fingerprint(public_key)
    created_at = now()
    public_doc = {
        "format": ED25519_KEY_FORMAT,
        "kind": "public",
        "scheme": ED25519_SCHEME,
        "backend": "cryptography",
        "public_key": _b64encode(public_key),
        "fingerprint": key_fingerprint,
        "created_at": created_at,
    }
    secret_base = {
        "format": ED25519_KEY_FORMAT,
        "kind": "secret",
        "scheme": ED25519_SCHEME,
        "backend": "cryptography",
        "public_key": _b64encode(public_key),
        "fingerprint": key_fingerprint,
        "created_at": created_at,
    }
    should_encrypt = bool(encrypt or passphrase is not None)
    if should_encrypt:
        secret_doc = _encrypt_secret_key(
            secret_base,
            secret_key,
            passphrase,
            kdf,
            format_name=ED25519_KEY_FORMAT_V2,
        )
    else:
        secret_doc = dict(secret_base)
        secret_doc["secret_key"] = _b64encode(secret_key)
    public_payload = (json.dumps(public_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    secret_payload = (json.dumps(secret_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_created = False
    try:
        _atomic_write_bytes(public_path, public_payload, private=False, overwrite=overwrite)
        public_created = not overwrite
        _atomic_write_bytes(secret_path, secret_payload, private=True, overwrite=overwrite)
    except Exception:
        if public_created:
            try:
                os.unlink(public_path)
            except OSError:
                pass
        raise
    return {
        "status": "ok",
        "action": "keygen-ed25519",
        "scheme": ED25519_SCHEME,
        "backend": "cryptography",
        "name": name,
        "public_key_path": str(public_path),
        "secret_key_path": str(secret_path),
        "fingerprint": key_fingerprint,
        "public_key_size": ED25519_KEY_BYTES,
        "secret_key_size": ED25519_KEY_BYTES,
        "key_format": ED25519_KEY_FORMAT_V2 if should_encrypt else ED25519_KEY_FORMAT,
        "encrypted": should_encrypt,
        "kdf": kdf if should_encrypt else None,
    }


def load_ed25519_key(
    path: str | Path,
    expect: str = "public",
    *,
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Load an Ed25519 key file written by ``write_ed25519_keypair``."""
    if expect not in ("public", "secret"):
        raise PQCryptoError(f"invalid key expectation: {expect}")
    key_path, raw = _read_limited_bytes(path, max_bytes=MAX_KEY_FILE_BYTES, label="Ed25519 key file")
    if not raw.strip():
        raise PQCryptoError(f"Ed25519 key file is empty: {key_path}")
    head = raw
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    head = head.lstrip()
    if head[:1] != b"{":
        raise PQCryptoError(
            f"Ed25519 key files must be JSON objects written by write_ed25519_keypair: {key_path}"
        )
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PQCryptoError(f"Ed25519 key file is not valid UTF-8 ({key_path}): {exc}") from exc
    doc = _strict_json_loads(text, f"Ed25519 key file ({key_path})")
    if not isinstance(doc, dict):
        raise PQCryptoError(f"Ed25519 key file must contain a JSON object: {key_path}")
    format_name = doc.get("format")
    if format_name not in (ED25519_KEY_FORMAT, ED25519_KEY_FORMAT_V2):
        raise PQCryptoError(f"unsupported Ed25519 key format: {format_name!r}")
    if format_name == ED25519_KEY_FORMAT_V2 and expect != "secret":
        raise PQCryptoError(
            f"v2 key files are encrypted secret keys; cannot load as {expect}: {key_path}"
        )
    doc_kind = doc.get("kind")
    if doc_kind is not None and doc_kind != expect:
        raise PQCryptoError(
            f"expected a {expect} key but {key_path} contains a {doc_kind} key"
        )
    if expect == "secret" and doc_kind != "secret":
        raise PQCryptoError(f"secret key file must set kind='secret': {key_path}")
    doc_scheme = doc.get("scheme")
    if doc_scheme != ED25519_SCHEME:
        raise PQCryptoError(
            f"expected an Ed25519 key file but scheme is {doc_scheme!r}: {key_path}"
        )
    public_key: bytes | None = None
    if "public_key" in doc:
        public_key = _b64decode(
            doc.get("public_key"),
            "public_key",
            max_bytes=ED25519_KEY_BYTES,
            label="Ed25519 key field",
        )
        if len(public_key) != ED25519_KEY_BYTES:
            raise PQCryptoError(
                f"Ed25519 public key must be {ED25519_KEY_BYTES} bytes (got {len(public_key)})"
            )
    elif expect == "public":
        raise PQCryptoError(f"Ed25519 public key file is missing 'public_key': {key_path}")
    stored_fingerprint = doc.get("fingerprint")
    if stored_fingerprint is not None:
        if not isinstance(stored_fingerprint, str):
            raise PQCryptoError(f"Ed25519 key file fingerprint must be text: {key_path}")
        if public_key is not None and stored_fingerprint != fingerprint(public_key):
            raise PQCryptoError(f"Ed25519 public key fingerprint mismatch in {key_path}")
    secret_key: bytes | None = None
    if format_name == ED25519_KEY_FORMAT_V2:
        secret_key = _decrypt_key_doc(
            doc,
            key_path=key_path,
            info={"secret_key_size": ED25519_KEY_BYTES},
            passphrase=passphrase,
        )
        if len(secret_key) != ED25519_KEY_BYTES:
            raise PQCryptoError(
                f"Ed25519 secret key must be {ED25519_KEY_BYTES} bytes (got {len(secret_key)})"
            )
    elif expect == "secret":
        if "secret_key" not in doc:
            raise PQCryptoError(f"Ed25519 secret key file is missing 'secret_key': {key_path}")
        secret_key = _b64decode(
            doc.get("secret_key"),
            "secret_key",
            max_bytes=ED25519_KEY_BYTES,
            label="Ed25519 key field",
        )
        if len(secret_key) != ED25519_KEY_BYTES:
            raise PQCryptoError(
                f"Ed25519 secret key must be {ED25519_KEY_BYTES} bytes (got {len(secret_key)})"
            )
    if expect == "secret":
        assert secret_key is not None
        try:
            derived_public = pqc_backend.ed25519_public_from_secret(secret_key)
        except PQCryptoError:
            raise
        if public_key is None:
            public_key = derived_public
            if stored_fingerprint is not None and stored_fingerprint != fingerprint(public_key):
                raise PQCryptoError(f"Ed25519 public key fingerprint mismatch in {key_path}")
        elif not hmac.compare_digest(derived_public, public_key):
            raise PQCryptoError(f"Ed25519 secret key does not match its public key in {key_path}")
    assert public_key is not None
    encryption = doc.get("encryption")
    return {
        "path": str(key_path),
        "scheme": ED25519_SCHEME,
        "kind": expect,
        "public_key": public_key,
        "secret_key": secret_key,
        "fingerprint": fingerprint(public_key),
        "backend": doc.get("backend") or "cryptography",
        "encrypted": format_name == ED25519_KEY_FORMAT_V2,
        "key_format": format_name,
        "kdf": encryption.get("kdf") if isinstance(encryption, dict) else None,
    }


def read_input_bytes(path: str | Path, *, max_bytes: int | None = None) -> bytes:
    """Read bytes from a regular non-symlink file, or from stdin when *path* is ``-``."""
    if str(path) == "-":
        data = sys.stdin.buffer.read(max_bytes + 1) if max_bytes is not None else sys.stdin.buffer.read()
        if max_bytes is not None and len(data) > max_bytes:
            raise PQCryptoError(f"input exceeds size limit ({max_bytes} bytes)")
        return data
    label = "input file"
    if max_bytes is not None:
        _file_path, data = _read_limited_bytes(path, max_bytes=max_bytes, label=label)
        return data
    file_path = Path(path).expanduser()
    _reject_symlink(file_path, f"read {label}")
    resolved = file_path.resolve()
    _reject_symlink(resolved, f"read {label}")
    try:
        with open(resolved, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise PQCryptoError(f"{label} is not a regular file: {resolved}")
            return handle.read()
    except PQCryptoError:
        raise
    except OSError as exc:
        raise PQCryptoError(f"cannot read input file {resolved}: {exc}") from exc


def _write_output_bytes(path: str | Path, data: bytes, *, private: bool = False) -> Path:
    return _atomic_write_bytes(path, data, private=private, overwrite=True)


def _write_json_safe(path: str | Path, data: Any) -> Path:
    payload = (json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8")
    return _atomic_write_bytes(path, payload, overwrite=True)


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
    passphrase: str | bytes | None = None,
    hedged: bool = False,
) -> dict[str, Any]:
    """Sign a file with an ML-DSA or pq-ots secret key and write raw signature bytes.

    Pass ``hedged=True`` to request randomized (hedged) ML-DSA signing. On the
    reference backend the default is deterministic; native ML-DSA implementations
    hedge signatures with fresh randomness regardless of this flag.
    """
    key = load_key(key_path, expect="secret", scheme=scheme, passphrase=passphrase)
    key_scheme = key["scheme"]
    if key_scheme not in SIGNATURE_SCHEMES:
        raise PQCryptoError(f"scheme '{key_scheme}' does not support signing")
    ctx = _context_bytes(context, key_scheme)
    message = read_input_bytes(input_path)
    deterministic = not hedged
    resolved = pqc_backend.resolve_backend(
        backend, scheme=key_scheme, deterministic=deterministic
    )
    signature = pqc_backend.sign(
        key_scheme,
        key["secret_key"],
        message,
        ctx=ctx,
        deterministic=deterministic,
        backend=resolved,
    )
    out_path = _write_output_bytes(output_path, signature)
    actual_hedged = bool(hedged or resolved != "reference")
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
        "hedged": actual_hedged,
        "deterministic": not actual_hedged,
        "hedging_note": (
            "native ML-DSA signing is hedged with fresh randomness"
            if resolved != "reference"
            else ("hedged signing requested" if hedged else "reference deterministic signing")
        ),
    }


def verify_file(
    input_path: str | Path,
    signature_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    context: str | bytes = "",
    backend: str = "auto",
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify a raw signature file over an input file using a public key."""
    key = load_key(key_path, expect="public", scheme=scheme, passphrase=passphrase)
    key_scheme = key["scheme"]
    if key_scheme not in SIGNATURE_SCHEMES:
        raise PQCryptoError(f"scheme '{key_scheme}' does not support signature verification")
    ctx = _context_bytes(context, key_scheme)
    message = read_input_bytes(input_path)
    sig_path, signature = _read_limited_bytes(
        signature_path, max_bytes=MAX_SIGNATURE_FILE_BYTES, label="signature file"
    )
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
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Derive a versioned post-quantum address from a public key file."""
    key = load_key(key_path, expect="public", scheme=scheme, passphrase=passphrase)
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
    envelope_version: int | str = "auto",
) -> dict[str, Any]:
    """Encrypt a file to a KEM public key and write a JSON envelope."""
    key = load_key(key_path, expect="public", scheme=scheme)
    key_scheme = key["scheme"]
    if key_scheme not in pqc_backend.KEM_SCHEMES:
        raise PQCryptoError(
            f"scheme '{key_scheme}' is not a KEM; use hybrid-kem-v2, hybrid-kem, or ml-kem-768"
        )
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else bytes(aad)
    plaintext = read_input_bytes(input_path, max_bytes=MAX_ENVELOPE_FILE_BYTES)
    envelope = pqc_backend.encrypt(
        plaintext,
        key["public_key"],
        scheme=key_scheme,
        aad=aad_bytes,
        backend=backend,
        aead=aead,
        envelope_version=envelope_version,
    )
    envelope_payload = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    if len(envelope_payload.encode("utf-8")) > MAX_ENVELOPE_FILE_BYTES:
        raise PQCryptoError(
            f"envelope exceeds size limit ({MAX_ENVELOPE_FILE_BYTES} bytes); "
            "encrypt a smaller file or split the payload"
        )
    out_path = _write_json_safe(output_path, envelope)
    ciphertext_size = len(
        _b64decode(
            envelope.get("ciphertext") or envelope.get("sealed"),
            "ciphertext",
            max_bytes=MAX_ENVELOPE_FILE_BYTES,
        )
    )
    report: dict[str, Any] = {
        "status": "ok",
        "action": "encrypt",
        "output": str(out_path),
        "scheme": key_scheme,
        "backend": envelope["backend"],
        "aead": envelope["aead"],
        "envelope_version": envelope["version"],
        "plaintext_size": len(plaintext),
        "ciphertext_size": ciphertext_size,
        "public_key_fingerprint": key["fingerprint"],
    }
    if envelope.get("version") == pqc_backend.ENVELOPE_VERSION_V2:
        report["recipient_key_fingerprint"] = envelope.get("recipient_key_fingerprint")
        report["transcript_hash"] = envelope.get("transcript_hash")
        if "kdf" in envelope:
            report["kdf"] = envelope["kdf"]
    return report


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    key_path: str | Path,
    *,
    aad: str | bytes = "",
    backend: str = "auto",
    passphrase: str | bytes | None = None,
) -> dict[str, Any]:
    """Decrypt a JSON envelope with a KEM secret key and write the plaintext file."""
    _envelope_path, envelope = _read_json_file(
        input_path, "envelope", max_bytes=MAX_ENVELOPE_FILE_BYTES
    )
    if not isinstance(envelope, dict):
        raise PQCryptoError("envelope must be a JSON object")
    scheme = envelope.get("scheme")
    if scheme not in pqc_backend.KEM_SCHEMES:
        raise PQCryptoError(f"envelope scheme is not a KEM: {scheme!r}")
    key = load_key(
        key_path, expect="secret", scheme=scheme, passphrase=passphrase
    )
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else bytes(aad)
    plaintext = pqc_backend.decrypt(envelope, key["secret_key"], aad=aad_bytes, backend=backend)
    out_path = _write_output_bytes(output_path, plaintext)
    report: dict[str, Any] = {
        "status": "ok",
        "action": "decrypt",
        "output": str(out_path),
        "scheme": scheme,
        "backend": envelope.get("backend"),
        "aead": envelope.get("aead"),
        "envelope_version": envelope.get("version"),
        "plaintext_size": len(plaintext),
        "public_key_fingerprint": key["fingerprint"],
    }
    if envelope.get("version") == pqc_backend.ENVELOPE_VERSION_V2:
        report["recipient_key_fingerprint"] = envelope.get("recipient_key_fingerprint")
        report["transcript_hash"] = envelope.get("transcript_hash")
    return report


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
            _reject_symlink(source, f"read Work Order template '{source_ref}'")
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


def _ed25519_workorder_message(digest: bytes) -> bytes:
    return WORKORDER_ED25519_CONTEXT + b"\0" + digest


def _as_path_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, os.PathLike)):
        return [value]
    if isinstance(value, (list, tuple)):
        result: list[Any] = []
        for item in value:
            if item is None:
                continue
            if not isinstance(item, (str, os.PathLike)):
                raise PQCryptoError("trusted key paths must be text paths")
            result.append(item)
        return result
    raise PQCryptoError("trusted key paths must be text or a list of paths")


def _split_trust_paths(explicit: Any) -> list[str]:
    paths: list[str] = []
    for item in _as_path_list(explicit):
        text = os.fspath(item)
        for chunk in str(text).split(os.pathsep):
            chunk = chunk.strip()
            if chunk and chunk not in paths:
                paths.append(chunk)
    return paths


def _is_ed25519_key_file(path_item: Any) -> bool:
    try:
        key_path, raw = _read_limited_bytes(
            path_item, max_bytes=MAX_KEY_FILE_BYTES, label="key file"
        )
        doc = _strict_json_loads(raw.decode("utf-8-sig"), f"key file ({key_path})")
    except (PQCryptoError, UnicodeDecodeError):
        return False
    return isinstance(doc, dict) and doc.get("scheme") == ED25519_SCHEME


def _normalize_ml_key(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return {"scheme": item.get("scheme"), "public_key": item.get("public_key")}
    if isinstance(item, (tuple, list)) and len(item) == 2:
        return {"scheme": item[0], "public_key": item[1]}
    raise PQCryptoError("trusted ML-DSA key must be a mapping or a (scheme, public_key) pair")


def _normalize_ed_key(item: Any) -> Any:
    if isinstance(item, dict):
        return item.get("public_key")
    return item


def _sign_workorder_order(
    order: dict[str, Any],
    base_dir: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    backend: str = "auto",
    passphrase: str | bytes | None = None,
    ed25519_key_path: str | Path | None = None,
    ed25519_passphrase: str | bytes | None = None,
    hedged: bool = False,
    require_hybrid: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a Work Order signature object and report fields for *order*."""
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    if require_hybrid and not ed25519_key_path:
        raise PQCryptoError(
            "hybrid Work Order signing requires an Ed25519 secret key (--ed25519-key)"
        )
    key = load_key(key_path, expect="secret", scheme=scheme, passphrase=passphrase)
    key_scheme = key["scheme"]
    if key_scheme not in WORKORDER_SIGNATURE_SCHEMES:
        raise PQCryptoError(
            f"Work Orders must be signed with one of: {', '.join(WORKORDER_SIGNATURE_SCHEMES)}"
        )
    ed_key: dict[str, Any] | None = None
    if ed25519_key_path:
        ed_key = load_ed25519_key(
            ed25519_key_path, expect="secret", passphrase=ed25519_passphrase
        )
    digest = workorder_signing_digest(order, base_dir=base_dir)
    resolved = pqc_backend.resolve_backend(
        backend, scheme=key_scheme, deterministic=not hedged
    )
    signature = pqc_backend.sign(
        key_scheme,
        key["secret_key"],
        digest,
        ctx=WORKORDER_CONTEXT,
        deterministic=not hedged,
        backend=resolved,
    )
    signed_at = now()
    ed_signature = b""
    if ed_key is not None:
        ed_signature = pqc_backend.ed25519_sign(
            ed_key["secret_key"], _ed25519_workorder_message(digest)
        )
        stored = {
            "format": WORKORDER_SIGNATURE_FORMAT_V2,
            "scheme": key_scheme,
            "backend": resolved,
            "context": WORKORDER_CONTEXT.decode("ascii"),
            "public_key_fingerprint": key["fingerprint"],
            "value": _b64encode(signature),
            "ed25519": {
                "algorithm": ED25519_SCHEME,
                "backend": "cryptography",
                "context": WORKORDER_ED25519_CONTEXT.decode("ascii"),
                "public_key_fingerprint": ed_key["fingerprint"],
                "value": _b64encode(ed_signature),
            },
            "signed_at": signed_at,
        }
    else:
        stored = {
            "format": WORKORDER_SIGNATURE_FORMAT,
            "scheme": key_scheme,
            "backend": resolved,
            "context": WORKORDER_CONTEXT.decode("ascii"),
            "public_key_fingerprint": key["fingerprint"],
            "value": _b64encode(signature),
            "signed_at": signed_at,
        }
    actual_hedged = bool(hedged or resolved != "reference")
    fields: dict[str, Any] = {
        "scheme": key_scheme,
        "backend": resolved,
        "public_key_fingerprint": key["fingerprint"],
        "signature_size": len(signature),
        "signed_at": signed_at,
        "format": stored["format"],
        "hybrid": ed_key is not None,
        "hedged": actual_hedged,
        "deterministic": not actual_hedged,
        "hedging_note": (
            "native ML-DSA signing is hedged with fresh randomness"
            if resolved != "reference"
            else ("hedged signing requested" if hedged else "reference deterministic signing")
        ),
    }
    if ed_key is not None:
        fields["ed25519_public_key_fingerprint"] = ed_key["fingerprint"]
        fields["ed25519_signature_size"] = len(ed_signature)
    return stored, fields


def sign_workorder_file(
    workorder_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    backend: str = "auto",
    passphrase: str | bytes | None = None,
    ed25519_key_path: str | Path | None = None,
    ed25519_passphrase: str | bytes | None = None,
    hedged: bool = False,
    require_hybrid: bool = False,
) -> dict[str, Any]:
    """Sign a Work Order file in place with an ML-DSA secret key.

    When ``ed25519_key_path`` is supplied, the Work Order is signed with both
    ML-DSA and Ed25519 and stored with the hybrid
    ``cloud-civilization/workorder-signature/v2`` format.  Otherwise the legacy
    ``/v1`` ML-DSA-only format is produced for backward compatibility.
    """
    order_path, order = _read_json_file(workorder_path, "Work Order")
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    signature, fields = _sign_workorder_order(
        order,
        order_path.parent,
        key_path,
        scheme=scheme,
        backend=backend,
        passphrase=passphrase,
        ed25519_key_path=ed25519_key_path,
        ed25519_passphrase=ed25519_passphrase,
        hedged=hedged,
        require_hybrid=require_hybrid,
    )
    order["signature"] = signature
    _write_json_safe(order_path, order)
    report: dict[str, Any] = {
        "status": "ok",
        "action": "sign-workorder",
        "workorder": str(order_path),
        **fields,
    }
    return report


def rekey_workorder_file(
    workorder_path: str | Path,
    key_path: str | Path,
    *,
    scheme: str | None = None,
    backend: str = "auto",
    passphrase: str | bytes | None = None,
    ed25519_key_path: str | Path | None = None,
    ed25519_passphrase: str | bytes | None = None,
    hedged: bool = False,
    old_key_paths: Any = None,
    old_ed25519_key_paths: Any = None,
    force: bool = False,
    output: str | Path | None = None,
) -> dict[str, Any]:
    """Rotate the signing key of a Work Order.

    If the Work Order already carries a signature, it is verified fail-closed
    against ``old_key_paths`` (and ``old_ed25519_key_paths`` for hybrid v2
    signatures) before the new signature is written, unless ``force`` is set.
    ``output`` writes the rekeyed Work Order to a new file instead of updating
    the original in place.
    """
    order_path, order = _read_json_file(workorder_path, "Work Order")
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    dest = (
        _prepare_output_path(output, "write rekeyed Work Order")
        if output is not None
        else order_path.resolve()
    )
    files = order.get("files")
    has_relative_from = isinstance(files, list) and any(
        isinstance(entry, dict)
        and isinstance(entry.get("from"), str)
        and not Path(entry["from"]).is_absolute()
        for entry in files
    )
    if (
        has_relative_from
        and dest.parent != order_path.resolve().parent
    ):
        raise PQCryptoError(
            "--output must be in the same directory as the Work Order when 'from' templates "
            "use relative paths (the signature binds templates relative to the Work Order)"
        )
    previous = order.get("signature")
    has_previous = isinstance(previous, dict)
    previous_info: dict[str, Any] = {"present": has_previous}
    if has_previous:
        previous_info.update(
            {
                "format": previous.get("format"),
                "scheme": previous.get("scheme"),
                "public_key_fingerprint": previous.get("public_key_fingerprint"),
                "signed_at": previous.get("signed_at"),
                "hybrid": previous.get("format") == WORKORDER_SIGNATURE_FORMAT_V2,
            }
        )
        if isinstance(previous.get("ed25519"), dict):
            previous_info["ed25519_public_key_fingerprint"] = previous["ed25519"].get(
                "public_key_fingerprint"
            )
    old_ml_paths = [item for item in _as_path_list(old_key_paths) if item]
    old_ed_paths = [item for item in _as_path_list(old_ed25519_key_paths) if item]
    if not has_previous and (old_ml_paths or old_ed_paths):
        raise PQCryptoError(
            "Work Order is not signed; --old-key/--old-ed25519-key cannot verify a previous signature"
        )
    verified_old = False
    old_verification: dict[str, Any] | None = None
    if has_previous:
        if not old_ml_paths and not force:
            raise PQCryptoError(
                "Work Order is already signed; pass --old-key (and --old-ed25519-key for "
                "hybrid signatures) to verify it before rekeying, or --force to replace it"
            )
        if old_ml_paths:
            verification = verify_workorder_file(
                order_path,
                old_ml_paths,
                backend=backend,
                ed25519_key_path=old_ed_paths or None,
            )
            verified_old = True
            old_verification = {
                key: verification[key]
                for key in (
                    "scheme",
                    "backend",
                    "public_key_fingerprint",
                    "format",
                    "hybrid",
                    "ed25519_public_key_fingerprint",
                )
                if key in verification
            }
        elif not force:
            raise PQCryptoError(
                "Work Order is already signed; pass --old-key to verify the previous signature"
            )
    signature, fields = _sign_workorder_order(
        order,
        order_path.parent,
        key_path,
        scheme=scheme,
        backend=backend,
        passphrase=passphrase,
        ed25519_key_path=ed25519_key_path,
        ed25519_passphrase=ed25519_passphrase,
        hedged=hedged,
        require_hybrid=False,
    )
    rotated = dict(order)
    rotated["signature"] = signature
    _write_json_safe(dest, rotated)
    report: dict[str, Any] = {
        "status": "ok",
        "action": "rekey-workorder",
        "workorder": str(order_path),
        "output": str(dest),
        "in_place": dest == order_path,
        "previous_signature": previous_info,
        "old_signature_verified": verified_old,
        "old_verification": old_verification,
        "force": bool(force),
        **fields,
    }
    return report


def verify_workorder_order_multi(
    order: dict[str, Any],
    ml_dsa_keys: Any,
    *,
    ed25519_keys: Any = (),
    base_dir: str | Path | None = None,
    backend: str = "auto",
    require_hybrid: bool | None = None,
) -> dict[str, Any]:
    """Verify a signed Work Order against one or more trusted public keys.

    Legacy v1 signatures are ML-DSA-only.  Hybrid v2 signatures require both a
    trusted ML-DSA key and a trusted Ed25519 key; verification fails closed when
    either component is missing or invalid.  Multiple trusted keys support key
    rotation: verification succeeds when any trusted ML-DSA key and any trusted
    Ed25519 key validate their respective signature components.
    """
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    signature = order.get("signature")
    if not isinstance(signature, dict):
        raise PQCryptoError("Work Order is not signed (missing 'signature' object)")
    format_name = signature.get("format")
    if format_name not in WORKORDER_SIGNATURE_FORMATS:
        raise PQCryptoError(f"unsupported Work Order signature format: {format_name!r}")
    is_v2 = format_name == WORKORDER_SIGNATURE_FORMAT_V2
    if signature.get("context") not in (None, WORKORDER_CONTEXT.decode("ascii")):
        raise PQCryptoError(f"unsupported Work Order signature context: {signature.get('context')!r}")
    sig_scheme = signature.get("scheme")
    if sig_scheme not in WORKORDER_SIGNATURE_SCHEMES:
        raise PQCryptoError(f"Work Order signature scheme is not allowed: {sig_scheme!r}")

    if isinstance(ml_dsa_keys, (dict, tuple)):
        raw_ml_keys = [ml_dsa_keys]
    elif ml_dsa_keys is None:
        raw_ml_keys = []
    else:
        raw_ml_keys = list(ml_dsa_keys)
    ml_keys = [_normalize_ml_key(item) for item in raw_ml_keys]
    if not ml_keys:
        raise PQCryptoError("no trusted ML-DSA public key configured")
    if ed25519_keys is None:
        raw_ed_keys: list[Any] = []
    elif isinstance(ed25519_keys, (bytes, bytearray, dict)):
        raw_ed_keys = [ed25519_keys]
    else:
        raw_ed_keys = list(ed25519_keys)
    ed_pubs: list[bytes] = []
    for item in raw_ed_keys:
        pub = _normalize_ed_key(item)
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != ED25519_KEY_BYTES:
            raise PQCryptoError(
                f"trusted Ed25519 public key must be {ED25519_KEY_BYTES} bytes"
            )
        ed_pubs.append(bytes(pub))
    if require_hybrid is None:
        require_hybrid = bool(ed_pubs)
    if require_hybrid and not is_v2:
        raise PQCryptoError(
            "hybrid Work Order signature (v2) is required when Ed25519 trust keys are configured"
        )

    info = SCHEME_INFO[sig_scheme]
    candidates: list[bytes] = []
    for key in ml_keys:
        if key["scheme"] != sig_scheme:
            continue
        pub = key["public_key"]
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != info["public_key_size"]:
            raise PQCryptoError(
                f"trusted {sig_scheme} public key must be {info['public_key_size']} bytes"
            )
        candidates.append(bytes(pub))
    if not candidates:
        if len(ml_keys) == 1:
            raise PQCryptoError(
                f"Work Order signature scheme '{sig_scheme}' does not match trusted key scheme "
                f"'{ml_keys[0]['scheme']}'"
            )
        raise PQCryptoError(
            f"Work Order signature scheme '{sig_scheme}' does not match any trusted key scheme"
        )
    stored_fingerprint = signature.get("public_key_fingerprint")
    if stored_fingerprint is not None and not isinstance(stored_fingerprint, str):
        raise PQCryptoError("Work Order signature public_key_fingerprint must be text")
    matched_ml = []
    for pub in candidates:
        actual_fingerprint = fingerprint(pub)
        if stored_fingerprint is None or stored_fingerprint == actual_fingerprint:
            matched_ml.append((pub, actual_fingerprint))
    if stored_fingerprint is not None and not matched_ml:
        raise PQCryptoError(
            "Work Order was signed by a different key (public key fingerprint mismatch)"
        )
    sig_bytes = _b64decode(
        signature.get("value"),
        "signature.value",
        max_bytes=info["signature_size"],
    )
    if len(sig_bytes) != info["signature_size"]:
        raise PQCryptoError(
            f"Work Order signature must be {info['signature_size']} bytes (got {len(sig_bytes)})"
        )

    ed_sig_bytes = b""
    matched_ed: list[tuple[bytes, str]] = []
    if is_v2:
        ed_component = signature.get("ed25519")
        if not isinstance(ed_component, dict):
            raise PQCryptoError(
                "hybrid Work Order signature (v2) is missing the 'ed25519' component"
            )
        if ed_component.get("algorithm", ED25519_SCHEME) != ED25519_SCHEME:
            raise PQCryptoError(
                f"unsupported Work Order Ed25519 algorithm: {ed_component.get('algorithm')!r}"
            )
        if ed_component.get("context") not in (None, WORKORDER_ED25519_CONTEXT.decode("ascii")):
            raise PQCryptoError(
                f"unsupported Work Order Ed25519 context: {ed_component.get('context')!r}"
            )
        ed_stored_fingerprint = ed_component.get("public_key_fingerprint")
        if ed_stored_fingerprint is not None and not isinstance(ed_stored_fingerprint, str):
            raise PQCryptoError("Work Order Ed25519 public_key_fingerprint must be text")
        ed_sig_bytes = _b64decode(
            ed_component.get("value"),
            "signature.ed25519.value",
            max_bytes=ED25519_SIGNATURE_BYTES,
        )
        if len(ed_sig_bytes) != ED25519_SIGNATURE_BYTES:
            raise PQCryptoError(
                f"Work Order Ed25519 signature must be {ED25519_SIGNATURE_BYTES} bytes "
                f"(got {len(ed_sig_bytes)})"
            )
        if not ed_pubs:
            raise PQCryptoError(
                "hybrid Work Order signature (v2) requires a trusted Ed25519 public key "
                "(--workorder-ed25519-pubkey or CLOUD_CIVILIZATION_WORKORDER_ED25519_PUBKEY)"
            )
        for pub in ed_pubs:
            actual_ed_fingerprint = fingerprint(pub)
            if ed_stored_fingerprint is None or ed_stored_fingerprint == actual_ed_fingerprint:
                matched_ed.append((pub, actual_ed_fingerprint))
        if ed_stored_fingerprint is not None and not matched_ed:
            raise PQCryptoError(
                "Work Order Ed25519 signature was created by a different key "
                "(public key fingerprint mismatch)"
            )

    digest = workorder_signing_digest(order, base_dir=base_dir)
    resolved = pqc_backend.resolve_backend(backend, scheme=sig_scheme)
    verified_ml_fingerprint: str | None = None
    for pub, actual_fingerprint in matched_ml:
        if pqc_backend.verify(
            sig_scheme,
            pub,
            digest,
            sig_bytes,
            ctx=WORKORDER_CONTEXT,
            backend=resolved,
        ):
            verified_ml_fingerprint = actual_fingerprint
            break
    if verified_ml_fingerprint is None:
        raise PQCryptoError(
            "Work Order signature is invalid (tampered Work Order/templates or wrong key)"
        )

    result: dict[str, Any] = {
        "status": "verified",
        "action": "verify-workorder",
        "scheme": sig_scheme,
        "backend": resolved,
        "public_key_fingerprint": verified_ml_fingerprint,
        "signed_at": signature.get("signed_at"),
        "format": format_name,
        "hybrid": is_v2,
    }
    if is_v2:
        ed_message = _ed25519_workorder_message(digest)
        verified_ed_fingerprint: str | None = None
        for pub, actual_ed_fingerprint in matched_ed:
            if pqc_backend.ed25519_verify(pub, ed_message, ed_sig_bytes):
                verified_ed_fingerprint = actual_ed_fingerprint
                break
        if verified_ed_fingerprint is None:
            raise PQCryptoError(
                "Work Order Ed25519 signature is invalid "
                "(tampered Work Order/templates or wrong key)"
            )
        result["ed25519_public_key_fingerprint"] = verified_ed_fingerprint
        result["ed25519_backend"] = "cryptography"
    result["trusted_key_fingerprints"] = sorted({fingerprint(pub) for pub in candidates})
    result["trusted_ed25519_key_fingerprints"] = (
        sorted({fingerprint(pub) for pub in ed_pubs}) if is_v2 else []
    )
    return result


def verify_workorder_order(
    order: dict[str, Any],
    public_key: bytes,
    *,
    key_scheme: str,
    base_dir: str | Path | None = None,
    backend: str = "auto",
    ed25519_public_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify a signed Work Order dict against a trusted ML-DSA public key.

    For hybrid v2 signatures, pass the trusted 32-byte Ed25519 public key via
    ``ed25519_public_key`` as well.
    """
    ed_keys = [ed25519_public_key] if ed25519_public_key is not None else []
    return verify_workorder_order_multi(
        order,
        [{"scheme": key_scheme, "public_key": public_key}],
        ed25519_keys=ed_keys,
        base_dir=base_dir,
        backend=backend,
    )


def verify_workorder_file(
    workorder_path: str | Path,
    key_path: Any,
    *,
    scheme: str | None = None,
    backend: str = "auto",
    passphrase: str | bytes | None = None,
    ed25519_key_path: Any = None,
    ed25519_passphrase: str | bytes | None = None,
    require_hybrid: bool | None = None,
) -> dict[str, Any]:
    """Verify a signed Work Order file against trusted public key file(s).

    ``key_path`` may be one path or a list of paths (key rotation); Ed25519
    public key files are auto-detected.  ``ed25519_key_path`` accepts explicit
    Ed25519 trust keys as one path or a list of paths.
    """
    order_path, order = _read_json_file(workorder_path, "Work Order")
    if not isinstance(order, dict):
        raise PQCryptoError("Work Order must be a JSON object")
    ml_keys: list[dict[str, Any]] = []
    ed_keys: list[bytes] = []
    ed_key_fingerprints: list[str] = []
    ed_from_ml: list[Any] = []
    ml_key_paths = _as_path_list(key_path)
    ed_explicit_paths = _as_path_list(ed25519_key_path)
    if not ml_key_paths and not ed_explicit_paths:
        raise PQCryptoError(
            "verify-workorder requires a trusted ML-DSA public key (--workorder-pubkey)"
        )
    for item in ml_key_paths:
        if _is_ed25519_key_file(item):
            ed_key = load_ed25519_key(item, expect="public")
            ed_keys.append(ed_key["public_key"])
            ed_key_fingerprints.append(ed_key["fingerprint"])
            ed_from_ml.append(item)
        else:
            ml_keys.append(
                load_key(item, expect="public", scheme=scheme, passphrase=passphrase)
            )
    for item in ed_explicit_paths:
        ed_key = load_ed25519_key(item, expect="public", passphrase=ed25519_passphrase)
        ed_keys.append(ed_key["public_key"])
        ed_key_fingerprints.append(ed_key["fingerprint"])
    if not ml_keys:
        raise PQCryptoError(
            "verify-workorder requires a trusted ML-DSA public key (--workorder-pubkey)"
        )
    result = verify_workorder_order_multi(
        order,
        ml_keys,
        ed25519_keys=ed_keys,
        base_dir=order_path.parent,
        backend=backend,
        require_hybrid=require_hybrid,
    )
    result["workorder"] = str(order_path)
    matched_path = None
    for key in ml_keys:
        if key.get("fingerprint") == result.get("public_key_fingerprint"):
            matched_path = key.get("path")
            break
    if matched_path is not None:
        result["trusted_key"] = str(Path(matched_path).expanduser().resolve())
    elif len(ml_key_paths) == 1:
        result["trusted_key"] = str(Path(ml_key_paths[0]).expanduser().resolve())
    if ed_from_ml or ed_explicit_paths:
        result["trusted_ed25519_keys"] = [
            str(Path(item).expanduser().resolve())
            for item in (*ed_from_ml, *ed_explicit_paths)
        ]
    result["trusted_key_fingerprints"] = sorted(
        {key["fingerprint"] for key in ml_keys if key.get("fingerprint")}
    )
    result["trusted_ed25519_key_fingerprints"] = sorted(set(ed_key_fingerprints))
    return result


def resolve_trusted_pubkeys(explicit: Any = None) -> list[str]:
    """Resolve trusted ML-DSA Work Order public key paths from flag(s) or env.

    Explicit values may be repeated or use the platform path separator
    (``os.pathsep``).  When omitted, ``CLOUD_CIVILIZATION_WORKORDER_PUBKEY`` is
    split on the platform path separator.
    """
    paths = _split_trust_paths(explicit)
    if paths:
        return paths
    return _split_trust_paths(os.environ.get(TRUSTED_WORKORDER_PUBKEY_ENV, ""))


def resolve_trusted_ed25519_pubkeys(explicit: Any = None) -> list[str]:
    """Resolve trusted Ed25519 Work Order public key paths from flag(s) or env."""
    paths = _split_trust_paths(explicit)
    if paths:
        return paths
    return _split_trust_paths(os.environ.get(TRUSTED_WORKORDER_ED25519_PUBKEY_ENV, ""))


def resolve_trusted_pubkey(explicit: str | os.PathLike[str] | None = None) -> str | None:
    """Resolve an explicit trusted Work Order public key or the environment variable."""
    paths = resolve_trusted_pubkeys(explicit)
    return paths[0] if paths else None

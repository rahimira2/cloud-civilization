from __future__ import annotations

import base64
import io
import json
import os

import pytest

from civilization import (
    builder,
    cli,
    config,
    pqc,
    pqc_backend,
    pqc_ops,
    pqc_policy,
    publisher,
)
from civilization.common import CivilizationError, Logger, write_json
from civilization.pqcrypto import PQCryptoError
from civilization.workorder import load_work_order

CRYPTOGRAPHY_AVAILABLE = pqc_backend.capabilities().get("cryptography", False)


def quiet_logger(prefix: str = "TEST") -> Logger:
    return Logger(prefix=prefix, stream=io.StringIO())


def unavailable_native(name):
    return {
        "name": name,
        "available": False,
        "kind": "test",
        "version": None,
        "schemes": [],
        "standards": [],
        "notes": "simulated unavailable backend",
    }


def available_pqcrypto(name):
    return {
        "name": name,
        "available": name == "pqcrypto",
        "kind": "test",
        "version": "test",
        "schemes": [],
        "standards": [],
        "notes": "simulated pqcrypto backend",
    }


def test_config_pqc_section_defaults_and_validation(tmp_path):
    missing = config.load_config(path=tmp_path / "missing.toml")
    assert missing["effective"]["pqc"] == {
        "profile": "default",
        **pqc_policy.default_policy(),
    }

    valid = tmp_path / "valid.toml"
    valid.write_text(
        "[pqc]\n"
        "require_native_backend = true\n"
        'allowed_backends = ["pqcrypto", "oqs"]\n'
        "require_signed_workorders = true\n"
        "allow_reference_dem = false\n"
        "allow_pq_ots = false\n",
        encoding="utf-8",
    )
    loaded = config.load_config(path=valid)
    assert loaded["effective"]["pqc"] == {
        "profile": "default",
        "require_native_backend": True,
        "allowed_backends": ["pqcrypto", "oqs"],
        "require_signed_workorders": True,
        "require_verified_signatures": False,
        "allow_unverified_signatures": False,
        "allow_reference_dem": False,
        "allow_pq_ots": False,
    }

    cases = [
        ("[pqc]\nrequire_native_backend = \"yes\"\n", "boolean"),
        ("[pqc]\nallowed_backends = \"pqcrypto\"\n", "list of strings"),
        ("[pqc]\nallowed_backends = [1]\n", "entries must be one of"),
        ('[pqc]\nallowed_backends = ["reference", "reference"]\n', "duplicate"),
        ('[pqc]\nallowed_backends = ["bogus"]\n', "entries must be one of"),
        (
            '[pqc]\nrequire_native_backend = true\nallowed_backends = ["reference"]\n',
            "no native backend",
        ),
        ("[pqc]\nunknown_key = true\n", "unknown key 'pqc.unknown_key'"),
        ("[pqc]\nallow_reference_dem = 1\n", "boolean"),
    ]
    for index, (body, expected) in enumerate(cases):
        path = tmp_path / f"invalid-{index}.toml"
        path.write_text(body, encoding="utf-8")
        with pytest.raises(config.ConfigError, match=expected):
            config.load_config(path=path)


def test_policy_normalization_and_scopes():
    assert pqc_policy.default_policy() == pqc_policy.DEFAULT_POLICY
    normalized = pqc_policy.normalize_policy(
        {"allowed_backends": ["pqcrypto", "pqcrypto", "oqs"]}
    )
    assert normalized["allowed_backends"] == ["pqcrypto", "oqs"]

    with pytest.raises(PQCryptoError, match="unknown PQC policy key"):
        pqc_policy.normalize_policy({"bogus": True})
    with pytest.raises(PQCryptoError, match="must be a boolean"):
        pqc_policy.normalize_policy({"require_native_backend": "yes"})
    with pytest.raises(PQCryptoError, match="must be a list"):
        pqc_policy.normalize_policy({"allowed_backends": "reference"})
    with pytest.raises(PQCryptoError, match="entries must be one of"):
        pqc_policy.normalize_policy({"allowed_backends": ["reference", "bogus"]})
    with pytest.raises(PQCryptoError, match="contains no native backend"):
        pqc_policy.normalize_policy(
            {"require_native_backend": True, "allowed_backends": ["reference"]}
        )

    assert pqc_policy.current_policy() == pqc_policy.default_policy()
    with pqc_policy.policy_scope({"require_native_backend": True}):
        assert pqc_policy.current_policy()["require_native_backend"] is True
    assert pqc_policy.current_policy()["require_native_backend"] is False

    base = {"require_native_backend": True, "allowed_backends": ["pqcrypto"]}
    overridden = pqc_policy.policy_from_config(base, allow_reference=True)
    assert overridden["require_native_backend"] is False
    assert overridden["allowed_backends"] == ["pqcrypto", "reference"]
    assert pqc_policy.reference_allowed(overridden)
    assert pqc_policy.policy_from_config(base)["require_native_backend"] is True
    assert pqc_policy.policy_from_config(
        {"require_native_backend": False}, require_native=True
    )["require_native_backend"] is True


def test_policy_enforcement_for_backends_ots_and_envelopes(monkeypatch):
    monkeypatch.setattr(pqc_backend, "_probe_backend", unavailable_native)
    assert pqc_backend.resolve_backend("auto") == "reference"

    with pqc_policy.policy_scope({"require_native_backend": True}):
        with pytest.raises(PQCryptoError, match="require_native_backend"):
            pqc_backend.resolve_backend("auto")
        with pytest.raises(PQCryptoError, match="not allowed by policy|reference backend is disabled"):
            pqc_backend.resolve_backend("reference")
        with pytest.raises(PQCryptoError, match="deterministic seeds"):
            pqc_backend.resolve_backend("auto", seed=bytes(32))

    with pqc_policy.policy_scope({"allowed_backends": ["pqcrypto"]}):
        with pytest.raises(PQCryptoError, match="reference backend is excluded"):
            pqc_backend.resolve_backend("auto")
        with pytest.raises(PQCryptoError, match="not allowed by policy"):
            pqc_backend.resolve_backend("reference")
        with pytest.raises(PQCryptoError, match="not allowed by policy"):
            pqc_backend.resolve_backend("oqs")

    monkeypatch.setattr(pqc_backend, "_probe_backend", available_pqcrypto)
    with pqc_policy.policy_scope({"allowed_backends": ["pqcrypto"]}):
        assert pqc_backend.resolve_backend("auto") == "pqcrypto"
        assert pqc_backend.resolve_backend("native") == "pqcrypto"
        with pytest.raises(PQCryptoError, match="not allowed by policy"):
            pqc_backend.resolve_backend("oqs")
    with pqc_policy.policy_scope({"require_native_backend": True}):
        assert pqc_backend.resolve_backend("auto") == "pqcrypto"
    with pqc_policy.policy_scope({"allowed_backends": ["reference"]}):
        with pytest.raises(PQCryptoError, match="not allowed by policy"):
            pqc_backend.resolve_backend("pqcrypto")
        assert pqc_backend.resolve_backend("auto") == "reference"

    monkeypatch.setattr(pqc_backend, "_probe_backend", unavailable_native)
    with pqc_policy.policy_scope({"allow_pq_ots": False}):
        with pytest.raises(PQCryptoError, match="pq-ots"):
            pqc_backend.resolve_backend("auto", scheme="pq-ots")
    with pqc_policy.policy_scope({"allow_pq_ots": True}):
        assert pqc_backend.resolve_backend("auto", scheme="pq-ots") == "reference"

    public_key, secret_key = pqc_backend.generate_keypair(
        "hybrid-kem", seed=bytes(range(96)), backend="reference"
    )
    reference_envelope = pqc_backend.encrypt(
        b"secret",
        public_key,
        scheme="hybrid-kem",
        aad=b"ctx",
        backend="reference",
        aead="reference-dem",
    )
    assert pqc_backend.decrypt(
        reference_envelope, secret_key, aad=b"ctx", backend="reference"
    ) == b"secret"

    with pqc_policy.policy_scope({"allow_reference_dem": False}):
        with pytest.raises(PQCryptoError, match="reference-dem envelopes are disabled"):
            pqc_backend.encrypt(
                b"secret",
                public_key,
                scheme="hybrid-kem",
                backend="reference",
                aead="reference-dem",
            )
        with pytest.raises(PQCryptoError, match="reference-dem envelopes are disabled"):
            pqc_backend.decrypt(
                reference_envelope, secret_key, aad=b"ctx", backend="reference"
            )
        if pqc_backend.capabilities()["aead"]:
            gcm_envelope = pqc_backend.encrypt(
                b"secret", public_key, scheme="hybrid-kem", backend="reference", aead="auto"
            )
            assert gcm_envelope["aead"] == "aes-256-gcm"
            assert pqc_backend.decrypt(
                gcm_envelope, secret_key, backend="reference"
            ) == b"secret"

    monkeypatch.setattr(
        pqc_backend,
        "capabilities",
        lambda: {"cryptography": False, "aead": False, "aead_backend": None},
    )
    with pqc_policy.policy_scope({"allow_reference_dem": False}):
        with pytest.raises(PQCryptoError, match="disables reference-dem"):
            pqc_backend.encrypt(
                b"secret", public_key, scheme="hybrid-kem", backend="reference", aead="auto"
            )


@pytest.mark.skipif(
    not CRYPTOGRAPHY_AVAILABLE, reason="optional cryptography package is not installed"
)
def test_encrypted_key_files_v2_roundtrip_and_tamper(tmp_path, monkeypatch):
    keys_dir = tmp_path / "keys"
    report = pqc_ops.write_keypair(
        keys_dir,
        "ml-dsa-44",
        backend="reference",
        seed=bytes(range(32)),
        name="vault",
        encrypt=True,
        passphrase="correct horse battery staple",
    )
    assert report["encrypted"] is True
    assert report["key_format"] == pqc_ops.KEY_FORMAT_V2
    assert report["kdf"] == "scrypt"

    public_doc = json.loads(open(report["public_key_path"], encoding="utf-8").read())
    secret_doc = json.loads(open(report["secret_key_path"], encoding="utf-8").read())
    assert public_doc["format"] == pqc_ops.KEY_FORMAT
    assert secret_doc["format"] == pqc_ops.KEY_FORMAT_V2
    assert secret_doc["kind"] == "secret"
    assert "secret_key" not in secret_doc
    encryption = secret_doc["encryption"]
    assert encryption["algorithm"] == "aes-256-gcm"
    assert encryption["kdf"] == "scrypt"
    assert encryption["params"] == pqc_ops.SCRYPT_DEFAULT_PARAMS
    assert len(base64.b64decode(encryption["salt"], validate=True)) == 16
    assert len(base64.b64decode(encryption["nonce"], validate=True)) == 12

    loaded = pqc_ops.load_key(
        report["secret_key_path"],
        expect="secret",
        passphrase="correct horse battery staple",
    )
    assert loaded["encrypted"] is True
    assert loaded["key_format"] == pqc_ops.KEY_FORMAT_V2
    assert loaded["kdf"] == "scrypt"
    assert loaded["fingerprint"] == report["fingerprint"]
    assert loaded["address"] == report["address"]
    assert loaded["public_key"] == pqc_ops.load_key(
        report["public_key_path"], expect="public"
    )["public_key"]
    assert len(loaded["secret_key"]) == pqc_ops.SCHEME_INFO["ml-dsa-44"]["secret_key_size"]

    # Passphrase can also come from the environment.
    monkeypatch.setenv(pqc_ops.KEY_PASSPHRASE_ENV, "correct horse battery staple")
    from_env = pqc_ops.load_key(report["secret_key_path"], expect="secret")
    assert from_env["secret_key"] == loaded["secret_key"]
    monkeypatch.delenv(pqc_ops.KEY_PASSPHRASE_ENV)

    with pytest.raises(PQCryptoError, match="encrypted; provide a passphrase"):
        pqc_ops.load_key(report["secret_key_path"], expect="secret")
    with pytest.raises(PQCryptoError, match="failed to decrypt key file"):
        pqc_ops.load_key(
            report["secret_key_path"], expect="secret", passphrase="wrong passphrase"
        )
    with pytest.raises(PQCryptoError, match="v2 key files are encrypted secret keys"):
        pqc_ops.load_key(
            report["secret_key_path"],
            expect="public",
            passphrase="correct horse battery staple",
        )

    # Signing and verification use the encrypted secret key transparently.
    message_path = tmp_path / "message.bin"
    message_path.write_bytes(b"sign me")
    signature_path = tmp_path / "message.sig"
    signed = pqc_ops.sign_file(
        message_path,
        signature_path,
        report["secret_key_path"],
        backend="reference",
        passphrase="correct horse battery staple",
    )
    assert signed["status"] == "ok"
    verified = pqc_ops.verify_file(
        message_path,
        signature_path,
        report["public_key_path"],
        backend="reference",
    )
    assert verified["valid"] is True

    def write_variant(name, mutate):
        doc = json.loads(open(report["secret_key_path"], encoding="utf-8").read())
        mutate(doc)
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path, doc

    path, _ = write_variant(
        "tampered-ciphertext.json",
        lambda doc: doc["encryption"].__setitem__(
            "ciphertext",
            base64.b64encode(b"\x00" * len(base64.b64decode(doc["encryption"]["ciphertext"]))).decode(),
        ),
    )
    with pytest.raises(PQCryptoError, match="failed to decrypt key file"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "tampered-metadata.json",
        lambda doc: doc.__setitem__("fingerprint", "sha3-256:" + "0" * 64),
    )
    with pytest.raises(PQCryptoError, match="failed to decrypt key file"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "unknown-field.json",
        lambda doc: doc["encryption"].__setitem__("extra", "x"),
    )
    with pytest.raises(PQCryptoError, match="unknown encrypted key field"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "bad-algorithm.json",
        lambda doc: doc["encryption"].__setitem__("algorithm", "aes-128-cbc"),
    )
    with pytest.raises(PQCryptoError, match="unsupported key encryption algorithm"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "bad-kdf.json",
        lambda doc: doc["encryption"].__setitem__("kdf", "pbkdf2"),
    )
    with pytest.raises(PQCryptoError, match="unsupported key file KDF"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "bad-salt.json",
        lambda doc: doc["encryption"].__setitem__(
            "salt", base64.b64encode(b"short").decode()
        ),
    )
    with pytest.raises(PQCryptoError, match="salt must be 16 bytes"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "bad-nonce.json",
        lambda doc: doc["encryption"].__setitem__(
            "nonce", base64.b64encode(b"short").decode()
        ),
    )
    with pytest.raises(PQCryptoError, match="nonce must be 12 bytes"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "missing-encryption.json", lambda doc: doc.pop("encryption")
    )
    with pytest.raises(PQCryptoError, match="missing 'encryption'"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    path, _ = write_variant(
        "bad-params.json",
        lambda doc: doc["encryption"].__setitem__("params", {"n": 3}),
    )
    with pytest.raises(PQCryptoError, match="power of two"):
        pqc_ops.load_key(path, expect="secret", passphrase="correct horse battery staple")

    # KDF parameter validation helpers.
    assert pqc_ops._normalize_kdf_params("argon2id", None) == pqc_ops.ARGON2_DEFAULT_PARAMS
    with pytest.raises(PQCryptoError, match="argon2id 'memory_cost'"):
        pqc_ops._normalize_kdf_params("argon2id", {"memory_cost": 1})
    with pytest.raises(PQCryptoError, match="unknown argon2id parameter"):
        pqc_ops._normalize_kdf_params("argon2id", {"bogus": 1})
    with pytest.raises(PQCryptoError, match="unknown scrypt parameter"):
        pqc_ops._normalize_kdf_params("scrypt", {"bogus": 1})
    with pytest.raises(PQCryptoError, match="scrypt parameter 'r'"):
        pqc_ops._normalize_kdf_params("scrypt", {"r": 0})
    with pytest.raises(PQCryptoError, match="scrypt parameters exceed"):
        pqc_ops._normalize_kdf_params("scrypt", {"n": 2 ** 20, "r": 32, "p": 16})
    with pytest.raises(PQCryptoError, match="unsupported key file KDF"):
        pqc_ops._normalize_kdf_params("pbkdf2", None)

    # Passphrase policy failures and invalid KDF before writing files.
    no_pass_dir = tmp_path / "no-pass"
    with pytest.raises(PQCryptoError, match="encrypted; provide a passphrase"):
        pqc_ops.write_keypair(
            no_pass_dir,
            "ml-dsa-44",
            backend="reference",
            seed=bytes(range(32)),
            encrypt=True,
        )
    assert not list(no_pass_dir.glob("*")) if no_pass_dir.exists() else True
    with pytest.raises(PQCryptoError, match="unsupported KDF"):
        pqc_ops.write_keypair(
            no_pass_dir,
            "ml-dsa-44",
            backend="reference",
            seed=bytes(range(32)),
            encrypt=True,
            passphrase="pw",
            kdf="pbkdf2",
        )
    with pytest.raises(PQCryptoError, match="must not be empty"):
        pqc_ops._resolve_passphrase("")
    with pytest.raises(PQCryptoError, match="too long"):
        pqc_ops._resolve_passphrase("x" * 1025)
    with pytest.raises(PQCryptoError, match="text or bytes"):
        pqc_ops._resolve_passphrase(123)
    buffer = bytearray(b"secret")
    pqc_ops._best_effort_zero(buffer)
    assert bytes(buffer) == b"\x00" * 6


def test_strict_key_parsing_size_limits_and_atomic_writes(tmp_path):
    report = pqc_ops.write_keypair(
        tmp_path / "keys",
        "ml-dsa-44",
        backend="reference",
        seed=bytes(range(32)),
        name="strict",
    )
    public_path = tmp_path / "keys" / "strict.public.json"
    original = public_path.read_text(encoding="utf-8")

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(
        '{"format": "cloud-civilization/pqc-key/v1", ' + original.lstrip()[1:],
        encoding="utf-8",
    )
    with pytest.raises(PQCryptoError, match="duplicate JSON key"):
        pqc_ops.load_key(duplicate, expect="public")

    nan_file = tmp_path / "nan.json"
    nan_file.write_text(
        '{"format": "cloud-civilization/pqc-key/v1", "kind": "public", '
        '"scheme": "ml-dsa-44", "public_key": NaN}',
        encoding="utf-8",
    )
    with pytest.raises(PQCryptoError, match="non-standard JSON constant"):
        pqc_ops.load_key(nan_file, expect="public")

    missing_braces = tmp_path / "bad-json.json"
    missing_braces.write_text("{", encoding="utf-8")
    with pytest.raises(PQCryptoError, match="not valid JSON"):
        pqc_ops.load_key(missing_braces, expect="public")

    non_object = tmp_path / "array.json"
    non_object.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(PQCryptoError, match="JSON object"):
        pqc_ops.load_key(non_object, expect="public")

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"{" + b" " * (pqc_ops.MAX_KEY_FILE_BYTES + 16) + b"}")
    with pytest.raises(PQCryptoError, match="too large"):
        pqc_ops.load_key(oversized, expect="public")

    bad_b64 = tmp_path / "bad-b64.json"
    bad_b64.write_text(
        '{"format": "cloud-civilization/pqc-key/v1", "kind": "public", '
        '"scheme": "ml-dsa-44", "public_key": "not base64!!"}',
        encoding="utf-8",
    )
    with pytest.raises(PQCryptoError, match="not valid base64"):
        pqc_ops.load_key(bad_b64, expect="public")

    wrong_size = tmp_path / "wrong-size.json"
    wrong_size.write_text(
        '{"format": "cloud-civilization/pqc-key/v1", "kind": "public", '
        '"scheme": "ml-dsa-44", "public_key": "AAAA"}',
        encoding="utf-8",
    )
    with pytest.raises(PQCryptoError, match="public key must be 1312 bytes"):
        pqc_ops.load_key(wrong_size, expect="public")

    doc = json.loads(original)
    doc["fingerprint"] = "sha3-256:" + "0" * 64
    bad_fp = tmp_path / "bad-fp.json"
    bad_fp.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PQCryptoError, match="fingerprint mismatch"):
        pqc_ops.load_key(bad_fp, expect="public")

    doc = json.loads(original)
    doc["address"] = "pqc1invalid"
    bad_addr = tmp_path / "bad-address.json"
    bad_addr.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PQCryptoError, match="address mismatch"):
        pqc_ops.load_key(bad_addr, expect="public")

    doc = json.loads(original)
    doc.pop("address")
    doc.pop("address_hrp", None)
    no_addr = tmp_path / "no-address.json"
    no_addr.write_text(json.dumps(doc), encoding="utf-8")
    assert pqc_ops.load_key(no_addr, expect="public")["fingerprint"] == report["fingerprint"]

    doc = json.loads(original)
    doc["address_hrp"] = 5
    bad_hrp = tmp_path / "bad-hrp.json"
    bad_hrp.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PQCryptoError, match="address_hrp must be text"):
        pqc_ops.load_key(bad_hrp, expect="public")

    doc = json.loads(original)
    doc["encryption"] = {}
    weird = tmp_path / "weird.json"
    weird.write_text(json.dumps(doc), encoding="utf-8")
    loaded = pqc_ops.load_key(weird, expect="public")
    assert loaded["kdf"] is None

    # Empty and BOM-prefixed key files.
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"   \n")
    with pytest.raises(PQCryptoError, match="empty"):
        pqc_ops.load_key(empty, expect="public")
    bom = tmp_path / "bom.public.json"
    bom.write_bytes(b"\xef\xbb\xbf" + original.encode("utf-8"))
    assert pqc_ops.load_key(bom, expect="public")["scheme"] == "ml-dsa-44"

    # Raw binary keys require --scheme and exact sizes.
    raw_public = tmp_path / "raw.pub"
    raw_public.write_bytes(base64.b64decode(json.loads(original)["public_key"]))
    with pytest.raises(PQCryptoError, match="requires --scheme"):
        pqc_ops.load_key(raw_public, expect="public")
    raw_key = pqc_ops.load_key(raw_public, expect="public", scheme="ml-dsa-44")
    assert raw_key["key_format"] == "raw"
    short = tmp_path / "short.bin"
    short.write_bytes(b"123")
    with pytest.raises(PQCryptoError, match="raw ml-dsa-44 public key must be"):
        pqc_ops.load_key(short, expect="public", scheme="ml-dsa-44")

    # Atomic key writes: refuse existing files without --force, clean temps, allow overwrite.
    keys_dir = tmp_path / "atomic"
    first = pqc_ops.write_keypair(
        keys_dir, "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="a"
    )
    with pytest.raises(PQCryptoError, match="already exists"):
        pqc_ops.write_keypair(
            keys_dir, "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="a"
        )
    second = pqc_ops.write_keypair(
        keys_dir,
        "ml-dsa-44",
        backend="reference",
        seed=bytes(range(1, 33)),
        name="a",
        overwrite=True,
    )
    assert second["fingerprint"] != first["fingerprint"]
    assert not list(keys_dir.glob("*.tmp"))
    assert pqc_ops.load_key(keys_dir / "a.secret.json", expect="secret")["fingerprint"] == second["fingerprint"]

    existing = tmp_path / "exclusive.txt"
    existing.write_bytes(b"keep")
    with pytest.raises(PQCryptoError, match="already exists"):
        pqc_ops._atomic_write_bytes(existing, b"new", overwrite=False)
    assert existing.read_bytes() == b"keep"
    created = pqc_ops._atomic_write_bytes(tmp_path / "exclusive2.txt", b"new", overwrite=False)
    assert created.read_bytes() == b"new"
    assert not list(tmp_path.glob("*.tmp"))

    # Input files are size-limited and outputs are atomic with no temp leftovers.
    message = tmp_path / "message.txt"
    message.write_bytes(b"atomic payload")
    out_dir = tmp_path / "out"
    kem_report = pqc_ops.write_keypair(
        tmp_path / "kem-keys",
        "hybrid-kem",
        backend="reference",
        seed=bytes(range(96)),
        name="kem",
    )
    encrypted = pqc_ops.encrypt_file(
        message,
        out_dir / "envelope.json",
        kem_report["public_key_path"],
        backend="reference",
    )
    assert encrypted["status"] == "ok"
    decrypted = pqc_ops.decrypt_file(
        out_dir / "envelope.json",
        out_dir / "plain.txt",
        kem_report["secret_key_path"],
        backend="reference",
    )
    assert decrypted["status"] == "ok"
    assert (out_dir / "plain.txt").read_bytes() == b"atomic payload"
    assert not list(out_dir.glob("*.tmp"))
    exclusive_json = tmp_path / "envelope-existing.json"
    pqc_ops._atomic_write_bytes(exclusive_json, b"x", overwrite=False)
    assert exclusive_json.read_bytes() == b"x"
    with pytest.raises(PQCryptoError, match="already exists"):
        pqc_ops._atomic_write_bytes(exclusive_json, b"y", overwrite=False)
    assert exclusive_json.read_bytes() == b"x"

    # Symlink targets are rejected for key reads/writes when symlinks are available.
    try:
        link = tmp_path / "link.public.json"
        os.symlink(public_path, link)
    except (OSError, NotImplementedError):
        link = None
    if link is not None:
        with pytest.raises(PQCryptoError, match="symlink"):
            pqc_ops.load_key(link, expect="public")
        with pytest.raises(PQCryptoError, match="symlink"):
            pqc_ops._atomic_write_bytes(link, b"x", overwrite=True)
        linked_out = tmp_path / "linked-out.json"
        try:
            os.symlink(tmp_path / "target-out.json", linked_out)
        except (OSError, NotImplementedError):
            pass
        else:
            with pytest.raises(PQCryptoError, match="symlink"):
                pqc_ops.encrypt_file(
                    message,
                    linked_out,
                    kem_report["public_key_path"],
                    backend="reference",
                )

    # Work Order signing/verification reads strict JSON and bounds signature fields.
    wo_path = tmp_path / "wo.json"
    order = {
        "repo_name": "strict",
        "target_repo": "https://github.com/owner/strict",
        "branch": "civilization/strict",
        "commit_message": "strict",
        "files": [{"path": "a.txt", "content": "a\n"}],
        "commands": [],
    }
    write_json(wo_path, order)
    pqc_ops.sign_workorder_file(
        wo_path,
        report["secret_key_path"],
        backend="reference",
    )
    verified = pqc_ops.verify_workorder_file(
        wo_path, report["public_key_path"], backend="reference"
    )
    assert verified["status"] == "verified"

    signed_doc = json.loads(wo_path.read_text(encoding="utf-8"))
    signed_doc["signature"]["value"] = base64.b64encode(b"x" * (10 ** 6)).decode()
    huge_sig = tmp_path / "huge-sig.json"
    huge_sig.write_text(json.dumps(signed_doc), encoding="utf-8")
    with pytest.raises(PQCryptoError, match="too large|must be"):
        pqc_ops.verify_workorder_file(
            huge_sig, report["public_key_path"], backend="reference"
        )

    duplicate_wo = tmp_path / "duplicate-wo.json"
    duplicate_wo.write_text(
        '{"repo_name": "strict", ' + wo_path.read_text(encoding="utf-8").lstrip()[1:],
        encoding="utf-8",
    )
    with pytest.raises(PQCryptoError, match="duplicate JSON key"):
        pqc_ops.verify_workorder_file(
            duplicate_wo, report["public_key_path"], backend="reference"
        )


def test_cli_pqc_policy_flags(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pqc_backend, "_probe_backend", unavailable_native)
    code = cli.main(["pqc", "backend", "--require-native", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "require_native_backend" in payload["error"]

    code = cli.main(
        ["pqc", "backend", "--require-native", "--allow-reference", "--json"]
    )
    assert code == 1
    capsys.readouterr()

    code = cli.main(["pqc", "backend", "--allow-reference", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["default_backend"] == "reference"

    # Config policy is enforced and --allow-reference overrides it for one call.
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".civilization.toml").write_text(
        "[pqc]\nrequire_native_backend = true\n", encoding="utf-8"
    )
    code = cli.main(["pqc", "backend", "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "require_native_backend" in payload["error"]
    code = cli.main(["pqc", "backend", "--allow-reference", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["default_backend"] == "reference"
    (tmp_path / ".civilization.toml").unlink()


@pytest.mark.skipif(
    not CRYPTOGRAPHY_AVAILABLE, reason="optional cryptography package is not installed"
)
def test_cli_pqc_encrypted_keygen(tmp_path, monkeypatch, capsys):
    key_dir = tmp_path / "cli-encrypted"
    message = tmp_path / "cli-message.txt"
    message.write_text("hello encrypted keys", encoding="utf-8")
    signature = tmp_path / "cli-message.sig"

    monkeypatch.delenv(pqc_ops.KEY_PASSPHRASE_ENV, raising=False)
    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "ml-dsa-44",
            "--out",
            str(key_dir),
            "--backend",
            "reference",
            "--encrypt",
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert pqc_ops.KEY_PASSPHRASE_ENV in payload["error"]

    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "ml-dsa-44",
            "--out",
            str(key_dir),
            "--backend",
            "reference",
            "--kdf",
            "argon2id",
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "--kdf requires --encrypt" in payload["error"]

    monkeypatch.setenv(pqc_ops.KEY_PASSPHRASE_ENV, "cli passphrase")
    code = cli.main(
        [
            "pqc",
            "keygen",
            "--scheme",
            "ml-dsa-44",
            "--out",
            str(key_dir),
            "--name",
            "cli",
            "--backend",
            "reference",
            "--encrypt",
            "--json",
        ]
    )
    assert code == 0
    keygen = json.loads(capsys.readouterr().out)
    assert keygen["encrypted"] is True
    assert keygen["key_format"] == pqc_ops.KEY_FORMAT_V2

    code = cli.main(
        [
            "pqc",
            "sign",
            "--key",
            keygen["secret_key_path"],
            "--input",
            str(message),
            "--output",
            str(signature),
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ok"

    monkeypatch.delenv(pqc_ops.KEY_PASSPHRASE_ENV, raising=False)
    code = cli.main(
        [
            "pqc",
            "sign",
            "--key",
            keygen["secret_key_path"],
            "--input",
            str(message),
            "--output",
            str(tmp_path / "should-not-exist.sig"),
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert pqc_ops.KEY_PASSPHRASE_ENV in payload["error"]

    code = cli.main(
        [
            "pqc",
            "verify",
            "--key",
            keygen["public_key_path"],
            "--input",
            str(message),
            "--signature",
            str(signature),
            "--backend",
            "reference",
            "--json",
        ]
    )
    assert code == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_require_signed_workorders_policy_in_builder_and_publisher(
    tmp_path, workspace, make_repo, monkeypatch
):
    repo = make_repo(name="policy-target", files={"wallet.py": 'CURVE = "secp256k1"\n'})
    target = workspace / "policy-target"
    repo.rename(target)
    key_report = pqc_ops.write_keypair(
        tmp_path / "keys", "ml-dsa-44", backend="reference", seed=bytes(range(32)), name="policy"
    )
    unsigned_dir = tmp_path / "unsigned"
    pqc.draft_work_order(
        target,
        output=unsigned_dir / "workorder.json",
        workspace=workspace,
        logger=quiet_logger("PQC"),
    )
    signed_dir = tmp_path / "signed"
    pqc.draft_work_order(
        target,
        output=signed_dir / "workorder.json",
        workspace=workspace,
        logger=quiet_logger("PQC"),
        sign_key=key_report["secret_key_path"],
        sign_backend="reference",
    )

    with pqc_policy.policy_scope({"require_signed_workorders": True}):
        with pytest.raises(CivilizationError, match="requires signed Work Orders"):
            builder.build(
                unsigned_dir / "workorder.json",
                workspace=workspace,
                dry_run=True,
                logger=quiet_logger("BUILDER"),
            )
        code, plan = builder.build(
            signed_dir / "workorder.json",
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
            workorder_pubkey=key_report["public_key_path"],
        )
        assert code == 0
        assert plan["workorder_signature"]["status"] == "verified"

        monkeypatch.setenv(
            pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV, key_report["public_key_path"]
        )
        code, env_plan = builder.build(
            signed_dir / "workorder.json",
            workspace=workspace,
            dry_run=True,
            logger=quiet_logger("BUILDER"),
        )
        assert code == 0
        assert env_plan["workorder_signature"]["status"] == "verified"
        monkeypatch.delenv(pqc_ops.TRUSTED_WORKORDER_PUBKEY_ENV)

        with pytest.raises(CivilizationError, match="signature verification failed"):
            builder.build(
                unsigned_dir / "workorder.json",
                workspace=workspace,
                dry_run=True,
                logger=quiet_logger("BUILDER"),
                workorder_pubkey=key_report["public_key_path"],
            )

    # Without the policy, unsigned Work Orders remain allowed (backward compatible).
    code, plan = builder.build(
        unsigned_dir / "workorder.json",
        workspace=workspace,
        dry_run=True,
        logger=quiet_logger("BUILDER"),
    )
    assert code == 0
    assert plan["workorder_signature"] is None

    # Publisher enforces the same policy before the human/review gates.
    repo_dir = workspace / "pub-policy"
    (repo_dir / ".git").mkdir(parents=True)
    write_json(
        workspace / "pub-policy-pipeline.json",
        {"status": "awaiting_human_approval", "repo_url": "https://github.com/owner/pub-policy"},
    )
    write_json(
        workspace / "pub-policy-review-report.json",
        {"verdict": "APPROVE", "blocking_count": 0},
    )
    workorders = tmp_path / "workorders"
    workorder_path = workorders / "pub-policy" / "workorder.json"
    write_json(
        workorder_path,
        {
            "repo_name": "pub-policy",
            "target_repo": "https://github.com/owner/pub-policy",
            "branch": "civilization/pub-policy",
            "commit_message": "test",
            "files": [{"path": "a.txt", "content": "a\n"}],
            "commands": [],
        },
    )
    monkeypatch.setattr(publisher, "WORKORDERS", workorders)
    with pqc_policy.policy_scope({"require_signed_workorders": True}):
        with pytest.raises(publisher.PublisherError, match="requires signed Work Orders"):
            publisher.publish(
                "pub-policy",
                approved=True,
                workspace=workspace,
                logger=quiet_logger("PUBLISHER"),
            )
        pqc_ops.sign_workorder_file(
            workorder_path, key_report["secret_key_path"], backend="reference"
        )
        with pytest.raises(publisher.PublisherError) as excinfo:
            publisher.publish(
                "pub-policy",
                approved=True,
                workspace=workspace,
                logger=quiet_logger("PUBLISHER"),
                workorder_pubkey=key_report["public_key_path"],
            )
        assert "signature verification failed" not in str(excinfo.value)
        assert load_work_order(workorder_path)["signature"]["scheme"] == "ml-dsa-44"

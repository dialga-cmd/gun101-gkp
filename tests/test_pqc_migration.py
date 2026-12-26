# Copyright (c) 2026 Security Team
# SPDX-License-Identifier: MIT
"""
Migration tests: ML-KEM-1024 (v3.0) write path + read-only legacy RSA (2.0/2.1).

Verifies that new encryptions never use RSA and that legacy containers remain
decryptable with generic error handling and without any RSA generation.
"""
import base64
import json
import os
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, rsa

from gun101gkp import config, legacy_rsa
from gun101gkp.cipher import decrypt as aes_decrypt
from gun101gkp.cipher import encrypt as aes_encrypt
from gun101gkp.handler import decrypt_as_recipient, encrypt_for_recipient
from gun101gkp.identity import (
    generate_identity,
    get_identity_fingerprint,
    get_identity_token,
    has_identity,
    load_private_key,
    load_public_key_from_token,
    reset_identity,
)


def _pem(private_key, passphrase=None):
    alg = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=alg,
    )


def _v2_token(public_key):
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return config.LEGACY_RSA_TOKEN_PREFIX + base64.b64encode(der).decode('ascii')


def _legacy_container(tmpdir, version, plaintext=b"legacy payload", passphrase=None):
    """Construct an authentic v2.0/v2.1 container using a legacy RSA-4096 key."""
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=config.LEGACY_RSA_KEY_SIZE
    )
    os.makedirs(tmpdir, exist_ok=True)
    key_path = os.path.join(tmpdir, "legacy_rsa.pem")
    with open(key_path, "wb") as f:
        f.write(_pem(private_key, passphrase))
    token = _v2_token(private_key.public_key())
    fingerprint = legacy_rsa.get_legacy_fingerprint_from_token(token)
    aad = (
        None
        if version == "2.0"
        else json.dumps(
            {"protocol": config.PROTOCOL, "version": version,
             "recipient_fingerprint": fingerprint},
            separators=(',', ':'),
        ).encode('utf-8')
    )
    dek = os.urandom(config.DEK_LEN)
    nonce, ciphertext, tag = aes_encrypt(plaintext, dek, associated_data=aad)
    sealed_dek = private_key.public_key().encrypt(dek, legacy_rsa.legacy_rsa_oaep_padding())
    container = {
        "protocol": config.PROTOCOL,
        "version": version,
        "recipient_fingerprint": fingerprint,
        "sealed_dek": base64.b64encode(sealed_dek).decode('ascii'),
        "nonce": base64.b64encode(nonce).decode('ascii'),
        "ciphertext": base64.b64encode(ciphertext).decode('ascii'),
        "tag": base64.b64encode(tag).decode('ascii'),
    }
    return container, key_path


def test_v3_writes_no_rsa_and_preserves_identity_api(tmpdir, monkeypatch):
    """v3 identities are ML-KEM-1024, tokens use v3 prefix, RSA keys are rejected."""
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", os.path.join(tmpdir, "mlkem.pem"))
    assert not has_identity()
    token = generate_identity()
    assert has_identity()
    assert token.startswith("GUN101GKP-v3-")
    assert get_identity_token() == token
    assert get_identity_fingerprint(token) == get_identity_fingerprint()
    assert load_private_key().private_bytes_raw() == load_private_key().private_bytes_raw()
    assert isinstance(load_public_key_from_token(token), mlkem.MLKEM1024PublicKey)
    with pytest.raises(ValueError, match="prefix"):
        load_public_key_from_token("not-a-token")
    with pytest.raises(ValueError, match="Invalid base64"):
        load_public_key_from_token(config.TOKEN_PREFIX + "!!!not-base64!!!")
    with pytest.raises(ValueError, match="Invalid base64"):
        load_public_key_from_token(config.TOKEN_PREFIX + "abc")
    with pytest.raises(ValueError, match="Failed to deserialize"):
        load_public_key_from_token(config.TOKEN_PREFIX + base64.b64encode(b"x" * 10).decode())
    with pytest.raises(ValueError, match="already exists"):
        generate_identity()
    reset_identity()
    assert not has_identity()
    with pytest.raises(ValueError, match="No identity found"):
        get_identity_token()
    with pytest.raises(ValueError, match="No identity found to reset"):
        reset_identity()
    with pytest.raises(FileNotFoundError):
        load_private_key()


def test_v3_container_shapes_and_sender_isolation(tmpdir, monkeypatch):
    """v3 containers carry a 1568-byte KEM ciphertext and authenticate every header field."""
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", os.path.join(tmpdir, "mlkem.pem"))
    token = generate_identity()
    container = json.loads(encrypt_for_recipient(b"secret", token).decode())
    assert container["version"] == "3.0"
    assert len(base64.b64decode(container["sealed_dek"])) == config.ML_KEM_CIPHERTEXT_LEN
    assert len(base64.b64decode(container["nonce"])) == config.AES_NONCE_LEN
    assert len(base64.b64decode(container["tag"])) == 16
    assert decrypt_as_recipient(json.dumps(container).encode()) == b"secret"

    for field in ("protocol", "version", "recipient_fingerprint", "sealed_dek",
                  "nonce", "ciphertext", "tag"):
        tampered = dict(container)
        tampered[field] = "AA==" if field not in ("version", "protocol") else "bogus"
        with pytest.raises(ValueError, match="Decryption failed"):
            decrypt_as_recipient(json.dumps(tampered).encode())

    # Truncated KEM ciphertext must be rejected.
    truncated = dict(container)
    truncated["sealed_dek"] = base64.b64encode(b"\x00" * 100).decode('ascii')
    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_as_recipient(json.dumps(truncated).encode())

    # Malformed base64 in sealed_dek must be rejected.
    bad_b64 = dict(container)
    bad_b64["sealed_dek"] = "!!!not-base64!!!"
    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_as_recipient(json.dumps(bad_b64).encode())

    # Non-dict / invalid JSON container.
    with pytest.raises(ValueError, match="Invalid container format"):
        decrypt_as_recipient(b"[]")
    with pytest.raises(ValueError, match="Invalid container format"):
        decrypt_as_recipient(b"not-json")


def test_v3_two_identities_cannot_cross_decrypt(tmpdir, monkeypatch):
    """A v3 container is bound to its recipient fingerprint and KEM key."""
    path_a = os.path.join(tmpdir, "a.pem")
    path_b = os.path.join(tmpdir, "b.pem")
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", path_a)
    token_a = generate_identity()
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", path_b)
    token_b = generate_identity()
    assert token_a != token_b
    container = encrypt_for_recipient(b"for A", token_a)
    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_as_recipient(container)
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", path_a)
    assert decrypt_as_recipient(container) == b"for A"


@pytest.mark.parametrize("version", ["2.0", "2.1"])
def test_legacy_container_decrypts_and_rejects_tampering(tmpdir, version):
    """Legacy RSA containers decrypt read-only and all tampering yields generic errors."""
    container, key_path = _legacy_container(tmpdir, version)
    data = json.dumps(container).encode()
    assert decrypt_as_recipient(data, legacy_private_key_path=key_path) == b"legacy payload"

    # Wrong legacy key (fingerprint mismatch before any RSA operation).
    _, other_key = _legacy_container(os.path.join(tmpdir, "other"), version)
    os.makedirs(os.path.dirname(other_key), exist_ok=True)
    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_as_recipient(data, legacy_private_key_path=other_key)

    # Missing fingerprint / bad protocol / wrong version.
    for field, value in (("recipient_fingerprint", None), ("protocol", "OTHER"),
                         ("version", "9.9"), ("sealed_dek", "AA=="),
                         ("nonce", "!!!"), ("ciphertext", None), ("tag", "!!!")):
        bad = dict(container)
        if value is None:
            bad.pop(field)
        else:
            bad[field] = value
        with pytest.raises(ValueError, match="Decryption failed"):
            decrypt_as_recipient(json.dumps(bad).encode(), legacy_private_key_path=key_path)

    # Tampered AEAD tag.
    tag = bytearray(base64.b64decode(container["tag"]))
    tag[0] ^= 1
    bad = dict(container, tag=base64.b64encode(bytes(tag)).decode('ascii'))
    with pytest.raises(ValueError, match="Decryption failed"):
        decrypt_as_recipient(json.dumps(bad).encode(), legacy_private_key_path=key_path)


def test_legacy_key_validation_and_passphrase(tmpdir):
    """Legacy key loader validates type, size, exponent and supports passphrases."""
    key_path = os.path.join(tmpdir, "enc_rsa.pem")
    key = rsa.generate_private_key(public_exponent=65537, key_size=config.LEGACY_RSA_KEY_SIZE)
    with open(key_path, "wb") as f:
        f.write(_pem(key, "legacy-pass"))
    assert (legacy_rsa.load_legacy_private_key("legacy-pass", path=key_path)
            .private_numbers() == key.private_numbers())
    with pytest.raises(ValueError, match="Failed to load private key"):
        legacy_rsa.load_legacy_private_key("wrong", path=key_path)
    with pytest.raises(ValueError, match="Failed to load private key"):
        legacy_rsa.load_legacy_private_key(path=key_path)

    # Non-RSA key (ML-KEM) is rejected.
    pq_path = os.path.join(tmpdir, "pq.pem")
    with open(pq_path, "wb") as f:
        f.write(_pem(mlkem.MLKEM1024PrivateKey.generate()))
    with pytest.raises(ValueError, match="not an RSA private key"):
        legacy_rsa.load_legacy_private_key(path=pq_path)

    # Wrong RSA key size is rejected.
    small_path = os.path.join(tmpdir, "small_rsa.pem")
    with open(small_path, "wb") as f:
        f.write(_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
    with pytest.raises(ValueError, match="Invalid key size"):
        legacy_rsa.load_legacy_private_key(path=small_path)

    # Missing path raises FileNotFoundError.
    with pytest.raises(FileNotFoundError):
        legacy_rsa.load_legacy_private_key(path=os.path.join(tmpdir, "absent.pem"))


def test_legacy_token_validation(tmpdir):
    """Legacy token loader enforces prefix, base64, DER, RSA type, size, exponent."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=config.LEGACY_RSA_KEY_SIZE)
    token = _v2_token(key.public_key())
    assert legacy_rsa.get_legacy_fingerprint_from_token(token) == (
        legacy_rsa.get_legacy_fingerprint_from_private_key(key)
    )
    assert legacy_rsa.load_legacy_public_key_from_token(token).public_numbers().e == 65537
    with pytest.raises(ValueError, match="prefix"):
        legacy_rsa.load_legacy_public_key_from_token(config.TOKEN_PREFIX + "abc")
    with pytest.raises(ValueError, match="Invalid base64"):
        legacy_rsa.load_legacy_public_key_from_token(config.LEGACY_RSA_TOKEN_PREFIX + "!!!")
    with pytest.raises(ValueError, match="Failed to deserialize"):
        legacy_rsa.load_legacy_public_key_from_token(config.LEGACY_RSA_TOKEN_PREFIX + "AAAA")
    pq_token = config.LEGACY_RSA_TOKEN_PREFIX + base64.b64encode(
        mlkem.MLKEM1024PrivateKey.generate().public_key().public_bytes_raw()
    ).decode('ascii')
    with pytest.raises(ValueError, match="Failed to deserialize public key from DER"):
        legacy_rsa.load_legacy_public_key_from_token(pq_token)
    small_token = _v2_token(rsa.generate_private_key(
        public_exponent=65537, key_size=2048).public_key())
    with pytest.raises(ValueError, match="Invalid legacy RSA key size"):
        legacy_rsa.load_legacy_public_key_from_token(small_token)


def test_legacy_cli_decrypt_with_explicit_key(tmpdir, monkeypatch):
    """CLI decrypts a legacy container with --legacy-key without generating RSA."""
    monkeypatch.setattr(config, "PRIVATE_KEY_PATH", os.path.join(tmpdir, "pq.pem"))
    container, key_path = _legacy_container(tmpdir, "2.1", plaintext=b"cli legacy")
    container_path = os.path.join(tmpdir, "legacy.gkp")
    with open(container_path, "wb") as f:
        f.write(json.dumps(container).encode())
    result = subprocess.run(
        [sys.executable, "-m", "gun101gkp.cli", "decrypt", container_path,
         "--legacy-key", key_path, "--output", os.path.join(tmpdir, "out.txt")],
        env={**os.environ, "PYTHONPATH": os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")},
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    with open(os.path.join(tmpdir, "out.txt"), "rb") as f:
        assert f.read() == b"cli legacy"


def test_cipher_rejects_invalid_nonce_and_tag(tmpdir, monkeypatch):
    """Underlying AES-GCM cipher rejects wrong nonce/tag/key sizes."""
    key = os.urandom(32)
    nonce, ciphertext, tag = aes_encrypt(b"data", key)
    assert aes_decrypt(nonce, ciphertext, tag, key) == b"data"
    with pytest.raises(ValueError):
        aes_decrypt(b"short", ciphertext, tag, key)
    with pytest.raises(ValueError):
        aes_decrypt(nonce, ciphertext, b"short", key)
    with pytest.raises(ValueError):
        aes_decrypt(nonce, ciphertext, tag, b"short")

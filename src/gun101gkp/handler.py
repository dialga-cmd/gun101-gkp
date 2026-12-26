# Copyright (c) 2026 Security Team
# SPDX-License-Identifier: MIT

"""High-level encryption/decryption handler: ML-KEM-1024 + AES-256-GCM."""
import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import config, legacy_rsa
from .cipher import decrypt as aes_decrypt
from .cipher import encrypt as aes_encrypt
from .identity import get_identity_fingerprint, load_private_key, load_public_key_from_token


def _compute_aad(
    protocol: str,
    version: str,
    recipient_fingerprint: str,
    sealed_dek_b64: str | None = None,
) -> bytes:
    """Compute AEAD associated data for v3.0 (binds header and KEM ciphertext)."""
    aad_dict = {
        "protocol": protocol,
        "version": version,
        "recipient_fingerprint": recipient_fingerprint,
    }
    if sealed_dek_b64 is not None:
        aad_dict["sealed_dek"] = sealed_dek_b64
    return json.dumps(aad_dict, separators=(',', ':')).encode('utf-8')


def _derive_dek(shared_secret: bytes, aad: bytes) -> bytes:
    """Derive a 256-bit DEK from an ML-KEM shared secret with domain binding.

    HKDF-SHA256 with the v3.0 AAD as ``info`` binds the DEK to the protocol,
    format version, recipient fingerprint, and KEM ciphertext.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=config.DEK_LEN,
        salt=None,
        info=aad,
    ).derive(shared_secret)


def _fingerprint_from_private_key(private_key: MLKEM1024PrivateKey) -> str:
    """Return the SHA-256 colon-hex fingerprint of the stored ML-KEM public key."""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    digest = hashlib.sha256(raw).hexdigest().upper()
    return ':'.join([digest[i:i + 2] for i in range(0, len(digest), 2)])


def encrypt_for_recipient(file_data: bytes, recipient_token: str) -> bytes:
    """Encrypt file data for a recipient using their ML-KEM-1024 identity token.

    Args:
        file_data: The file contents to encrypt.
        recipient_token: The recipient's v3 identity token.

    Returns:
        The encrypted v3.0 container as JSON-encoded UTF-8 bytes.

    Raises:
        ValueError: If inputs are invalid or the token is malformed.
    """
    if not isinstance(file_data, bytes):
        raise ValueError("file_data must be bytes")
    if not isinstance(recipient_token, str):
        raise ValueError("recipient_token must be a string")

    public_key = load_public_key_from_token(recipient_token)
    recipient_fingerprint = get_identity_fingerprint(recipient_token)

    # ML-KEM-1024 encapsulation produces a 32-byte shared secret and a
    # 1568-byte encapsulation ciphertext (stored base64 as "sealed_dek").
    shared_secret, sealed_dek = public_key.encapsulate()
    assert len(shared_secret) == config.ML_KEM_SHARED_SECRET_LEN  # nosec B101
    assert len(sealed_dek) == config.ML_KEM_CIPHERTEXT_LEN  # nosec B101

    sealed_dek_b64 = base64.b64encode(sealed_dek).decode('ascii')
    aad = _compute_aad(
        config.PROTOCOL, config.FORMAT_VERSION, recipient_fingerprint, sealed_dek_b64
    )
    dek = _derive_dek(shared_secret, aad)

    try:
        nonce, ciphertext, tag = aes_encrypt(file_data, dek, associated_data=aad)
    finally:
        # Best-effort rebinding of local references; Python bytes are immutable.
        dek = bytes(config.DEK_LEN)
        del dek
        shared_secret = bytes(config.ML_KEM_SHARED_SECRET_LEN)
        del shared_secret

    container = {
        "protocol": config.PROTOCOL,
        "version": config.FORMAT_VERSION,
        "recipient_fingerprint": recipient_fingerprint,
        "sealed_dek": sealed_dek_b64,
        "nonce": base64.b64encode(nonce).decode('ascii'),
        "ciphertext": base64.b64encode(ciphertext).decode('ascii'),
        "tag": base64.b64encode(tag).decode('ascii'),
    }
    return json.dumps(container).encode('utf-8')


def decrypt_as_recipient(
    container_data: bytes,
    passphrase: str | None = None,
    legacy_private_key_path: str | None = None,
) -> bytes:
    """Decrypt a container using the recipient's private key.

    Args:
        container_data: The encrypted container as UTF-8 bytes.
        passphrase: Optional passphrase to decrypt the private key.
        legacy_private_key_path: Optional path to a legacy RSA private key,
            used only when decrypting v2.0/v2.1 containers.

    Returns:
        The decrypted file data as bytes.

    Raises:
        ValueError: If the container is invalid, malformed, or decryption fails.
        FileNotFoundError: If the v3.0 private key does not exist.
    """
    if not isinstance(container_data, bytes):
        raise ValueError("Invalid container format")
    try:
        container = json.loads(container_data.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("Invalid container format") from None
    if not isinstance(container, dict):
        raise ValueError("Invalid container format")

    if container.get("protocol") != config.PROTOCOL:
        raise ValueError("Decryption failed")
    version = container.get("version")
    if version not in config.SUPPORTED_FORMAT_VERSIONS:
        raise ValueError("Decryption failed")

    if version in config.LEGACY_RSA_FORMAT_VERSIONS:
        return legacy_rsa.decrypt_legacy_container(
            container, passphrase=passphrase, private_key_path=legacy_private_key_path
        )

    # v3.0 post-quantum path.
    private_key = load_private_key(passphrase)

    # Fingerprint check before any KEM decapsulation / AEAD operation.
    expected_fingerprint = container.get("recipient_fingerprint")
    actual_fingerprint = _fingerprint_from_private_key(private_key)
    if (
        not isinstance(expected_fingerprint, str)
        or not hmac.compare_digest(actual_fingerprint, expected_fingerprint)
    ):
        raise ValueError("Decryption failed")

    try:
        sealed_dek = base64.b64decode(container["sealed_dek"], validate=True)
        nonce = base64.b64decode(container["nonce"], validate=True)
        ciphertext = base64.b64decode(container["ciphertext"], validate=True)
        tag = base64.b64decode(container["tag"], validate=True)
    except Exception:
        raise ValueError("Decryption failed") from None

    if (
        len(sealed_dek) != config.ML_KEM_CIPHERTEXT_LEN
        or len(nonce) != config.AES_NONCE_LEN
        or len(tag) != 16
    ):
        raise ValueError("Decryption failed")

    aad = _compute_aad(
        container["protocol"], version, expected_fingerprint, container["sealed_dek"]
    )
    shared_secret = b""
    dek = b""
    try:
        shared_secret = private_key.decapsulate(sealed_dek)
        dek = _derive_dek(shared_secret, aad)
        plaintext = aes_decrypt(nonce, ciphertext, tag, dek, associated_data=aad)
    except Exception:
        raise ValueError("Decryption failed") from None
    finally:
        dek = bytes(config.DEK_LEN)
        del dek
        shared_secret = bytes(config.ML_KEM_SHARED_SECRET_LEN)
        del shared_secret

    return plaintext

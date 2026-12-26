# Copyright (c) 2026 Security Team
# SPDX-License-Identifier: MIT

"""ML-KEM-1024 (FIPS 203) identity management."""
import base64
import hashlib
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.serialization import KeySerializationEncryption

from . import config


def _public_key_bytes(public_key: MLKEM1024PublicKey) -> bytes:
    """Return the canonical raw public key bytes (1568 bytes for ML-KEM-1024)."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert len(raw) == config.ML_KEM_PUBLIC_KEY_LEN  # nosec B101
    return raw


def _token_from_public_key(public_key: MLKEM1024PublicKey) -> str:
    """Encode an ML-KEM-1024 public key as a versioned Identity Token."""
    return config.TOKEN_PREFIX + base64.b64encode(_public_key_bytes(public_key)).decode('ascii')


def _format_fingerprint(key_bytes: bytes) -> str:
    """Format SHA-256(key_bytes) as colon-separated uppercase hex pairs."""
    digest = hashlib.sha256(key_bytes).hexdigest().upper()
    return ':'.join([digest[i:i + 2] for i in range(0, len(digest), 2)])


def generate_identity(passphrase: str | None = None) -> str:
    """Generate a new ML-KEM-1024 keypair and store the private key.

    Args:
        passphrase: Optional passphrase to encrypt the private key.

    Returns:
        The identity token (base64-encoded raw public key with prefix).

    Raises:
        ValueError: If an identity already exists.
    """
    if has_identity():
        raise ValueError("Identity already exists. Call reset_identity() first.")

    private_key = mlkem.MLKEM1024PrivateKey.generate()
    assert isinstance(private_key, MLKEM1024PrivateKey)  # nosec B101

    encryption_algorithm: KeySerializationEncryption
    if passphrase is not None:
        encryption_algorithm = serialization.BestAvailableEncryption(passphrase.encode())
    else:
        encryption_algorithm = serialization.NoEncryption()

    # Serialize the 64-byte ML-KEM-1024 private seed to PKCS#8 PEM.
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algorithm,
    )

    os.makedirs(os.path.expanduser(os.path.dirname(config.PRIVATE_KEY_PATH)), exist_ok=True)

    # Write private key with permissions 0o600 atomically.
    try:
        fd = os.open(
            os.path.expanduser(config.PRIVATE_KEY_PATH),
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
    except FileExistsError:
        # Guard against a race with has_identity(), and refuse to overwrite an
        # existing identity (which would make all previously encrypted files unreadable).
        raise ValueError("Identity already exists. Call reset_identity() first.") from None
    with os.fdopen(fd, 'wb') as f:
        f.write(private_key_pem)
    os.chmod(os.path.expanduser(config.PRIVATE_KEY_PATH), 0o600)

    token = _token_from_public_key(private_key.public_key())
    assert token.startswith(config.TOKEN_PREFIX)  # nosec B101
    return token


def load_private_key(passphrase: str | None = None) -> MLKEM1024PrivateKey:
    """Load the stored ML-KEM-1024 private key.

    Args:
        passphrase: Passphrase to decrypt the private key, if encrypted.

    Returns:
        The loaded MLKEM1024PrivateKey.

    Raises:
        FileNotFoundError: If the private key file does not exist.
        ValueError: If the passphrase is incorrect or the key is not ML-KEM-1024.
    """
    private_key_path = os.path.expanduser(config.PRIVATE_KEY_PATH)
    if not os.path.exists(private_key_path):
        raise FileNotFoundError("No private key found")

    with open(private_key_path, 'rb') as f:
        private_key_data = f.read()

    try:
        private_key = serialization.load_pem_private_key(
            private_key_data,
            password=passphrase.encode() if passphrase is not None else None,
        )
    except Exception as e:
        raise ValueError("Failed to load private key") from e
    if not isinstance(private_key, MLKEM1024PrivateKey):
        raise ValueError("Loaded key is not an ML-KEM-1024 private key")
    return private_key


def load_public_key_from_token(token: str) -> MLKEM1024PublicKey:
    """Load an ML-KEM-1024 public key from an Identity Token.

    Args:
        token: The identity token (with config.TOKEN_PREFIX).

    Returns:
        The loaded MLKEM1024PublicKey.

    Raises:
        ValueError: If the token is malformed or has the wrong prefix.
    """
    if not isinstance(token, str) or not token.startswith(config.TOKEN_PREFIX):
        raise ValueError(f"Token must start with prefix '{config.TOKEN_PREFIX}'")

    token_data = token[len(config.TOKEN_PREFIX):]
    valid_b64_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
    if not all(c in valid_b64_chars for c in token_data):
        raise ValueError("Invalid base64")

    try:
        public_key_raw = base64.b64decode(token_data, validate=True)
    except Exception:
        raise ValueError("Invalid base64") from None

    if len(public_key_raw) != config.ML_KEM_PUBLIC_KEY_LEN:
        raise ValueError("Failed to deserialize public key from token")

    try:
        return MLKEM1024PublicKey.from_public_bytes(public_key_raw)
    except Exception:
        raise ValueError("Failed to deserialize public key from token") from None


def get_identity_token() -> str:
    """Get the stored identity token.

    Raises:
        ValueError: If no identity exists.
    """
    if not has_identity():
        raise ValueError("No identity found. Generate one first.")

    private_key = load_private_key()
    return _token_from_public_key(private_key.public_key())


def get_identity_fingerprint(token: str | None = None) -> str:
    """Compute the SHA-256 fingerprint of an identity's raw public key bytes.

    Args:
        token: Optional identity token. If not provided, uses the stored identity.

    Returns:
        Colon-separated uppercase hex pairs (like SSH fingerprint).
    """
    if token is None:
        token = get_identity_token()

    public_key = load_public_key_from_token(token)
    return _format_fingerprint(_public_key_bytes(public_key))


def has_identity() -> bool:
    """Check whether a post-quantum identity exists."""
    return os.path.exists(os.path.expanduser(config.PRIVATE_KEY_PATH))


def reset_identity() -> None:
    """Delete the stored post-quantum private key.

    Raises:
        ValueError: If no identity exists.
    """
    if not has_identity():
        raise ValueError("No identity found to reset.")

    private_key_path = os.path.expanduser(config.PRIVATE_KEY_PATH)
    print("WARNING: This is irreversible. Any files encrypted for this identity will be permanently unreadable.")
    # The legacy RSA key (if present) is deliberately left untouched so that
    # existing v2.0/v2.1 containers remain decryptable.
    os.remove(private_key_path)

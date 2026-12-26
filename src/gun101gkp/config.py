# Copyright (c) 2026 Security Team
# SPDX-License-Identifier: MIT

"""Protocol constants and security parameters for GUN-101-GKP."""

PROTOCOL = "GUN-101-GKP"
FORMAT_VERSION = "3.0"
SUPPORTED_FORMAT_VERSIONS = ["2.0", "2.1", "3.0"]
# Versions 2.0 and 2.1 used RSA-4096/OAEP-SHA256 key encapsulation and are
# decrypt-only (read-only legacy support). All new encryptions use ML-KEM-1024.
LEGACY_RSA_FORMAT_VERSIONS = ("2.0", "2.1")
LEGACY_RSA_KEY_SIZE = 4096
LEGACY_RSA_PUBLIC_EXPONENTS = (3, 65537)
# ML-KEM-1024 (FIPS 203) sizes, in bytes.
ML_KEM_PUBLIC_KEY_LEN = 1568
ML_KEM_CIPHERTEXT_LEN = 1568
ML_KEM_SHARED_SECRET_LEN = 32
DEK_LEN = 32             # AES-256 key length in bytes
AES_NONCE_LEN = 12
# Post-quantum identity key and token (v3). The legacy RSA key file is kept
# at a separate path so that both can coexist during migration.
PRIVATE_KEY_PATH = "~/.gun101gkp/mlkem1024_private_key.pem"
LEGACY_RSA_PRIVATE_KEY_PATH = "~/.gun101gkp/private_key.pem"
# Public token format prefixes (not passwords or secrets; B105 false positive).
TOKEN_PREFIX = "GUN101GKP-v3-"  # nosec B105
LEGACY_RSA_TOKEN_PREFIX = "GUN101GKP-v2-"  # nosec B105

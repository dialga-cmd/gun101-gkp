# GUN-101-GKP Architecture

This document describes the high-level design of GUN-101-GKP (Ghost Key
Protocol): the module structure, the data flow of encryption and decryption, and
the on-disk container format. It is the companion to the more detailed
[`API.md`](API.md) reference.

> **v4.0.0 security migration:** this architecture describes the post-quantum
> `3.0` write path (ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM) plus read-only
> legacy `2.0`/`2.1` RSA decryption. See [`PQC_MIGRATION.md`](PQC_MIGRATION.md).

## Overview

GUN-101-GKP is a **passwordless post-quantum asymmetric file-encryption library**.
A recipient generates an **ML-KEM-1024 (FIPS 203)** key pair and shares only a
public **Identity Token**. A sender uses that token to encrypt a file; only the
recipient can decrypt it. No password or shared secret is exchanged.

The design combines two well-understood cryptographic mechanisms controlled by a
small, reviewed module set:

- **Post-quantum key encapsulation** — ML-KEM-1024 produces a 32-byte shared
  secret and a 1568-byte encapsulation ciphertext; HKDF-SHA256 derives the
  per-file 256-bit data encryption key (DEK) from that secret.
- **Authenticated data encryption** — AES-256-GCM encrypts the file under the
  DEK, providing confidentiality and integrity.

RSA-4096/OAEP is retained only in a quarantined read-only module for decrypting
pre-migration `2.0`/`2.1` containers (see [`PQC_MIGRATION.md`](PQC_MIGRATION.md)).

## Module structure

```
src/gun101gkp/
    config.py     # Protocol/format constants, key sizes, paths (security knobs)
    cipher.py     # AES-256-GCM encrypt/decrypt primitives
    identity.py   # ML-KEM-1024 keygen, token/fingerprint, private-key storage
    handler.py    # Container build/parse; v3.0 ML-KEM + AES-GCM orchestration,
                  #   including binding of associated data (AAD)
    legacy_rsa.py # Quarantined read-only RSA-4096 decrypt for v2.0/v2.1
    cli.py        # argparse command-line interface
    __init__.py   # Public API re-exports
```

### `config.py` — single source of security configuration
Holds the protocol name, current container format version (`3.0`), supported
versions (`2.0`, `2.1`, `3.0`), ML-KEM public-key/ciphertext/shared-secret
lengths, DEK length (32), nonce length (12), private-key paths, and token
prefixes. Every security-critical parameter is centralized here so it can be
audited in one place.

### `cipher.py` — symmetric primitives
A thin wrapper around the `cryptography` library's `AESGCM`. Returns
`(nonce, ciphertext, tag)` on encrypt and validates lengths on decrypt. Any
authentication failure raises the generic `ValueError("Decryption failed")`.

### `identity.py` — key and identity handling
Generates ML-KEM-1024 key pairs, serializes the private key to PKCS#8 PEM
(written with mode `0600`, `O_CREAT | O_EXCL`), parses Identity Tokens back into
public keys, computes SHA-256 fingerprints of the raw 1568-byte public key, and
loads/validates the stored private key as `MLKEM1024PrivateKey`.

### `handler.py` — encryption/decryption orchestration
The core of the protocol. `encrypt_for_recipient` encapsulates against the
recipient's ML-KEM-1024 public key, derives the DEK with HKDF-SHA256 bound to
the v3.0 AAD, and AES-GCM encrypts the file. `decrypt_as_recipient` verifies the
protocol and version, routes `2.0`/`2.1` to `legacy_rsa.py` (decrypt-only), and
for `3.0` loads the private key, verifies the recipient fingerprint **before**
any KEM decapsulation, derives the DEK, and AES-GCM decrypts with AAD.

### `legacy_rsa.py` — read-only legacy compatibility
Quarantined RSA-4096/OAEP-SHA256 decryption for v2.0/v2.1 containers. Nothing in
the v3.0 encryption path imports or calls RSA. Legacy keys are validated
(strictly 4096-bit, exponent in `{3, 65537}`) and the fingerprint is checked
before any RSA operation.

### `cli.py` — interface
Parses subcommands and wires them to the `identity` and `handler` functions;
`decrypt --legacy-key` allows specifying a non-default legacy RSA key path.

## Encryption data flow (v3.0)

```
recipient ML-KEM-1024 public key ──▶ encapsulate ──▶ shared_secret (32B) + sealed_dek (1568B)
                                           │
                                           ▼
AAD = {protocol, version, recipient_fingerprint, sealed_dek}
                                           │
                                           ▼
                                  HKDF-SHA256 ──▶ DEK (32B)
                                           │
                                           ▼
file_data ──▶ AES-256-GCM (AAD) ──▶ nonce, ciphertext, tag
                                           │
                                           └── wiped from memory after use

container = {protocol, version, recipient_fingerprint,
             base64(sealed_dek), base64(nonce), base64(ciphertext), base64(tag)}
```

## Decryption data flow (v3.0)

```
container ──▶ parse & verify protocol/version
           ──▶ load ML-KEM-1024 private key
           ──▶ verify recipient fingerprint == container fingerprint  (before KEM)
           ──▶ decapsulate(sealed_dek) ──▶ shared_secret
           ──▶ HKDF-SHA256(shared_secret, AAD) ──▶ DEK
           ──▶ AES-GCM decrypt (AAD) ──▶ plaintext
           ──▶ wipe DEK and shared_secret from memory
```

## Container format

See [`API.md#container-file-format`](API.md) for the full field listing. Key
points: all fields are base64-encoded; format `2.0` (no AAD) and `2.1` (with AAD,
binding the protocol, version, and recipient fingerprint to the ciphertext) are
both accepted for decryption via `legacy_rsa.py`; new encryptions use `3.0` with
AAD additionally binding `sealed_dek`.

## Security design principles

- **Post-quantum KEM** — ML-KEM-1024 (FIPS 203) resists Shor's algorithm.
- **Fresh DEK per file** — derived via HKDF from a fresh KEM shared secret.
- **AAD binding** — prevents ciphertext from being repurposed across headers.
- **Fingerprint check before decapsulation/RSA** — avoids wrong-key operations
  and reduces DoS surface.
- **Generic error messages** — no error-message oracle between failure modes.
- **Memory wiping** — the DEK and shared secret are zeroed after use in both paths.
- **Delegated crypto** — all primitives come from the audited `cryptography`
  library; no hand-rolled cryptography.

For the precise security properties and threat model, see
[`SECURITY.md`](SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

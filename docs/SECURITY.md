# Security Properties of GUN-101-GKP

GUN-101-GKP (Ghost Key Protocol) is a passwordless **post-quantum** asymmetric
encryption protocol designed for file encryption. This document outlines the
security properties it provides and those it does not claim.

## Cryptographic Primitives (v3.0)

- **ML-KEM-1024 (FIPS 203, NIST Level 5)**: Post-quantum key encapsulation
  producing a 32-byte shared secret and a 1568-byte encapsulation ciphertext.
- **HKDF-SHA256**: Derives the 256-bit data encryption key (DEK) from the shared
  secret with the v3.0 AAD as domain-binding `info`.
- **AES-256-GCM**: Data encryption, providing confidentiality and authenticity.
- **Legacy (read-only)**: `2.0`/`2.1` containers use RSA-4096/OAEP-SHA256 and are
  decrypted only via the quarantined `legacy_rsa` module; RSA is never used to
  create new containers and is not quantum-resistant.

## Security Properties Provided

### 1. Recipient Confidentiality
A file encrypted for recipient A cannot be decrypted by recipient B (who possesses a different ML-KEM-1024 private key). This is provided by:
- ML-KEM-1024 IND-CCA2 encapsulation: only the holder of the corresponding private key can recover the shared secret.
- HKDF-SHA256: binds the derived DEK to the v3.0 container header.
- AES-256-GCM: provides confidentiality of the data under the DEK.

### 2. Resistance to Passive Attacks
A passive attacker who intercepts the encrypted container (containing the ciphertext, nonce, tag, and KEM ciphertext) cannot recover the plaintext without the recipient's private key. This relies on:
- The hardness of module-lattice problems underlying ML-KEM-1024 (both classical and quantum).
- The security of AES-256-GCM as a symmetric encryption scheme.

### 3. Integrity and Authenticity
Any tampering with the encrypted container is detected and rejected before any plaintext is returned. This is provided by:
- AES-256-GCM authentication tag: any modification of the ciphertext, nonce, or AAD (including `sealed_dek`) causes decryption to fail.
- Fingerprint verification: before attempting decapsulation, the recipient's public key fingerprint is compared to the one stored in the container (see below).

### 4. Fingerprint Verification
To prevent decryption attempts with the wrong key, the recipient's public key fingerprint is included in the container and verified before any KEM decapsulation (or legacy RSA operation). This ensures that:
- An attacker cannot trick the recipient into decrypting a message intended for another party.
- Implementation errors that might leak information via timing side-channels on incorrect keys are avoided.

### 5. Sender Statelessness
The sender needs only the recipient's public key token (a base64-encoded raw ML-KEM-1024 public key with a prefix) and holds no secret material. Encapsulation produces a fresh shared secret for each message.

### 6. Memory Safety
The DEK and ML-KEM shared secret are zeroed out immediately after use in both encryption and decryption functions to prevent leakage from memory dumps.

## Security Properties Not Claimed

### 1. Private Key Compromise
GUN-101-GKP does not protect against compromise of the recipient's private key. If an attacker gains access to the private key, they can decrypt all past and future messages encrypted for that key.

### 2. Malware on Recipient's Machine
The protocol does not protect against malware that steals the plaintext after decryption or the private key before use.

### 3. Quantum Resistance of Legacy v2.x Containers
Containers written in format `2.0`/`2.1` encapsulate with RSA-4096, which is **not** resistant to Shor's algorithm. New `3.0` containers are post-quantum; long-lived archives should be re-encrypted under a `GUN101GKP-v3-` identity token.

### 4. Forward Secrecy
If the recipient's private key is compromised at any time, all previously encrypted files can be decrypted. The protocol does not provide forward secrecy.

### 5. Metadata Protection
The protocol does not conceal the length of the plaintext (due to AES-GCM) or the fact that a communication occurred. The container structure is visible.

## Rationale for Design Choices

### Why ML-KEM-1024?
ML-KEM (FIPS 203) is the NIST-standardized post-quantum KEM based on module
lattices. ML-KEM-1024 targets NIST Level 5, roughly matching AES-256's security
margin, and protects recorded traffic against "harvest now, decrypt later"
quantum attacks that defeated the former RSA-4096 encapsulation. See
[`PQC_MIGRATION.md`](PQC_MIGRATION.md) for the full cryptographic justification.

### Why HKDF-SHA256 with AAD as `info`?
Deriving the AES key from a raw KEM shared secret with domain binding ensures
the DEK is tied to the protocol, format version, recipient fingerprint, and KEM
ciphertext. Each encapsulation yields a fresh secret, giving semantic security
and bounding the amount of data encrypted under one key.

### Why Fingerprint Verification Before KEM/RSA Operation?
Verifying the fingerprint first avoids wasted work and reduces the DoS and
side-channel surface on wrong-key inputs before any secret-dependent operation.

### Why AES-256-GCM?
AES-GCM provides authenticated encryption with associated data (AEAD) in a single primitive, ensuring both confidentiality and integrity. The 128-bit authentication tag provides a negligible probability of forgery, and 256-bit keys retain ~128-bit security against Grover's algorithm.

## Honest Assessment

GUN-101-GKP is designed for authenticating the recipient and providing post-quantum confidentiality against passive attackers. It is suitable for scenarios where a publisher wants to distribute files that only a specific holder of a private key can read, without needing to share a password or perform an interactive key exchange.

Users must protect their private key diligently. Loss of the private key means permanent loss of access to all files encrypted with the corresponding public key.

The protocol does not claim to be secure against compromised endpoints, private-key theft, or traffic analysis. It is a practical solution for everyday confidentiality needs based on well-vetted cryptographic primitives.

## Error Messages

To prevent Side-Channel attacks via error-message oracles, all validation and decryption errors raise a generic `ValueError` with the message `"Decryption failed"`. The only exception is malformed JSON or invalid UTF-8 in the container, which raises `ValueError` with the message `"Invalid container format"`. This ensures that an attacker cannot distinguish between different failure reasons (e.g., wrong key, tampered ciphertext, or incorrect protocol version) based on the error message alone.

## Release signing keys

Releases are **cryptographically signed** and verifiable (see `RELEASING.md`).
The public signing key belongs to the maintainer, **Aditya Raj**.

- **Key fingerprint:** `(maintainer's GPG key fingerprint — published here once a key is registered)`
- **How to obtain it:**
  - In the repository as a signed commit/tag (Verified badge via GitHub).
  - From the maintainer's GitHub profile (**Settings → SSH and GPG keys**).
  - On public key servers (keys.openpgp.org) under the email
    `adityaraj1234@duck.com`.
- **How to verify:** `git tag -v <version>` and `gh attestation verify <artifact>`
  (see [RELEASING.md](RELEASING.md) → "Verifying a signed release").
- **Private key:** the private signing key is **never** stored on PyPI (the
  distribution site); it is held by the maintainer and used to sign git tags
  cryptographically.

## Algorithm agility

GUN-101-GKP deliberately uses **one cryptographic suite per format version**
(ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM for `3.0`; legacy RSA-4096 +
AES-256-GCM for `2.0`/`2.1`) rather than exposing many selectable algorithms.
This reduces misconfiguration risk and the audit surface. Algorithm agility is
treated as an **architectural property**: every algorithm and parameter is
centralized in one configuration point:

- The symmetric primitives are isolated in `src/gun101gkp/cipher.py` behind the
  `cryptography` library, so AES-256-GCM can be swapped for another AEAD without
  changing the rest of the library.
- ML-KEM sizes, DEK length, nonce length, format versions, token prefixes, and
  private-key paths are constants in `src/gun101gkp/config.py`.
- Because the container format is versioned, the 4.0.0 migration introduced
  ML-KEM-1024 as format `3.0` while continuing to decrypt existing `2.0`/`2.1`
  containers via the quarantined `legacy_rsa.py` module.

This makes switching a broken algorithm a small, isolated, testable change rather
than a rewrite, satisfying the intent of algorithm agility while keeping a small,
auditable default surface.

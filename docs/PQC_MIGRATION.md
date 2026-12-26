# Post-Quantum Migration: RSA-4096 → ML-KEM-1024 (v4.0.0)

> **Cryptographic justification** for the semver-major change required by
> [`CONTRIBUTING.md`](../CONTRIBUTING.md) ("Protected invariants").

## Attack considered

Shor's algorithm on a sufficiently large fault-tolerant quantum computer breaks
RSA-4096 in polynomial time. In GKP v2.x, an adversary who records a container
today can recover the encapsulated 32-byte DEK once such a computer exists and
then decrypt the AES-256-GCM ciphertext (**harvest now, decrypt later**).
AES-256-GCM and SHA-256 are not broken by Shor's algorithm; Grover's algorithm
reduces AES-256 to ~128-bit security, which remains acceptable.

## Decision

Replace RSA-4096/OAEP-SHA256 key encapsulation with **ML-KEM-1024 (FIPS 203)**,
a NIST Level 5 lattice-based KEM (~AES-256 equivalent classical/quantum
security margin). The sole runtime dependency remains `cryptography`, raised to
`>=48.0.0` for official ML-KEM wheels (CI already pins `50.0.1`). No
hand-rolled primitives; key generation, encapsulation and decapsulation come
from `cryptography.hazmat.primitives.asymmetric.mlkem`.

Pure post-quantum (rather than hybrid) was chosen because the threat being
addressed is quantum capability and RSA is intentionally removed from the write
path.

## Preserved properties

| Property | v2.0 / v2.1 (RSA) | v3.0 (ML-KEM-1024) |
| --- | --- | --- |
| Recipient confidentiality | RSA-4096-OAEP | ML-KEM-1024 IND-CCA2 |
| Data encryption | AES-256-GCM, fresh 32-byte DEK | Same |
| Nonce / tag | 12 bytes / 16 bytes | Same |
| Wrong-key rejection | SHA-256 fingerprint of DER public key before RSA | SHA-256 fingerprint of raw public key before decapsulation |
| Header authentication | AAD `{protocol, version, recipient_fingerprint}` (v2.1) | AAD `{protocol, version, recipient_fingerprint, sealed_dek}` |
| Error oracle | Generic `ValueError("Decryption failed")` | Same |
| Private key file | `0o600`, `O_CREAT \| O_EXCL` | Same |
| DEK wipe | After encrypt/decrypt | After encrypt/decrypt, plus shared secret wipe |

**Key confirmation / implicit authentication:** the v3.0 DEK is derived via
HKDF-SHA256 from the ML-KEM shared secret with the v3.0 AAD as `info`. A forged
or substituted KEM ciphertext therefore yields a different DEK and fails GCM
authentication; there is no separate explicit key-confirmation round trip and
no RSA padding oracle. Binding `sealed_dek` in the AAD also authenticates the
entire KEM ciphertext against header tampering.

## Format and compatibility

- **Identity token:** `GUN101GKP-v3-` + base64 of the 1568-byte raw
  ML-KEM-1024 public key (`public_bytes_raw()`). Fingerprint is SHA-256 of those
  1568 raw bytes, colon-separated uppercase hex.
- **Private key:** `~/.gun101gkp/mlkem1024_private_key.pem` (PKCS#8 PEM, optional
  passphrase, `0o600`). The legacy RSA key at `~/.gun101gkp/private_key.pem` is
  left untouched.
- **Container:** JSON with the same field names as v2.x; `"version": "3.0"`,
  `"sealed_dek"` now holds the 1568-byte base64 ML-KEM-1024 encapsulation
  ciphertext (not an encrypted DEK). All fields remain base64.
- **Supported versions:** `["2.0", "2.1", "3.0"]`. New encryptions always emit
  `3.0`. Versions `2.0` and `2.1` are **decrypt-only** and routed to the
  quarantined `legacy_rsa.py` module; no v3.0 code imports or calls RSA.
- **Rollout:** install v4.0.0 while keeping your existing
  `~/.gun101gkp/private_key.pem`; legacy files continue to decrypt. Run
  `gun101gkp generate-identity` to create a fresh ML-KEM-1024 identity and
  share the new `GUN101GKP-v3-` token. Re-encrypt long-lived v2.x archives with
  the new token before retiring the RSA key.
- **Rollback:** v4.0.0 can be uninstalled and v3.1.x restored; the legacy RSA
  private key was never deleted or modified by the migration, and v2.x
  containers remain byte-for-byte compatible. New v3.0 containers are not
  readable by v3.1.x.

## Invariant changes (requiring semver-major)

- RSA-4096 floor, exponent whitelist `{3, 65537}` and OAEP-SHA256 are replaced
  by ML-KEM-1024 as the primary KEM; the old invariants survive only as
  read-only legacy validation in `legacy_rsa.py`.
- Current format version moves from `2.1` to `3.0`; `2.0`/`2.1` decryption is
  retained.
- Token prefix moves from `GUN101GKP-v2-` to `GUN101GKP-v3-`.
- All other protected invariants (32-byte DEK, 12-byte nonce, 16-byte tag,
  base64 JSON fields, generic errors, DEK wipe, `0o600` key file) are unchanged.

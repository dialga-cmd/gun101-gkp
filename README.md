# GUN-101-GKP: Ghost Key Protocol

A passwordless, **post-quantum** asymmetric encryption library for file encryption using **ML-KEM-1024 (FIPS 203)** and **AES-256-GCM**.

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14543/badge)](https://www.bestpractices.dev/projects/14543)
[![CI](https://github.com/dialga-cmd/gun101-gkp/actions/workflows/ci.yml/badge.svg)](https://github.com/dialga-cmd/gun101-gkp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/dialga-cmd/gun101-gkp/blob/main/LICENSE)
[![PyPI](https://img.shields.io/pypi/v/gun101-gkp.svg)](https://pypi.org/project/gun101-gkp/)

> [!IMPORTANT]
> **🛡️ v4.0.0 POST-QUANTUM SECURITY MIGRATION — RSA-4096 → ML-KEM-1024 (FIPS 203) 🛡️**
>
> | 🔐 New in v4.0.0 | 🗄️ Legacy compatibility |
> | --- | --- |
> | **ML-KEM-1024** key encapsulation (NIST Level 5) + HKDF-SHA256 + **AES-256-GCM** | `2.0`/`2.1` RSA-4096/OAEP containers remain **read-only decryptable** |
> | New `GUN101GKP-v3-` identity tokens and `3.0` containers | Old `~/.gun101gkp/private_key.pem` is untouched; RSA is never used to encrypt |
> | Resistant to Shor's algorithm / "harvest now, decrypt later" | **Re-encrypt long-lived v2.x archives** for post-quantum protection |
>
> Full cryptographic justification and upgrade/rollback steps: [`docs/PQC_MIGRATION.md`](docs/PQC_MIGRATION.md) · [`CHANGELOG.md`](CHANGELOG.md)

**Project website:** <https://dialga-cmd.github.io/gun101-gkp/>

## What is GUN-101-GKP?

GUN-101-GKP (Ghost Key Protocol) is a Python library that enables secure file encryption without shared secrets or passwords. The recipient generates an **ML-KEM-1024** key pair and shares only their public key (called an Identity Token). Anyone with this token can encrypt files for the recipient, but only the holder of the private key can decrypt them.

As of v4.0.0, new encryptions are **post-quantum**: RSA-4096/OAEP has been replaced by ML-KEM-1024, which is resistant to Shor's algorithm. Legacy `2.0`/`2.1` RSA containers remain decryptable (read-only).

## Who is it for?

- Individuals who need to send sensitive files to a specific recipient without exchanging passwords or using a secure channel for key agreement.
- Applications that require asymmetric encryption for file storage or transmission where the recipient's identity is known in advance.
- Users who want a simple, stateless encryption scheme where the sender holds no long-term secrets, with resistance to "harvest now, decrypt later" quantum attacks.

## What does it protect?

GUN-101-GKP provides confidentiality of file contents against attackers who do not possess the recipient's private key. Specifically:

- Encrypted files cannot be decrypted without the matching ML-KEM-1024 private key.
- The encrypted container integrates authentication via AES-256-GCM, ensuring that any modification to the ciphertext, nonce, or tag is detected before decryption proceeds.
- A fingerprint of the recipient's public key is included in the container and verified before any KEM decapsulation, preventing decryption attempts with the wrong key.

## What does it NOT protect?

- **Private key compromise**: If the recipient's private key is stolen or leaked, all past and future files encrypted for that key can be decrypted.
- **Malware or endpoint compromise**: The library cannot protect against malware that steals the plaintext before encryption or after decryption, or that steals the private key from the victim's machine.
- **Forward secrecy**: Compromise of the private key allows decryption of all previously encrypted files; no forward secrecy is provided.
- **Traffic analysis or metadata protection**: The length of the file and the fact that encryption occurred are not concealed.
- **Legacy RSA containers**: Files encrypted with v2.x (RSA-4096) are still readable, but their key encapsulation is *not* quantum-resistant. Re-encrypt long-lived archives with a v3 identity token.

## Documentation

- **PQC migration guide / cryptographic justification** — [`docs/PQC_MIGRATION.md`](docs/PQC_MIGRATION.md)
- **API reference** — the full external interface (Python API, CLI, and container
  format): [`docs/API.md`](docs/API.md)
- **Architecture** (high-level design): [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Security properties** — [`docs/SECURITY.md`](docs/SECURITY.md)
- **Threat model** — [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Security review** (2026) — [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md)
- **Roadmap** — [`ROADMAP.md`](ROADMAP.md)
- **Governance** — [`GOVERNANCE.md`](GOVERNANCE.md)
- **Authors / contributors** — [`AUTHORS.md`](AUTHORS.md)
- **Site hardening** (security headers) — [`docs/HARDENING.md`](docs/HARDENING.md)
- **Code review standards** — [`docs/CODE_REVIEW.md`](docs/CODE_REVIEW.md)
- **Reproducible build** — [`docs/REPRODUCIBLE_BUILD.md`](docs/REPRODUCIBLE_BUILD.md)
- **Developer Certificate of Origin** — [`DCO`](DCO)
- **Releases** (stable + interim versions) — [`RELEASING.md`](RELEASING.md)
- **Contributing** — [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Starter tasks for new contributors** — [`docs/TASKS.md`](docs/TASKS.md)
- **Project website** — <https://dialga-cmd.github.io/gun101-gkp/>

## How to use it

### 1. Generate an identity (recipient only)

The recipient runs this once to create a key pair:

```bash
gun101gkp generate-identity
```

This prints an Identity Token (starting with `GUN101GKP-v3-`) and a fingerprint. The private key is stored at `~/.gun101gkp/mlkem1024_private_key.pem` with permission 600.

Share the Identity Token with anyone who needs to send you encrypted files. You may also share the fingerprint for out-of-band verification.

**Upgrading from v2.x?** Your existing `~/.gun101gkp/private_key.pem` is left untouched so old files still decrypt. Run `gun101gkp generate-identity` to create your new ML-KEM-1024 identity, share the new `GUN101GKP-v3-` token, and re-encrypt long-lived v2.x archives.

### 2. Encrypt a file (sender only)

To encrypt a file for a recipient, use their Identity Token:

```bash
gun101gkp encrypt <file> --recipient <TOKEN> [--output <output_path>]
```

Example:
```bash
gun101gkp encrypt report.pdf --recipient GUN101GKP-v3-c2VjcmV0...
```

This creates an encrypted file (default: `report.pdf.gkp`). No password or shared secret is needed.

### 3. Decrypt a file (recipient only)

To decrypt a file received from a sender:

```bash
gun101gkp decrypt <file> [--passphrase] [--legacy-key <path>] [--output <output_path>]
```

If your private key is encrypted with a passphrase, you will be prompted for it. For legacy `2.0`/`2.1` containers the legacy RSA key is read from `~/.gun101gkp/private_key.pem` by default, or from `--legacy-key <path>` if it is stored elsewhere. The decrypted file will be written to the original name without the `.gkp` extension, or to the specified output path.

### 4. Manage your identity

- `gun101gkp show-identity`: Display your stored Identity Token.
- `gun101gkp fingerprint [--token <TOKEN>]`: Show the fingerprint of your stored identity or a provided token.
- `gun101gkp reset-identity`: Delete your post-quantum private key (irreversible). Warning: This makes all files encrypted for that identity permanently undecryptable. Your legacy RSA key, if present, is not deleted.

## Example workflow

1. **Alice (recipient)** runs:
   ```bash
   $ gun101gkp generate-identity
   Identity token: GUN101GKP-v3-BEkEj...
   Fingerprint: 3A:5F:8C:...:1F:4B
   Warning: Store your private key backup at ~/.gun101gkp/mlkem1024_private_key.pem. Losing it makes all encrypted files permanently unreadable.
   ```

2. Alice sends the token (and optionally the fingerprint via a separate channel) to Bob.

3. **Bob (sender)** has a file `contract.pdf` and encrypts it for Alice:
   ```bash
   $ gun101gkp encrypt contract.pdf --recipient GUN101GKP-v3-BEkEj...
   Encrypted file written to: contract.pdf.gkp
   ```

4. Bob sends `contract.pdf.gkp` to Alice (e.g., via email).

5. **Alice** decrypts the file:
   ```bash
   $ gun101gkp decrypt contract.pdf.gkp
   Enter passphrase for private key: ********
   Decrypted file written to: contract.pdf
   ```

## Installation

```bash
pip install gun101-gkp
```

Requires Python 3.11+ and `cryptography>=48.0.0` (ML-KEM / FIPS 203 support).

## Testing

The test suite is FLOSS (pytest) and invocable in the standard way for the
language (`test_invocation`):

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

For the full check used in CI (coverage gates + dynamic analysis + reproducibility):

```bash
pytest tests/ --cov=gun101gkp --cov-branch --cov-report=term-missing --cov-fail-under=90
pytest tests/test_fuzz.py -v            # dynamic analysis (Hypothesis)
tox -e repro                            # reproducible build check
```

`test_continuous_integration` is enforced by the CI workflow
(`.github/workflows/ci.yml`), which runs these tests on every push and pull
request. Statement coverage is ≥ 90% and branch coverage ≥ 80%
(`test_statement_coverage90`, `test_branch_coverage80`).

## Algorithm details

- **Key encapsulation**: ML-KEM-1024 (FIPS 203, NIST Level 5) — randomized encapsulation producing a 32-byte shared secret and a 1568-byte ciphertext.
- **Key derivation**: HKDF-SHA256 derives a fresh 256-bit data encryption key (DEK) from the shared secret, bound to the v3.0 AAD.
- **Data encryption**: AES-256-GCM with a random 96-bit nonce.
- **Authentication**: AES-256-GCM provides integrity and authenticity; decryption fails if the ciphertext, nonce, or tag is altered.
- **Key confirmation**: Before any KEM decapsulation, the recipient's public key fingerprint (SHA-256 of the raw 1568-byte public key, formatted as colon-separated hex) is compared to the value in the container. A mismatch aborts decryption immediately.
- **Legacy (read-only)**: Containers with format `2.0`/`2.1` use RSA-4096/OAEP-SHA256 and are decrypted via the isolated `legacy_rsa` module; RSA is never used to create new containers.

## File format

The v3.0 encrypted container is a JSON object (UTF-8 encoded) with base64-encoded fields:

```json
{
  "protocol": "GUN-101-GKP",
  "version": "3.0",
  "recipient_fingerprint": "3A:5F:8C:...:1F:4B",
  "sealed_dek": "<base64-encoded 1568-byte ML-KEM-1024 encapsulation ciphertext>",
  "nonce": "<base64-encoded 12-byte nonce>",
  "ciphertext": "<base64-encoded encrypted file contents>",
  "tag": "<base64-encoded 16-byte authentication tag>"
}
```

For v3.0, the AEAD associated data (AAD) is the compact JSON object
`{"protocol":...,"version":...,"recipient_fingerprint":...,"sealed_dek":...}`,
which binds the header and KEM ciphertext to the encrypted payload.

## Security notes

- The private key file (`~/.gun101gkp/mlkem1024_private_key.pem`) must be backed up securely. Loss of this file means permanent inability to decrypt any files encrypted for the corresponding public key.
- If you choose to encrypt your private key with a passphrase, remember that loss of the passphrase also results in irreversible loss of the key.
- Legacy RSA files encrypted for `~/.gun101gkp/private_key.pem` are only quantum-safe once re-encrypted under a `GUN101GKP-v3-` identity token.
- This library is intended for file encryption. It is not suitable for encrypting large streams or for use in network protocols without additional framing.

## License

MIT License. See the [LICENSE](LICENSE) file for details.

---
title: GUN-101-GKP
layout: default
---

# GUN-101-GKP — Ghost Key Protocol

Passwordless **post-quantum** asymmetric encryption for files, using
**ML-KEM-1024 (FIPS 203)** key encapsulation and **AES-256-GCM** data encryption.

> **v4.0.0 security migration:** RSA-4096/OAEP was replaced by ML-KEM-1024 +
> HKDF-SHA256 for all new encryptions (`3.0` format, `GUN101GKP-v3-` tokens).
> Legacy `2.0`/`2.1` RSA containers remain read-only decryptable; re-encrypt
> long-lived archives for post-quantum protection. See
> [`PQC_MIGRATION.md`](PQC_MIGRATION.md).

## What problem does it solve?

Sending a sensitive file to a specific recipient usually means agreeing on a
password or shared secret over a secure channel. GUN-101-GKP removes that step.

The recipient generates an ML-KEM-1024 key pair and shares only a **public
Identity Token**. Anyone holding that token can encrypt a file for the recipient,
but only the holder of the matching private key can decrypt it — with no password
and no shared secret exchanged, and with resistance to quantum attacks.

It is built for:

- Individuals sending sensitive files to a known recipient without exchanging
  passwords.
- Applications that need asymmetric file encryption where the recipient is known
  in advance.
- Users who want a simple, stateless scheme where the sender holds no long-term
  secrets.

## Installation

Install GUN-101-GKP from PyPI:

```bash
pip install gun101-gkp
```

### Bash completion

A Bash completion script is available at
`scripts/completions/bash/gun101gkp.bash`.

To enable it for the current shell from a source checkout:

```bash
source scripts/completions/bash/gun101gkp.bash
```

For persistent per-user completion on systems using `bash-completion`:

```bash
mkdir -p ~/.local/share/bash-completion/completions
cp scripts/completions/bash/gun101gkp.bash ~/.local/share/bash-completion/completions/gun101gkp
```

Start a new Bash session after installing the completion file.

## Quick start

```bash
# Recipient: generate an identity once
gun101gkp generate-identity

# Sender: encrypt a file for the recipient
gun101gkp encrypt report.pdf --recipient GUN101GKP-v3-...

# Recipient: decrypt
gun101gkp decrypt report.pdf.gkp
```

Full usage is documented in the [README](https://github.com/dialga-cmd/gun101-gkp#readme)
and the [API reference](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/API.md).

## How it protects data

- **Confidentiality** — ML-KEM-1024 (FIPS 203), HKDF-SHA256, and AES-256-GCM
  protect the file contents against classical and quantum attackers.
- **Integrity & authenticity** — the AES-GCM tag detects any modification
  (including the KEM ciphertext via AAD) before decryption proceeds.
- **Wrong-key rejection** — a recipient public-key fingerprint is verified before
  any KEM decapsulation.
- **Fresh key per file** — a fresh shared secret and 256-bit data encryption key
  (DEK) are generated for every encryption.
- **Legacy support** — v2.0/v2.1 RSA containers remain decryptable (read-only);
  re-encrypt them under a `GUN101GKP-v3-` token for quantum resistance.

## Project status and security

This project follows secure-development best practices. See:

- [Security policy](https://github.com/dialga-cmd/gun101-gkp/blob/main/SECURITY_POLICY.md)
- [Threat model](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/THREAT_MODEL.md)
- [Security properties](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/SECURITY.md)
- [Security review](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/SECURITY_REVIEW.md)
- [Post-quantum migration guide](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/PQC_MIGRATION.md)
- [Architecture (high-level design)](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/ARCHITECTURE.md)
- [Site hardening headers](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/HARDENING.md)
- [Code review standards](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/CODE_REVIEW.md)
- [Reproducible build](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/REPRODUCIBLE_BUILD.md)
- [Roadmap](https://github.com/dialga-cmd/gun101-gkp/blob/main/ROADMAP.md)
- [Governance](https://github.com/dialga-cmd/gun101-gkp/blob/main/GOVERNANCE.md)
- [Code of conduct](https://github.com/dialga-cmd/gun101-gkp/blob/main/CODE_OF_CONDUCT.md)

## Achievements

[![OpenSSF Best Practices](https://bestpractices.coreinfrastructure.org/projects/0/badge)](https://bestpractices.coreinfrastructure.org/projects/0)

## Contributing

Contributions are welcome. Please read the
[contributing guide](https://github.com/dialga-cmd/gun101-gkp/blob/main/CONTRIBUTING.md)
first — it explains the contribution process, coding standard, the
[Developer Certificate of Origin (DCO)](https://github.com/dialga-cmd/gun101-gkp/blob/main/DCO),
and the security invariants that must never be weakened. The
[authors](https://github.com/dialga-cmd/gun101-gkp/blob/main/AUTHORS.md) are
listed in AUTHORS.md.

To get involved:

- **Start with a small task** — see the curated
  [starter-task list](https://github.com/dialga-cmd/gun101-gkp/blob/main/docs/TASKS.md)
  and the [`good first issue`](https://github.com/dialga-cmd/gun101-gkp/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22)
  label.
- **Report a bug or request a feature** — open a
  [GitHub issue](https://github.com/dialga-cmd/gun101-gkp/issues).
- **Submit changes** — contribute via a
  [pull request](https://github.com/dialga-cmd/gun101-gkp/pulls); sign off your
  commits per the DCO.
- **Report a security vulnerability** — email privately
  (see the [security policy](https://github.com/dialga-cmd/gun101-gkp/blob/main/SECURITY_POLICY.md));
  do **not** open a public issue.

## License

MIT. See the [LICENSE](https://github.com/dialga-cmd/gun101-gkp/blob/main/LICENSE).

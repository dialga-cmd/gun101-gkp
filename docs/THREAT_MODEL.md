# Threat Model for GUN-101-GKP

This document outlines the threats considered in the design of GUN-101-GKP and how the protocol addresses them. It also lists threats that are out of scope.

> **v4.0.0 security migration:** the v3.0 write path uses ML-KEM-1024 (FIPS 203)
> + HKDF-SHA256 + AES-256-GCM, bringing recorded-traffic confidentiality against
> quantum adversaries into scope. Legacy `2.0`/`2.1` RSA-4096 containers are
> decrypt-only and remain vulnerable to Shor's algorithm until re-encrypted. See
> [`PQC_MIGRATION.md`](PQC_MIGRATION.md).

## Assets
- Plaintext file contents
- Recipient's ML-KEM-1024 private key (v3.0)
- Recipient's legacy RSA-4096 private key (v2.0/v2.1 decrypt-only)
- Recipient's public key token (shared publicly)
- Encrypted container (transmitted or stored)

## Adversaries
We consider a passive network adversary who can eavesdrop on communications and an active adversary who can modify transmitted data, including one with access to a future cryptographically relevant quantum computer ("harvest now, decrypt later"). We also consider adversaries with access to the recipient's storage (but not the private key) and adversaries who attempt to trick the recipient into decrypting malicious data.

## Threats Addressed

### 1. Passive Eavesdropping on Encrypted Files
- **Adversary capability**: Intercepts the encrypted container (ciphertext, nonce, tag, KEM ciphertext) but does not have the recipient's private key.
- **Mitigation**: The container protects the plaintext via AES-256-GCM encryption with a DEK derived via HKDF-SHA256 from an ML-KEM-1024 shared secret. Without the private key, the adversary cannot recover the shared secret or DEK.

### 2. Active Tampering with Encrypted Container
- **Adversary capability**: Modifies any part of the container (e.g., flips bits in ciphertext, nonce, tag, or sealed_dek).
- **Mitigation**:
  - Any modification to the ciphertext, nonce, or AAD (including `sealed_dek`) causes AES-GCM decryption to fail due to authentication tag mismatch.
  - Modification of the tag causes authentication failure.
  - Modification of `sealed_dek` changes the KEM shared secret and therefore the derived DEK, causing authentication failure.
  - The protocol verifies the recipient's public key fingerprint before attempting decapsulation (or legacy RSA decryption), preventing decryption attempts with the wrong key.

### 3. Impersonation Attack (Wrong Key Decryption)
- **Adversary capability**: Attempts to trick the recipient into decrypting a container encrypted for a different key.
- **Mitigation**: The container includes the fingerprint of the recipient's public key. Before any KEM/RSA operation, the recipient computes the fingerprint of their loaded public key and compares it to the container's value. A mismatch results in an immediate error.

### 4. Key Substitution Attack
- **Adversary capability**: Replaces the recipient's public key token with their own to cause the sender to encrypt for the adversary.
- **Mitigation**: This is a threat to the key distribution channel, not the protocol itself. Users must verify the authenticity of public key tokens through an out-of-band channel (e.g., in-person exchange, trusted directory, or certificates). The protocol includes the fingerprint to facilitate such verification.

### 5. Randomness Failure
- **Adversary capability**: Predicts or influences the random number generator used for KEM encapsulation or nonce generation.
- **Mitigation**: The protocol relies on a cryptographically secure random number generator (`os.urandom` and `cryptography`'s RNG). If the RNG is compromised, security is reduced. This is a general limitation of cryptographic systems.

### 6. Quantum Computing Attack on v3.0 Containers
- **Adversary capability**: Uses a sufficiently large quantum computer running Shor's algorithm against a recorded v3.0 container.
- **Mitigation**: ML-KEM-1024 (FIPS 203, NIST Level 5) is a lattice-based KEM designed to resist quantum attacks; no RSA or elliptic-curve key encapsulation is used in the v3.0 write path. AES-256-GCM retains ~128-bit security against Grover's algorithm.

## Threats Out of Scope

### 1. Compromise of Recipient's Private Key
- **Advantage to adversary**: Gains access to the recipient's private key file.
- **Effect**: Can decrypt all past and future containers encrypted for that key.
- **Justification**: Protecting the private key is a key management issue outside the scope of the encryption protocol. Users must secure their private key (e.g., with a passphrase, hardware tokens, or secure storage).

### 2. Malware on Recipient's Machine
- **Advantage to adversary**: Installs malicious software that steals the plaintext after decryption or captures the private key during use.
- **Effect**: Loss of confidentiality.
- **Justification**: Endpoint security is a separate concern. The protocol assumes a trusted execution environment for decryption.

### 3. Side-Channel Attacks
- **Advantage to adversary**: Uses timing, power consumption, or electromagnetic leaks to deduce the private key.
- **Effect**: Potential private key recovery.
- **Justification**: While the constant-time nature of the cryptographic libraries used helps, side-channel resistance is a deep implementation concern. The protocol relies on the underlying libraries (cryptography.io) to be resistant to common side-channels.

### 4. Quantum Attack on Legacy v2.0/v2.1 Containers
- **Advantage to adversary**: Uses a sufficiently large quantum computer to break the legacy RSA-4096 encapsulation via Shor's algorithm.
- **Effect**: Can decrypt recorded v2.x containers.
- **Justification**: Legacy RSA containers are decryptable for backwards compatibility only and are **not** quantum-resistant. Users with long-lived archives must re-encrypt them under a `GUN101GKP-v3-` identity token.

### 5. Forward Secrecy Compromise
- **Advantage to adversary**: Records encrypted containers and later compromises the private key.
- **Effect**: Can decrypt all previously recorded containers.
- **Justification**: The protocol does not provide forward secrecy because the same long-term private key is used for all encapsulations.

### 6. Denial of Service
- **Advantage to adversary**: Sends malformed containers to waste the recipient's computational resources.
- **Effect**: Increased CPU usage due to KEM decapsulation / legacy RSA decryption attempts.
- **Mitigation**: The fingerprint check is performed before KEM decapsulation or RSA decryption, reducing the cost of rejecting containers with the wrong key. However, containers with the correct fingerprint but invalid `sealed_dek` will still trigger a decapsulation attempt.

## Assumptions
- The recipient's public key token is authentic (verified out-of-band).
- The random number generator used for encapsulation and nonce generation is cryptographically secure.
- The underlying cryptography library (cryptography.io) is free of vulnerabilities and implements the primitives correctly.
- The execution environment is secure against side-channel and memory scraping attacks during the brief moments when sensitive keys are in memory.

## Recommendations for Users
- Verify recipient public key tokens through an independent channel before first use.
- Protect the private key file with strong access controls and consider encrypting it with a passphrase.
- Regularly backup the private key in a secure location (loss of private key means permanent data loss).
- Re-encrypt legacy v2.x archives under a `GUN101GKP-v3-` identity before retiring the legacy RSA key.
- Stay updated with security patches for dependencies.
- Consider the limitations: no forward secrecy, no metadata concealment, and no quantum resistance for legacy v2.x containers.
